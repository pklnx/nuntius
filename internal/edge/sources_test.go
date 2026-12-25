//go:build linux

package edge

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

// heldLogins makes every password check wait until release is called.
func heldLogins(t *testing.T, f *edgeFixture) (sig *testwait.Signal, release func()) {
	t.Helper()
	sig = &testwait.Signal{}
	f.s.counters.changed = sig.Notify
	f.s.passwords.wait = testwait.Limit(t)
	verify, hold := f.s.verify, make(chan struct{})
	f.s.verify = func(stored string, pw []byte) (bool, error) {
		receive(t, hold)
		return verify(stored, pw)
	}
	release = sync.OnceFunc(func() { close(hold) })
	t.Cleanup(release)
	return sig, release
}

// logins starts n logins, the i-th with the addresses from(i), and returns their
// verdicts.
func logins(t *testing.T, c *http.Client, protocol string, n int, from func(i int) []string) <-chan string {
	verdicts := make(chan string, n)
	for i := range n {
		go func() {
			_, r, _ := queryAuthFrom(t, c, "/v1/auth", requestBody("one@example.test", protocol, "päss"), from(i)...)
			verdicts <- r.Verdict
		}()
	}
	return verdicts
}

// One client that fills its places leaves the other four to everybody else,
// whatever its addresses in one IPv6 /64 and whatever its protocol. Clients
// without a usable address are one client together.
func TestOneSourceLeavesPasswordPlaces(t *testing.T) {
	for name, from := range map[string]func(i int) []string{
		"IPv4":            func(int) []string { return []string{"192.0.2.1"} },
		"IPv6 /64":        func(i int) []string { return []string{fmt.Sprintf("2001:db8:0:1:%x::1", i+1)} },
		"no address":      func(int) []string { return nil },
		"no use, no hole": func(i int) []string { return [][]string{{""}, {fmt.Sprint("x", i)}, {"192.0.2.1", "192.0.2.9"}}[i%3] },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			c, _ := authClient(t, f.s)
			sig, release := heldLogins(t, f)
			const flood = 20
			first := logins(t, c, "imap", flood, from)
			// The refused ones answer while the others still wait.
			for range flood - maxSourcePasswords {
				if v := receive(t, first); v != verdictTempfail {
					t.Fatalf("a login above the client's places: %s", v)
				}
			}
			testwait.Until(t, sig, "the client's own places taken", func() bool { return len(f.s.passwords.admitted) == maxSourcePasswords })
			if got := f.s.counters.snapshot().QueueFull; got != flood-maxSourcePasswords {
				t.Fatalf("queue_full = %d, want %d", got, flood-maxSourcePasswords)
			}
			for _, protocol := range []string{"pop3", "smtp"} {
				if v := receive(t, logins(t, c, protocol, 1, from)); v != verdictTempfail {
					t.Fatalf("the client has places of its own for %s: %s", protocol, v)
				}
			}
			const free = cryptoWorkers + maxQueuedPasswords - maxSourcePasswords
			second := logins(t, c, "imap", free, func(int) []string { return []string{"2001:db8:0:2::1"} })
			testwait.Until(t, sig, "every place taken", func() bool { return len(f.s.passwords.admitted) == maxSourcePasswords+free })
			release()
			for range free {
				if v := receive(t, second); v != verdictOK {
					t.Fatalf("a login from elsewhere: %s", v)
				}
			}
			for range maxSourcePasswords {
				if v := receive(t, first); v != verdictOK {
					t.Fatalf("an admitted login of the client: %s", v)
				}
			}
		})
	}
}

// A login that is refused after it took its source's place gives it back. A
// lost one would be lost until the restart, and six would lock the source out.
func TestRefusedLoginGivesPlaceBack(t *testing.T) {
	var busy func() // frees the one worker
	for name, refuse := range map[string]func(a *passwordAdmission, c *counters) context.Context{
		"every place taken": func(a *passwordAdmission, _ *counters) context.Context {
			for len(a.admitted) < cap(a.admitted) {
				a.admitted <- struct{}{}
			}
			return t.Context()
		},
		"the wait ends": func(a *passwordAdmission, _ *counters) context.Context {
			a.wait = time.Millisecond
			return t.Context()
		},
		"the caller leaves": func(a *passwordAdmission, c *counters) context.Context {
			a.wait = testwait.Limit(t)
			ctx, cancel := context.WithCancel(t.Context())
			c.changed = cancel // runs when the login begins to wait
			return ctx
		},
		"the worker comes when the caller has gone": func(a *passwordAdmission, c *counters) context.Context {
			a.wait = testwait.Limit(t)
			c.changed = busy
			return &goneLater{Context: t.Context()}
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := newPasswordAdmission(1, func() {})
			var c counters
			take := func() {
				c.changed = nil
				var ok bool
				if busy, ok = a.acquire(t.Context(), testClient(1), &c); !ok {
					t.Fatal("an idle service refuses")
				}
			}
			take()
			for range maxSourcePasswords + 1 {
				if _, ok := a.acquire(refuse(a, &c), testClient(2), &c); ok {
					t.Fatal("admitted a login that has to be refused")
				}
				if len(a.worker) == 0 {
					take()
				}
			}
			for len(a.admitted) > 1 {
				<-a.admitted
			}
			busy()
			release, ok := a.acquire(t.Context(), testClient(2), &c)
			if !ok {
				t.Fatal("the client is locked out")
			}
			release()
		})
	}
}

// goneLater is the context of a caller that has gone after the first look at it.
// Its Done never says so, so the login takes the worker.
type goneLater struct {
	context.Context
	asked bool
}

func (g *goneLater) Err() error {
	if !g.asked {
		g.asked = true
		return nil
	}
	return context.Canceled
}

// An office of 50 behind one address, whose mail programs all connect again at
// the same moment with four connections each: everybody gets in after a few
// tries, and nobody elsewhere is refused meanwhile. 16 logins at once is what
// edge Dovecot's auth workers let through.
func TestOfficeBehindOneAddress(t *testing.T) {
	f := newFixture(t)
	one := f.p.Mailboxes[0]
	for i := range 50 {
		m := one
		m.ID, m.LocalPart = int64(100+i), fmt.Sprintf("office%d", i)
		f.p.Mailboxes = append(f.p.Mailboxes, m)
	}
	f.publish(t, 2, f.clock.Now())
	f.s.passwords.wait = testwait.Limit(t)
	// The first tries meet with a check that does not end, so some are refused.
	var refused atomic.Int64
	sig := &testwait.Signal{}
	verify, hold := f.s.verify, make(chan struct{})
	f.s.verify = func(stored string, pw []byte) (bool, error) {
		receive(t, hold)
		return verify(stored, pw)
	}
	login := func(user string, client int) string {
		return f.s.authenticate(t.Context(), authRequest{Version: 1, User: user, Protocol: "imap", client: testClient(client)}, []byte("päss")).Verdict
	}
	workers := make(chan struct{}, 16)
	deadline := time.Now().Add(testwait.Limit(t))
	var office sync.WaitGroup
	for i := range 200 {
		office.Go(func() {
			for {
				workers <- struct{}{}
				v := login(fmt.Sprintf("office%d@example.test", i%50), 1)
				<-workers
				switch {
				case v == verdictOK:
					return
				case v != verdictTempfail || time.Now().After(deadline):
					t.Errorf("connection %d does not get in: %s", i, v)
					return
				}
				refused.Add(1)
				sig.Notify()
				runtime.Gosched()
			}
		})
	}
	testwait.Until(t, sig, "some of the office refused", func() bool { return refused.Load() >= 10 })
	elsewhere := make(chan string, 1)
	go func() { elsewhere <- login("other@other.test", 2) }()
	close(hold)
	got := []string{receive(t, elsewhere)}
	for range 10 {
		got = append(got, login("other@other.test", 2))
	}
	if slices.ContainsFunc(got, func(v string) bool { return v != verdictOK }) {
		t.Errorf("somebody elsewhere: %v", got)
	}
	office.Wait()
	if n := len(f.s.passwords.admitted); n != 0 {
		t.Errorf("%d places still taken", n)
	}
}

// Postfix gives the client's address too, and it counts with the client's IMAP
// and POP3 logins.
func TestSASLCountsTheClient(t *testing.T) {
	f := newFixture(t)
	path := saslSocket(t, f.s)
	answer := func(rip string) string {
		c := dialSASL(t, path)
		c.write("AUTH\t1\tPLAIN\tservice=smtp\tnologin\tlip=192.0.2.1" + rip + "\tsecured" + plain("one@example.test", "päss") + "\n")
		return c.read()
	}
	const in, out = "OK\t1\tuser=one@example.test", "closed"
	for _, taken := range []string{"192.0.2.2", ""} {
		var leave []func()
		for range maxSourcePasswords {
			release, ok := f.s.passwords.sources.Take(clientAddress(taken))
			if !ok {
				t.Fatal("a place was not free")
			}
			leave = append(leave, release)
		}
		full, free := "\trip=192.0.2.2", ""
		if taken == "" {
			full, free = free, full
		}
		if got := answer(full); got != out {
			t.Errorf("client %q above its places: %q", full, got)
		}
		if got := answer(free); got != in {
			t.Errorf("client %q beside it: %q", free, got)
		}
		for _, l := range leave {
			l()
		}
		if got := answer(full); got != in {
			t.Errorf("client %q afterwards: %q", full, got)
		}
	}
}
