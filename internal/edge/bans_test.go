package edge

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/sourcelimit"
	"github.com/pklnx/nuntius/internal/testwait"
)

const (
	guesserAddress = "198.51.100.7"
	otherAddress   = "198.51.100.8"
	rightPassword  = "päss" // of every mailbox of the fixture
)

// banFixture is a fixture that counts its password checks, with a log.
type banFixture struct {
	*edgeFixture
	t      *testing.T
	log    bytes.Buffer
	start  time.Time
	checks atomic.Int64
	n      int // of the last guess
}

func newBanFixture(t *testing.T) *banFixture {
	t.Helper()
	f := &banFixture{edgeFixture: newFixture(t), t: t}
	f.start = f.clock.Now()
	f.s.log = slog.New(slog.NewTextHandler(&f.log, nil))
	verify := f.s.verify
	f.s.verify = func(stored string, pw []byte) (bool, error) {
		f.checks.Add(1)
		return verify(stored, pw)
	}
	return f
}

// at sets the time since the start. The data stays usable for five days.
func (f *banFixture) at(d time.Duration) { f.clock.set(f.start.Add(d)) }

func (f *banFixture) login(from, protocol, user, pw string) string {
	return f.s.authenticate(f.t.Context(), authRequest{Version: 1, User: user, Protocol: protocol, client: clientAddress(from)}, []byte(pw)).Verdict
}

func (f *banFixture) wants(from, protocol, user, pw, want string) {
	f.t.Helper()
	if got := f.login(from, protocol, user, pw); got != want {
		f.t.Fatalf("%s from %s over %s after %v: %s, want %s", user, from, protocol, f.clock.Now().Sub(f.start), got, want)
	}
}

// guess tries n new wrong passwords, each of which must cost a check, with the
// protocols in turn.
func (f *banFixture) guess(from string, n int) {
	f.t.Helper()
	before := f.checks.Load()
	for range n {
		f.n++
		f.wants(from, []string{"imap", "pop3", "smtp"}[f.n%3], "one@example.test", fmt.Sprint("guess ", f.n), verdictFailed)
	}
	if got := f.checks.Load() - before; got != int64(n) {
		f.t.Fatalf("%d guesses from %s cost %d checks", n, from, got)
	}
}

// isBanned asks with the right password over each protocol: a banned address gets
// the temporary answer without a check.
func (f *banFixture) isBanned(from string) {
	f.t.Helper()
	before := f.checks.Load()
	for _, protocol := range []string{"imap", "pop3", "smtp"} {
		f.wants(from, protocol, "one@example.test", rightPassword, verdictTempfail)
		f.wants(from, protocol, "one@example.test", "wrong", verdictTempfail)
		f.wants(from, protocol, "missing@example.test", "wrong", verdictTempfail)
	}
	if got := f.checks.Load() - before; got != 0 {
		f.t.Fatalf("%d checks for the banned address %s", got, from)
	}
}

// lines is how often the log has this message.
func (f *banFixture) lines(message string) int {
	return strings.Count(f.log.String(), `msg="`+message+`"`)
}

const (
	bannedLine = "address banned"
	neverLine  = "many wrong logins from an address that is never banned"
	fullLine   = "too many bans, the one that ends first is dropped"
)

func TestGuessesBan(t *testing.T) {
	f := newBanFixture(t)
	// The counter-proof: with one guess less the right password works.
	f.guess(otherAddress, banGuesses-1)
	f.wants(otherAddress, "smtp", "one@example.test", rightPassword, verdictOK)

	f.guess(guesserAddress, banGuesses-1)
	if f.lines(bannedLine) != 0 {
		t.Fatalf("banned too early: %s", &f.log)
	}
	f.guess(guesserAddress, 1)
	f.isBanned(guesserAddress)
	f.wants(otherAddress, "smtp", "one@example.test", rightPassword, verdictOK)
	if r := f.s.authenticate(t.Context(), authRequest{Version: 1, User: "one@example.test", Protocol: "lmtp"}, nil); r.Verdict != verdictOK {
		t.Errorf("a delivery beside the ban: %s", r.Verdict)
	}
	if got := f.log.String(); f.lines(bannedLine) != 1 || !strings.Contains(got, `level=INFO msg="address banned" address=198.51.100.7/32 protocol=`) || !strings.Contains(got, " guesses=10 duration=1h0m0s\n") {
		t.Errorf("log: %s", got)
	}
	if strings.Contains(f.log.String(), "one@") || strings.Contains(f.log.String(), "guess ") {
		t.Errorf("the log names a user or a password: %s", &f.log)
	}
}

func TestBanEndsByItself(t *testing.T) {
	f := newBanFixture(t)
	f.guess(guesserAddress, banGuesses)
	f.at(banLength - time.Second)
	f.isBanned(guesserAddress)
	f.at(banLength)
	f.guess(guesserAddress, banGuesses-1) // the count starts again
	f.at(banLength + time.Second)
	f.guess(guesserAddress, 1)
	f.isBanned(guesserAddress)
	// Logins during a ban do not make it longer.
	f.at(2 * banLength)
	f.isBanned(guesserAddress)
	f.at(2*banLength + time.Second)
	f.wants(guesserAddress, "imap", "one@example.test", rightPassword, verdictOK)
}

func TestGuessesCountTenMinutes(t *testing.T) {
	f := newBanFixture(t)
	f.guess(guesserAddress, 1)
	f.at(banWindow - time.Second)
	f.guess(guesserAddress, banGuesses-2)
	f.at(banWindow) // the first one is gone
	f.guess(guesserAddress, 1)
	f.guess(guesserAddress, 1)
	f.isBanned(guesserAddress)

	f.guess(otherAddress, 1)
	f.at(2*banWindow - time.Second)
	f.guess(otherAddress, banGuesses-1)
	f.isBanned(otherAddress)
}

// What costs a check and ends as a wrong password counts, however the name is
// written; so do logins that no password can make right.
func TestWhatCounts(t *testing.T) {
	for name, c := range map[string]struct {
		user   func(i int) string
		checks int64
	}{
		"capital letters": {func(i int) string { return strings.ToUpper("one@example.test"[:i+1]) + "one@example.test"[i+1:] }, banGuesses},
		"unknown":         {func(i int) string { return fmt.Sprintf("missing%d@example.test", i) }, 0},
		"unknown domain":  {func(int) string { return "one@foreign.test" }, 0},
		"disabled":        {func(int) string { return "disabled@example.test" }, 0},
		"alias domain":    {func(int) string { return "one@alias.test" }, 0},
		"protocol off":    {func(int) string { return "other@other.test" }, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newBanFixture(t)
			f.p.Mailboxes[2].IMAP = false
			f.publish(t, 2, f.clock.Now())
			for i := range banGuesses {
				f.wants(guesserAddress, "imap", c.user(i), fmt.Sprint("wrong ", i), verdictFailed)
			}
			if got := f.checks.Load(); got != c.checks {
				t.Errorf("%d checks, want %d", got, c.checks)
			}
			f.isBanned(guesserAddress)
		})
	}
}

// A temporary answer says nothing about the password, and a name that no
// mailbox can have costs nothing: neither is remembered.
func TestWhatDoesNotCount(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(f *banFixture)
		user    string
		want    string
	}{
		"every place taken": {func(f *banFixture) {
			for range cap(f.s.passwords.admitted) {
				f.s.passwords.admitted <- struct{}{}
			}
		}, "one@example.test", verdictTempfail},
		"no data":      {func(f *banFixture) { f.s.loader.Store(nil) }, "one@example.test", verdictTempfail},
		"data too old": {func(f *banFixture) { f.at(30 * 24 * time.Hour) }, "one@example.test", verdictTempfail},
		"a broken hash": {func(f *banFixture) {
			f.s.verify = func(string, []byte) (bool, error) { return false, fmt.Errorf("broken") }
		}, "one@example.test", verdictTempfail},
		"a new password during the check": {func(f *banFixture) {
			verify, g := f.s.verify, uint64(1)
			f.s.verify = func(stored string, pw []byte) (bool, error) {
				g++
				f.p.Mailboxes[0].PasswordHash = storedHash(fmt.Sprint("new ", g))
				f.publish(f.t, g, f.clock.Now())
				return verify(stored, pw)
			}
		}, "one@example.test", verdictTempfail},
		"no domain":     {func(*banFixture) {}, "one", verdictFailed},
		"not a mailbox": {func(*banFixture) {}, "ö ne@example.test", verdictFailed},
	} {
		t.Run(name, func(t *testing.T) {
			f := newBanFixture(t)
			c.prepare(f)
			for i := range 2 * banGuesses {
				f.wants(guesserAddress, "imap", c.user, fmt.Sprint("wrong ", i), c.want)
			}
			if n := len(f.s.bans.guessers) + len(f.s.bans.own); n != 0 {
				t.Errorf("%d entries remembered", n)
			}
		})
	}
}

// Another mailbox changes during each check, so the answer comes from the second
// question (pklnx/nuntius#213). It counts like one without a change.
func TestWhatCountsDuringAChange(t *testing.T) {
	newFixture := func(t *testing.T) *banFixture {
		f := newBanFixture(t)
		verify, generation := f.s.verify, uint64(1)
		f.s.verify = func(stored string, pw []byte) (bool, error) {
			generation++
			f.p.Mailboxes[2].PasswordHash = storedHash(fmt.Sprint("new ", generation))
			f.publish(f.t, generation, f.clock.Now())
			return verify(stored, pw)
		}
		return f
	}
	t.Run("wrong logins", func(t *testing.T) {
		f := newFixture(t)
		f.guess(guesserAddress, banGuesses-1)
		if f.lines(bannedLine) != 0 {
			t.Fatalf("banned too early: %s", &f.log)
		}
		f.guess(guesserAddress, 1)
		f.isBanned(guesserAddress)
	})
	t.Run("a good login", func(t *testing.T) {
		f := newFixture(t)
		f.wants(guesserAddress, "imap", "one@example.test", rightPassword, verdictOK)
		f.guess(guesserAddress, banGuessesKnown-1) // as many as after a good login
		if f.lines(bannedLine) != 0 {
			t.Fatalf("banned too early: %s", &f.log)
		}
		f.guess(guesserAddress, 1)
		f.isBanned(guesserAddress)
	})
}

// One device with an old password: one check, and never a ban for its office.
func TestRepeatedLoginCountsOnce(t *testing.T) {
	f := newBanFixture(t)
	for i := range 100 {
		f.at(time.Duration(i) * 5 * time.Second)
		user := []string{"one@example.test", "One@Example.TEST"}[i%2]
		f.wants(guesserAddress, []string{"imap", "pop3", "smtp"}[i%3], user, "old password", verdictFailed)
	}
	if got := f.checks.Load(); got != 1 {
		t.Errorf("%d checks, want 1", got)
	}
	f.guess(guesserAddress, banGuesses-2) // it counted once
	f.wants(guesserAddress, "imap", "other@other.test", rightPassword, verdictOK)

	// The memory is of this address and this stored hash only.
	before := f.checks.Load()
	f.wants(otherAddress, "imap", "one@example.test", "old password", verdictFailed)
	if got := f.checks.Load() - before; got != 1 {
		t.Errorf("%d checks at another address, want 1", got)
	}
	f.p.Mailboxes[0].PasswordHash = storedHash("old password")
	f.publish(t, 2, f.clock.Now())
	f.wants(guesserAddress, "imap", "one@example.test", "old password", verdictOK)

	// A mailbox that is switched on again.
	f.wants(otherAddress, "imap", "disabled@example.test", rightPassword, verdictFailed)
	f.p.Mailboxes[1].State = "active"
	f.publish(t, 3, f.clock.Now())
	f.wants(otherAddress, "imap", "disabled@example.test", rightPassword, verdictOK)
}

// The phone of a mailbox that cannot log in here any more. No check stands
// between its logins and the count.
func TestRepeatedLoginWithoutMailbox(t *testing.T) {
	for name, user := range map[string]string{
		"deleted":      "missing@example.test",
		"disabled":     "disabled@example.test",
		"protocol off": "other@other.test",
	} {
		t.Run(name, func(t *testing.T) {
			f := newBanFixture(t)
			f.p.Mailboxes[2].IMAP, f.p.Mailboxes[2].POP3, f.p.Mailboxes[2].SMTP = false, false, false
			f.publish(t, 2, f.clock.Now())
			for i := range 100 {
				f.wants(guesserAddress, []string{"imap", "pop3", "smtp"}[i%3], user, "old password", verdictFailed)
			}
			f.wants(guesserAddress, "imap", "one@example.test", rightPassword, verdictOK)

			// It counted once: the good login above allows 30.
			f.guess(guesserAddress, banGuessesKnown-2)
			f.wants(guesserAddress, "imap", "one@example.test", rightPassword, verdictOK)
			f.guess(guesserAddress, 1)
			f.isBanned(guesserAddress)
		})
	}
}

// A device that opens two connections at once: both logins are checked before
// one of them is remembered, and still count once.
func TestSameLoginTwiceAtOnce(t *testing.T) {
	f := newBanFixture(t)
	verify := f.s.verify
	var both, logins sync.WaitGroup
	both.Add(2)
	f.s.verify = func(stored string, pw []byte) (bool, error) {
		both.Done()
		both.Wait()
		return verify(stored, pw)
	}
	for range 2 {
		logins.Go(func() {
			if got := f.login(guesserAddress, "imap", "one@example.test", "old password"); got != verdictFailed {
				t.Errorf("%s, want %s", got, verdictFailed)
			}
		})
	}
	logins.Wait()
	f.s.verify = verify
	if got := f.checks.Load(); got != 2 {
		t.Fatalf("%d checks, want 2", got)
	}
	f.guess(guesserAddress, banGuesses-2)
	f.wants(guesserAddress, "imap", "other@other.test", rightPassword, verdictOK)
}

// A repeated login takes no password place, so it gets its answer also when
// none is free.
func TestRepeatedLoginNeedsNoPlace(t *testing.T) {
	f := newBanFixture(t)
	f.wants(guesserAddress, "imap", "one@example.test", "old password", verdictFailed)
	for range cap(f.s.passwords.admitted) {
		f.s.passwords.admitted <- struct{}{}
	}
	f.wants(guesserAddress, "imap", "one@example.test", "new guess", verdictTempfail)
	f.wants(guesserAddress, "imap", "one@example.test", "old password", verdictFailed)
}

// One password for many names that do not exist: only the name tells these
// logins apart.
func TestOnePasswordForManyNames(t *testing.T) {
	f := newBanFixture(t)
	for i := range banGuesses {
		f.wants(guesserAddress, "imap", fmt.Sprintf("missing%d@example.test", i), "same password", verdictFailed)
	}
	f.isBanned(guesserAddress)
}

// A wrong login is remembered for a day after its last use.
func TestRepeatedLoginIsForgotten(t *testing.T) {
	f := newBanFixture(t)
	try := func(at time.Duration, checks int64) {
		t.Helper()
		f.at(at)
		f.wants(guesserAddress, "imap", "one@example.test", "old password", verdictFailed)
		if got := f.checks.Load(); got != checks {
			t.Fatalf("%d checks after %v, want %d", got, at, checks)
		}
	}
	try(0, 1)
	try(banMemory-time.Second, 1)
	try(2*banMemory-2*time.Second, 1)
	try(3*banMemory-2*time.Second, 2)
}

// The old devices of an office ban it once at most: after the ban they only
// repeat what the edge knows.
func TestOldDevicesAfterBan(t *testing.T) {
	f := newBanFixture(t)
	devices := func(want string) {
		t.Helper()
		for i := range banGuesses {
			f.wants(guesserAddress, "imap", "one@example.test", fmt.Sprint("old ", i), want)
		}
	}
	devices(verdictFailed)
	f.isBanned(guesserAddress)
	f.at(banLength)
	before := f.checks.Load()
	devices(verdictFailed)
	devices(verdictFailed)
	if got := f.checks.Load() - before; got != 0 {
		t.Errorf("%d checks for old devices", got)
	}
	f.wants(guesserAddress, "imap", "one@example.test", rightPassword, verdictOK)
}

func TestAddressWithGoodLogin(t *testing.T) {
	good := func(f *banFixture) {
		f.t.Helper()
		f.wants(guesserAddress, "imap", "one@example.test", rightPassword, verdictOK)
	}
	for name, c := range map[string]struct {
		prepare func(f *banFixture)
		guesses int // that are still allowed
	}{
		"no good login":      {func(*banFixture) {}, 9},
		"just now":           {good, 29},
		"almost a day ago":   {func(f *banFixture) { good(f); f.at(banMemory - time.Second) }, 29},
		"a day ago":          {func(f *banFixture) { good(f); f.at(banMemory) }, 9},
		"after some guesses": {func(f *banFixture) { f.guess(guesserAddress, 9); good(f) }, 29 - 9},
		"before a ban": {func(f *banFixture) {
			good(f)
			f.guess(guesserAddress, banGuessesKnown)
			f.isBanned(guesserAddress)
			f.at(banLength)
		}, 29},
		"no place free": {func(f *banFixture) {
			for range imapPlaces {
				f.wants(otherAddress, "imap", "one@example.test", rightPassword, verdictOK)
			}
			f.wants(guesserAddress, "imap", "one@example.test", rightPassword, verdictTempfail)
		}, 29},
	} {
		t.Run(name, func(t *testing.T) {
			f := newBanFixture(t)
			c.prepare(f)
			f.guess(guesserAddress, c.guesses)
			f.guess(guesserAddress, 1)
			f.isBanned(guesserAddress)
		})
	}
}

func TestNeverBanned(t *testing.T) {
	for _, from := range []string{
		"", "not an address", "0.0.0.0", "::", // no usable address
		"10.0.0.1", "::ffff:10.0.0.1", "172.30.1.1", "192.168.1.1", "fd00::1", "127.0.0.1", "::1", "169.254.0.1", "fe80::1%eth0", "100.64.0.1", "100.127.255.255",
		"203.0.113.9", "::ffff:203.0.113.9", "2001:db8:5::1", "2001:db8:6::1", // ban_exempt
	} {
		t.Run(from, func(t *testing.T) {
			f := newBanFixture(t)
			f.p.BanExempt = []string{"203.0.113.8/29", "2001:db8:5::/48", "2001:db8:6::1/128"}
			f.publish(t, 2, f.clock.Now())
			// Also when a list names it: this question comes first.
			f.s.bans.list[sourcelimit.Source(clientAddress(from))] = 5 * time.Hour
			f.guess(from, 100)
			for _, g := range f.s.bans.guessers {
				if len(g.guesses) >= banGuessesKnown {
					t.Errorf("%d guesses kept", len(g.guesses))
				}
			}
			f.wants(from, "smtp", "one@example.test", rightPassword, verdictOK)
			if f.lines(bannedLine) != 0 || f.lines(neverLine) != 1 {
				t.Errorf("log, want one warning: %s", &f.log)
			}
			f.at(time.Hour - time.Second)
			f.guess(from, banGuessesKnown)
			if f.lines(neverLine) != 1 {
				t.Errorf("a second warning within the hour: %s", &f.log)
			}
			f.at(time.Hour)
			f.guess(from, banGuessesKnown)
			if f.lines(neverLine) != 2 {
				t.Errorf("no warning an hour later: %s", &f.log)
			}
		})
	}
	// The addresses beside those networks.
	for _, from := range []string{"203.0.113.16", "203.0.113.7", "2001:db8:4:ffff::1", "2001:db8:6::2", "100.63.255.255", "100.128.0.0", "172.32.0.1", "::ffff:198.51.100.7"} {
		t.Run(from, func(t *testing.T) {
			f := newBanFixture(t)
			f.p.BanExempt = []string{"203.0.113.8/29", "2001:db8:5::/48", "2001:db8:6::1/128"}
			f.publish(t, 2, f.clock.Now())
			f.guess(from, banGuesses)
			f.isBanned(from)
		})
	}
	t.Run("one address of a /64", func(t *testing.T) {
		f := newBanFixture(t)
		f.p.BanExempt = []string{"2001:db8:6::1/128"}
		f.publish(t, 2, f.clock.Now())
		f.guess("2001:db8:6::1", 95) // counts nothing for its neighbours
		f.guess("2001:db8:6::2", banGuesses)
		f.isBanned("2001:db8:6::3")
		f.wants("2001:db8:6::1", "smtp", "one@example.test", rightPassword, verdictOK)
	})
}

func TestBanOfIPv6Network(t *testing.T) {
	f := newBanFixture(t)
	for i := range banGuesses {
		f.guess(fmt.Sprintf("2001:db8:0:1:%x::1", i), 1)
	}
	f.isBanned("2001:db8:0:1:ffff::1")
	f.wants("2001:db8:0:2::1", "smtp", "one@example.test", rightPassword, verdictOK)
	if !strings.Contains(f.log.String(), "address=2001:db8:0:1::/64 ") {
		t.Errorf("log: %s", &f.log)
	}
}

// Two addresses guess as fast as they can and take every password place. When
// both are banned, everybody else gets in while they go on.
func TestBansEndAFlood(t *testing.T) {
	f := newBanFixture(t)
	f.s.log = slog.New(slog.DiscardHandler)
	f.s.passwords.wait = testwait.Limit(t)
	hold, stop := make(chan struct{}), make(chan struct{})
	verify := f.s.verify
	f.s.verify = func(stored string, pw []byte) (bool, error) {
		receive(t, hold)
		return verify(stored, pw)
	}
	sig := &testwait.Signal{}
	f.s.counters.changed = sig.Notify
	var flood sync.WaitGroup
	defer flood.Wait()
	defer close(stop)
	attackers := []string{"198.51.100.1", "198.51.100.2"}
	bothBanned := func() bool {
		for _, a := range attackers {
			if !f.s.bans.banned(origin{network: sourcelimit.Source(netip.MustParseAddr(a))}, f.s.elapsed()) {
				return false
			}
		}
		return true
	}
	// Those whose last login began after both bans: no check of theirs can follow.
	var refused [2 * maxSourcePasswords]atomic.Bool
	for i := range 2 * maxSourcePasswords {
		flood.Go(func() {
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				late := bothBanned()
				f.login(attackers[i%2], "imap", "one@example.test", fmt.Sprintf("guess %d %d", i, n))
				refused[i].Store(late)
				sig.Notify()
				runtime.Gosched()
			}
		})
	}
	testwait.Until(t, sig, "every place taken", func() bool { return len(f.s.passwords.admitted) == cryptoWorkers+maxQueuedPasswords })
	f.wants(otherAddress, "smtp", "one@example.test", rightPassword, verdictTempfail)
	close(hold)
	testwait.Until(t, sig, "both banned and no check left", func() bool {
		for i := range refused {
			if !refused[i].Load() {
				return false
			}
		}
		return true
	})
	checks := f.checks.Load()
	for range 100 {
		f.wants(otherAddress, "smtp", "one@example.test", rightPassword, verdictOK)
	}
	if got := f.checks.Load() - checks; got != 100 {
		t.Errorf("%d checks for 100 good logins", got)
	}
	// Up to 5 checks of each address can run when its ban begins.
	if limit := int64(2 * (banGuesses + maxSourcePasswords - 1)); checks > limit {
		t.Errorf("the flood got %d checks, want at most %d", checks, limit)
	}
}

// address is the i-th of many origins.
func address(i int) origin {
	return origin{network: sourcelimit.Source(netip.AddrFrom4([4]byte{198, byte(i >> 16), byte(i >> 8), byte(i)}))}
}

func TestWrongLoginsAreBounded(t *testing.T) {
	b := newBans()
	from := address(1)
	const used = 1000
	now := time.Duration(0)
	b.wrong(from, "imap", used, now)
	for i := range uint64(3 * maxWrongLogins) {
		now += 2 * time.Minute // never enough for a ban
		b.wrong(from, "imap", i, now)
		if n := len(b.guessers[from].wrong); n > maxWrongLogins {
			t.Fatalf("%d wrong logins remembered", n)
		}
		// The one that is still used stays, also if it is the first.
		if i%8 == 0 && !b.repeated(from, used, now) {
			t.Fatalf("forgotten after %d others", i+1)
		}
	}
	// 32 with the one in use, which came after number 88 of 0 to 95.
	for i, want := range map[uint64]bool{95: true, 65: true, 64: false} {
		if got := b.repeated(from, i, now); got != want {
			t.Errorf("login %d remembered: %v, want %v", i, got, want)
		}
	}
}

func TestGuessersAreBounded(t *testing.T) {
	b := newBans()
	now := func(i int) time.Duration { return time.Duration(i) * time.Millisecond }
	has := func(i int) bool { _, ok := b.guessers[address(i)]; return ok }
	// The first 100 have a good login, all others a wrong one.
	for i := range maxGuessers {
		if i < 100 {
			b.good(address(i), now(i))
		} else {
			b.wrong(address(i), "imap", 1, now(i))
		}
	}
	if len(b.guessers) != maxGuessers {
		t.Fatalf("%d addresses at the bound, want %d", len(b.guessers), maxGuessers)
	}
	b.wrong(address(100), "imap", 1, now(maxGuessers)) // seen again: not the oldest any more
	b.wrong(address(maxGuessers), "imap", 1, now(maxGuessers))
	if want := maxGuessers - guessersDropped + 1; len(b.guessers) != want {
		t.Errorf("%d addresses above the bound, want %d", len(b.guessers), want)
	}
	for i, want := range map[int]bool{0: true, 99: true, 100: true, 101: false, 100 + guessersDropped: false, 101 + guessersDropped: true, maxGuessers: true} {
		if has(i) != want {
			t.Errorf("address %d remembered: %v, want %v", i, has(i), want)
		}
	}

	// All of them had a good login: the oldest go, and a new address still counts.
	b = newBans()
	for i := range maxGuessers {
		b.good(address(i), now(i))
	}
	for i := range uint64(banGuesses) {
		c := b.wrong(address(maxGuessers), "imap", i, now(maxGuessers))
		b.wrong(address(maxGuessers+1), "imap", i, now(maxGuessers))
		if banned := c.guesses > 0; banned != (i == banGuesses-1) {
			t.Errorf("guess %d of a new address: banned %v", i+1, banned)
		}
	}
	if len(b.guessers) != maxGuessers-guessersDropped+2 || has(0) || has(guessersDropped-1) || !has(guessersDropped) {
		t.Errorf("%d addresses, the oldest %v, number 500 %v", len(b.guessers), has(0), has(guessersDropped))
	}
}

// Beside many addresses that had a good login, a few without must not push out
// only each other.
func TestGuessersWithFewStrangers(t *testing.T) {
	b := newBans()
	for i := range maxGuessers {
		b.good(address(i), 0)
	}
	banned := 0
	for i := range uint64(banGuesses) {
		for s := range 3 {
			if b.wrong(address(maxGuessers+s), "imap", i, time.Second).guesses > 0 {
				banned++
			}
		}
	}
	if banned != 3 {
		t.Errorf("%d of 3 guessing addresses banned", banned)
	}
}

func TestBansAreBounded(t *testing.T) {
	f := newBanFixture(t)
	ban := func(i int) {
		for n := range uint64(banGuesses) {
			f.s.wrongLogin(address(i), "imap", n)
		}
	}
	has := func(i int) bool { return f.s.bans.banned(address(i), f.s.elapsed()) }
	for i := range maxBans {
		f.at(time.Duration(i) * time.Millisecond)
		ban(i)
	}
	if len(f.s.bans.own) != maxBans || !has(0) || f.lines(fullLine) != 0 {
		t.Fatalf("%d bans at the bound, the first is there: %v, %d warnings", len(f.s.bans.own), has(0), f.lines(fullLine))
	}
	f.at(2 * time.Second)
	ban(maxBans)
	ban(maxBans + 1)
	if len(f.s.bans.own) != maxBans || has(0) || has(1) || !has(2) || !has(maxBans+1) || f.lines(fullLine) != 1 {
		t.Errorf("%d bans above the bound, %d warnings", len(f.s.bans.own), f.lines(fullLine))
	}
	// An hour later there is one more warning, but none for a ban that has ended
	// and was not dropped yet.
	f.at(banLength + time.Second)
	f.s.bans.clean(f.s.elapsed())
	for i := range maxBans {
		ban(2*maxBans + i)
	}
	if len(f.s.bans.own) != maxBans || f.lines(fullLine) != 1 {
		t.Fatalf("%d bans, %d warnings", len(f.s.bans.own), f.lines(fullLine))
	}
	f.at(2*banLength + 500*time.Millisecond)
	f.s.bans.clean(f.s.elapsed())
	f.at(2*banLength + time.Second)
	ban(4 * maxBans)
	if !has(4*maxBans) || f.lines(fullLine) != 1 {
		t.Errorf("a warning for a ban that has ended")
	}
}

func TestBansForget(t *testing.T) {
	b := newBans()
	for i := range uint64(banGuesses) {
		b.wrong(address(1), "imap", i, 0)
	}
	b.good(address(2), 0)
	b.good(address(3), banLength+banMemory-time.Second)
	if _, ok := b.guessers[address(1)]; !ok || len(b.guessers) != 2 || len(b.own) != 0 {
		t.Errorf("a day after a login, and not yet after a ban: %d addresses, %d bans", len(b.guessers), len(b.own))
	}
	b.good(address(3), banLength+banMemory+time.Minute)
	if len(b.guessers) != 1 {
		t.Errorf("a day after the ban: %d addresses", len(b.guessers))
	}
}

// The full tables fit into what the plan of pklnx/nuntius#161 gave them.
func TestBansMemory(t *testing.T) {
	heap := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc) // #nosec G115 -- far below the maximum
	}
	before := heap()
	b := newBans()
	for i := range maxGuessers {
		b.good(address(i), 0)
		for n := range uint64(maxWrongLogins) {
			b.wrong(address(i), "imap", n, 0)
		}
	}
	used := heap() - before
	t.Logf("%d addresses with %d wrong logins each: %.1f MiB", len(b.guessers), maxWrongLogins, float64(used)/(1<<20))
	if len(b.guessers) != maxGuessers || len(b.own) != maxBans || used > 8<<20 {
		t.Errorf("%d addresses and %d bans hold %d bytes, want at most 8 MiB", len(b.guessers), len(b.own), used)
	}
	runtime.KeepAlive(&b)
}

// Two logins must not have the same name in memory: the fields are apart, and
// each process has its own key.
func TestLoginInMemory(t *testing.T) {
	a, b := newService(nil, "").bans.key, newService(nil, "").bans.key
	one, two := &bans{key: a}, &bans{key: b}
	names := map[uint64][3]string{}
	for _, l := range [][3]string{{"ab", "c", "d"}, {"xy", "c", "d"}, {"a", "bc", "d"}, {"ab", "", "cd"}, {"ab", "cd", ""}, {"1:a", "", ""}, {"", "1:a", ""}, {"a", "", "0:"}} {
		name := one.login(l[0], l[1], []byte(l[2]))
		if other, ok := names[name]; ok {
			t.Errorf("%q and %q have the same name", l, other)
		}
		names[name] = l
		if name != one.login(l[0], l[1], []byte(l[2])) || name == two.login(l[0], l[1], []byte(l[2])) {
			t.Errorf("%q: not the same twice, or the same with another key", l)
		}
	}
}

// All logins ask one memory at once; the race detector watches.
func TestBansAtTheSameMoment(t *testing.T) {
	f := newBanFixture(t)
	f.s.log = slog.New(slog.DiscardHandler)
	var all sync.WaitGroup
	for i := range 50 {
		all.Go(func() {
			for n := range 20 {
				f.login(testClient(i%5).String(), []string{"imap", "pop3", "smtp"}[n%3], "missing@example.test", fmt.Sprint(i, n))
			}
		})
	}
	all.Wait()
	for i := range 5 {
		f.isBanned(testClient(i).String())
	}
}
