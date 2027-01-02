//go:build linux

package edge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/testwait"
)

// Plan test 2 (service side): only canonical logins authenticate, protocol
// flags hold, proxy fields only for IMAP, POP3 and LMTP, the LMTP lookup
// never answers auth_failed (R-EDGE-UNKNOWN-4XX).
func TestAuthCanonicalProtocolBoundary(t *testing.T) {
	f := newFixture(t)
	c, _ := authClient(t, f.s)
	for _, protocol := range []string{"imap", "pop3", "smtp"} {
		for _, user := range []string{"ONE@EXAMPLE.TEST", "one@alias.test", "list@example.test", "catch@example.test", "disabled@example.test", "unknown@other.test"} {
			code, r, b := queryAuth(t, c, "/v1/auth", requestBody(user, protocol, "päss"))
			if code != 200 {
				t.Fatalf("%s/%s: %d %s", protocol, user, code, b)
			}
			if user != "ONE@EXAMPLE.TEST" {
				if r.Verdict != verdictFailed || r.Proxy != nil || r.User != "" || bytes.Contains(b, []byte(f.p.Role.MasterPassword)) {
					t.Fatalf("noncanonical or disabled login authenticated: %s", b)
				}
				continue
			}
			if r.Verdict != verdictOK || r.User != "one@example.test" || r.Generation != "1" {
				t.Fatalf("canonical login: %s", b)
			}
			if protocol == "smtp" {
				if r.Proxy != nil || strings.Contains(string(b), "pass") || strings.Contains(string(b), "host") || strings.Contains(string(b), "master") {
					t.Fatalf("SMTP exposed proxy fields: %s", b)
				}
				continue
			}
			port := 20000
			if protocol == "pop3" {
				port++
			}
			if r.Proxy == nil || r.Proxy.Port != port || r.Proxy.Host != "store-one" || r.Proxy.HostIP != f.id.EdgeGateIP || r.Proxy.Master != "nuntius-master" || r.Proxy.Pass != f.p.Role.MasterPassword {
				t.Fatalf("wrong proxy route: %s", b)
			}
		}
		_, r, _ := queryAuth(t, c, "/v1/auth", requestBody("one@example.test", protocol, "wrong"))
		if r.Verdict != verdictFailed || r.Proxy != nil {
			t.Fatal("wrong password accepted")
		}
	}
	for _, user := range []string{"one@example.test", "disabled@example.test", "one@alias.test", "list@example.test", "unknown@other.test", "unknown@example.test"} {
		_, r, b := queryAuth(t, c, "/v1/lookup", requestBody(user, "lmtp", ""))
		if user == "one@example.test" || user == "disabled@example.test" {
			if r.Verdict != verdictOK || r.Proxy == nil || r.Proxy.Port != 20002 {
				t.Fatalf("in-flight LMTP refused: %s", b)
			}
		} else if r.Verdict != verdictTempfail || r.Proxy != nil {
			t.Fatalf("LMTP lookup of %s must retry, never fail: %s", user, b)
		}
	}
	f.p.Mailboxes[0].IMAP = false
	f.p.Mailboxes[0].POP3 = false
	f.p.Mailboxes[0].SMTP = false
	f.publish(t, 2, f.clock.Now())
	for _, p := range []string{"imap", "pop3", "smtp"} {
		if _, r, _ := queryAuth(t, c, "/v1/auth", requestBody("one@example.test", p, "päss")); r.Verdict != verdictFailed {
			t.Fatal("protocol flag ignored")
		}
	}
	f.p.Domains[0].Active = false
	f.publish(t, 3, f.clock.Now())
	if _, r, _ := queryAuth(t, c, "/v1/lookup", requestBody("one@example.test", "lmtp", "")); r.Verdict != verdictOK {
		t.Fatal("inactive domain broke in-flight LMTP")
	}
}

// The lookup endpoint authenticates nothing: it refuses every public
// protocol and a password field, and /v1/auth refuses lmtp.
func TestAuthClosedRequestContract(t *testing.T) {
	f := newFixture(t)
	c, path := authClient(t, f.s)
	valid := requestBody("one@example.test", "smtp", "päss")
	for _, body := range []string{
		`{"version":1,"version":1,"user":"one@example.test","protocol":"smtp","password_b64":"cMOkc3M="}`,
		strings.Replace(valid, `"version":1`, `"Version":1`, 1), strings.Replace(valid, `"version":1`, `"version":null`, 1), strings.Replace(valid, `"version":1`, `"version":1.0`, 1), strings.Replace(valid, `"version":1`, `"version":2`, 1),
		strings.TrimSuffix(valid, "}") + `,"extra":true}`, valid + "{}", `[]`, strings.Replace(valid, `"user":"one@example.test"`, `"user":null`, 1),
		strings.Replace(valid, `"protocol":"smtp"`, `"protocol":"lmtp"`, 1), strings.Replace(valid, `"password_b64":"cMOkc3M="`, `"password_b64":"cMOkc3M=\n"`, 1),
		strings.Replace(valid, `"password_b64":"cMOkc3M="`, `"password_b64":"AA=="`, 1), strings.Replace(valid, `"password_b64":"cMOkc3M="`, `"password_b64":""`, 1),
		requestBody("one@example.test", "smtp", strings.Repeat("a", 1025)), strings.Repeat(" ", 4096) + valid,
	} {
		if code, _, _ := queryAuth(t, c, "/v1/auth", body); code != 400 {
			t.Fatalf("closed body accepted: status %d body %q", code, body)
		}
	}
	for _, protocol := range []string{"imap", "pop3", "smtp", "sieve"} {
		if code, _, _ := queryAuth(t, c, "/v1/lookup", fmt.Sprintf(`{"version":1,"user":"one@example.test","protocol":%q}`, protocol)); code != 400 {
			t.Fatalf("password-free lookup accepted for %s", protocol)
		}
	}
	if code, _, _ := queryAuth(t, c, "/v1/lookup", `{"version":1,"user":"one@example.test","protocol":"lmtp","password_b64":"cMOkc3M="}`); code != 400 {
		t.Fatal("lookup accepted a password field")
	}
	for _, target := range []string{"/v1/auth?x=1", "/v1/auth?", "/v1/%61uth", "/other", "http://other.invalid/v1/auth"} {
		raw := "POST " + target + " HTTP/1.1\r\nHost: " + authAuthority + "\r\nContent-Type: application/json\r\nContent-Length: " + fmt.Sprint(len(valid)) + "\r\nConnection: close\r\n\r\n" + valid
		if code := rawHTTP(t, path, raw); code == 200 {
			t.Fatalf("bad target accepted: %s", target)
		}
	}
	for _, header := range []string{"Host: other.invalid\r\n", "Host: " + authAuthority + "\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n", "Host: " + authAuthority + "\r\nTransfer-Encoding: chunked\r\n"} {
		if code := rawHTTP(t, path, "POST /v1/auth HTTP/1.1\r\n"+header+"Content-Type: application/json\r\nContent-Length: "+fmt.Sprint(len(valid))+"\r\n\r\n"+valid); code == 200 {
			t.Fatal("host, upgrade or transfer encoding accepted")
		}
	}
	for _, method := range []string{"GET", "CONNECT", "PUT"} {
		if code := rawHTTP(t, path, method+" /v1/auth HTTP/1.1\r\nHost: "+authAuthority+"\r\nContent-Length: 0\r\n\r\n"); code == 200 {
			t.Fatal("wrong method accepted")
		}
	}
	if code := rawHTTP(t, path, "POST http://"+authAuthority+"/v1/auth HTTP/1.1\r\nHost: "+authAuthority+"\r\nContent-Type: application/json\r\nContent-Length: "+fmt.Sprint(len(valid))+"\r\nConnection: close\r\n\r\n"+valid); code != 200 {
		t.Fatal("Dovecot's absolute target refused")
	}
}

func rawHTTP(t *testing.T, path, raw string) int {
	t.Helper()
	c, err := net.DialTimeout("unix", path, testwait.Limit(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err = c.SetDeadline(time.Now().Add(testwait.Limit(t))); err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	return r.StatusCode
}

// R-ROUTE-VALID and R-ROUTE-COMPLETE on the service side: one case per
// field; a found login without a complete valid route is a tempfail.
func TestRouteValidation(t *testing.T) {
	gate := "172.30.1.2"
	good := func(port int) *edgereplica.Route {
		return &edgereplica.Route{Host: "s1.store.nuntius.internal", HostIP: gate, Port: port, MasterUser: "nuntius-master", MasterPassword: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
	}
	for protocol, port := range map[string]int{"imap": 20000, "pop3": 20001, "lmtp": 20002} {
		if !validRoute(protocol, gate, good(port)) {
			t.Fatalf("valid %s route refused", protocol)
		}
		if !validRoute(protocol, gate, good(port+29996-20000)) {
			t.Fatalf("highest %s route refused", protocol)
		}
	}
	for name, change := range map[string]func(*edgereplica.Route){
		"host-upper":       func(r *edgereplica.Route) { r.Host = "S1.store.nuntius.internal" },
		"host-numeric":     func(r *edgereplica.Route) { r.Host = "10.20.0.1" },
		"host-empty-label": func(r *edgereplica.Route) { r.Host = "s1..internal" },
		"host-empty":       func(r *edgereplica.Route) { r.Host = "" },
		"hostip-other":     func(r *edgereplica.Route) { r.HostIP = "172.30.1.3" },
		"hostip-noncanon":  func(r *edgereplica.Route) { r.HostIP = "172.030.1.2" },
		"port-offset":      func(r *edgereplica.Route) { r.Port = 20001 },
		"port-low":         func(r *edgereplica.Route) { r.Port = 19996 },
		"port-high":        func(r *edgereplica.Route) { r.Port = 30000 },
		"master":           func(r *edgereplica.Route) { r.MasterUser = "other" },
		"pass-length":      func(r *edgereplica.Route) { r.MasterPassword = "short" },
		"pass-alphabet":    func(r *edgereplica.Route) { r.MasterPassword = strings.Repeat("+", 43) },
	} {
		r := good(20000)
		change(r)
		if validRoute("imap", gate, r) {
			t.Fatalf("route with bad %s accepted", name)
		}
	}
	if validRoute("imap", gate, nil) || validRoute("smtp", gate, good(20000)) || validRoute("sieve", gate, good(20000)) {
		t.Fatal("missing route or unrouted protocol accepted")
	}
	// Through the service: a route whose host IP is not this edge's gate is
	// a tempfail without proxy fields, also for LMTP.
	f := newFixture(t)
	f.s.gateIP = "172.30.1.3"
	c, _ := authClient(t, f.s)
	for _, protocol := range []string{"imap", "pop3"} {
		if _, r, b := queryAuth(t, c, "/v1/auth", requestBody("one@example.test", protocol, "päss")); r.Verdict != verdictTempfail || r.Proxy != nil || r.User != "" {
			t.Fatalf("%s route to a foreign gate answered: %s", protocol, b)
		}
	}
	if _, r, b := queryAuth(t, c, "/v1/lookup", requestBody("one@example.test", "lmtp", "")); r.Verdict != verdictTempfail || r.Proxy != nil {
		t.Fatalf("LMTP route to a foreign gate answered: %s", b)
	}
	if _, r, _ := queryAuth(t, c, "/v1/auth", requestBody("one@example.test", "smtp", "päss")); r.Verdict != verdictOK {
		t.Fatal("SMTP needs no route")
	}
}

type observedContext struct {
	context.Context
	signal chan struct{}
	once   sync.Once
}

func (c *observedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.signal) })
	return c.Context.Done()
}

// The worker slot stays owned through the running algorithm and the memory
// release, also after the caller has gone; the queue holds 8; a full queue
// refuses at once and counts queue_full; maps and LMTP are independent.
func TestPasswordAdmissionRetainsCryptoAndMemory(t *testing.T) {
	f := argonFixture(t)
	started := make(chan struct{})
	finish := make(chan struct{})
	freeStarted := make(chan struct{})
	freeFinish := make(chan struct{})
	finishCrypto := sync.OnceFunc(func() { close(finish) })
	finishFree := sync.OnceFunc(func() { close(freeFinish) })
	defer finishCrypto()
	defer finishFree()
	done := make(chan authResponse, 1)
	f.s.verify = func(string, []byte) (bool, error) { close(started); receive(t, finish); return true, nil }
	frees := 0
	f.s.passwords.free = func() {
		frees++
		if frees == 1 {
			close(freeStarted)
			receive(t, freeFinish)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		done <- f.s.authenticate(ctx, authRequest{User: "one@example.test", Protocol: "smtp"}, []byte("päss"))
	}()
	receive(t, started)
	cancel()
	if len(f.s.passwords.worker) != 1 || cryptoWorkers != 2 {
		t.Fatal("disconnect released running crypto")
	}
	// The other workers are busy too, so the next requests queue.
	var others []func()
	for i := range cryptoWorkers - 1 {
		release, ok := f.s.passwords.acquire(t.Context(), testClient(100+i), &f.s.counters)
		if !ok {
			t.Fatal("idle worker refused")
		}
		others = append(others, release)
	}
	waitCtx, stop := context.WithCancel(t.Context())
	defer stop()
	waiters := make([]chan bool, maxQueuedPasswords)
	for i := range waiters {
		observed := &observedContext{Context: waitCtx, signal: make(chan struct{})}
		waiters[i] = make(chan bool, 1)
		go func(ch chan bool) {
			release, ok := f.s.passwords.acquire(observed, testClient(i), &f.s.counters)
			if ok {
				release()
			}
			ch <- ok
		}(waiters[i])
		receive(t, observed.signal)
	}
	if f.s.passwords.queued() != 8 || maxQueuedPasswords != 8 {
		t.Fatal("password queue is not bounded at 8")
	}
	if release, ok := f.s.passwords.acquire(t.Context(), testClient(200), &f.s.counters); ok {
		release()
		t.Fatal("full password queue admitted")
	}
	if got := f.s.counters.snapshot().QueueFull; got != 1 {
		t.Fatalf("queue_full = %d, want 1", got)
	}
	if f.s.mapReply([]byte("mailboxes one@example.test")) != "OK 1" {
		t.Fatal("auth flood blocked maps")
	}
	if r := f.s.authenticate(t.Context(), authRequest{User: "one@example.test", Protocol: "lmtp"}, nil); r.Verdict != verdictOK {
		t.Fatal("auth flood blocked LMTP")
	}
	stop()
	for _, ch := range waiters {
		if receive(t, ch) {
			t.Fatal("canceled queued request admitted")
		}
	}
	finishCrypto()
	receive(t, freeStarted)
	if len(f.s.passwords.worker) != cryptoWorkers {
		t.Fatal("worker released before the memory release")
	}
	finishFree()
	receive(t, done)
	if len(f.s.passwords.worker) != cryptoWorkers-1 || frees != 1 {
		t.Fatal("worker or memory release lifecycle incorrect")
	}
	f.s.passwords.free = func() {}
	for _, release := range others {
		release()
	}
	if len(f.s.passwords.worker) != 0 {
		t.Fatal("workers not released")
	}
	// The error path runs the same release; a verifier error is never OK.
	f.s.passwords.free = func() { frees++ }
	f.s.verify = func(string, []byte) (bool, error) { return false, errors.New("synthetic verifier failure") }
	if r := f.s.authenticate(t.Context(), authRequest{User: "one@example.test", Protocol: "smtp"}, []byte("päss")); r.Verdict != verdictTempfail || len(f.s.passwords.worker) != 0 || frees != 2 {
		t.Fatal("verify error lifecycle")
	}
	// The other schemes allocate no array and cost no collection.
	if f.s.authenticate(t.Context(), authRequest{User: "other@other.test", Protocol: "smtp"}, []byte("päss")); frees != 2 {
		t.Fatal("memory release after a hash without an array")
	}
}

// argonFixture is newFixture with an Argon2id hash for one@example.test, so
// its logins release an array. The hash is never computed: tests replace
// verify.
func argonFixture(t *testing.T) *edgeFixture {
	t.Helper()
	f := newFixture(t)
	f.p.Mailboxes[0].PasswordHash = password.EncodeArgon2ID(password.Argon2ID{Memory: 8, Time: 1, Threads: 1, Salt: make([]byte, 16), Key: make([]byte, 32)})
	f.publish(t, 2, f.clock.Now())
	return f
}

// The bound of pklnx/nuntius#112: under a login flood finished arrays do not
// pile up. The collector's own cycles are off, so an array the service does
// not free stays and fails the test every time. One array more than workers
// is allowed: a collection can miss one (edge-service.md, "Why the arrays
// are bounded").
func TestPasswordArraysAreBounded(t *testing.T) {
	limit := debug.SetMemoryLimit(math.MaxInt64)
	defer debug.SetMemoryLimit(limit)
	percent := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(percent)
	f := argonFixture(t)
	const array = 16 << 20
	runtime.GC()
	before := heapObjects()
	var most atomic.Uint64
	f.s.verify = func(string, []byte) (bool, error) {
		b := make([]uint64, array/8)
		for old, now := most.Load(), heapObjects(); now > old && !most.CompareAndSwap(old, now); old = most.Load() {
		}
		b[0] = 1
		runtime.KeepAlive(b)
		return true, nil
	}
	var logins sync.WaitGroup
	for i := range cryptoWorkers + maxQueuedPasswords {
		logins.Go(func() {
			for range 5 {
				r := f.s.authenticate(t.Context(), authRequest{User: "one@example.test", Protocol: "smtp", client: testClient(i)}, []byte("päss"))
				if r.Verdict != verdictOK {
					t.Errorf("login: %s", r.Verdict)
				}
			}
		})
	}
	logins.Wait()
	// Half an array of slack for everything else the test allocates.
	if held := float64(most.Load()-before) / array; held > cryptoWorkers+1.5 {
		t.Fatalf("%.1f arrays in the heap at once, want at most %d", held, cryptoWorkers+1)
	}
}

// heapObjects is the heap in use, with the dead objects not yet collected.
func heapObjects() uint64 {
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(sample)
	return sample[0].Value.Uint64()
}

// A queued login waits at most the admission timeout, then tempfails.
func TestPasswordAdmissionTimeout(t *testing.T) {
	a := newPasswordAdmission(1, func() {})
	a.wait = time.Millisecond
	var c counters
	release, ok := a.acquire(t.Context(), netip.Addr{}, &c)
	if !ok {
		t.Fatal("idle worker refused")
	}
	defer release()
	if r, ok := a.acquire(t.Context(), netip.Addr{}, &c); ok {
		r()
		t.Fatal("queued login admitted while the worker was busy")
	}
	if a.queued() != 0 || len(a.admitted) != 1 || c.snapshot().QueueFull != 0 {
		t.Fatal("timed-out waiter kept its queue slot or counted as queue_full")
	}
	if admissionTimeout != 5*time.Second || defaultPasswordAdmission().wait != admissionTimeout || cap(defaultPasswordAdmission().worker) != cryptoWorkers {
		t.Fatal("admission bounds changed")
	}
}

// Plan test 5's idle-service case: five concurrent valid logins of one user
// (one source) all succeed; the others arrive while the first verifications
// hold every worker and wait in the queue.
func TestConcurrentLoginsOfOneUserSucceed(t *testing.T) {
	f := newFixture(t)
	sig := &testwait.Signal{}
	f.s.counters.changed = sig.Notify
	c, _ := authClient(t, f.s)
	verify := f.s.verify
	started := make(chan struct{})
	hold := make(chan struct{})
	var mu sync.Mutex
	running := 0
	f.s.verify = func(stored string, pw []byte) (bool, error) {
		mu.Lock()
		running++
		first := running <= cryptoWorkers
		if running == cryptoWorkers {
			close(started)
		}
		mu.Unlock()
		if first {
			receive(t, hold)
		}
		return verify(stored, pw)
	}
	results := make(chan string, 5)
	for range 5 {
		go func() {
			_, r, _ := queryAuth(t, c, "/v1/auth", requestBody("one@example.test", "imap", "päss"))
			results <- r.Verdict
		}()
	}
	receive(t, started)
	testwait.Until(t, sig, "the other requests queued or refused", func() bool {
		return f.s.passwords.queued()+int(f.s.counters.snapshot().QueueFull) == 5-cryptoWorkers
	})
	close(hold)
	for range 5 {
		if v := receive(t, results); v != verdictOK {
			t.Fatalf("concurrent login of one user: %s", v)
		}
	}
	if got := f.s.counters.snapshot(); got.AuthOK != 5 || got.QueueFull != 0 || got.AuthRequests != 5 {
		t.Fatalf("counters %+v", got)
	}
}

func TestServiceFreshnessAndSlowAuthRecheck(t *testing.T) {
	f := newFixture(t)
	c, _ := authClient(t, f.s)
	now := f.clock.Now()
	margin := now.Add(6 * 24 * time.Hour)
	f.clock.set(margin.Add(-time.Nanosecond))
	if _, r, _ := queryAuth(t, c, "/v1/auth", requestBody("one@example.test", "smtp", "päss")); r.Verdict != verdictOK {
		t.Fatal("ready-before-deadline refused")
	}
	started := make(chan struct{})
	finish := make(chan struct{})
	finishCrypto := sync.OnceFunc(func() { close(finish) })
	defer finishCrypto()
	done := make(chan authResponse, 1)
	f.s.verify = func(string, []byte) (bool, error) { close(started); receive(t, finish); return true, nil }
	go func() {
		done <- f.s.authenticate(t.Context(), authRequest{User: "one@example.test", Protocol: "imap"}, []byte("päss"))
	}()
	receive(t, started)
	f.clock.set(margin)
	finishCrypto()
	if r := receive(t, done); r.Verdict != verdictTempfail || r.Proxy != nil {
		t.Fatal("a verification across the store deadline answered with a route")
	}
	f.s.verify = func(string, []byte) (bool, error) { t.Error("expired service invoked crypto"); return false, nil }
	for _, protocol := range []string{"imap", "pop3", "smtp", "lmtp"} {
		path := "/v1/auth"
		if protocol == "lmtp" {
			path = "/v1/lookup"
		}
		if _, r, _ := queryAuth(t, c, path, requestBody("one@example.test", protocol, "päss")); r.Verdict != verdictTempfail || r.Proxy != nil {
			t.Fatal("expired service returned a credential")
		}
	}
	f.clock.set(now)
	if f.l.Health().StoreReady {
		t.Fatal("clock rollback resurrected the old generation")
	}
	f.clock.set(margin)
	f.publish(t, 2, margin)
	f.s.verify = func(string, []byte) (bool, error) { return true, nil }
	if _, r, _ := queryAuth(t, c, "/v1/auth", requestBody("one@example.test", "smtp", "päss")); r.Verdict != verdictOK || r.Generation != "2" {
		t.Fatal("fresh publication did not recover the service")
	}
	// A higher generation retires an in-flight grant even if its password matches.
	a, status := f.l.BeginAuth("one@example.test", "imap")
	if status != edgereplica.Found {
		t.Fatal("missing candidate")
	}
	f.publish(t, 3, margin)
	if f.l.FinishAuth(a, true).Status != edgereplica.Temporary {
		t.Fatal("retired grant survived reload")
	}
}

// New data that arrive during a password check do not refuse the login, and a
// result of the check counts only for the hash it was made with (pklnx/nuntius#213).
func TestNewDataDuringALogin(t *testing.T) {
	const right, wrong, next = "päss", "falsch", "neu"
	password := func(f *edgeFixture) { f.p.Mailboxes[0].PasswordHash = storedHash(next) }
	for name, c := range map[string]struct {
		change   func(*edgeFixture)
		password string
		during   string // the answer to the login that the new data meet
		old, new string // the answers afterwards to the right password and to next
	}{
		"another mailbox":              {func(f *edgeFixture) { f.p.Mailboxes[2].PasswordHash = storedHash(next) }, right, verdictOK, verdictOK, verdictFailed},
		"another mailbox, wrong login": {func(f *edgeFixture) { f.p.Mailboxes[2].PasswordHash = storedHash(next) }, wrong, verdictFailed, verdictOK, verdictFailed},
		"new password, old one given":  {password, right, verdictTempfail, verdictFailed, verdictOK},
		"new password, new one given":  {password, next, verdictTempfail, verdictFailed, verdictOK},
		"mailbox disabled":             {func(f *edgeFixture) { f.p.Mailboxes[0].State = "disabled" }, right, verdictTempfail, verdictFailed, verdictFailed},
		"protocols switched off": {func(f *edgeFixture) {
			m := &f.p.Mailboxes[0]
			m.IMAP, m.POP3, m.SMTP = false, false, false
		}, right, verdictTempfail, verdictFailed, verdictFailed},
		"domain switched off": {func(f *edgeFixture) { f.p.Domains[0].Active = false }, right, verdictTempfail, verdictFailed, verdictFailed},
		"another store port":  {func(f *edgeFixture) { f.p.Stores[0].EgressPort = pointer(20004) }, right, verdictOK, verdictOK, verdictFailed},
	} {
		for _, protocol := range []string{"imap", "pop3", "smtp"} {
			t.Run(name+"/"+protocol, func(t *testing.T) {
				f := newFixture(t)
				check, checks := f.s.verify, 0
				f.s.verify = func(stored string, pw []byte) (bool, error) {
					if checks++; checks == 1 {
						c.change(f)
						f.publish(t, 2, f.clock.Now())
					}
					return check(stored, pw)
				}
				login := func(pw string) authResponse {
					return f.s.authenticate(t.Context(), authRequest{User: "one@example.test", Protocol: protocol}, []byte(pw))
				}
				r := login(c.password)
				if r.Verdict != c.during || checks != 1 {
					t.Errorf("during the change: %s after %d checks, want %s after one", r.Verdict, checks, c.during)
				}
				switch {
				case r.Verdict != verdictOK:
					if r.Proxy != nil || r.session != "" || r.User != "" {
						t.Errorf("a refused login got %+v", r)
					}
				case r.Generation != "2":
					t.Errorf("the answer is of generation %s", r.Generation)
				case protocol == "smtp":
					if answer, _ := f.s.smtpSession(f.l, r.session); answer != "DUNNO" {
						t.Errorf("the session of this login gets %q", answer)
					}
				case r.Proxy.Port != *f.p.Stores[0].EgressPort+map[string]int{"imap": 0, "pop3": 1}[protocol]:
					t.Errorf("the route is not of the new data: %+v", r.Proxy)
				}
				if got := login(right).Verdict; got != c.old {
					t.Errorf("afterwards the old password gets %s, want %s", got, c.old)
				}
				if got := login(next).Verdict; got != c.new {
					t.Errorf("afterwards the new password gets %s, want %s", got, c.new)
				}
			})
		}
	}
}

// Without identity or replica every login and lookup is a tempfail.
func TestAuthWithoutReplica(t *testing.T) {
	s := newService(nil, "172.30.1.2")
	s.verify = func(string, []byte) (bool, error) { t.Error("crypto without a replica"); return true, nil }
	c, _ := authClient(t, s)
	for _, protocol := range []string{"imap", "pop3", "smtp", "lmtp"} {
		path := "/v1/auth"
		if protocol == "lmtp" {
			path = "/v1/lookup"
		}
		if code, r, b := queryAuth(t, c, path, requestBody("one@example.test", protocol, "päss")); code != 200 || r.Verdict != verdictTempfail || r.Generation != "0" || r.User != "" || r.Proxy != nil {
			t.Fatalf("%s without replica: %d %s", protocol, code, b)
		}
	}
}

func TestAuthInputPreservesLegacyBytes(t *testing.T) {
	for _, pw := range [][]byte{[]byte("x"), []byte("päss"), {0xff, 0xfe, 1}, bytes.Repeat([]byte{'x'}, 1024)} {
		body := fmt.Sprintf(`{"version":1,"user":"one@example.test","protocol":"smtp","password_b64":%q}`, base64.StdEncoding.EncodeToString(pw))
		_, got, err := decodeAuthRequest([]byte(body), true)
		if err != nil || !bytes.Equal(got, pw) {
			t.Fatal("legacy password bytes changed")
		}
	}
}

type readSignal struct {
	io.ReadCloser
	started chan struct{}
	once    sync.Once
}

func (r *readSignal) Read(b []byte) (int, error) {
	r.once.Do(func() { close(r.started) })
	return r.ReadCloser.Read(b)
}

type deadlineResponse struct {
	header http.Header
	code   int
}

func (w *deadlineResponse) Header() http.Header           { return w.header }
func (w *deadlineResponse) WriteHeader(code int)          { w.code = code }
func (w *deadlineResponse) Write(b []byte) (int, error)   { return len(b), nil }
func (*deadlineResponse) SetReadDeadline(time.Time) error { return nil }

// At most 32 requests are active; the 33rd gets 503 and counts as tempfail.
func TestHTTPActiveRequestAdmission(t *testing.T) {
	f := newFixture(t)
	client, _ := authClient(t, f.s)
	body := requestBody("one@example.test", "smtp", "päss")
	done := make(chan struct{}, maxAuthRequests)
	var writers []*io.PipeWriter
	t.Cleanup(func() {
		for _, w := range writers {
			_ = w.Close()
		}
	})
	for range 32 {
		reader, writer := io.Pipe()
		writers = append(writers, writer)
		signal := &readSignal{ReadCloser: reader, started: make(chan struct{})}
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+authAuthority+"/v1/auth", signal)
		if err != nil {
			t.Fatal(err)
		}
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", "application/json")
		go func() { f.s.authHTTP(&deadlineResponse{header: make(http.Header)}, r); done <- struct{}{} }()
		receive(t, signal.started)
	}
	if len(f.s.requests) != 32 || maxAuthRequests != 32 {
		t.Fatal("active requests not bounded at 32")
	}
	if code, _, _ := queryAuth(t, client, "/v1/auth", body); code != 503 {
		t.Fatal("HTTP active-request cap bypassed")
	}
	for _, w := range writers {
		_ = w.Close()
	}
	for range 32 {
		receive(t, done)
	}
	if code, r, _ := queryAuth(t, client, "/v1/auth", body); code != 200 || r.Verdict != verdictOK {
		t.Fatal("request capacity not released")
	}
	if got := f.s.counters.snapshot(); got.AuthRequests != 34 || got.AuthOK != 1 || got.AuthTempfail != 33 {
		t.Fatalf("counters %+v", got)
	}
}

// Without GOMEMLIMIT the edge sets its measured 256 MiB limit; a limit from the
// environment, and an explicit GOMEMLIMIT=off, are kept.
func TestEnsureMemoryLimit(t *testing.T) {
	previous := debug.SetMemoryLimit(math.MaxInt64)
	defer debug.SetMemoryLimit(previous)
	t.Setenv("GOMEMLIMIT", "")
	ensureMemoryLimit()
	if got := debug.SetMemoryLimit(-1); got != 256<<20 || memoryLimit != 256<<20 {
		t.Fatalf("memory limit without GOMEMLIMIT: %d", got)
	}
	t.Setenv("GOMEMLIMIT", "320MiB")
	debug.SetMemoryLimit(320 << 20)
	ensureMemoryLimit()
	if got := debug.SetMemoryLimit(-1); got != 320<<20 {
		t.Fatalf("memory limit from the environment replaced: %d", got)
	}
	t.Setenv("GOMEMLIMIT", "off")
	debug.SetMemoryLimit(math.MaxInt64)
	ensureMemoryLimit()
	if got := debug.SetMemoryLimit(-1); got != math.MaxInt64 {
		t.Fatalf("explicit GOMEMLIMIT=off replaced: %d", got)
	}
}

// The measured strategy: the service frees each verification's array with a
// garbage collection and does not call debug.FreeOSMemory.
func TestPasswordAdmissionFreeStrategy(t *testing.T) {
	free := reflect.ValueOf(defaultPasswordAdmission().free).Pointer()
	if free != reflect.ValueOf(runtime.GC).Pointer() {
		t.Fatal("the service's free strategy is not runtime.GC")
	}
}
