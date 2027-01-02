package acmeresponder

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/privatefile"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/testfixtures/acmefixture"
	"github.com/pklnx/nuntius/internal/testwait"
)

const mail = "mail.example.org"

// harness runs a responder whose clock, looks and listeners the test drives.
type harness struct {
	t      *testing.T
	r      *Responder
	dir    string
	status string
	looks  chan time.Time
	front  bool
	log    bytes.Buffer // read only after stop
	stop   func()

	mu     sync.Mutex
	now    time.Time
	asked  []string
	addrs  []string // every port opened, the latest last; one can come twice
	live   []string // the ports open now, the latest last
	bind   func(address string) error
	number uint64

	active  int // open connections
	changed testwait.Signal
}

func privateDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "acme")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// start runs a responder with the profile acme that gives a connection an hour, so
// that only what a test does ends one.
func start(t *testing.T) *harness { t.Helper(); return startWith(t, time.Hour, false, nil) }

// profiles runs a test of the responder twice: with the profile acme alone, and
// through the open front. No page is behind it.
func profiles(t *testing.T, test func(t *testing.T, h *harness)) {
	for name, front := range map[string]bool{"acme": false, "front": true} {
		t.Run(name, func(t *testing.T) { test(t, startWith(t, time.Hour, front, nil)) })
	}
}

func startWith(t *testing.T, timeout time.Duration, front bool, next func(context.Context, netip.AddrPort) (net.Conn, error)) *harness {
	t.Helper()
	h := &harness{front: front, t: t, dir: privateDir(t), status: privateDir(t), looks: make(chan time.Time), now: time.Date(2026, 12, 24, 11, 0, 0, 0, time.UTC)}
	cfg := Config{
		Listen:    []netip.Addr{netip.MustParseAddr("172.29.3.20"), netip.MustParseAddr("fd7c:3b9e:5a21:3::20")},
		Published: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		Dir:       h.dir, StatusDir: h.status, Front: front,
	}
	r, err := New(cfg, Options{Log: slog.New(slog.NewTextHandler(&h.log, nil)), Now: h.clock, Looks: h.looks, Listen: h.listen, Next: next})
	if err != nil {
		t.Fatal(err)
	}
	r.timeout, r.idle = timeout, timeout
	h.r = r
	before := r.status.Load()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	h.stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(testwait.Limit(t)):
			t.Error("Run does not end")
		}
	})
	t.Cleanup(h.stop)
	h.looked(before) // Run's own first look
	return h
}

func (h *harness) clock() time.Time { h.mu.Lock(); defer h.mu.Unlock(); return h.now }
func (h *harness) set(now time.Time) {
	h.mu.Lock()
	h.now = now
	h.mu.Unlock()
}

// listen opens a loopback port in place of the address asked for.
func (h *harness) listen(ctx context.Context, address string) (net.Listener, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked = append(h.asked, address)
	if h.bind != nil {
		if err := h.bind(address); err != nil {
			return nil, err
		}
	}
	l, err := new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	h.addrs = append(h.addrs, l.Addr().String())
	h.live = append(h.live, l.Addr().String())
	return countedListener{l, h}, nil
}

// look makes the responder look once and returns when that look is done, so no
// look runs while the test changes the volume.
func (h *harness) look() Status {
	h.t.Helper()
	before := h.r.status.Load()
	select {
	case h.looks <- time.Time{}:
	case <-time.After(testwait.Limit(h.t)):
		h.t.Fatal("the responder does not look")
	}
	h.looked(before)
	return h.r.Status()
}

// looked returns once a look has replaced the status before, which it does after
// its last access to the volume and the ports. Nothing signals that, so it polls.
func (h *harness) looked(before *Status) {
	h.t.Helper()
	for deadline := time.Now().Add(testwait.Limit(h.t)); h.r.status.Load() == before; runtime.Gosched() {
		if time.Now().After(deadline) {
			h.t.Fatal("the look does not end")
		}
	}
}

func (h *harness) want(listening bool, refusal string) Status {
	h.t.Helper()
	s := h.look()
	if s.Listening != listening || s.RefusalCode != refusal {
		h.t.Fatalf("status %+v, want listening=%v, refusal %q", s, listening, refusal)
	}
	// Exactly the two latest ports are open, or none. The front's are always open.
	// A closed port is not dialled: the kernel may have given its number to another
	// listener.
	open, want := h.open(), listening || h.front
	if !want && len(open) != 0 || want && !slices.Equal(open, h.latest()) {
		h.t.Fatalf("ports %v are open, want open=%v", open, want)
	}
	for _, a := range open {
		c, err := net.DialTimeout("tcp", a, testwait.Limit(h.t))
		if err != nil {
			h.t.Fatalf("port %s: %v", a, err)
		}
		_ = c.Close()
	}
	return s
}

// open gives the ports the responder has open now, in the order it opened them.
func (h *harness) open() []string { h.mu.Lock(); defer h.mu.Unlock(); return slices.Clone(h.live) }

// latest gives the ports of the last time the responder opened both addresses.
func (h *harness) latest() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.addrs[max(0, len(h.addrs)-2):])
}

func (h *harness) address() string { a := h.latest(); return a[len(a)-1] }

// write publishes as the agent does: the challenge first, generation last.
// A nil challenge removes the file.
func (h *harness) write(b []byte) {
	h.t.Helper()
	d, err := privatefile.Open(h.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if b == nil {
		err = d.Remove(publictls.ChallengeFile, 0o400)
	} else {
		err = d.Write(publictls.ChallengeFile, b, 0o400)
	}
	h.number++
	if err == nil {
		err = d.Write(gatebundle.GenerationFile, []byte(strconv.FormatUint(h.number, 10)+"\n"), 0o444)
	}
	if err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) challenge(epoch int64, expires time.Time, names ...string) ([]byte, string) {
	h.t.Helper()
	c, err := acmefixture.Challenge(names, epoch, expires)
	if err != nil {
		h.t.Fatal(err)
	}
	b, err := publictls.EncodeChallenge(c)
	if err != nil {
		h.t.Fatal(err)
	}
	return b, c.ID()
}

// dial does one handshake. cert says whether the server sent a certificate.
func (h *harness) dial(name string, protocols ...string) (state tls.ConnectionState, cert bool, err error) {
	h.t.Helper()
	return h.dialFrom(1, name, protocols...)
}

// from gives the dialer of one of several clients: 127.0.0.<client>.
func (h *harness) from(client byte) *net.Dialer {
	return &net.Dialer{Timeout: testwait.Limit(h.t), LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, client)}}
}

func (h *harness) dialFrom(client byte, name string, protocols ...string) (state tls.ConnectionState, cert bool, err error) {
	h.t.Helper()
	d := h.from(client)
	c, err := tls.DialWithDialer(d, "tcp", h.address(), &tls.Config{ServerName: name, NextProtos: protocols, InsecureSkipVerify: true, //nolint:gosec // the certificate itself is compared
		VerifyConnection: func(tls.ConnectionState) error { cert = true; return nil }})
	if err != nil {
		return state, cert, err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(testwait.Limit(h.t)))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		h.t.Fatalf("the responder sent application data (%d, %v)", n, err)
	}
	if _, err := c.NetConn().Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		h.t.Fatalf("a validation ends with %v, want a proper end", err)
	}
	return c.ConnectionState(), cert, nil
}

// Without a challenge nothing listens, and every way a challenge ends closes
// the port again.
func TestListensOnlyWithChallenge(t *testing.T) {
	h := start(t)
	expires := h.clock().Add(50 * time.Minute)
	if s := h.want(false, RefusalWaiting); s.Epoch != 0 || s.ChallengeID != "" {
		t.Fatalf("empty volume: %+v", s)
	}
	if len(h.asked) != 0 {
		t.Fatalf("listened on %v without a challenge", h.asked)
	}
	b, id := h.challenge(3, expires, mail)
	h.write(b)
	s := h.want(true, "")
	if s.Epoch != 3 || s.ChallengeID != id || s.ExpiresAt != expires.Format(time.RFC3339) {
		t.Fatalf("status %+v, want epoch 3 and challenge %s", s, id)
	}
	if want := []string{"172.29.3.20:443", "[fd7c:3b9e:5a21:3::20]:443"}; !slices.Equal(h.asked, want) {
		t.Fatalf("listens on %v, want exactly %v", h.asked, want)
	}
	// The same challenge again does not interrupt a validation.
	h.write(b)
	h.want(true, "")
	if len(h.asked) != 2 {
		t.Fatal("the same challenge opened the port again")
	}
	// Removed by the agent.
	h.write(nil)
	h.want(false, RefusalWaiting)
	// Another challenge, then a wiped volume.
	b, id = h.challenge(4, expires, mail)
	h.write(b)
	if s := h.want(true, ""); s.ChallengeID != id {
		t.Fatalf("status names %s, want %s", s.ChallengeID, id)
	}
	for _, f := range []string{publictls.ChallengeFile, gatebundle.GenerationFile} {
		if err := os.Remove(filepath.Join(h.dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	h.want(false, RefusalWaiting)
	// The end of the process.
	h.write(b)
	h.want(true, "")
	h.stop()
	if s := h.r.Status(); s.Listening || s.RefusalCode != RefusalStopped {
		t.Fatalf("after the end: %+v", s)
	}
	if open := h.open(); len(open) != 0 {
		t.Fatalf("ports %v are open after the end", open)
	}
}

func TestDeadline(t *testing.T) { profiles(t, testDeadline) }

func testDeadline(t *testing.T, h *harness) {
	begin := h.clock()
	expires := begin.Add(50 * time.Minute)
	b, id := h.challenge(1, expires, mail)
	h.write(b)
	h.want(true, "")
	if _, _, err := h.dial(mail, publictls.ACMEProtocol); err != nil {
		t.Fatal(err)
	}
	// Past the deadline and before the next look: already refused.
	h.set(expires)
	if _, cert, err := h.dial(mail, publictls.ACMEProtocol); err == nil || cert {
		t.Fatal("answered after the deadline")
	}
	if s := h.want(false, RefusalExpired); s.ChallengeID != id {
		t.Fatalf("the expired challenge is not named: %+v", s)
	}
	// A clock that is behind does not keep the port open for longer than an hour.
	h.set(begin)
	b, _ = h.challenge(2, begin.Add(5*time.Hour), mail)
	h.write(b)
	h.want(true, "")
	h.set(begin.Add(MaxOpen - time.Second))
	h.want(true, "")
	h.set(begin.Add(MaxOpen))
	h.want(false, RefusalExpired)
	// The same challenge under a new generation is not younger.
	h.write(b)
	h.want(false, RefusalExpired)
}

func TestVolumeRefusals(t *testing.T) { profiles(t, testVolumeRefusals) }

func testVolumeRefusals(t *testing.T, h *harness) {
	good, _ := h.challenge(1, h.clock().Add(time.Minute), mail)
	path := filepath.Join(h.dir, publictls.ChallengeFile)
	for _, c := range []struct {
		name          string
		spoil, repair func() error
	}{
		{"garbage", func() error { h.write([]byte("{}")); return nil }, func() error { return nil }},
		{"readable by others", func() error { h.write(good); return os.Chmod(path, 0o444) }, func() error { return os.Chmod(path, 0o400) }},
		{"a symlink", func() error {
			h.write(good)
			return errors.Join(os.Rename(path, path+".real"), os.Symlink(path+".real", path))
		}, func() error { return os.Rename(path+".real", path) }},
		{"open directory", func() error { h.write(good); return os.Chmod(h.dir, 0o755) }, func() error { return os.Chmod(h.dir, 0o700) }},
		{"no generation number", func() error {
			g := filepath.Join(h.dir, gatebundle.GenerationFile)
			return errors.Join(os.Remove(g), os.WriteFile(g, []byte("x\n"), 0o444), os.Chmod(g, 0o444))
		}, func() error { return nil }},
	} {
		// From a good challenge, so that the refusal has to close the port.
		b, _ := h.challenge(int64(h.number)+1, h.clock().Add(time.Minute), mail)
		h.write(b)
		h.want(true, "")
		if err := c.spoil(); err != nil {
			t.Fatal(err)
		}
		if s := h.look(); s.Listening || s.RefusalCode != RefusalChallenge || s.ChallengeID != "" {
			t.Errorf("%s: %+v", c.name, s)
		}
		if err := c.repair(); err != nil {
			t.Fatal(err)
		}
	}
}

// Nothing but a validation gets a certificate.
func TestHandshakes(t *testing.T) { profiles(t, testHandshakes) }

func testHandshakes(t *testing.T, h *harness) {
	b, _ := h.challenge(1, h.clock().Add(time.Minute), "imap.example.org", mail)
	h.write(b)
	h.want(true, "")
	c, _, err := publictls.DecodeChallenge(b)
	if err != nil {
		t.Fatal(err)
	}
	h.look() // the port probes of want are done or counted later
	for _, v := range c.Certificates {
		for _, name := range []string{v.Name, strings.ToUpper(v.Name)} {
			state, _, err := h.dial(name, publictls.ACMEProtocol)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got := acmefixture.Certificate(v.Name, state.PeerCertificates[0].Raw)
			if state.NegotiatedProtocol != publictls.ACMEProtocol || len(state.PeerCertificates) != 1 || got != v {
				t.Fatalf("%s: protocol %q, %d certificates, or not its own", name, state.NegotiatedProtocol, len(state.PeerCertificates))
			}
		}
	}
	for what, a := range map[string]struct {
		name      string
		protocols []string
	}{
		"no ALPN":                   {mail, nil},
		"h2":                        {mail, []string{"h2"}},
		"h2 and http/1.1":           {mail, []string{"h2", "http/1.1"}},
		"acme-tls/1 and h2":         {mail, []string{publictls.ACMEProtocol, "h2"}},
		"h2 and acme-tls/1":         {mail, []string{"h2", publictls.ACMEProtocol}},
		"acme-tls/1 twice":          {mail, []string{publictls.ACMEProtocol, publictls.ACMEProtocol}},
		"a name without challenge":  {"smtp.example.org", []string{publictls.ACMEProtocol}},
		"a name under the name":     {"a." + mail, []string{publictls.ACMEProtocol}},
		"no name (an address)":      {"192.0.2.10", []string{publictls.ACMEProtocol}},
		"no name and no ALPN":       {"192.0.2.10", nil},
		"other name, two protocols": {"smtp.example.org", []string{publictls.ACMEProtocol, "h2"}},
	} {
		if _, cert, err := h.dial(a.name, a.protocols...); err == nil || cert {
			t.Errorf("%s: certificate %v, error %v; want a refusal without a certificate", what, cert, err)
		}
	}
	h.stop()
	if s := h.r.Status(); s.Counters.Answered != 4 || s.Counters.Refused < 11 {
		t.Errorf("counters %+v, want 4 answered and at least 11 refused", s.Counters)
	}
	// One line for the challenge, one for the end and one for the front's port; none
	// for a connection.
	log, lines := h.log.String(), 2
	if h.front {
		lines = 3
	}
	if n := strings.Count(log, "\n"); n != lines || strings.Contains(log, "PRIVATE") || strings.Contains(log, "127.0.0.1") {
		t.Errorf("want %d lines and nothing of a connection, got %d:\n%s", lines, n, log)
	}
}

// countedListener counts the connections that are accepted and not closed, and
// records its own close.
type countedListener struct {
	net.Listener
	h *harness
}

func (l countedListener) Close() error {
	err := l.Listener.Close()
	l.h.mu.Lock()
	l.h.live = slices.DeleteFunc(l.h.live, func(a string) bool { return a == l.Addr().String() })
	l.h.mu.Unlock()
	return err
}

// countedConn can do all that the program's own connection can.
type countedConn struct {
	*net.TCPConn
	closed func()
}

func (c *countedConn) Close() error { defer c.closed(); return c.TCPConn.Close() }

func (l countedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	add := func(n int) {
		l.h.mu.Lock()
		l.h.active += n
		l.h.mu.Unlock()
		l.h.changed.Notify()
	}
	add(1)
	return &countedConn{TCPConn: c.(*net.TCPConn), closed: sync.OnceFunc(func() { add(-1) })}, nil
}

// silent opens n connections of one client that say nothing.
func (h *harness) silent(client byte, n int) []net.Conn {
	h.t.Helper()
	conns := make([]net.Conn, n)
	for i := range conns {
		conns[i] = h.connection(client)
	}
	return conns
}

// connection opens one of client's. The reset of a refused one can come before the
// dial returns: then it is one that has ended.
func (h *harness) connection(client byte) net.Conn {
	h.t.Helper()
	c, err := h.from(client).Dial("tcp", h.address())
	if errors.Is(err, syscall.ECONNRESET) {
		c, _ = net.Pipe()
		_ = c.Close()
	} else if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = c.Close() })
	return c
}

// closed waits until the responder has closed c.
func (h *harness) closed(c net.Conn, what string) {
	h.t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(testwait.Limit(h.t)))
	if n, err := io.Copy(io.Discard, c); n != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
		h.t.Fatalf("%s: got %d bytes, %v, want it closed", what, n, err)
	}
}

func (h *harness) waitActive(n int) {
	h.t.Helper()
	testwait.Until(h.t, &h.changed, strconv.Itoa(n)+" open connections", func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.active == n
	})
}

// validates waits until client's validation succeeds: a place is given back a
// moment after its connection is closed.
func (h *harness) validates(client byte) {
	h.t.Helper()
	for deadline := time.Now().Add(testwait.Limit(h.t)); ; runtime.Gosched() {
		if _, _, err := h.dialFrom(client, mail, publictls.ACMEProtocol); err == nil {
			return
		} else if time.Now().After(deadline) {
			h.t.Fatalf("a place given back is not free: %v", err)
		}
	}
}

// At most 64 connections without a web place are open at once. A new one always
// stays, and the oldest goes. The end of the challenge closes them all.
func TestConnectionBounds(t *testing.T) {
	h := start(t)
	b, _ := h.challenge(1, h.clock().Add(time.Minute), mail)
	h.write(b)
	h.look()
	var conns []net.Conn
	for client := range byte(maxOpening / maxSource) {
		conns = append(conns, h.silent(client+1, maxSource)...)
	}
	h.waitActive(maxOpening)
	late := h.silent(100, maxSource+1)
	h.closed(late[maxSource], "a client's 17th connection")
	for _, c := range conns[:maxSource] {
		h.closed(c, "the oldest of 65 connections")
	}
	h.waitActive(maxOpening)
	conns = append(conns[maxSource:], late[:maxSource]...)
	// A validation is a new connection too, and one place is free after it.
	h.validates(101)
	h.closed(conns[0], "the oldest beside a validation")
	conns = conns[1:]
	h.waitActive(maxOpening - 1)
	h.write(nil)
	h.want(false, RefusalWaiting)
	h.waitActive(0)
	for _, c := range conns {
		h.closed(c, "a connection after the challenge")
	}
}

// A connection that has ended takes no place from the others: after as many as there
// are places, one after the other, the silent one from before is still open.
func TestEndedConnectionGivesItsPlaceBack(t *testing.T) {
	h := startWith(t, time.Hour, true, nil)
	first := h.silent(1, 1)[0]
	h.waitActive(1)
	for range maxOpening {
		c := h.connect(2)
		_, _ = c.Write([]byte("no TLS"))
		h.closed(c, "a connection without TLS")
		h.waitActive(1)
	}
	_ = first.SetReadDeadline(time.Now())
	if _, err := first.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the silent connection was closed: %v", err)
	}
}

// One client that opens far more connections than there are places keeps 16.
// The others are closed at once and wait nowhere, so a certificate's ten names
// can still be validated at the same time from another address.
func TestOneSourceLeavesRoom(t *testing.T) { profiles(t, testOneSourceLeavesRoom) }

func testOneSourceLeavesRoom(t *testing.T, h *harness) {
	b, _ := h.challenge(1, h.clock().Add(time.Minute), mail)
	h.write(b)
	h.look()
	flood := h.silent(1, 5*maxOpening)
	h.waitActive(maxSource)
	for _, c := range flood[maxSource:] {
		h.closed(c, "a connection above the client's 16")
	}
	var validations sync.WaitGroup
	for range 10 {
		validations.Go(func() {
			if _, cert, err := h.dialFrom(2, mail, publictls.ACMEProtocol); err != nil || !cert {
				t.Errorf("a validation beside the flood: certificate=%v, %v", cert, err)
			}
		})
	}
	validations.Wait()
	if _, _, err := h.dial(mail, publictls.ACMEProtocol); err == nil {
		t.Error("the client got a 17th place")
	}
	_ = flood[0].Close()
	h.waitActive(maxSource - 1)
	h.validates(1)
}

// A silent client is cut off by the connection's own deadline.
func TestSilentClientIsClosed(t *testing.T) {
	h := startWith(t, connTimeout, false, nil)
	b, _ := h.challenge(1, h.clock().Add(time.Minute), mail)
	h.write(b)
	h.look()
	c, err := net.Dial("tcp", h.address())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(testwait.Limit(t)))
	if n, err := io.Copy(io.Discard, c); n != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a silent client got %d bytes, %v", n, err)
	}
}

// All addresses or none, retried at every look, and only then unhealthy.
func TestBindFailureAndHealth(t *testing.T) {
	h := start(t)
	check := func(want bool) {
		t.Helper()
		if err := CheckHealth(t.Context(), h.status); (err == nil) != want {
			t.Fatalf("health: %v, want healthy=%v", err, want)
		}
	}
	h.want(false, RefusalWaiting)
	check(true)
	h.mu.Lock()
	// Each attempt opens the IPv4 port, is refused the IPv6 one and must close
	// the first again.
	attempts := 0
	h.bind = func(a string) error {
		if strings.HasPrefix(a, "[") {
			return errors.New("no IPv6")
		}
		attempts++
		return nil
	}
	h.mu.Unlock()
	b, _ := h.challenge(1, h.clock().Add(time.Minute), mail)
	h.write(b)
	for range 2 {
		if s := h.look(); s.Listening || s.RefusalCode != RefusalNotListening {
			t.Fatalf("status %+v", s)
		}
		if open := h.open(); len(open) != 0 {
			t.Fatalf("ports %v are open: one address listens alone", open)
		}
	}
	h.mu.Lock()
	n := attempts
	h.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d attempts in two looks", n)
	}
	check(false)
	h.mu.Lock()
	h.bind = nil
	h.mu.Unlock()
	h.want(true, "")
	check(true)
	h.stop()
	check(false)
}

func TestStatusIsClosedAndHasNoKey(t *testing.T) {
	h := start(t)
	b, id := h.challenge(9, h.clock().Add(time.Minute), mail)
	h.write(b)
	h.look()
	got, err := json.Marshal(h.r.Status())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"schema":1,"listening":true,"order_epoch":9,"challenge_id":"` + id + `","expires_at":"2026-12-24T11:01:00Z","refusal_code":"","counters":{"answered":0,"passed":0,"refused":0}}`
	if string(got) != want {
		t.Fatalf("status %s\nwant   %s", got, want)
	}
}

func TestAddresses(t *testing.T) {
	for _, bad := range [][]string{
		nil, {""}, {"edge.example.org"}, {"192.0.2.10:443"},
		{"0.0.0.0"}, {"0.1.2.3"}, {"::"}, {"0:0::0"}, {"::1"}, {"::ffff:0.0.0.0"}, {"::ffff:192.0.2.10"}, {"::0.0.0.0"},
		{"255.255.255.255"}, {"224.0.0.1"}, {"ff02::1"}, {"fe80::1%eth0"},
		{"192.0.2.10", "192.0.2.11"}, {"2001:db8::1", "2001:db8::2"}, {"192.0.2.10", "::"},
	} {
		if _, err := ParseAddrs("listen", bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	addrs, err := ParseAddrs("listen", []string{"192.0.2.10", "2001:db8::10"})
	if err != nil || len(addrs) != 2 {
		t.Fatal(addrs, err)
	}
	good := Config{Listen: addrs, Published: addrs, Dir: "/a", StatusDir: "/b"}
	if err := good.Check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"no listen address":    func(c *Config) { c.Listen = nil },
		"no published address": func(c *Config) { c.Published = nil },
		"published wildcard":   func(c *Config) { c.Published = []netip.Addr{netip.IPv4Unspecified()} },
		"listen wildcard":      func(c *Config) { c.Listen = []netip.Addr{netip.IPv6Unspecified()} },
		"zero address":         func(c *Config) { c.Listen = []netip.Addr{{}} },
		"relative directory":   func(c *Config) { c.Dir = "a" },
		"one directory":        func(c *Config) { c.StatusDir = c.Dir },
	} {
		c := good
		change(&c)
		if _, err := New(c, Options{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A challenge that replaces an open one is answered at once, and the old one
// no longer.
func TestReplacedChallenge(t *testing.T) { profiles(t, testReplacedChallenge) }

func testReplacedChallenge(t *testing.T, h *harness) {
	expires := h.clock().Add(50 * time.Minute)
	b, _ := h.challenge(1, expires, "imap.example.org", mail)
	h.write(b)
	h.want(true, "")
	b, id := h.challenge(2, expires, mail)
	h.write(b)
	if s := h.want(true, ""); s.ChallengeID != id {
		t.Fatalf("status names %s, want %s", s.ChallengeID, id)
	}
	c, _, err := publictls.DecodeChallenge(b)
	if err != nil {
		t.Fatal(err)
	}
	state, _, err := h.dial(mail, publictls.ACMEProtocol)
	if err != nil || acmefixture.Certificate(mail, state.PeerCertificates[0].Raw) != c.Certificates[0] {
		t.Fatalf("the new challenge is not answered: %v", err)
	}
	if _, cert, err := h.dial("imap.example.org", publictls.ACMEProtocol); err == nil || cert {
		t.Fatal("the replaced challenge is still answered")
	}
}
