//go:build linux

package edge

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/testwait"
)

// saslSocket serves the SASL socket of s.
func saslSocket(t *testing.T, s *service) string {
	t.Helper()
	return siblingSocket(t, saslSocketName, s.serveSASL)
}

// siblingSocket serves a socket beside a map socket, as run does.
func siblingSocket(t *testing.T, name string, serve func(context.Context, net.Listener) error) string {
	t.Helper()
	path := filepath.Join(shortDir(t), "maps.sock")
	must(t, os.Chmod(filepath.Dir(path), 0o750))
	maps, err := privateListener(path, testMapPolicy())
	must(t, err)
	l, err := siblingListener(maps, name)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		_ = maps.Close()
		if err := receive(t, done); err != nil {
			t.Error(err)
		}
	})
	return filepath.Join(filepath.Dir(path), name)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type saslClient struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
	n int
}

// dialSASL does what Postfix's client does until the first AUTH.
func dialSASL(t *testing.T, path string) *saslClient {
	t.Helper()
	c := &saslClient{t: t, c: dialMap(t, path)}
	c.r = bufio.NewReader(c.c)
	c.write("VERSION\t1\t1\nCPID\t77\n")
	var got []string
	for len(got) == 0 || got[len(got)-1] != "DONE" {
		got = append(got, c.read())
	}
	if want := "VERSION\t1\t2|MECH\tPLAIN\tplaintext|MECH\tLOGIN\tplaintext|"; !strings.HasPrefix(strings.Join(got, "|"), want) {
		t.Fatalf("handshake %q", got)
	}
	return c
}

func (c *saslClient) write(s string) {
	c.t.Helper()
	_, err := io.WriteString(c.c, s)
	must(c.t, err)
}

// read returns the next line, or "closed".
func (c *saslClient) read() string {
	c.t.Helper()
	line, err := c.r.ReadString('\n')
	if err == io.EOF || err != nil && line == "" && strings.Contains(err.Error(), "reset") {
		return "closed"
	}
	must(c.t, err)
	return strings.TrimSuffix(line, "\n")
}

func (c *saslClient) auth(mechanism, response string) {
	c.t.Helper()
	c.n++
	c.write(fmt.Sprintf("AUTH\t%d\t%s\tservice=smtp\tnologin\tlip=192.0.2.1\trip=192.0.2.2\tsecured%s\n", c.n, mechanism, response))
}

func b64(s string) string          { return base64.StdEncoding.EncodeToString([]byte(s)) }
func plain(user, pw string) string { return "\tresp=" + b64("\x00"+user+"\x00"+pw) }

// refused waits for the delay to start, ends it and reads the refusal, which
// names the account for Postfix's log.
func (c *saslClient) refused(clock *testClock, timers int, name string) {
	c.t.Helper()
	testwait.Until(c.t, &clock.signal, "the delay after a refusal", func() bool {
		clock.mu.Lock()
		defer clock.mu.Unlock()
		return len(clock.timers) > timers
	})
	clock.set(clock.Now().Add(saslFailureDelay))
	if got, want := c.read(), fmt.Sprintf("FAIL\t%d\tuser=%s", c.n, name); got != want {
		c.t.Fatalf("answer %q, want %q", got, want)
	}
}

func (c *testClock) count() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.timers) }

func TestSASLLogins(t *testing.T) {
	f := newFixture(t)
	c := dialSASL(t, saslSocket(t, f.s))
	accepted := func() {
		t.Helper()
		if got, want := c.read(), fmt.Sprintf("OK\t%d\tuser=%s", c.n, f.name(0)); got != want {
			t.Fatalf("answer %q, want %q", got, want)
		}
	}
	c.auth("PLAIN", plain("ONE@example.test", "päss"))
	accepted()
	c.auth("PLAIN", "\tresp="+b64("one@example.test\x00one@example.test\x00päss"))
	accepted()
	c.auth("PLAIN", "")
	if got := c.read(); got != "CONT\t3\t" {
		t.Fatalf("PLAIN without a response: %q", got)
	}
	c.write("CONT\t3\t" + b64("\x00one@example.test\x00päss") + "\n")
	accepted()
	login := func(user, pw string) {
		t.Helper()
		c.auth("LOGIN", "")
		if got := c.read(); got != fmt.Sprintf("CONT\t%d\t%s", c.n, b64("Username:")) {
			t.Fatalf("LOGIN asks %q", got)
		}
		c.write(fmt.Sprintf("CONT\t%d\t%s\n", c.n, b64(user)))
		if got := c.read(); got != fmt.Sprintf("CONT\t%d\t%s", c.n, b64("Password:")) {
			t.Fatalf("LOGIN asks %q", got)
		}
		c.write(fmt.Sprintf("CONT\t%d\t%s\n", c.n, b64(pw)))
	}
	login("one@example.test", "päss")
	accepted()

	// Everything that is wrong for good is FAIL, on the same connection.
	const other = "not-an-address"
	n := f.clock.count()
	login("one@example.test", "wrong")
	c.refused(f.clock, n, "one@example.test")
	for _, bad := range []struct{ response, name string }{
		{plain("ONE@example.test", "wrong"), "one@example.test"}, {plain("one@alias.test", "päss"), "one@alias.test"}, {plain("list@example.test", "päss"), "list@example.test"},
		{plain("disabled@example.test", "päss"), "disabled@example.test"}, {plain("nobody@example.test", "päss"), "nobody@example.test"},
		{plain("one@example.test", ""), "one@example.test"}, {plain("one@example.test", strings.Repeat("a", 1025)), "one@example.test"},
		{plain("", "päss"), other}, {"\tresp=" + b64("other@other.test\x00one@example.test\x00päss"), other}, {"\tresp=" + b64("one@example.test"), other},
		{"\tresp=" + b64("\x00one@example.test\x00päss\x00"), other}, {"\tresp=!", other}, {"\tresp=", other},
		// What the client typed never makes a field, a line or a long text.
		{plain("a@example.test\tuser=one@example.test", "x"), other}, {plain("a@example.test\nOK\t1\tuser=one@example.test", "x"), other},
		{plain("a@example.test\r", "x"), other}, {plain("a@example.test ", "x"), other}, {plain("a b@example.test", "x"), other}, {plain("\x1b[2Ja@example.test", "x"), other},
		{plain("<a@example.test>", "x"), other}, {plain("a@example.test,", "x"), other}, {plain("ä@example.test", "x"), other}, {plain("\u212a@example.test", "x"), other},
		{plain("My-Secret-Password1", "x"), other}, {plain("P@ssw0rd!", "x"), other},
		{plain(strings.Repeat("a", 255), "päss"), other}, {plain("a@"+strings.Repeat("a.", 130)+"test", "x"), other},
	} {
		n = f.clock.count()
		c.auth("PLAIN", bad.response)
		c.refused(f.clock, n, bad.name)
	}
	n = f.clock.count()
	c.auth("CRAM-MD5", "")
	c.refused(f.clock, n, other)
	f.p.Mailboxes[0].SMTP = false
	f.publish(t, 2, f.clock.Now())
	n = f.clock.count()
	c.auth("PLAIN", plain("one@example.test", "päss"))
	c.refused(f.clock, n, "one@example.test")
	if got := f.s.status().Counters; got.AuthOK != 4 || got.AuthTempfail != 0 || got.AuthRequests != got.AuthOK+got.AuthFailed {
		t.Fatalf("counters %+v", got)
	}
}

// A password with a NUL byte is refused before any verification, which here would
// accept it. For PLAIN the byte is one separator too many (TestSASLLogins).
func TestSASLPasswordWithNUL(t *testing.T) {
	f := newFixture(t)
	f.s.verify = func(string, []byte) (bool, error) { return true, nil }
	c := dialSASL(t, saslSocket(t, f.s))
	c.auth("LOGIN", "")
	c.read()
	c.write("CONT\t1\t" + b64("one@example.test") + "\n")
	c.read()
	n := f.clock.count()
	c.write("CONT\t1\t" + b64("päss\x00") + "\n")
	c.refused(f.clock, n, "one@example.test")
}

// An answer that nobody can give is a closed connection, which Postfix turns
// into 454; a FAIL would be 535, and the mail program asks for the password.
func TestSASLOutageCloses(t *testing.T) {
	closed := func(c *saslClient, what string) {
		t.Helper()
		if got := c.read(); got != "closed" {
			t.Fatalf("%s: %q", what, got)
		}
	}
	f := newFixture(t)
	path := saslSocket(t, f.s)
	for range maxSASLVerify {
		f.s.sasl <- struct{}{}
	}
	busy := dialSASL(t, path)
	busy.auth("PLAIN", plain("one@example.test", "päss"))
	closed(busy, "no place to verify")
	for range maxSASLVerify {
		<-f.s.sasl
	}
	f.s.verify = func(string, []byte) (bool, error) { return false, io.ErrUnexpectedEOF }
	broken := dialSASL(t, path)
	broken.auth("PLAIN", plain("one@example.test", "päss"))
	closed(broken, "a verification that fails")
	f.clock.set(f.clock.Now().Add(6 * 24 * time.Hour))
	old := dialSASL(t, path)
	old.auth("PLAIN", plain("one@example.test", "päss"))
	closed(old, "past the deadline of the replica")
	fresh := newService(f.clock, f.id.EdgeGateIP)
	empty := dialSASL(t, saslSocket(t, fresh))
	empty.auth("PLAIN", plain("one@example.test", "wrong"))
	closed(empty, "no replica")
	if got := f.s.status().Counters; got.AuthTempfail != 3 || got.AuthFailed != 0 {
		t.Fatalf("counters %+v", got)
	}
}

// Postfix asks as smtp only, and a line of another protocol ends the connection.
func TestSASLClosedProtocol(t *testing.T) {
	f := newFixture(t)
	path := saslSocket(t, f.s)
	good := plain("one@example.test", "päss")
	for _, line := range []string{
		"AUTH\t1\tPLAIN\tservice=imap" + good, "AUTH\t1\tPLAIN" + good, "AUTH\tx\tPLAIN\tservice=smtp" + good, "AUTH\t1", "CONT\t1\t" + b64("x"), "VERSION\t2\t0",
		"MASTER\t1", "", strings.Repeat("a", maxSASLLine),
	} {
		c := dialSASL(t, path)
		c.write(line + "\n")
		if got := c.read(); got != "closed" {
			t.Fatalf("%.40q: %q", line, got)
		}
	}
}

// A refused login waits in the service, so its end must not wait for the delay.
func TestSASLStopsDuringDelay(t *testing.T) {
	f := newFixture(t)
	path := saslSocket(t, f.s) // its cleanup fails if the connection stays
	c := dialSASL(t, path)
	n := f.clock.count()
	c.auth("PLAIN", plain("one@example.test", "wrong"))
	testwait.Until(t, &f.clock.signal, "the delay", func() bool { return f.clock.count() > n })
}

// The sockets of Postfix share one directory and its lock.
func TestSiblingSocket(t *testing.T) {
	dir := shortDir(t)
	must(t, os.Chmod(dir, 0o750))
	path, sasl := filepath.Join(dir, "maps.sock"), filepath.Join(dir, saslSocketName)
	staleSocket(t, sasl)
	maps, err := privateListener(path, testMapPolicy())
	must(t, err)
	l, err := siblingListener(maps, saslSocketName)
	must(t, err)
	var st unix.Stat_t
	if unix.Lstat(sasl, &st) != nil || st.Mode&0o7777 != 0o660 || st.Gid != uint32(os.Getegid()) {
		t.Fatalf("mode %o", st.Mode)
	}
	if _, err := siblingListener(maps, saslSocketName); err == nil {
		t.Fatal("a live socket is replaced")
	}
	must(t, maps.Close())
	if second, err := privateListener(path, testMapPolicy()); err == nil {
		_ = second.Close()
		t.Fatal("the directory is free while the second socket is open")
	}
	must(t, l.Close())
	if _, err := os.Lstat(sasl); !os.IsNotExist(err) {
		t.Fatal("the socket stays")
	}
	again, err := privateListener(path, testMapPolicy())
	must(t, err)
	_ = again.Close()
}
