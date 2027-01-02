package acmeresponder

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/testwait"
)

const web = "admin.example.org"

// wire is one passed-on connection as the front sees it at its next hop.
type wire struct {
	*net.TCPConn
	client         netip.AddrPort
	mu             sync.Mutex
	toNext, toBack bytes.Buffer
}

func (w *wire) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.toNext.Write(p)
	w.mu.Unlock()
	return w.TCPConn.Write(p)
}

func (w *wire) Read(p []byte) (int, error) {
	n, err := w.TCPConn.Read(p)
	w.mu.Lock()
	w.toBack.Write(p[:n])
	w.mu.Unlock()
	return n, err
}

// behind is the test server behind the front, and the recorder in between.
type behind struct {
	t       *testing.T
	l       net.Listener
	roots   *x509.CertPool
	mu      sync.Mutex
	wires   []*wire
	changed testwait.Signal
}

// startBehind runs serve for each connection that the front passes on.
func startBehind(t *testing.T, serve func(net.Conn)) *behind {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &behind{t: t, l: l}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = l.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
			wg.Go(func() { defer func() { _ = c.Close() }(); serve(c) })
		}
	})
	return b
}

// pages runs an echo over TLS with a certificate that only the server behind has.
func pages(t *testing.T, config *tls.Config) *behind {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{web, mail}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	if c, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	if config == nil {
		config = &tls.Config{}
	}
	config.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	b := startBehind(t, func(c net.Conn) {
		s := tls.Server(c, config)
		_, _ = io.Copy(s, s)
		_ = s.Close()
	})
	b.roots = x509.NewCertPool()
	b.roots.AddCert(c)
	return b
}

func (b *behind) next(ctx context.Context, client netip.AddrPort) (net.Conn, error) {
	c, err := new(net.Dialer).DialContext(ctx, "tcp", b.l.Addr().String())
	if err != nil {
		return nil, err
	}
	w := &wire{TCPConn: c.(*net.TCPConn), client: client}
	b.mu.Lock()
	b.wires = append(b.wires, w)
	b.mu.Unlock()
	b.changed.Notify()
	return w, nil
}

func (b *behind) passed() []*wire {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.wires[:len(b.wires):len(b.wires)]
}

func (b *behind) wait(n int) {
	b.t.Helper()
	testwait.Until(b.t, &b.changed, fmt.Sprint(n, " passed on"), func() bool { return len(b.passed()) == n })
}

// pieces sends at most size bytes at once and keeps all bytes of both directions.
type pieces struct {
	net.Conn
	size           int
	mu             sync.Mutex
	sent, received bytes.Buffer
}

func (c *pieces) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.sent.Write(p)
	c.mu.Unlock()
	done := 0
	for done < len(p) {
		end := len(p)
		if c.size != 0 {
			end = min(end, done+c.size)
		}
		n, err := c.Conn.Write(p[done:end])
		if done += n; err != nil {
			return done, err
		}
	}
	return done, nil
}

func (c *pieces) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.received.Write(p[:n])
	c.mu.Unlock()
	return n, err
}

func (h *harness) connect(client byte) net.Conn {
	h.t.Helper()
	c, err := h.from(client).Dial("tcp", h.address())
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(testwait.Limit(h.t)))
	return c
}

// secret is a random text, so that a recording can be searched for it.
func secret(t *testing.T) []byte { t.Helper(); return []byte("secret-" + rand.Text()) }

// A connection with a name reaches the server behind unchanged, whatever it
// offers and however its first message is cut. What the front sees is TLS that it
// cannot read, with the certificate of the server behind.
func TestPassedOnUnopened(t *testing.T) {
	many := []string{"h2"}
	for i := range 230 { // about 60 KiB
		many = append(many, fmt.Sprintf("%0255d", i))
	}
	for name, v := range map[string]struct {
		size   int
		client *tls.Config
		server *tls.Config
	}{
		"whole":                          {},
		"in single bytes":                {size: 1},
		"in pieces of 100":               {size: 100},
		"TLS 1.2":                        {client: &tls.Config{MaxVersion: tls.VersionTLS12}},
		"with ALPN":                      {client: &tls.Config{NextProtos: []string{"h2", "http/1.1"}}, server: &tls.Config{NextProtos: []string{"h2"}}},
		"a large first message":          {client: &tls.Config{NextProtos: many}, server: &tls.Config{NextProtos: []string{"h2"}}},
		"a validation of a web name":     {client: &tls.Config{NextProtos: []string{publictls.ACMEProtocol}}, server: &tls.Config{NextProtos: []string{publictls.ACMEProtocol}}},
		"a mail name, no validation":     {client: &tls.Config{ServerName: mail}},
		"a mail name and two protocols":  {client: &tls.Config{ServerName: mail, NextProtos: []string{publictls.ACMEProtocol, "h2"}}, server: &tls.Config{NextProtos: []string{"h2"}}},
		"a mail name without challenges": {client: &tls.Config{ServerName: "imap.example.org", InsecureSkipVerify: true, NextProtos: []string{publictls.ACMEProtocol}}, server: &tls.Config{NextProtos: []string{publictls.ACMEProtocol}}}, //nolint:gosec // not in the certificate
	} {
		t.Run(name, func(t *testing.T) {
			b := pages(t, v.server)
			h := startWith(t, time.Hour, true, b.next)
			challenge, _ := h.challenge(1, h.clock().Add(time.Minute), mail)
			h.write(challenge)
			h.look()
			raw := &pieces{Conn: h.connect(1), size: v.size}
			config := v.client
			if config == nil {
				config = &tls.Config{}
			}
			config.RootCAs = b.roots
			if config.ServerName == "" {
				config.ServerName = web
			}
			c := tls.Client(raw, config)
			text := append(secret(t), make([]byte, 100<<10)...)
			if v.size == 1 {
				text = text[:1<<10]
			}
			sent := make(chan error, 1)
			go func() { _, err := c.Write(text); sent <- err }()
			got := make([]byte, len(text))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, text) {
				t.Fatalf("the echo is not the same: %v", err)
			}
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			if got := len(c.ConnectionState().PeerCertificates); got != 1 {
				t.Fatalf("%d certificates", got)
			}
			_ = c.Close()
			h.waitActive(0)
			wires := b.passed()
			if len(wires) != 1 {
				t.Fatalf("%d connections to the next hop, want 1", len(wires))
			}
			w := wires[0]
			if want := raw.LocalAddr().(*net.TCPAddr).AddrPort(); w.client != want {
				t.Errorf("the next hop hears of the client %s, want %s", w.client, want)
			}
			if !bytes.Equal(w.toNext.Bytes(), raw.sent.Bytes()) || !bytes.HasPrefix(w.toBack.Bytes(), raw.received.Bytes()) {
				t.Error("the bytes at the next hop are not the client's")
			}
			for what, seen := range map[string][]byte{"to the server": w.toNext.Bytes(), "to the client": w.toBack.Bytes()} {
				if bytes.Contains(seen, text[:33]) {
					t.Errorf("the front can read what goes %s", what)
				}
				onlyTLS(t, what, seen)
			}
			if s := h.r.Status().Counters; s.Passed != 1 || s.Answered != 0 {
				t.Errorf("counters %+v", s)
			}
		})
	}
}

// onlyTLS: b is a row of whole TLS records.
func onlyTLS(t *testing.T, what string, b []byte) {
	t.Helper()
	for len(b) >= 5 && b[0] >= 20 && b[0] <= 23 && b[1] == 3 {
		n := 5 + int(b[3])<<8 + int(b[4])
		if n > len(b) {
			break
		}
		b = b[n:]
	}
	if len(b) != 0 {
		t.Errorf("%s: %d bytes that are no TLS records", what, len(b))
	}
}

// firstMessage gives the bytes of a client's first message.
func firstMessage(t *testing.T, config *tls.Config) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	go func() { _ = tls.Client(a, config).Handshake() }()
	_, first, err := readHello(b)
	if err != nil {
		t.Fatal(err)
	}
	return first
}

// Everything that is no first message with a name is closed without an answer, and
// the next hop hears nothing of it.
func TestNotPassedOn(t *testing.T) {
	b := startBehind(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	h := startWith(t, time.Hour, true, b.next)
	challenge, _ := h.challenge(1, h.clock().Add(time.Minute), mail)
	h.write(challenge)
	h.look()
	good := firstMessage(t, &tls.Config{ServerName: web})
	// The same message with each byte in a record of its own: valid TLS, six times as long.
	var long []byte
	large := firstMessage(t, &tls.Config{ServerName: web, NextProtos: strings.Split(strings.Repeat(strings.Repeat("x", 255)+",", 60)+"h2", ",")})
	for len(large) != 0 {
		n := 5 + int(large[3])<<8 + int(large[4])
		for _, c := range large[5:n] {
			long = append(long, large[0], large[1], large[2], 0, 1, c)
		}
		large = large[n:]
	}
	server := bytes.Clone(good)
	server[5] = 2
	for what, send := range map[string][]byte{
		"no name":                         firstMessage(t, &tls.Config{ServerName: "192.0.2.10"}),
		"no name, acme-tls/1":             firstMessage(t, &tls.Config{ServerName: "192.0.2.10", NextProtos: []string{publictls.ACMEProtocol}}),
		"HTTP":                            []byte("GET / HTTP/1.1\r\nHost: " + web + "\r\n\r\n"),
		"SSH":                             []byte("SSH-2.0-x\r\n"),
		"a PROXY header before the hello": append([]byte("PROXY TCP4 203.0.113.9 192.0.2.10 1 443\r\n"), good...),
		"another message":                 server,
		"application data":                {23, 3, 3, 0, 1, 0},
		"larger than 64 KiB":              long,
	} {
		c := h.connect(1)
		_, _ = c.Write(send) // the front can have closed it by now
		if n, err := io.Copy(io.Discard, c); n != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: %d bytes, %v; want it closed without an answer", what, n, err)
		}
	}
	// A first message that ends too early.
	c := h.connect(1)
	_, _ = c.Write(good[:len(good)-1])
	_ = c.(*net.TCPConn).CloseWrite()
	h.closed(c, "half a first message")
	h.waitActive(0)
	h.stop()
	if s := h.r.Status().Counters; s.Passed != 0 || s.Answered != 0 || s.Refused != 9 || len(b.passed()) != 0 {
		t.Errorf("counters %+v, %d connections to the next hop; want 9 refused and no other", s, len(b.passed()))
	}
}

// Without a next hop, when it does not answer, and with the profile acme alone, a
// connection with a name is closed at once.
func TestNoNextHop(t *testing.T) {
	asked := 0
	refuses := func(context.Context, netip.AddrPort) (net.Conn, error) { asked++; return nil, errors.New("down") }
	for name, v := range map[string]struct {
		front bool
		next  func(context.Context, netip.AddrPort) (net.Conn, error)
		asked int
	}{
		"none":         {true, nil, 0},
		"away":         {true, refuses, 1},
		"profile acme": {false, refuses, 0},
	} {
		t.Run(name, func(t *testing.T) {
			asked = 0
			h := startWith(t, time.Hour, v.front, v.next)
			b, _ := h.challenge(1, h.clock().Add(time.Minute), mail)
			h.write(b)
			h.look()
			c := h.connect(1)
			if _, err := c.Write(firstMessage(t, &tls.Config{ServerName: web})); err != nil {
				t.Fatal(err)
			}
			h.closed(c, "a connection that cannot go on")
			h.validates(1)
			h.stop()
			if s := h.r.Status().Counters; asked != v.asked || s.Passed != 0 || s.Refused != 1 || s.Answered != 1 {
				t.Errorf("next hop asked %d times, want %d; counters %+v", asked, v.asked, s)
			}
		})
	}
}

// The front's port is open from the start, and no end of a challenge closes it or a
// connection that was passed on.
func TestFrontStaysOpen(t *testing.T) {
	b := pages(t, nil)
	h := startWith(t, time.Hour, true, b.next)
	h.want(false, RefusalWaiting)
	c := tls.Client(h.connect(1), &tls.Config{ServerName: web, RootCAs: b.roots})
	echo := func() {
		t.Helper()
		text := secret(t)
		got := make([]byte, len(text))
		if _, err := c.Write(text); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, text) {
			t.Fatalf("the connection does not go on: %v", err)
		}
	}
	echo()
	expires := h.clock().Add(time.Minute)
	for epoch := range int64(2) {
		b, _ := h.challenge(epoch+1, expires, mail)
		h.write(b)
		h.want(true, "")
		echo()
	}
	h.validates(2)
	h.write(nil)
	h.want(false, RefusalWaiting)
	echo()
	h.write([]byte("{}"))
	h.want(false, RefusalChallenge)
	echo()
	if len(h.asked) != 2 {
		t.Errorf("the ports were opened %d times, want once each", len(h.asked))
	}
	h.stop()
	h.waitActive(0)
	if _, err := io.Copy(io.Discard, c); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the end of the process does not close the connection")
	}
}

// A port that the front cannot open is unhealthy also without a challenge.
func TestFrontWithoutItsPort(t *testing.T) {
	h := startWith(t, time.Hour, true, nil)
	h.r.shut() // no look runs now
	h.mu.Lock()
	h.bind = func(string) error { return errors.New("taken") }
	h.mu.Unlock()
	if s := h.look(); s.Listening || s.RefusalCode != RefusalNotListening {
		t.Fatalf("status %+v", s)
	}
	if CheckHealth(t.Context(), h.status) == nil {
		t.Fatal("healthy without its port")
	}
	h.mu.Lock()
	h.bind = nil
	h.mu.Unlock()
	h.want(false, RefusalWaiting)
	if err := CheckHealth(t.Context(), h.status); err != nil {
		t.Fatal(err)
	}
}

// With all 64 web places taken, and as many more connections that say nothing, the
// ten names of a certificate are still validated at once from one address. Only
// then is a web connection refused, and none that was passed on is pushed out.
func TestValidationsBesideAFullFront(t *testing.T) {
	b := startBehind(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	h := startWith(t, time.Hour, true, b.next)
	names := make([]string, 10)
	for i := range names {
		names[i] = fmt.Sprintf("mail%d.example.org", i)
	}
	challenge, _ := h.challenge(1, h.clock().Add(time.Minute), names...)
	h.write(challenge)
	h.look()
	first := firstMessage(t, &tls.Config{ServerName: web})
	passed := make([]net.Conn, 0, maxWeb)
	for i := range maxWeb {
		c := h.connect(byte(1 + i/maxSource))
		if _, err := c.Write(first); err != nil {
			t.Fatal(err)
		}
		passed = append(passed, c)
	}
	b.wait(maxWeb)
	c := h.connect(5)
	_, _ = c.Write(first)
	h.closed(c, "the 65th web connection")
	// A client with 16 web connections has no place for a message either.
	h.closed(h.connect(1), "a client's 17th connection")

	silent := 0
	for client := range byte(maxOpening / maxSource) {
		silent += len(h.silent(client+10, maxSource))
	}
	h.waitActive(maxWeb + silent)
	var validations sync.WaitGroup
	for _, name := range names {
		validations.Go(func() {
			if _, cert, err := h.dialFrom(20, name, publictls.ACMEProtocol); err != nil || !cert {
				t.Errorf("%s: certificate=%v, %v", name, cert, err)
			}
		})
	}
	validations.Wait()
	if s := h.r.Status().Counters; s.Answered != 10 || s.Passed != maxWeb {
		t.Errorf("counters %+v", s)
	}
	h.r.places.mu.Lock()
	web := h.r.places.web
	h.r.places.mu.Unlock()
	if web != maxWeb {
		t.Errorf("%d of %d web connections are left", web, maxWeb)
	}
	// A place that is given back is free again.
	_ = passed[0].Close()
	for deadline := time.Now().Add(testwait.Limit(t)); len(b.passed()) == maxWeb; {
		if time.Now().After(deadline) {
			t.Fatal("the web place does not come back")
		}
		c := h.connect(6)
		_, _ = c.Write(first)
		_ = c.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, c) // closed, or passed on and ended by the server
	}
}

// A direction that has ended leaves the other one open.
func TestHalfClose(t *testing.T) {
	answer := secret(t)
	var got []byte
	done := make(chan struct{})
	b := startBehind(t, func(c net.Conn) {
		got, _ = io.ReadAll(c)
		close(done)
		_, _ = c.Write(answer)
	})
	h := startWith(t, time.Hour, true, b.next)
	c := h.connect(1)
	sent := append(firstMessage(t, &tls.Config{ServerName: web}), secret(t)...)
	if _, err := c.Write(sent); err != nil {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	back, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(back, answer) {
		t.Fatalf("after the client's end it gets %d bytes, %v", len(back), err)
	}
	if <-done; !bytes.Equal(got, sent) {
		t.Fatal("the server did not get what the client sent")
	}
	h.waitActive(0)
}

// front is a responder without its ports, for tests on a clock of their own.
func front(t *testing.T, next func(context.Context, netip.AddrPort) (net.Conn, error)) *Responder {
	t.Helper()
	a := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	r, err := New(Config{Listen: a, Published: a, Dir: "/a", StatusDir: "/b", Front: true}, Options{Log: slog.New(slog.DiscardHandler), Next: next})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// served serves one connection and says when it ended.
func served(t *testing.T, r *Responder) (client net.Conn, ended chan time.Duration) {
	t.Helper()
	client, conn := net.Pipe()
	p, ok := r.places.enter(conn)
	if !ok {
		t.Fatal("no place")
	}
	ended = make(chan time.Duration, 1)
	begin := time.Now()
	go func() {
		r.serve(t.Context(), p)
		r.places.leave(p)
		ended <- time.Since(begin)
	}()
	return client, ended
}

// The first message has 5 seconds in all, also if its bytes keep coming.
func TestSlowFirstMessage(t *testing.T) {
	message := firstMessage(t, &tls.Config{ServerName: web})
	for name, every := range map[string]time.Duration{"silent": 0, "a byte each second": time.Second} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := front(t, func(context.Context, netip.AddrPort) (net.Conn, error) {
					t.Error("passed on")
					return nil, errors.New("no")
				})
				client, ended := served(t, r)
				var writer sync.WaitGroup
				defer writer.Wait()
				writer.Go(func() {
					if every == 0 {
						return
					}
					for _, b := range message {
						if time.Sleep(every); client.SetWriteDeadline(time.Now().Add(time.Second)) != nil {
							return
						}
						if _, err := client.Write([]byte{b}); err != nil {
							return
						}
					}
				})
				if got := <-ended; got != 5*time.Second {
					t.Errorf("it ended after %s, want 5s", got)
				}
			})
		})
	}
}

// A passed-on connection ends 30 seconds after the last byte of either direction,
// also if a side takes nothing more, and not before.
func TestIdleEnd(t *testing.T) {
	first := firstMessage(t, &tls.Config{ServerName: web})
	for name, v := range map[string]struct {
		serve func(server net.Conn)
		want  time.Duration
	}{
		"nothing moves": {func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }, 30 * time.Second},
		"the server speaks for two minutes": {func(c net.Conn) {
			go func() { _, _ = io.Copy(io.Discard, c) }()
			for range 6 {
				time.Sleep(20 * time.Second)
				_, _ = c.Write([]byte("x"))
			}
		}, 150 * time.Second},
		"the server never reads": {func(net.Conn) {}, 30 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				next, server := net.Pipe()
				defer func() { _ = server.Close() }()
				client, ended := served(t, front(t, func(context.Context, netip.AddrPort) (net.Conn, error) { return next, nil }))
				go v.serve(server)
				go func() { _, _ = io.Copy(io.Discard, client) }()
				if _, err := client.Write(first); err != nil {
					t.Fatal(err)
				}
				if got := <-ended; got != v.want {
					t.Errorf("it ended after %s, want %s", got, v.want)
				}
			})
		})
	}
}
