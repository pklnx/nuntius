package gatehttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// These are real TCP accepts, including clients that have sent no bytes. The
// event is emitted by Accept itself, before any parsing or handler admission.
type observedListener struct {
	net.Listener
	calls              atomic.Int64
	signal             testwait.Signal
	reserved           chan struct{}
	missingReservation atomic.Bool
}

func (l *observedListener) Accept() (net.Conn, error) {
	if len(l.reserved) == 0 {
		l.missingReservation.Store(true)
	}
	l.calls.Add(1)
	l.signal.Notify()
	return l.Listener.Accept()
}
func TestConnectionCapacityReservedBeforeAccept(t *testing.T) {
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer raw.Close()
	observed := &observedListener{Listener: raw}
	l := &listener{Listener: observed, allowed: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, slots: make(chan struct{}, 2), done: make(chan struct{})}
	observed.reserved = l.slots
	accepted := make(chan net.Conn, 3)
	done := make(chan error, 1)
	go func() {
		for range 3 {
			c, e := l.Accept()
			if e != nil {
				done <- e
				return
			}
			accepted <- c
		}
		done <- nil
	}()
	var clients, servers []net.Conn
	defer func() {
		_ = l.Close()
		for _, c := range clients {
			_ = c.Close()
		}
		for _, c := range servers {
			_ = c.Close()
		}
	}()
	for range 2 {
		c, e := net.DialTimeout("tcp", raw.Addr().String(), testwait.Limit(t))
		must(t, e)
		clients = append(clients, c)
		select {
		case server := <-accepted:
			servers = append(servers, server)
		case <-time.After(testwait.Limit(t)):
			t.Fatal("accept did not complete")
		}
	}
	// Releasing a slot is the only event which permits another Accept. Inspect
	// the acquired count, then synchronously release and observe the next call;
	// no sleep or timing inference is used to claim that something still waits.
	if len(l.slots) != 2 || observed.calls.Load() != 2 || observed.missingReservation.Load() {
		t.Fatal("accept bypassed capacity")
	}
	must(t, servers[0].Close())
	testwait.Until(t, &observed.signal, "next accept after release", func() bool { return observed.calls.Load() == 3 })
	c, err := net.DialTimeout("tcp", raw.Addr().String(), testwait.Limit(t))
	must(t, err)
	clients = append(clients, c)
	select {
	case server := <-accepted:
		servers = append(servers, server)
	case <-time.After(testwait.Limit(t)):
		t.Fatal("replacement accept did not complete")
	}
	select {
	case err = <-done:
		must(t, err)
	case <-time.After(testwait.Limit(t)):
		t.Fatal("accept loop did not complete")
	}
}

// Every request comes to the handler with its checks, also OPTIONS *, which net/http
// would answer itself.
func TestOptionsComesToTheHandler(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	limit := testwait.Limit(t)
	s := &Server{Handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }, Places: make(chan struct{}, 1), ReadTime: limit, Time: limit}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln, []netip.Addr{netip.MustParseAddr("127.0.0.1")}) }()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), limit)
	must(t, err)
	defer func() { _ = c.Close() }()
	must(t, c.SetDeadline(time.Now().Add(limit)))
	_, err = io.WriteString(c, "OPTIONS * HTTP/1.1\r\nHost: control.nuntius.internal\r\n\r\n")
	must(t, err)
	if b, err := io.ReadAll(c); err != nil || !strings.HasPrefix(string(b), "HTTP/1.1 418 ") {
		t.Errorf("%q (%v)", b, err)
	}
	cancel()
	must(t, <-done)
}
