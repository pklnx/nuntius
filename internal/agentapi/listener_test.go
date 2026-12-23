package agentapi

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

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
func TestPROXYAndHeaderDeadlinesReleaseConnections(t *testing.T) {
	f := newFixture(t)
	c := f.dial(t, true, nil)
	// Actual production absolute deadline, guarded by the test's larger hang
	// limit. A truncated header cannot occupy a listener slot indefinitely.
	_, err := c.c.Write([]byte("\r\n\r\n\x00\r\nQUIT\n"))
	must(t, err)
	var b [1]byte
	_, err = c.c.Read(b[:])
	if err == nil {
		t.Fatal("partial PROXY header survived")
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("only the client hang guard ended the request")
	}
	boot := f.dial(t, false, nil)
	_, err = boot.c.Write([]byte("GET /join/v1/lists HTTP/1.1\r\n"))
	must(t, err)
	_, err = boot.c.Read(b[:])
	if err == nil {
		t.Fatal("partial HTTP header survived")
	}
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("only client guard ended HTTP header")
	}
	r, body := f.dial(t, false, nil).request("GET", "/join/v1/lists", "", "")
	status(t, r, 200, body)
}
func TestServeCancellationReleasesPreheaderOwnership(t *testing.T) {
	f := newFixture(t)
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.s.Serve(ctx, raw, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, true) }()
	// A completed request proves this exact socket has been accepted and is
	// owned by Serve before cancellation. Then leave its next header incomplete.
	local := &fixture{agent: raw.Addr()}
	c := local.dial(t, true, f.leaf)
	response, body := c.request("GET", "/agent/v1/manifest", "", "")
	status(t, response, 200, body)
	_, err = c.c.Write([]byte("GET /agent/v1/manifest HTTP/1.1\r\n"))
	must(t, err)
	cancel()
	select {
	case err = <-done:
		must(t, err)
	case <-time.After(testwait.Limit(t)):
		t.Fatal("preheader shutdown stuck")
	}
	var b [1]byte
	if _, err = c.c.Read(b[:]); err == nil {
		t.Fatal("cancel did not close connection")
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("only client hang guard ended cancelled connection")
	}
}
