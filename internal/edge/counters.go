package edge

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
)

// counters feed the closed key set of status schema 1. They are process
// counters and start at 0 on every start.
type counters struct {
	authRequests, authOK, authFailed, authTempfail atomic.Uint64
	closesClientFirst, closesServerIdle, queueFull atomic.Uint64
	// changed is called after every increment and when a login starts to
	// wait for a crypto worker; tests wait on it instead of polling. Set before the service starts, never changed afterwards.
	changed func()
}

func (c *counters) add(v *atomic.Uint64) {
	v.Add(1)
	if c.changed != nil {
		c.changed()
	}
}

func (c *counters) snapshot() Counters {
	return Counters{
		AuthRequests: c.authRequests.Load(), AuthOK: c.authOK.Load(), AuthFailed: c.authFailed.Load(), AuthTempfail: c.authTempfail.Load(),
		ClosesClientFirst: c.closesClientFirst.Load(), ClosesServerIdle: c.closesServerIdle.Load(), QueueFull: c.queueFull.Load(),
	}
}

// verdict counts one answered auth or lookup request by its wire verdict.
// Every refusal before a verdict (HTTP 400 or 503) counts as tempfail.
func (c *counters) verdict(v string) {
	switch v {
	case verdictOK:
		c.add(&c.authOK)
	case verdictFailed:
		c.add(&c.authFailed)
	default:
		c.add(&c.authTempfail)
	}
}

// Who closed an auth connection first. The HTTP server reads the next
// request with the idle deadline set; that read ends with EOF when the client
// closed first and with a deadline error when the server's idle timeout fired
// first (pklnx/nuntius#4, step 0).
const (
	readOpen int32 = iota
	readEOF
	readDeadline
)

type closeOrderConn struct {
	net.Conn
	lastRead atomic.Int32
	idle     atomic.Bool
}

func (c *closeOrderConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	switch {
	case err == nil:
	case errors.Is(err, io.EOF):
		c.lastRead.Store(readEOF)
	case errors.Is(err, os.ErrDeadlineExceeded):
		c.lastRead.Store(readDeadline)
	}
	return n, err
}

type closeOrderListener struct {
	net.Listener
}

func (l closeOrderListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &closeOrderConn{Conn: c}, nil
}

// connState classifies each closed auth connection. Closes after a
// "Connection: close" response, a write error or a header timeout of a
// connection that never became idle count as neither.
func (c *counters) connState(conn net.Conn, state http.ConnState) {
	o, ok := conn.(*closeOrderConn)
	if !ok {
		return
	}
	switch state {
	case http.StateIdle:
		o.idle.Store(true)
	case http.StateActive:
		o.idle.Store(false)
	case http.StateClosed:
		switch o.lastRead.Load() {
		case readEOF:
			c.add(&c.closesClientFirst)
		case readDeadline:
			if o.idle.Load() {
				c.add(&c.closesServerIdle)
			}
		}
	}
}
