package gate

import (
	"errors"
	"net"
	"sync"
	"time"
)

// Large mails go through the filter one at a time (pklnx/nuntius#160): one mail of
// 100 MiB needs up to 930 MiB in rspamd, and rspamd reads every mail into its memory
// before it checks it. The gate stops reading a connection until there is a place,
// and the rest of the mail waits in Postfix. mem_limit of filter-rspamd in
// docker-compose.yml follows from these numbers (architecture.md, section 9).
const (
	// A mail above mediumMail takes one of mediumPlaces, one above largeMail the
	// only large place instead.
	mediumMail   = 1 << 20
	largeMail    = 8 << 20
	mediumPlaces = 4
	largePlaces  = 1
	// placeWait bounds the wait: Postfix gives up after 300 s
	// (milter_content_timeout), and the gate does not see that while it does not
	// read. Then the mail waits at its sender.
	placeWait = 240 * time.Second
)

var errNoPlace = errors.New("no place for a large mail in time")

// meteredConn is an edge's connection to the filter gate. It counts what the edge
// has sent since the last answer: that is one mail.
type meteredConn struct {
	net.Conn
	g *Gate
	p *proxied

	mu   sync.Mutex
	sent int64
	// place is the place that the mail holds, if any.
	place chan struct{}
}

func (c *meteredConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.sent += int64(n)
	want := c.place
	switch {
	case c.sent > largeMail:
		want = c.g.large
	case c.sent > mediumMail:
		want = c.g.medium
	}
	waits := want != c.place
	c.mu.Unlock()
	if waits {
		// Never two places: the large one is held long, and the others go on.
		c.release()
		if werr := c.take(want); werr != nil {
			return 0, werr
		}
	}
	return n, err
}

// take waits for a place until the connection ends, at most placeWait.
func (c *meteredConn) take(place chan struct{}) error {
	select {
	case place <- struct{}{}:
	default:
		start := c.g.clock.Now()
		late := make(chan struct{})
		t := c.g.clock.AfterFunc(placeWait, func() { close(late) })
		defer t.Stop()
		if h := c.g.hooks.largeWaits; h != nil {
			h()
		}
		select {
		case place <- struct{}{}:
			c.g.log.Info("a large mail waited for another", "listener", c.p.grp.spec.Name, "duration", c.g.clock.Now().Sub(start).String())
		case <-c.p.gone:
			return net.ErrClosed
		case <-late:
			c.g.rate.warn(c.p.grp.spec.Name, "connection closed: "+errNoPlace.Error(), "duration", placeWait.String())
			return errNoPlace
		}
	}
	c.mu.Lock()
	c.place = place
	c.mu.Unlock()
	return nil
}

func (c *meteredConn) release() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.place != nil {
		<-c.place
		c.place = nil
	}
}

// free gives the place back and starts the next mail.
func (c *meteredConn) free() {
	c.release()
	c.mu.Lock()
	c.sent = 0
	c.mu.Unlock()
}

// Write passes an answer on: rspamd has dropped the mail.
func (c *meteredConn) Write(b []byte) (int, error) {
	c.free()
	return c.Conn.Write(b)
}

// CloseWrite is the TLS connection's, for the half-close.
func (c *meteredConn) CloseWrite() error {
	return c.Conn.(interface{ CloseWrite() error }).CloseWrite()
}
