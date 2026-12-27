package gate

import (
	"encoding/binary"
	"errors"
	"fmt"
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
	mediumPlaces = 2
	largePlaces  = 1
	// placeWait bounds the wait: Postfix gives up after 300 s
	// (milter_content_timeout), and the gate does not see that while it does not
	// read. Then the mail waits at its sender.
	placeWait = 240 * time.Second
	// placeHold bounds how long a mail keeps its place, so that no connection keeps
	// one for good. The slowest mail that can still pass needs task_timeout, 240 s, in
	// rspamd, and 360 s are left to send its 100 MiB: that is 2.4 Mbit/s between two
	// servers. Postfix sends a mail only when it has all of it, so a slow sender does
	// not count.
	placeHold = 600 * time.Second
	// maxMailPacket bounds a packet. Postfix sends a body in parts of 64 KiB and a
	// header of at most 100 KiB (header_size_limit).
	maxMailPacket = 256 << 10
)

var (
	errNoPlace = errors.New("no place for a large mail in time")
	errFraming = errors.New("this is not the milter protocol")
)

// meteredConn is an edge's connection to the filter gate. It follows the packets of
// the milter protocol (four bytes of length, one of the step, data) and counts the
// header and the body of the mail under way. The steps before a mail have no answer,
// so recipients count nothing: else a client could take a place without a mail.
type meteredConn struct {
	net.Conn
	g *Gate
	p *proxied

	// Only Read uses these: the head as far as it has come, and what is left of the
	// packet after it.
	head [5]byte
	have int
	left int64

	mu   sync.Mutex
	sent int64
	// ended: the mail is complete, and rspamd has it until it answers.
	ended bool
	// place is the place that the mail holds, if any, and holds counts the places, so
	// that the end of an earlier one does nothing.
	place chan struct{}
	holds int
	hold  Timer
}

func (c *meteredConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if ferr := c.follow(b[:n]); ferr != nil {
		c.g.rate.warn(c.p.grp.spec.Name, "connection closed: "+ferr.Error())
		return 0, ferr
	}
	c.mu.Lock()
	var want chan struct{}
	switch {
	case c.sent > largeMail:
		want = c.g.large
	case c.sent > mediumMail:
		want = c.g.medium
	}
	changed := want != c.place
	c.mu.Unlock()
	if changed {
		// Never two places: the large one is held long, and the others go on.
		c.release()
		if want != nil {
			if werr := c.take(want); werr != nil {
				return 0, werr
			}
		}
	}
	return n, err
}

// follow reads the packets in b, which can begin and end anywhere.
func (c *meteredConn) follow(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(b) > 0 {
		if c.left > 0 {
			n := min(c.left, int64(len(b)))
			c.count(n)
			c.left -= n
			b = b[n:]
			continue
		}
		n := copy(c.head[c.have:], b)
		c.have += n
		b = b[n:]
		if c.have < len(c.head) {
			break
		}
		c.have = 0
		// The length counts the step.
		size := int64(binary.BigEndian.Uint32(c.head[:4]))
		if size < 1 || size > maxMailPacket {
			return fmt.Errorf("%w: a packet of %d bytes", errFraming, size)
		}
		c.left = size - 1
		switch c.head[4] {
		case 'M', 'A', 'Q', 'K': // sender, abort, quit, quit for a new connection
			// rspamd drops an unfinished mail here; a complete one only with its answer.
			if !c.ended {
				c.sent = 0
			}
		case 'L', 'B': // header, body
			c.count(int64(len(c.head)))
		case 'E':
			c.ended = true
		case 'O', 'D', 'C', 'H', 'R', 'T', 'N', 'U': // options, macros and the steps between
		default:
			return fmt.Errorf("%w: the step %q", errFraming, c.head[4])
		}
	}
	return nil
}

// count adds n bytes of the packet under way, when it is part of a mail (c.mu held).
func (c *meteredConn) count(n int64) {
	if c.head[4] == 'L' || c.head[4] == 'B' {
		c.sent += n
	}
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
	defer c.mu.Unlock()
	c.place = place
	c.holds++
	this := c.holds
	c.hold = c.g.clock.AfterFunc(placeHold, func() {
		c.mu.Lock()
		held := c.place != nil && c.holds == this
		c.mu.Unlock()
		if held {
			c.g.rate.warn(c.p.grp.spec.Name, "connection closed: a large mail kept its place too long", "duration", placeHold.String())
			c.p.close()
		}
	})
	return nil
}

func (c *meteredConn) release() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.releaseLocked()
}

func (c *meteredConn) releaseLocked() {
	if c.place != nil {
		<-c.place
		c.place = nil
		c.hold.Stop()
	}
}

// Write passes an answer on. The one to a complete mail says that rspamd has dropped
// it: its place is free. An answer before that is to a step of the mail, whose rest or
// end is still to come.
func (c *meteredConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.ended {
		c.ended, c.sent = false, 0
		c.releaseLocked()
	}
	c.mu.Unlock()
	return c.Conn.Write(b)
}

// CloseWrite is the TLS connection's, for the half-close.
func (c *meteredConn) CloseWrite() error {
	return c.Conn.(interface{ CloseWrite() error }).CloseWrite()
}
