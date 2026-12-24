package gate

import "sync/atomic"

// deliveryReserve is how many of the gate's connections IMAP and POP3 leave
// free, on the store and for the edge's store routes: 20 LMTP sessions
// (deploy/store/dovecot/dovecot.conf) and 16 more, so logins from the internet
// never keep mail out (pklnx/nuntius#5).
const deliveryReserve = 36

// connCap is the gate-wide cap of open connections (G13). A connection
// over the cap is accepted and closed at once, so its caller tempfails
// instead of queueing in the kernel's backlog.
type connCap struct {
	max  int64
	open atomic.Int64
	// clients are the open connections of mail programs, IMAP and POP3
	// together, which have a cap of their own.
	clients atomic.Int64
}

// clientMax is the cap of the mail programs' connections. A small --max-conns
// keeps at most a quarter free.
func (c *connCap) clientMax() int64 { return c.max - min(deliveryReserve, c.max/4) }

func (c *connCap) acquire(client bool) bool {
	if client && c.clients.Add(1) > c.clientMax() {
		c.clients.Add(-1)
		return false
	}
	if c.open.Add(1) > c.max {
		c.open.Add(-1)
		if client {
			c.clients.Add(-1)
		}
		return false
	}
	return true
}

func (c *connCap) release(client bool) {
	c.open.Add(-1)
	if client {
		c.clients.Add(-1)
	}
}
