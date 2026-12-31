package gate

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// deliveryReserve is how many of the gate's connections IMAP and POP3 leave
// free, on the store and for the edge's store routes: 20 LMTP sessions
// (deploy/store/dovecot/dovecot.conf) and 16 more, so logins from the internet
// never keep mail out (pklnx/nuntius#5).
const deliveryReserve = 36

// joinConns is the most connections of the join port, which needs no client
// certificate: the eight that the agent API serves at once and eight that wait.
// The agent port leaves the same number free, so neither can close the other.
const joinConns = 16

// serverConns is the most connections of one server on the agent port. An agent
// has one at a time; the others are for connections that are just ending.
const serverConns = 4

// filterConns is the most connections of the edge gate for the filter. They have
// places of their own, so that mail and logins never take each other's. Postfix takes
// 70 mails at once: 40 on port 25 and 30 of its users (deploy/edge/postfix/master.cf).
const filterConns = 72

// filterServerConns is the most connections of one edge at the filter gate. It is
// above filterConns, because the filter gate sees the end of a connection later than
// the edge gate, which has given the place to the next one by then.
const filterServerConns = 80

// controlLifetime ends a connection of the agent and join ports. An agent opens
// one for each request and gives it up after 20 s (internal/agent/transport.go).
// Without it a client that keeps its own side open would hold its place after
// the agent API has closed the connection.
const controlLifetime = 30 * time.Second

// quarantineConns is the most connections that bring refused mail: the four that
// nuntius takes at once and four that wait. They have places of their own, so
// they never take one of the agents or of a join.
const quarantineConns = 8

// copiesConns is the most connections of a filter gate that bring them there. Its
// rspamd opens two at once (deploy/filter/rspamd/quarantine.lua); the others are for
// connections that are just ending.
const copiesConns = 4

// quarantineLifetime is controlLifetime for them, at both gates. The handshake takes up to 10 s,
// the wait for a place and the upload up to 34 s each (internal/quarantine,
// internal/gatehttp), and rspamd gives up after 40 s. So it never cuts a good upload.
const quarantineLifetime = 90 * time.Second

// class is a kind of connection with a cap of its own, inside the gate's.
type class int

const (
	classOther class = iota
	// classClient: mail programs, IMAP and POP3 together.
	classClient
	// classAgent and classJoin: the agent and the join port.
	classAgent
	classJoin
	// classFilter: the edge gate's connections to the filter. They do not count
	// in the gate's cap.
	classFilter
	// classMilter: the filter gate's.
	classMilter
	// classQuarantine: refused mail on its way to control. As classFilter, they do
	// not count in the gate's cap.
	classQuarantine
	// classCopies: the same at the filter gate.
	classCopies
)

// apart tells whether the connections of class k do not count in the gate's cap.
func (k class) apart() bool { return k == classFilter || k == classQuarantine || k == classCopies }

// lifetime is how long a connection of class k may last; 0 is no limit. The control
// gate's ports with a lifetime also limit what one address holds without a verified
// certificate.
func (k class) lifetime() time.Duration {
	switch k {
	case classAgent, classJoin:
		return controlLifetime
	case classQuarantine, classCopies:
		return quarantineLifetime
	}
	return 0
}

// serverMax is the most connections of one server on a port of class k; 0 is no
// limit.
func serverMax(k class) int {
	switch k {
	case classAgent:
		return serverConns
	case classMilter:
		return filterServerConns
	}
	return 0
}

// connCap is the gate-wide cap of open connections (G13). A connection
// over the cap is accepted and closed at once, so its caller tempfails
// instead of queueing in the kernel's backlog.
type connCap struct {
	max  int64
	open atomic.Int64
	// The open connections of each class with a cap of its own.
	clients, agents, joins, filter, quarantine, copies atomic.Int64
}

// clientMax is the cap of the mail programs' connections. A small --max-conns
// keeps at most a quarter free.
func (c *connCap) clientMax() int64 { return c.max - min(deliveryReserve, c.max/4) }

// joinMax is the cap of the join port. A small --max-conns gives it a quarter.
func (c *connCap) joinMax() int64 { return min(joinConns, max(c.max/4, 1)) }

// agentMax is the cap of the agent port.
func (c *connCap) agentMax() int64 { return c.max - min(joinConns, c.max/4) }

// sourceMax is the most places of the port that one address holds without a
// verified certificate: half of the join port and of the port for refused mail, and
// a quarter of all connections for handshakes on the agent port. Several servers can have one address, behind
// a NAT for example, so it is far more than one server needs.
func (c *connCap) sourceMax(k class) int {
	switch k {
	case classJoin:
		return int(max(c.joinMax()/2, 1))
	case classQuarantine:
		return quarantineConns / 2
	}
	return int(max(c.max/4, 1))
}

// source is an address on a port.
type source struct {
	class class
	addr  netip.Addr
}

// sources counts the places that addresses hold without a verified certificate.
type sources struct {
	mu   sync.Mutex
	held map[source]int
}

// take takes a place, unless s has most already. free gives it back; it can be
// called more than once.
func (t *sources) take(s source, most int) (free func(), ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.held[s] >= most {
		return nil, false
	}
	if t.held == nil {
		t.held = map[source]int{}
	}
	t.held[s]++
	return sync.OnceFunc(func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.held[s]--; t.held[s] == 0 {
			delete(t.held, s)
		}
	}), true
}

// own is the class's counter and cap; nil for classOther.
func (c *connCap) own(k class) (*atomic.Int64, int64) {
	switch k {
	case classClient:
		return &c.clients, c.clientMax()
	case classAgent:
		return &c.agents, c.agentMax()
	case classJoin:
		return &c.joins, c.joinMax()
	case classFilter:
		return &c.filter, filterConns
	case classQuarantine:
		return &c.quarantine, quarantineConns
	case classCopies:
		return &c.copies, copiesConns
	}
	return nil, 0
}

// portMax is the most connections that a port of class k gets, for the log.
func (c *connCap) portMax(k class) int64 {
	if own, most := c.own(k); own != nil {
		return most
	}
	return c.max
}

func (c *connCap) acquire(k class) bool {
	own, most := c.own(k)
	if own != nil && own.Add(1) > most {
		own.Add(-1)
		return false
	}
	if k.apart() {
		return true
	}
	if c.open.Add(1) > c.max {
		c.open.Add(-1)
		if own != nil {
			own.Add(-1)
		}
		return false
	}
	return true
}

func (c *connCap) release(k class) {
	if !k.apart() {
		c.open.Add(-1)
	}
	if own, _ := c.own(k); own != nil {
		own.Add(-1)
	}
}
