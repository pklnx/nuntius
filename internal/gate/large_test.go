package gate

import (
	"net"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

// largeGate is a filter gate whose rspamd answers a mail only when the test says so.
type largeGate struct {
	*proof
	waits chan struct{}
}

func newLargeGate(t *testing.T) *largeGate {
	p := newProof(t, virusAnswer)
	p.wait()
	p.m.mu.Lock()
	p.m.hold = make(chan string)
	p.m.mu.Unlock()
	l := &largeGate{proof: p, waits: make(chan struct{}, 100)}
	p.g.mu.Lock()
	p.g.hooks.largeWaits = func() { l.waits <- struct{}{} }
	p.g.mu.Unlock()
	return l
}

// send sends a mail of this size in the background, up to its end; got has the first
// letter of the answer, or 0 when the connection ended.
func (l *largeGate) send(c net.Conn, size int) (got chan byte) {
	got = make(chan byte, 1)
	go func() {
		part := milterPacket('B', string(make([]byte, 60<<10)))
		for sent := 0; sent < size; sent += len(part) {
			if _, err := c.Write(part); err != nil {
				got <- 0
				return
			}
		}
		_, _ = c.Write(milterPacket('E', ""))
		b := make([]byte, 5)
		if n, _ := c.Read(b); n < 5 {
			b[4] = 0
		}
		got <- b[4]
	}()
	return got
}

// arrived waits until rspamd has n mails, the test viruses not counted.
func (l *largeGate) arrived(n int) {
	l.t.Helper()
	testwait.Until(l.t, &l.m.sig, "the mails", func() bool { return len(l.m.seen()) >= n+1 })
}

func (l *largeGate) waiting() {
	l.t.Helper()
	select {
	case <-l.waits:
	case <-time.After(testwait.Limit(l.t)):
		l.t.Fatal("no connection waits for a place")
	}
}

func (l *largeGate) answered(got chan byte, want byte) {
	l.t.Helper()
	select {
	case b := <-got:
		if b != want {
			l.t.Fatalf("answer %q, want %q", b, want)
		}
	case <-time.After(testwait.Limit(l.t)):
		l.t.Fatal("no answer")
	}
}

// Large mails reach rspamd one at a time, in their order; small ones pass beside them,
// and one connection can send several (pklnx/nuntius#160).
func TestLargeMailsOneAtATime(t *testing.T) {
	l := newLargeGate(t)
	first := l.edge(1)
	a := l.send(first, largeMail+1<<20)
	l.arrived(1)
	b := l.send(l.edge(1), largeMail+1<<20)
	l.waiting()
	small := l.send(l.edge(2), 100<<10)
	l.arrived(2)
	l.m.hold <- "c"
	l.m.hold <- "c"
	l.answered(small, 'c')
	l.answered(a, 'c')
	// The place is free, although the first connection is still open.
	l.arrived(3)
	again := l.send(first, largeMail+1<<20)
	l.waiting()
	l.m.hold <- "c"
	l.answered(b, 'c')
	l.arrived(4)
	l.m.hold <- "c"
	l.answered(again, 'c')
}

// Mails above 1 MiB have mediumPlaces, and one that turns out to be large does not
// keep a medium one.
func TestMediumMails(t *testing.T) {
	l := newLargeGate(t)
	big := l.send(l.edge(1), largeMail+1<<20)
	l.arrived(1)
	waits := l.send(l.edge(1), largeMail+1<<20)
	l.waiting()
	var open []chan byte
	for i := range mediumPlaces {
		open = append(open, l.send(l.edge(1), 2<<20))
		l.arrived(2 + i)
	}
	late := l.send(l.edge(1), 2<<20)
	l.waiting()
	for range mediumPlaces + 1 {
		l.m.hold <- "c"
	}
	l.answered(big, 'c')
	for _, got := range open {
		l.answered(got, 'c')
	}
	l.m.hold <- "c"
	l.m.hold <- "c"
	l.answered(late, 'c')
	l.answered(waits, 'c')
}

// A connection that ends gives its place back, also in the middle of a mail, and one
// that waits too long is closed.
func TestLargePlaceComesBack(t *testing.T) {
	l := newLargeGate(t)
	c := l.edge(1)
	if _, err := c.Write(milterPacket('B', string(make([]byte, largeMail+1<<20)))); err != nil {
		t.Fatal(err)
	}
	late := l.edge(1)
	got := l.send(late, largeMail+1<<20)
	l.waiting()
	l.fc.Advance(placeWait)
	l.answered(got, 0)
	next := l.send(l.edge(1), largeMail+1<<20)
	l.waiting()
	_ = c.Close()
	l.arrived(1)
	l.m.hold <- "c"
	l.answered(next, 'c')
}

// The wait ends with the connection: here because the port closes.
func TestLargeWaitEndsWithTheConnection(t *testing.T) {
	l := newLargeGate(t)
	now := l.fc.Now()
	a := l.send(l.edge(1), largeMail+1<<20)
	l.arrived(1)
	cert := issue(t, l.f.service, clientLeaf(t, pki.PurposeEdge, 2), now)
	b := l.send(l.edgeWith(cert), largeMail+1<<20)
	l.waiting()
	l.provide(2, l.f.bundle(RoleFilter, map[pki.AnchorName][]byte{pki.AnchorService: listDER(t, l.f.service, 2, now, cert.cert)}))
	l.answered(b, 0)
	testwait.Until(t, &l.log.sig, "the end of the waiting connection", func() bool { return l.g.conns.open.Load() == 1 })
	l.m.hold <- "c"
	l.answered(a, 'c')
}
