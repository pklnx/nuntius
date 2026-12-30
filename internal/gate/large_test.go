package gate

import (
	"errors"
	"net"
	"strings"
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
	testwait.Until(l.t, &l.m.sig, "the mails", func() bool { return l.mails() >= n })
}

// mails is how many mails rspamd has, the test viruses not counted.
func (l *largeGate) mails() (n int) {
	for _, mail := range l.m.seen() {
		if !strings.Contains(mail, eicar()) {
			n++
		}
	}
	return n
}

// say lets rspamd answer one mail.
func (l *largeGate) say(answer string) {
	l.t.Helper()
	select {
	case l.m.hold <- answer:
	case <-time.After(testwait.Limit(l.t)):
		l.t.Fatal("rspamd has no mail to answer")
	}
}

// begin sends a mail of this size without its end.
func (l *largeGate) begin(c net.Conn, size int) {
	l.t.Helper()
	part := milterPacket('B', string(make([]byte, 60<<10)))
	for sent := 0; sent < size; sent += len(part) {
		if _, err := c.Write(part); err != nil {
			l.t.Fatal(err)
		}
	}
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
	l.say("c")
	l.say("c")
	l.answered(small, 'c')
	l.answered(a, 'c')
	// The place is free, although the first connection is still open.
	l.arrived(3)
	again := l.send(first, largeMail+1<<20)
	l.waiting()
	l.say("c")
	l.answered(b, 'c')
	l.arrived(4)
	l.say("c")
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
		l.say("c")
	}
	l.answered(big, 'c')
	for _, got := range open {
		l.answered(got, 'c')
	}
	l.say("c")
	l.say("c")
	l.answered(late, 'c')
	l.answered(waits, 'c')
}

// A connection that ends gives its place back, also in the middle of a mail, and one
// that waits too long is closed.
func TestLargePlaceComesBack(t *testing.T) {
	l := newLargeGate(t)
	c := l.edge(1)
	l.begin(c, largeMail+1<<20)
	late := l.edge(1)
	got := l.send(late, largeMail+1<<20)
	l.waiting()
	l.fc.Advance(placeWait)
	l.answered(got, 0)
	next := l.send(l.edge(1), largeMail+1<<20)
	l.waiting()
	_ = c.Close()
	l.arrived(1)
	l.say("c")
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
	l.say("c")
	l.answered(a, 'c')
}

// Recipients are no mail: two sessions that send only them take no place, and a mail
// of another server passes. Nor does a mail that is given up keep one: RSET, the end of
// the session, and the same with a new one on the connection.
func TestStepsWithoutAMailTakeNoPlace(t *testing.T) {
	l := newLargeGate(t)
	var steps []byte
	for range 10 {
		steps = append(steps, milterPacket('M', "<a@example.test>\x00")...)
		for range 1000 {
			steps = append(steps, milterPacket('D', "R{rcpt_mailer}\x00local\x00{rcpt_addr}\x00recipient.b@department.example.test\x00")...)
			steps = append(steps, milterPacket('R', "<recipient.b@department.example.test>\x00")...)
		}
		steps = append(steps, milterPacket('A', "")...)
	}
	if len(steps) < mediumMail {
		t.Fatalf("only %d bytes", len(steps))
	}
	for range mediumPlaces + largePlaces {
		c := l.edge(9)
		if _, err := c.Write(steps); err != nil {
			t.Fatal(err)
		}
		// The gate has read them all: it passes the next answer on.
		if err := greet(c); err != nil {
			t.Fatal(err)
		}
	}
	for _, size := range []int{2 << 20, largeMail + 1<<20} {
		l.passes(1, size)
		for _, step := range []byte("MAK") {
			c := l.edge(9)
			l.begin(c, size)
			if _, err := c.Write(milterPacket(step, "")); err != nil {
				t.Fatal(err)
			}
			if err := greet(c); err != nil {
				t.Fatal(err)
			}
			if m, n := len(l.g.medium), len(l.g.large); m != 0 || n != 0 {
				t.Fatalf("%d bytes and %q: %d medium and %d large places are taken", size, step, m, n)
			}
		}
	}
}

// passes sends a mail that needs no wait.
func (l *largeGate) passes(id int64, size int) {
	l.t.Helper()
	before := l.mails()
	got := l.send(l.edge(id), size)
	arrived := make(chan struct{})
	go func() {
		defer close(arrived)
		l.arrived(before + 1)
	}()
	select {
	case <-l.waits:
		l.t.Fatalf("a mail of %d bytes waits", size)
	case <-arrived:
	}
	l.say("c")
	l.answered(got, 'c')
}

// quiet is a connection that takes every answer.
type quiet struct{ net.Conn }

func (quiet) Write(b []byte) (int, error) { return len(b), nil }

// A complete mail is in rspamd until the answer: no step before it frees the place. An
// answer in the middle of a mail does not either. After the answer the next mail starts
// anew, and giving it up forgets it.
func TestPlaceUntilTheAnswer(t *testing.T) {
	m := &meteredConn{Conn: quiet{}}
	for _, p := range [][]byte{milterPacket('B', "body"), milterPacket('E', ""), milterPacket('A', ""), milterPacket('M', ""), milterPacket('K', ""), milterPacket('Q', "")} {
		if err := m.follow(p); err != nil {
			t.Fatal(err)
		}
	}
	if m.sent != 9 || !m.ended {
		t.Errorf("%d bytes, ended %v: the mail in rspamd is forgotten", m.sent, m.ended)
	}
	if _, err := m.Write(milterPacket('c', "")); err != nil {
		t.Fatal(err)
	}
	for _, p := range [][]byte{milterPacket('M', ""), milterPacket('B', "the next"), milterPacket('A', "")} {
		if err := m.follow(p); err != nil {
			t.Fatal(err)
		}
	}
	if m.sent != 0 || m.ended {
		t.Errorf("after an answered mail and one that was given up: %d bytes, ended %v", m.sent, m.ended)
	}
	l := newLargeGate(t)
	c := l.edge(1)
	l.begin(c, largeMail+1<<20)
	if err := greet(c); err != nil { // an answer, and the mail goes on
		t.Fatal(err)
	}
	b := l.send(l.edge(2), largeMail+1<<20)
	l.waiting()
	_ = c.Close()
	l.arrived(1)
	l.say("c")
	l.answered(b, 'c')
}

// No mail keeps its place for longer than placeHold.
func TestLargePlaceHasALongestTime(t *testing.T) {
	l := newLargeGate(t)
	c := l.edge(1)
	l.begin(c, largeMail+1<<20)
	if err := greet(c); err != nil {
		t.Fatal(err)
	}
	l.fc.Advance(placeHold - time.Second)
	d := l.edge(2)
	next := l.send(d, largeMail+1<<20)
	l.waiting()
	l.fc.Advance(time.Second)
	closed(t, c)
	l.log.waitLine(t, "a large mail kept its place too long")
	l.arrived(1)
	// Each mail has its own time, also on one connection.
	l.fc.Advance(placeHold - time.Second)
	l.say("c")
	l.answered(next, 'c')
	next = l.send(d, largeMail+1<<20)
	l.arrived(2)
	l.fc.Advance(2 * time.Second)
	l.say("c")
	l.answered(next, 'c')
}

// Packets begin and end anywhere, and what is no milter protocol ends the connection
// before rspamd has it.
func TestFollowThePackets(t *testing.T) {
	var mail []byte
	for _, p := range [][]byte{
		milterPacket('O', "123456789012"), milterPacket('D', "M\x00"), milterPacket('M', "<a>\x00"), milterPacket('R', "BBBBBBBBBB\x00"),
		milterPacket('L', "Subject\x00LLLL\x00"), milterPacket('N', ""), milterPacket('B', "body\x00\x00\x00\x05A"),
	} {
		mail = append(mail, p...)
	}
	const want = 5 + 13 + 5 + 9
	for size := 1; size <= len(mail); size++ {
		c := &meteredConn{}
		for rest := mail; len(rest) > 0; {
			n := min(size, len(rest))
			if err := c.follow(rest[:n]); err != nil {
				t.Fatalf("parts of %d bytes: %v", size, err)
			}
			rest = rest[n:]
		}
		if c.sent != want || c.ended || c.left != 0 || c.have != 0 {
			t.Fatalf("parts of %d bytes: %d bytes of the mail, want %d; %+v", size, c.sent, want, c.head)
		}
	}
	largest := milterPacket('B', string(make([]byte, maxMailPacket-1)))
	if err := (&meteredConn{}).follow(largest); err != nil {
		t.Error(err)
	}
	for name, bad := range map[string][]byte{
		"no step":             {0, 0, 0, 0, 'B'},
		"one byte too long":   milterPacket('B', string(make([]byte, maxMailPacket))),
		"4 GiB":               {0xff, 0xff, 0xff, 0xff, 'R'},
		"2 GiB":               {0x80, 0, 0, 0, 'B'},
		"an unknown step":     milterPacket('x', ""),
		"a step of an answer": milterPacket('+', "<c@example.test>\x00"),
	} {
		if err := (&meteredConn{}).follow(bad); !errors.Is(err, errFraming) {
			t.Errorf("%s: %v", name, err)
		}
	}
	l := newLargeGate(t)
	c := l.edge(1)
	if _, err := c.Write(append(milterPacket('E', ""), 0, 0, 0, 0, 'B')); err != nil {
		t.Fatal(err)
	}
	closed(t, c)
	l.log.waitLine(t, "this is not the milter protocol")
	if n := l.mails(); n != 0 {
		t.Fatalf("rspamd has %d mails", n)
	}
}
