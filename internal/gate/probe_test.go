package gate

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

// milter stands in for rspamd: it answers each mail with what answer says at that
// moment. "" is silence; "close" ends the connection; a text is a reply.
type milter struct {
	ln  net.Listener
	mu  sync.Mutex
	say string
	// mute, when set, gets a word for each first step, which has no answer then.
	mute chan struct{}
	// mails are what came before each end of a mail, packet by packet.
	mails []string
	sig   testwait.Signal
	// hold, when set, keeps the answer to every mail but the test virus back.
	hold chan string
}

func newMilter(t testing.TB, h *harness, say string) *milter {
	t.Helper()
	ln, err := net.Listen("tcp", netip.AddrPortFrom(h.tgtIP, milterPort()).String())
	if err != nil {
		t.Fatal(err)
	}
	m := &milter{ln: ln, say: say}
	h.dialHook = func(ctx context.Context, addr string) (net.Conn, error) { return dialer.DialContext(ctx, "tcp", addr) }
	t.Cleanup(func() { _ = ln.Close() })
	go m.accept(ln)
	return m
}

func (m *milter) accept(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go m.serve(c)
	}
}

func (m *milter) answer(say string) {
	m.mu.Lock()
	m.say = say
	m.mu.Unlock()
}

func (m *milter) seen() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.mails...)
}

func milterPacket(step byte, data string) []byte {
	return append(append(binary.BigEndian.AppendUint32(nil, uint32(len(data)+1)), step), data...)
}

func (m *milter) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	var mail bytes.Buffer
	for {
		var head [5]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return
		}
		data := make([]byte, binary.BigEndian.Uint32(head[:4])-1)
		if _, err := io.ReadFull(c, data); err != nil {
			return
		}
		switch head[4] {
		case 'O':
			m.mu.Lock()
			mute := m.mute
			m.mu.Unlock()
			if mute != nil {
				mute <- struct{}{}
				continue
			}
			_, _ = c.Write(milterPacket('O', "\x00\x00\x00\x06\x00\x00\x00\x11\x00\x1f\xf0\x80"))
			continue
		case 'Q':
			return
		case 'E':
		default:
			if mail.Len() < 64<<10 {
				mail.WriteByte(head[4])
				mail.Write(data)
			}
			continue
		}
		m.mu.Lock()
		text, say, hold := mail.String(), m.say, m.hold
		m.mails = append(m.mails, text)
		m.mu.Unlock()
		m.sig.Notify()
		if hold != nil && !strings.Contains(text, eicar()) {
			say = <-hold
		}
		mail.Reset()
		switch {
		case say == "":
		case say == "close":
			return
		case len(say) == 1:
			_, _ = c.Write(milterPacket(say[0], ""))
		default:
			_, _ = c.Write(milterPacket('y', say+"\x00"))
		}
	}
}

// proof is a filter gate and the times after which its next test virus follows.
type proof struct {
	*harness
	m    *milter
	next chan time.Duration
}

func newProof(t testing.TB, say string) *proof {
	t.Helper()
	h := newHarness(t, RoleFilter)
	p := &proof{harness: h, m: newMilter(t, h, say), next: make(chan time.Duration, 100)}
	h.g.hooks.probed = func(d time.Duration) { p.next <- d }
	h.g.hooks.released = h.log.sig.Notify
	h.startWith()
	return p
}

// wait returns after the next test virus has been judged.
func (p *proof) wait() time.Duration {
	p.t.Helper()
	select {
	case d := <-p.next:
		return d
	case <-time.After(testwait.Limit(p.t)):
		p.t.Fatal("no test virus was judged")
		return 0
	}
}

func (p *proof) port() string { return p.addr(p.mesh, PortFilter) }

// edge is an open connection of an edge server.
func (p *proof) edge(id int64) net.Conn {
	p.t.Helper()
	return p.edgeWith(issue(p.t, p.f.service, clientLeaf(p.t, pki.PurposeEdge, id), p.fc.Now()))
}

func (p *proof) edgeWith(cert issued) net.Conn {
	p.t.Helper()
	c, err := p.dialTLS(p.port(), p.clientConfig(cert.tlsCert()))
	if err != nil {
		p.t.Fatal(err)
	}
	if err := greet(c); err != nil {
		p.t.Fatal(err)
	}
	return c
}

// firstStep is what Postfix offers and wants at the start of a connection.
const firstStep = "\x00\x00\x00\x06\x00\x00\x01\xff\x00\x1f\xf0\x80"

// greet asks for the options and reads the answer: the connection reaches rspamd.
func greet(c net.Conn) error {
	if _, err := c.Write(milterPacket('O', firstStep)); err != nil {
		return err
	}
	got := make([]byte, 17)
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if got[4] != 'O' {
		return errors.New("not the milter protocol")
	}
	return nil
}

// The port opens only after the filter has refused a test virus, and the gate is not
// ready before.
func TestProofOpensThePort(t *testing.T) {
	p := newProof(t, "c")
	if d := p.wait(); d != probeClosed {
		t.Fatalf("the next test virus after %s, want %s", d, probeClosed)
	}
	dialRefused(t, p.port())
	if code, body := p.g.Health(); code != 503 {
		t.Fatalf("health %d %s with a filter that lets the virus pass", code, body)
	}
	if s := p.g.Status(); s.Ready || s.Mail == MailReady {
		t.Fatalf("status %+v with a filter that lets the virus pass", s)
	}
	p.m.answer(virusAnswer)
	p.fc.Advance(probeClosed)
	if d := p.wait(); d != probeOpen {
		t.Fatalf("the next test virus after %s, want %s", d, probeOpen)
	}
	p.edge(1)
	if code, body := p.g.Health(); code != 200 || body != "ready" {
		t.Fatalf("health %d %s", code, body)
	}
	if s := p.g.Status(); !s.Ready || s.Mail != MailReady || s.MaterialSHA256 == "" {
		t.Fatalf("status %+v", s)
	}
	mail := p.m.seen()[0]
	for _, want := range []string{eicar(), "R<probe@filter.nuntius.internal>\x00", "Cprobe.nuntius.internal\x00U"} {
		if !strings.Contains(mail, want) {
			t.Errorf("the test mail does not have %q", want)
		}
	}
}

// Only "try again later" and silence may happen three times. Every other answer can
// mean that a virus passes and closes the port at once, with the open connections
// (condition 1 of the plan, pklnx/nuntius#160).
func TestProofCloses(t *testing.T) {
	for name, c := range map[string]struct {
		say   string
		tries int
	}{
		"accepted":              {"a", 1},
		"continue":              {"c", 1},
		"dropped":               {"d", 1},
		"refused without text":  {"r", 1},
		"another refusal":       {"554 5.7.1 spam message rejected", 1},
		"the text inside":       {"250 " + virusAnswer, 1},
		"another code":          {"550 5.7.1 this mail contains a virus", 1},
		"closed":                {"close", 1},
		"451":                   {"451 4.7.1 this mail could not be checked, try again later", 3},
		"try again without 451": {"t", 3},
		"silent":                {"", 3},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProof(t, virusAnswer)
			p.wait()
			c1 := p.edge(1)
			p.m.answer(c.say)
			for try := 1; try <= c.tries; try++ {
				n := len(p.m.seen())
				p.fc.Advance(probeOpen)
				testwait.Until(t, &p.m.sig, "the test virus", func() bool { return len(p.m.seen()) > n })
				if c.say == "" {
					p.fc.Advance(probeLimit)
				}
				p.wait()
				if try == c.tries {
					break
				}
				if err := greet(c1); err != nil {
					t.Fatalf("after %d of %d the open connection: %v", try, c.tries, err)
				}
				p.edge(2)
			}
			closed(t, c1)
			dialRefused(t, p.port())
			if s := p.g.Status(); s.Ready || s.Mail == MailReady {
				t.Fatalf("status %+v", s)
			}
			// And it opens again.
			p.m.answer(virusAnswer)
			p.fc.Advance(probeClosed)
			p.wait()
			p.edge(1)
		})
	}
}

// A filter that does not listen closes the port at once.
func TestProofRefusedConnection(t *testing.T) {
	p := newProof(t, virusAnswer)
	p.wait()
	c := p.edge(1)
	_ = p.m.ln.Close()
	p.fc.Advance(probeOpen)
	if d := p.wait(); d != probeClosed {
		t.Fatalf("the next test virus after %s, want %s", d, probeClosed)
	}
	closed(t, c)
	dialRefused(t, p.port())
}

// A right answer starts the count again.
func TestProofCountsInARow(t *testing.T) {
	p := newProof(t, virusAnswer)
	p.wait()
	for _, say := range []string{"t", "t", virusAnswer, "t", "t", virusAnswer} {
		p.m.answer(say)
		p.fc.Advance(probeOpen)
		if d := p.wait(); d != probeOpen {
			t.Fatalf("closed after %q", say)
		}
	}
	p.edge(1)
}

// The filter gate admits only the purpose edge of the service anchor (pklnx/nuntius#160).
func TestFilterPurposes(t *testing.T) {
	p := newProof(t, virusAnswer)
	p.wait()
	now := p.fc.Now()
	revoked := issue(t, p.f.service, clientLeaf(t, pki.PurposeEdge, 7), now)
	p.provide(2, p.f.bundle(RoleFilter, map[pki.AnchorName][]byte{pki.AnchorService: listDER(t, p.f.service, 2, now, revoked.cert)}))
	p.log.waitFor(t, `msg="applied generation 2"`, 1)
	for name, cert := range map[string]issued{
		"filter":       issue(t, p.f.service, clientLeaf(t, pki.PurposeFilter, 1), now),
		"store":        issue(t, p.f.service, clientLeaf(t, pki.PurposeStore, 1), now),
		"edge-dovecot": p.f.edgeDovecot(1, now),
		"a gate":       p.f.gate,
		"revoked":      revoked,
		"expired":      issue(t, p.f.service, clientLeaf(t, pki.PurposeEdge, 1), now.Add(-40*24*time.Hour)),
		"other anchor": issue(t, newAnchor(t, pki.AnchorService, now), clientLeaf(t, pki.PurposeEdge, 1), now),
	} {
		if c, err := p.dialTLS(p.port(), p.clientConfig(cert.tlsCert())); err == nil && greet(c) == nil {
			t.Errorf("%s: admitted", name)
		}
	}
	if c, err := p.dialTLS(p.port(), p.clientConfig(nil)); err == nil && greet(c) == nil {
		t.Error("no certificate: admitted")
	}
	p.edge(1)
}

// One server cannot take the places of the others. It gets all that its edge gate
// opens, and some more: the edge gate has given a place to the next connection before
// the filter gate sees the end of the last one.
func TestFilterConnectionsOfOneServer(t *testing.T) {
	p := newProof(t, virusAnswer)
	p.wait()
	const ending = 8
	for range filterConns + ending {
		p.edge(1)
	}
	for range filterServerConns - filterConns - ending {
		p.edge(1)
	}
	c, err := p.dialTLS(p.port(), p.clientConfig(issue(t, p.f.service, clientLeaf(t, pki.PurposeEdge, 1), p.fc.Now()).tlsCert()))
	if err == nil && greet(c) == nil {
		t.Fatalf("server 1 has more than %d connections", filterServerConns)
	}
	p.edge(2)
}

// The port opens only with the proof, whatever opens it: here a new generation while
// the filter lets the virus pass.
func TestNewGenerationNeedsTheProof(t *testing.T) {
	p := newProof(t, "c")
	p.wait()
	p.provide(2, p.f.bundle(RoleFilter, p.f.lists(RoleFilter, 2, p.fc.Now())))
	p.log.waitFor(t, `msg="applied generation 2"`, 1)
	dialRefused(t, p.port())
}

// A connection that was accepted before the port closed, and whose handshake ends
// after it, does not reach rspamd.
func TestHandshakeAcrossTheClosing(t *testing.T) {
	p := newProof(t, virusAnswer)
	inVerify, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	p.wait()
	// So near to the next test virus that the handshake does not run out of time.
	p.fc.Advance(probeOpen - handshakeTimeout/2)
	p.g.mu.Lock()
	p.g.hooks.verified = func(string, error) {
		close(inVerify)
		<-release
	}
	p.g.mu.Unlock()
	c, err := p.dialTLS(p.port(), p.clientConfig(issue(t, p.f.service, clientLeaf(t, pki.PurposeEdge, 1), p.fc.Now()).tlsCert()))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-inVerify:
	case <-time.After(testwait.Limit(t)):
		t.Fatal("no handshake")
	}
	p.m.answer("c")
	p.fc.Advance(handshakeTimeout / 2)
	p.wait()
	dialRefused(t, p.port())
	unblock()
	if err := greet(c); err == nil {
		t.Fatal("a connection for mail after the port has closed")
	}
}

// The filter gate's own certificate and its clients' are checked against the same list.
// When that runs out, the port closes, and the health check says so.
func TestFilterGateNeedsTheServiceList(t *testing.T) {
	p := newProof(t, virusAnswer)
	p.wait()
	p.edge(1)
	p.fc.Advance(pki.CRLLifetime + time.Second)
	p.log.waitFor(t, `msg="stopped listening" listener=milter`, 1)
	dialRefused(t, p.port())
	if code, body := p.g.Health(); code != 503 {
		t.Fatalf("health %d %q without a valid list", code, body)
	}
}
