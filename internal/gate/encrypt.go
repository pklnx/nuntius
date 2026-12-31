package gate

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
)

// The edge gate's way to the filter (pklnx/nuntius#160): Postfix speaks the milter
// protocol to a listener on the private network, and the gate sends it over mTLS to
// one of the filter gates. The gates and the client certificate are the filter part
// of egress.json. A fault in it closes only this listener: logins, delivery and the
// way to control go on, and Postfix answers "try again later".

const (
	// filterDial bounds the connection to one filter gate with its handshake, and
	// filterSearch all of them together: Postfix waits 30 s for the first answer
	// (milter_command_timeout).
	filterDial   = 5 * time.Second
	filterSearch = 20 * time.Second
	// filterRetry is how long a filter gate that did not answer comes last.
	filterRetry = 30 * time.Second
	// MailReady is Status.Mail when mail reaches the filter.
	MailReady = "ready"
)

// filterPart is the filter part of one generation: immutable.
type filterPart struct {
	// end is what is at its other end, when that is not the filter (quarantine.go).
	end    string
	gates  []FilterGate
	cert   *tls.Certificate
	anchor *x509.Certificate
	list   *pki.CRL
	// fault is why the part cannot be used at all.
	fault string
}

// state is MailReady, or why mail cannot go to the filter at now.
func (f *filterPart) state(now time.Time) string {
	switch {
	case f == nil:
		return "no filter"
	case f.fault != "":
		return f.fault
	case now.Before(f.cert.Leaf.NotBefore):
		return "the certificate for " + cmp.Or(f.end, "the filter") + " is not yet valid"
	case !now.Before(f.cert.Leaf.NotAfter):
		return "the certificate for " + cmp.Or(f.end, "the filter") + " has expired"
	case !now.Before(f.list.ValidUntil()):
		return "list of service expired"
	}
	return MailReady
}

func (f *filterPart) usable(now time.Time) bool { return f.state(now) == MailReady }

// nextChange is when state next changes after now, or zero.
func (f *filterPart) nextChange(now time.Time) time.Time {
	if f.fault != "" {
		return time.Time{}
	}
	var next time.Time
	for _, t := range []time.Time{f.cert.Leaf.NotBefore, f.cert.Leaf.NotAfter, f.list.ValidUntil()} {
		if t.After(now) && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	return next
}

// verify checks the certificates of a filter gate.
func (f *filterPart) verify(chain []*x509.Certificate, name string, now time.Time) error {
	return pki.VerifyServer(chain, f.anchor, name, f.list, now)
}

// loadFilter builds the filter part. It never fails: the fault is in the part.
func (g *Gate) loadFilter(raw []byte, now time.Time) *filterPart {
	bad := func(err error) *filterPart {
		return &filterPart{fault: "the filter part of " + EgressFileName + " is refused: " + err.Error()}
	}
	gates, b, err := parseFilter(raw, g.cfg.MeshNet, g.opt.DecodeClient)
	if err != nil {
		return bad(err)
	}
	f, err := g.wayWith(gates, b, now)
	if err != nil {
		return bad(err)
	}
	return f
}

// wayWith is the way to gates with the client certificate b, which must have the
// purpose of this gate's role.
func (g *Gate) wayWith(gates []FilterGate, b *Bundle, now time.Time) (*filterPart, error) {
	anchor := b.Anchors[pki.AnchorService]
	if len(b.Chain) == 0 || anchor == nil || b.Key == nil {
		return nil, errors.New("the client certificate is not complete")
	}
	var held *pki.CRL
	if g.filterAnchor != nil && g.filterAnchor.Equal(anchor) {
		held = g.filterList
	}
	list, err := pki.VerifyCRL(b.Lists[pki.AnchorService], anchor, held, now)
	if err != nil {
		return nil, fmt.Errorf("the list of service: %w", err)
	}
	g.filterAnchor, g.filterList = anchor, list
	// Its time is checked at each use (state); the rest is the same as at the
	// filter gate.
	leaf := b.Chain[0]
	at := now
	if at.Before(leaf.NotBefore) {
		at = leaf.NotBefore
	}
	_, purpose, _ := wayOut(g.cfg.Role)
	if _, err := pki.VerifyClient(b.Chain[:1], anchor, []pki.Purpose{purpose}, list, at); err != nil {
		return nil, fmt.Errorf("the client certificate: %w", err)
	}
	return &filterPart{
		gates: gates, anchor: anchor, list: list,
		cert: &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: b.Key, Leaf: leaf},
	}, nil
}

// applyFilter opens or closes the listener for the filter as m wants it at now, and
// ends the connections to a filter gate that m does not have (g.mu held). Those to a
// revoked one end in recheck.
func (g *Gate) applyFilter(m *material, now time.Time) {
	if g.filter == nil {
		return
	}
	if !m.filter.usable(now) {
		g.shut(g.filter, m.filter.state(now))
		if m.filter != nil && !g.stopped {
			g.log.Error(g.wayClosedText(), "reason", m.filter.state(now))
		}
		return
	}
	for p := range g.filter.conns {
		if p.chain != nil && !slices.Contains(m.filter.gates, p.filter) {
			p.close()
		}
	}
	if g.filter.lns != nil {
		return
	}
	lns, err := g.bind(g.filter)
	if err != nil {
		g.log.Error(g.wayClosedText(), "reason", "the listener does not open", "err", err.Error())
		return
	}
	g.open(g.filter, lns)
	select {
	case g.wayOpened <- struct{}{}:
	default:
	}
}

// failures remembers the filter gates that did not answer.
type failures struct {
	mu sync.Mutex
	at map[string]time.Time
}

func (f *failures) set(name string, at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.at == nil {
		f.at = map[string]time.Time{}
	}
	if at.IsZero() {
		delete(f.at, name)
	} else {
		f.at[name] = at
	}
}

// order is gates in their order, those that failed lately last.
func (f *failures) order(gates []FilterGate, now time.Time) []FilterGate {
	f.mu.Lock()
	defer f.mu.Unlock()
	var good, bad []FilterGate
	for _, e := range gates {
		if at, ok := f.at[e.Name]; ok && now.Before(at.Add(filterRetry)) {
			bad = append(bad, e)
		} else {
			good = append(good, e)
		}
	}
	return append(good, bad...)
}

// serveEncrypt forwards one of Postfix's connections to the first filter gate that
// answers. When none does, it closes the connection and the mail waits at its
// sender.
func (g *Gate) serveEncrypt(grp *group, c net.Conn) {
	defer g.wg.Done()
	defer g.release(grp)
	start := g.clock.Now()
	peer := c.RemoteAddr().String()
	p := newProxied(grp, c)
	if _, _, err := g.registerEgress(p); err != nil {
		_ = c.Close()
		return
	}
	defer g.unregister(p)
	tc := g.connect(p, peer)
	if tc == nil {
		return
	}
	in, out := pipe(p, c, tc)
	g.log.Info("connection closed", "listener", grp.spec.Name, "peer", peer, g.wayKey(), p.filter.Name,
		"bytes in", in, "bytes out", out, "duration", g.clock.Now().Sub(start).String())
}

// findFilter connects p to a filter gate, in the order of the list; nil when it
// closed p. The gate counts only with the filter's first answer: it can end the
// connection after a good handshake, when it refuses our certificate or its filter is
// away. Up to there Postfix has sent its first step only, which has nothing of a mail,
// so the next gate gets the same step.
func (g *Gate) findFilter(p *proxied, peer string) *tls.Conn {
	ctx, cancel := context.WithCancel(g.ctx)
	defer cancel()
	t := g.clock.AfterFunc(filterSearch, cancel)
	defer t.Stop()
	noStep := context.AfterFunc(ctx, p.close)
	first, err := milterPacketOf(p.raw)
	if m := g.mat.Load(); noStep() && err == nil && m.filter.usable(g.clock.Now()) {
		for _, to := range g.tried.order(m.filter.gates, g.clock.Now()) {
			if ctx.Err() != nil {
				break
			}
			tc, answer, err := g.askFilter(ctx, m.filter, to, first)
			if err != nil {
				g.tried.set(to.Name, g.clock.Now())
				g.rate.warn(p.grp.spec.Name, "filter gate not reached", "peer", peer, "filter", to.Name, "remote", to.Remote.String(), "err", err.Error())
				continue
			}
			g.tried.set(to.Name, time.Time{})
			if err := g.setFilter(p, to, tc); err != nil {
				g.rate.warn(p.grp.spec.Name, "connection closed: refused by the current material", "peer", peer, "filter", to.Name, "reason", err.Error())
				_ = tc.NetConn().Close()
				break
			}
			if _, err := p.raw.Write(answer); err != nil {
				break
			}
			return tc
		}
	}
	p.close()
	return nil
}

// askFilter connects to one filter gate, sends it Postfix's first step and returns the
// filter's answer to it.
func (g *Gate) askFilter(ctx context.Context, f *filterPart, to FilterGate, first []byte) (*tls.Conn, []byte, error) {
	tc, err := g.dialFilter(ctx, f, to)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = tc.NetConn().Close() })
	defer stop()
	_, err = tc.Write(first)
	if err == nil {
		var answer []byte
		if answer, err = milterPacketOf(tc); err == nil {
			return tc, answer, nil
		}
	}
	_ = tc.NetConn().Close()
	return nil, nil, err
}

// milterPacketOf reads one step of the milter protocol, or its answer, unchanged.
func milterPacketOf(r io.Reader) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head)
	if n < 1 || n > maxMilterPacket {
		return nil, errors.New("not the milter protocol")
	}
	packet := append(head, make([]byte, n)...)
	_, err := io.ReadFull(r, packet[4:])
	return packet, err
}

// dialFilter connects to one filter gate and checks its name, its anchor and the
// list.
func (g *Gate) dialFilter(ctx context.Context, f *filterPart, to FilterGate) (*tls.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	t := g.clock.AfterFunc(filterDial, cancel)
	defer t.Stop()
	raw, err := g.opt.Dial(ctx, "tcp", to.Remote.String())
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(f.anchor)
	tc := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: roots, ServerName: to.Name, Certificates: []tls.Certificate{*f.cert}, Time: g.clock.Now,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return f.verify(cs.PeerCertificates, to.Name, g.clock.Now())
		},
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tc, nil
}

// setFilter attaches the connection to a filter gate. The material can have changed
// since the handshake, so it is checked again (as in register).
func (g *Gate) setFilter(p *proxied, to FilterGate, tc *tls.Conn) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now, chain := g.clock.Now(), tc.ConnectionState().PeerCertificates
	f := g.mat.Load().filter
	if !f.usable(now) || !slices.Contains(f.gates, to) {
		return errors.New("the filter gate is no longer in the list")
	}
	if err := f.verify(chain, to.Name, now); err != nil {
		return errors.New(refusalClass(err))
	}
	p.chain, p.filter = chain, to
	if !p.setTarget(tc.NetConn()) {
		return errors.New("the connection has ended")
	}
	return nil
}

// recheckFilter ends the connections to a filter gate that m refuses at now, such as
// one with a revoked certificate (g.mu held).
func (g *Gate) recheckFilter(m *material, now time.Time) {
	if g.filter == nil || !m.filter.usable(now) {
		return // the listener is closed, with its connections
	}
	for p := range g.filter.conns {
		if p.chain == nil || p.isClosed() {
			continue
		}
		if err := m.filter.verify(p.chain, p.filter.Name, now); err != nil {
			p.close()
			g.rate.warn(g.filter.spec.Name, "connection closed: refused by the current material", "peer", p.raw.RemoteAddr().String(),
				g.wayKey(), p.filter.Name, "reason", refusalClass(err))
		}
	}
}
