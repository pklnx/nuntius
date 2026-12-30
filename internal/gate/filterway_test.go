package gate

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

// wayWorld is an edge gate whose filter gates the test can take away. Nobody sends a
// mail here unless the test says so.
type wayWorld struct {
	*encryptWorld
	tries chan time.Duration
	// away are the filter gates that refuse connections, silent those that take one
	// and never answer (under mu).
	away, silent map[string]bool
	// entered gets each connection to a silent one.
	entered chan struct{}
}

func newWayWorld(t *testing.T) *wayWorld {
	w := &wayWorld{encryptWorld: newEncryptWorld(t), tries: make(chan time.Duration, 100), away: map[string]bool{}, silent: map[string]bool{}, entered: make(chan struct{}, 100)}
	w.g.hooks.wayTried = func(d time.Duration) { w.tries <- d }
	next := w.dialHook
	ln, err := net.Listen("tcp", netip.AddrPortFrom(testIP(t), 0).String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() }) // nobody accepts: the handshake gets no answer
	w.dialHook = func(ctx context.Context, addr string) (net.Conn, error) {
		w.mu.Lock()
		away, silent := w.away[addr], w.silent[addr]
		w.mu.Unlock()
		switch {
		case away:
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: net.ErrClosed}
		case silent:
			w.entered <- struct{}{}
			return dialer.DialContext(ctx, "tcp", ln.Addr().String())
		}
		return next(ctx, addr)
	}
	return w
}

func (w *wayWorld) set(m map[string]bool, remote string, v bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	m[remote] = v
}

// tried returns after the next try, which must leave this state and this time until
// the one after it.
func (w *wayWorld) tried(what, mail string, next time.Duration) {
	w.t.Helper()
	select {
	case d := <-w.tries:
		if s := w.g.Status(); s.Mail != mail || !s.Ready || d != next {
			w.t.Fatalf("%s: ready %v, mail %q, the next try after %s; want %q and %s", what, s.Ready, s.Mail, d, mail, next)
		}
	case <-time.After(testwait.Limit(w.t)):
		w.t.Fatalf("%s: no try", what)
	}
}

// No mail goes here: the gate itself notices that its only filter gate is away, says
// so after the second try in a row, and takes it back as soon as one answers.
func TestNoFilterGateAnswers(t *testing.T) {
	w := newWayWorld(t)
	m := w.material(1)
	remote := m.Gates[0]["remote"]
	w.publish(m)
	w.tried("the filter gate answers", MailReady, wayOpen)

	w.set(w.away, remote, true)
	w.fc.Advance(wayOpen)
	w.tried("one failed try", MailReady, wayClosed)
	w.set(w.away, remote, false)
	w.fc.Advance(wayClosed)
	w.tried("it was only for a moment", MailReady, wayOpen)
	w.set(w.away, remote, true)
	w.fc.Advance(wayOpen)
	w.tried("the failed tries are not in a row", MailReady, wayClosed)
	if n := w.log.count("mail waits"); n != 0 {
		t.Errorf("%d lines about one failed try", n)
	}
	w.fc.Advance(wayClosed)
	w.tried("the second one", NoFilterAnswers, wayClosed)
	w.log.waitLine(t, "mail waits: "+NoFilterAnswers, w.p.f.gateName)
	if code, body := w.g.Health(); code != 200 || body != "ready, but mail waits: "+NoFilterAnswers {
		t.Errorf("health %d %q", code, body)
	}
	w.passthrough(20000) // logins go on
	w.waits()
	w.fc.Advance(wayClosed)
	w.tried("still away", NoFilterAnswers, wayClosed)

	w.set(w.away, remote, false)
	w.fc.Advance(wayClosed)
	w.tried("it answers again", MailReady, wayOpen)
	w.log.waitLine(t, "a filter gate answers again")
	if code, body := w.g.Health(); code != 200 || body != "ready" {
		t.Errorf("health %d %q", code, body)
	}
}

// The reviewer's case: nobody has ever listened at the address. The first try counts
// alone.
func TestNoFilterGateFromTheStart(t *testing.T) {
	w := newWayWorld(t)
	w.publish(w.elsewhere(1))
	w.tried("nobody listens there", NoFilterAnswers, wayClosed)
	// A right address helps without a mail and without a restart.
	w.publish(w.material(2))
	w.fc.Advance(wayClosed)
	w.tried("the right address", MailReady, wayOpen)
}

// One filter gate is enough, wherever it is in the list, and one that is silent does
// not use up the time of the others.
func TestOneFilterGateIsEnough(t *testing.T) {
	w := newWayWorld(t)
	m := w.material(1)
	var others []map[string]string
	for i := range maxFilters - 1 {
		e := gateEntry("s"+strconv.Itoa(20+i)+".filter.nuntius.internal", testIP(t))
		w.set(w.silent, e["remote"], true)
		others = append(others, e)
	}
	m.Gates = append(others, m.Gates...)
	w.publish(m)
	w.tried("seven are silent", MailReady, wayOpen)
	w.set(w.away, m.Gates[maxFilters-1]["remote"], true)
	w.fc.Advance(wayOpen)
	for range 2 * (maxFilters - 1) { // of both tries
		select {
		case <-w.entered:
		case <-time.After(testwait.Limit(t)):
			t.Fatal("a filter gate was not tried")
		}
	}
	w.fc.Advance(filterDial)
	w.tried("all are away, once", MailReady, wayClosed)
}

// closeCounter says when it is closed: a forgotten connection would be closed by the
// garbage collector, and the filter gate would not notice the difference.
type closeCounter struct {
	net.Conn
	closed func()
}

func (c *closeCounter) Close() error {
	c.closed()
	return c.Conn.Close()
}

// A filter that takes the connection and then says nothing, as an rspamd that hangs:
// each try ends after filterSearch, the next one follows, and no connection stays.
func TestFilterStaysSilent(t *testing.T) {
	w := newWayWorld(t)
	var open atomic.Int32
	next := w.dialHook
	w.dialHook = func(ctx context.Context, addr string) (net.Conn, error) {
		c, err := next(ctx, addr)
		if err != nil {
			return nil, err
		}
		open.Add(1)
		return &closeCounter{Conn: c, closed: sync.OnceFunc(func() { open.Add(-1); w.p.log.sig.Notify() })}, nil
	}
	w.publish(w.material(1))
	w.tried("the filter answers", MailReady, wayOpen)
	free := func(when string) {
		t.Helper()
		testwait.Until(t, &w.p.log.sig, "no connection is open "+when, func() bool { return open.Load() == 0 && w.p.g.conns.filter.Load() == 0 })
	}
	free("after an answer")
	mute := make(chan struct{}, 9)
	set := func(c chan struct{}) {
		w.p.m.mu.Lock()
		defer w.p.m.mu.Unlock()
		w.p.m.mute = c
	}
	set(mute)
	pause := wayOpen
	for i, mail := range []string{MailReady, NoFilterAnswers, NoFilterAnswers} {
		w.fc.Advance(pause)
		pause = wayClosed
		select {
		case <-mute:
		case <-time.After(testwait.Limit(t)):
			t.Fatalf("try %d: the filter got nothing", i+1)
		}
		w.fc.Advance(filterSearch)
		w.tried("the filter is silent", mail, wayClosed)
		free("after a silent try")
	}
	set(nil)
	w.fc.Advance(wayClosed)
	w.tried("the filter answers again", MailReady, wayOpen)
}

// A filter gate that refuses our certificate takes no mail, though the handshake ends
// well on this side.
func TestFilterGateRefusesTheEdge(t *testing.T) {
	w := newWayWorld(t)
	w.cert = issue(t, w.p.f.service, clientLeaf(t, pki.PurposeEdge, 9), w.fc.Now())
	w.p.provide(2, w.p.f.bundle(RoleFilter, map[pki.AnchorName][]byte{pki.AnchorService: listDER(t, w.p.f.service, 2, w.fc.Now(), w.cert.cert)}))
	w.p.log.waitLine(t, "applied generation", " 2\"")
	w.publish(w.material(1))
	w.tried("the filter gate's list has our certificate", NoFilterAnswers, wayClosed)
}
