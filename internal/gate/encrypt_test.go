package gate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

// encryptWorld is an edge gate with one filter gate, and a store route beside it.
type encryptWorld struct {
	*harness
	p    *proof
	cert issued
	gen  uint64
	// silent, when set, gets each connection to a filter gate, which has no answer.
	silent chan struct{}
}

// filterJSON is the filter part of egress.json.
type filterJSON struct {
	Gates  []map[string]string `json:"gates"`
	Bundle string              `json:"bundle"`
}

func newEncryptWorld(t testing.TB) *encryptWorld {
	t.Helper()
	p := newProof(t, virusAnswer)
	p.wait()
	w := newEdge(t, p)
	w.cert = issue(t, p.f.service, clientLeaf(t, pki.PurposeEdge, 1), p.fc.Now())
	return w
}

// newEdge is another edge gate in front of the same filter gate. Its connections to
// filter gates are real, and enter silent when that is set; the others go to
// stand-ins.
func newEdge(t testing.TB, p *proof) *encryptWorld {
	w := &encryptWorld{harness: newHarness(t, RoleEdge), p: p}
	w.g.hooks.released = w.log.sig.Notify
	w.dialHook = func(ctx context.Context, addr string) (net.Conn, error) {
		if !strings.HasSuffix(addr, ":7332") {
			return w.dialTarget(ctx, "tcp", addr)
		}
		w.mu.Lock()
		silent := w.silent
		w.mu.Unlock()
		if silent != nil {
			silent <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return dialer.DialContext(ctx, "tcp", addr)
	}
	return w
}

// material is the right filter part, with the list n and what it revokes.
func (w *encryptWorld) material(n int64, revoked ...*x509.Certificate) filterJSON {
	w.t.Helper()
	return w.filterPart(w.cert, listDER(w.t, w.p.f.service, n, w.fc.Now(), revoked...))
}

func (w *encryptWorld) filterPart(cert issued, list []byte) filterJSON {
	w.t.Helper()
	service := w.p.f.service.Cert
	raw, err := gatebundle.EncodeClient(&gatebundle.Bundle{
		Chain: []*x509.Certificate{cert.cert, service}, Key: cert.key,
		Anchors: map[pki.AnchorName]*x509.Certificate{pki.AnchorService: service},
		Lists:   map[pki.AnchorName][]byte{pki.AnchorService: list},
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return filterJSON{Gates: []map[string]string{gateEntry(w.p.f.gateName, w.p.mesh)}, Bundle: string(raw)}
}

func gateEntry(name string, ip netip.Addr) map[string]string {
	return map[string]string{"name": name, "remote": netip.AddrPortFrom(ip, PortFilter).String()}
}

// publish writes the next generation: a store route and the filter part (nil: none).
func (w *encryptWorld) publish(filter any) {
	w.t.Helper()
	store := netip.AddrPortFrom(w.ctrl, PortIMAP)
	raw, err := json.Marshal(map[string]any{"version": 2, "filter": filter,
		"listeners": []egressEntry{w.edgeRoute(20000, store)}})
	if err != nil {
		w.t.Fatal(err)
	}
	writeEgress(w.t.(*testing.T), w.dir, raw)
	w.gen++
	w.writeGen(w.gen)
	if w.gen == 1 && w.done == nil {
		w.start()
	}
	w.log.waitLine(w.t, "applied generation", " "+strconv.FormatUint(w.gen, 10)+`"`)
}

func (w *encryptWorld) port() string { return w.addr(w.priv, PortFilter) }

// postfix is a connection of Postfix that has reached rspamd.
func (w *encryptWorld) postfix() net.Conn {
	w.t.Helper()
	c, err := net.Dial("tcp", w.port())
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(testwait.Limit(w.t)))
	if err := greet(c); err != nil {
		w.t.Fatal(err)
	}
	return c
}

// begin is a connection of Postfix with its first step, which it sends at once.
func (w *encryptWorld) begin() net.Conn {
	w.t.Helper()
	c, err := net.Dial("tcp", w.port())
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(testwait.Limit(w.t)))
	if _, err := c.Write(milterPacket('O', firstStep)); err != nil {
		w.t.Fatal(err)
	}
	return c
}

// waits asserts that the connection for a mail ends without an answer.
func (w *encryptWorld) waits() {
	w.t.Helper()
	closed(w.t, w.begin())
}

// Postfix's plaintext goes through both gates to rspamd, and the store routes stay as
// they are. Version 1, or no filter: no listener.
func TestEncryptToTheFilter(t *testing.T) {
	w := newEncryptWorld(t)
	w.publish(nil)
	dialRefused(t, w.port())
	if s := w.g.Status(); !s.Ready || s.Mail != "" {
		t.Fatalf("status %+v without a filter", s)
	}
	w.publish(w.material(1))
	c := w.postfix()
	for _, step := range [][]byte{milterPacket('B', "a mail"), milterPacket('E', "")} {
		if _, err := c.Write(step); err != nil {
			t.Fatal(err)
		}
	}
	got := make([]byte, 5)
	if _, err := c.Read(got); err != nil || got[4] != 'y' {
		t.Fatalf("answer %q %v", got, err)
	}
	if s := w.g.Status(); !s.Ready || s.Mail != MailReady {
		t.Fatalf("status %+v", s)
	}
	route := w.passthrough(20000)
	w.publish(nil)
	closed(t, c)
	dialRefused(t, w.port())
	if err := echo(route, "still"); err != nil {
		t.Fatalf("the store route: %v", err)
	}
}

// The edge refuses a filter gate with another name, one that the list names, and one
// of another anchor. A new list also ends the open connections to a gate that it
// revokes.
func TestEncryptChecksTheFilterGate(t *testing.T) {
	w := newEncryptWorld(t)
	other := w.material(1)
	other.Gates[0]["name"] = "s2.filter.nuntius.internal"
	w.publish(other)
	w.waits()
	w.publish(w.material(2))
	open := w.postfix()
	route := w.passthrough(20000)
	w.publish(w.material(3))
	if err := greet(open); err != nil {
		t.Fatalf("a new list without this gate ends its connection: %v", err)
	}
	w.publish(w.material(4, w.p.f.gate.cert))
	closed(t, open)
	w.waits()
	if err := echo(route, "still"); err != nil {
		t.Fatalf("the store route: %v", err)
	}
	// An older list does not bring the gate back.
	w.publish(w.material(3))
	dialRefused(t, w.port())
}

// Condition 5 of the plan (pklnx/nuntius#160): a fault in the filter part closes only
// the filter's listener. The store routes and the way to control apply, also after a
// restart, when the list is older than its seven days.
func TestFilterFaultClosesOnlyTheFilter(t *testing.T) {
	const week = 8 * 24 * time.Hour
	w := newEncryptWorld(t)
	now := w.fc.Now()
	service := w.p.f.service
	early := issue(t, service, clientLeaf(t, pki.PurposeEdge, 1), now.Add(48*time.Hour))
	wrong := issue(t, service, clientLeaf(t, pki.PurposeEdge, 1), now)
	broken := w.material(1)
	broken.Bundle = strings.Replace(broken.Bundle, "PRIVATE KEY", "KEY", 1)
	noRemote := w.material(1)
	noRemote.Gates[0]["remote"] = "192.0.2.1:7332"
	faults := map[string]any{
		"expired list":     w.filterPart(w.cert, listDER(t, service, 1, now.Add(-week))),
		"certificate soon": w.filterPart(early, listDER(t, service, 1, now)),
		"broken bundle":    broken,
		"revoked itself":   w.filterPart(wrong, listDER(t, service, 1, now, wrong.cert)),
		"outside the mesh": noRemote,
		"no gates":         filterJSON{Bundle: w.material(1).Bundle},
		"wrong type":       map[string]any{"gates": "x"},
		"unknown field":    map[string]any{"gate": 1},
		"not an object":    7,
	}
	for name, fault := range faults {
		t.Run(name, func(t *testing.T) {
			for _, restart := range []bool{false, true} {
				p, cert := w.p, w.cert
				w := newEdge(t, p)
				w.cert = cert
				w.targetAt(netip.AddrPortFrom(w.ctrl, PortAgentAPI))
				var mail net.Conn
				var route net.Conn
				if !restart {
					w.publish(w.material(1))
					mail, route = w.postfix(), w.passthrough(20000)
				}
				w.publish(fault)
				if !restart {
					closed(t, mail)
					if err := echo(route, "still"); err != nil {
						t.Fatalf("an open connection to the store: %v", err)
					}
				}
				dialRefused(t, w.port())
				w.passthrough(20000)
				w.passthrough(PortAgentAPI)
				if code, body := w.g.Health(); code != 200 || !strings.Contains(body, "mail waits") {
					t.Fatalf("health %d %q", code, body)
				}
				if s := w.g.Status(); !s.Ready || s.Mail == MailReady || s.Mail == "" {
					t.Fatalf("status %+v", s)
				}
				if restart {
					w.publish(w.material(2))
					w.postfix()
				}
			}
		})
	}
}

// The same at the moment when a list or the certificate runs out, and a certificate
// that is valid only later opens the listener then.
func TestFilterPartChangesWithTime(t *testing.T) {
	w := newEncryptWorld(t)
	w.publish(w.material(1))
	c, route := w.postfix(), w.passthrough(20000)
	w.fc.Advance(8 * 24 * time.Hour)
	closed(t, c)
	dialRefused(t, w.port())
	if err := echo(route, "still"); err != nil {
		t.Fatalf("the store route: %v", err)
	}
	now := w.fc.Now()
	soon := issue(t, w.p.f.service, clientLeaf(t, pki.PurposeEdge, 1), now.Add(time.Hour))
	w.publish(w.filterPart(soon, listDER(t, w.p.f.service, 2, now)))
	dialRefused(t, w.port())
	w.fc.AdvanceTo(soon.cert.NotBefore)
	conn, err := net.Dial("tcp", w.port())
	if err != nil {
		t.Fatalf("the certificate is valid now: %v", err)
	}
	_ = conn.Close()
}

// The gates are tried in the order of the list; one that refuses is passed over at
// once and comes last for a while, and one that is silent does not use up Postfix's
// patience.
func TestEncryptFindsAnotherFilterGate(t *testing.T) {
	w := newEncryptWorld(t)
	w.g.hooks.noWay = true // only Postfix's connections count here
	down := testIP(t)
	two := w.material(1)
	two.Gates = append([]map[string]string{gateEntry("s9.filter.nuntius.internal", down)}, two.Gates...)
	w.publish(two)
	w.postfix()
	w.postfix()
	tried := func() (n int) {
		w.mu.Lock()
		defer w.mu.Unlock()
		for _, a := range w.dials {
			if strings.HasPrefix(a, down.String()+":") {
				n++
			}
		}
		return n
	}
	if n := tried(); n != 1 {
		t.Fatalf("the gate that refused was tried %d times, want once", n)
	}
	w.fc.Advance(filterRetry)
	w.postfix()
	if n := tried(); n != 2 {
		t.Fatalf("after %s the gate was tried %d times, want twice", filterRetry, n)
	}
	// All of them silent: the search ends in time.
	silent := w.material(2)
	silent.Gates = nil
	for i := range maxFilters {
		silent.Gates = append(silent.Gates, gateEntry("s"+string(rune('1'+i))+".filter.nuntius.internal", testIP(t)))
	}
	w.publish(silent)
	entered := make(chan struct{}, maxFilters)
	w.mu.Lock()
	w.silent = entered
	w.mu.Unlock()
	c := w.begin()
	for range int(filterSearch / filterDial) {
		select {
		case <-entered:
		case <-time.After(testwait.Limit(t)):
			t.Fatal("no filter gate was tried")
		}
		w.fc.Advance(filterDial)
	}
	closed(t, c)
	select {
	case <-entered:
		t.Fatalf("a filter gate was tried after %s", filterSearch)
	default:
	}
}

// A filter gate that ends the connection after a good handshake, before the filter has
// answered anything, is passed over like one that is not reached. The mail goes to the
// next one, whole, and the first comes last for a while.
func TestEncryptGoesOnWithoutAnAnswer(t *testing.T) {
	w := newEncryptWorld(t)
	w.g.hooks.noWay = true
	leaf, err := pki.GateLeaf("filter", "s0", 5)
	if err != nil {
		t.Fatal(err)
	}
	ends := issue(t, w.p.f.service, leaf, w.fc.Now())
	ip := testIP(t)
	ln, err := net.Listen("tcp", netip.AddrPortFrom(ip, PortFilter).String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var visits atomic.Int32
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			visits.Add(1)
			tc := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*ends.tlsCert()}})
			_ = tc.Handshake()
			_, _ = milterPacketOf(tc)
			_ = tc.Close()
		}
	}()
	two := w.material(1)
	two.Gates = append([]map[string]string{gateEntry(leaf.DNSName, ip)}, two.Gates...)
	w.publish(two)
	for range 3 {
		c := w.postfix()
		if _, err := c.Write(append(milterPacket('B', "a mail"), milterPacket('E', "")...)); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 5)
		if _, err := io.ReadFull(c, got); err != nil || got[4] != 'y' {
			t.Fatalf("answer %q %v", got, err)
		}
	}
	if n := visits.Load(); n != 1 {
		t.Fatalf("the gate that ends the connection was tried %d times, want once", n)
	}
	// Alone it is of no use, and the mail waits.
	alone := w.material(2)
	alone.Gates = two.Gates[:1]
	w.publish(alone)
	w.waits()
}

// One that takes the connection and stays silent holds a mail until the search ends. The
// next mail goes to the other gate first.
func TestEncryptRemembersASilentGate(t *testing.T) {
	w := newEncryptWorld(t)
	w.g.hooks.noWay = true
	leaf, err := pki.GateLeaf("filter", "s0", 5)
	if err != nil {
		t.Fatal(err)
	}
	silent := issue(t, w.p.f.service, leaf, w.fc.Now())
	ip := testIP(t)
	ln, err := net.Listen("tcp", netip.AddrPortFrom(ip, PortFilter).String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	asked := make(chan struct{}, 9)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				tc := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*silent.tlsCert()}})
				defer func() { _ = tc.Close() }()
				if _, err := milterPacketOf(tc); err == nil {
					asked <- struct{}{}
				}
				_, _ = io.Copy(io.Discard, tc)
			}()
		}
	}()
	two := w.material(1)
	two.Gates = append([]map[string]string{gateEntry(leaf.DNSName, ip)}, two.Gates...)
	w.publish(two)
	first := w.begin()
	select {
	case <-asked:
	case <-time.After(testwait.Limit(t)):
		t.Fatal("the silent gate was not asked")
	}
	w.fc.Advance(filterSearch)
	closed(t, first)
	w.postfix()
	if len(asked) != 0 {
		t.Fatal("the next mail went to the silent gate again")
	}
}

// A filter gate that leaves the list, here with another address, loses its open
// connections.
func TestFilterGateLeavesTheList(t *testing.T) {
	w := newEncryptWorld(t)
	w.publish(w.material(1))
	c := w.postfix()
	w.publish(w.elsewhere(2))
	closed(t, c)
}

// elsewhere is material with the same filter gate at another address.
func (w *encryptWorld) elsewhere(n int64) filterJSON {
	m := w.material(n)
	m.Gates[0] = gateEntry(w.p.f.gateName, testIP(w.t))
	return m
}

// The material changes while a connection to a filter gate is made: the new one counts.
func TestFilterGateGoesDuringTheHandshake(t *testing.T) {
	for name, next := range map[string]func(w *encryptWorld) filterJSON{
		"revoked":          func(w *encryptWorld) filterJSON { return w.material(2, w.p.f.gate.cert) },
		"no longer listed": func(w *encryptWorld) filterJSON { return w.elsewhere(2) },
	} {
		t.Run(name, func(t *testing.T) {
			w := newEncryptWorld(t)
			w.g.hooks.noWay = true
			w.publish(w.material(1))
			dialled, goOn := make(chan struct{}, 9), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(goOn) })
			t.Cleanup(unblock)
			w.mu.Lock()
			w.dialHook = func(ctx context.Context, addr string) (net.Conn, error) {
				dialled <- struct{}{}
				<-goOn
				return dialer.DialContext(ctx, "tcp", addr)
			}
			w.mu.Unlock()
			c := w.begin()
			select {
			case <-dialled:
			case <-time.After(testwait.Limit(t)):
				t.Fatal("no connection to the filter gate")
			}
			w.publish(next(w))
			unblock()
			closed(t, c)
			w.log.waitLine(t, "refused by the current material", "listener=filter")
		})
	}
}

// The connections for the filter have places of their own: all logins and
// all mails at once, and neither takes the other's.
func TestFilterPlacesAreApart(t *testing.T) {
	w := newEncryptWorld(t)
	w.publish(w.material(1))
	for range w.g.conns.clientMax() {
		w.passthrough(20000)
	}
	var mail []net.Conn
	for range filterConns {
		mail = append(mail, w.postfix())
	}
	w.waits()
	w.log.waitLine(t, "the connection cap is reached", "listener=filter", `"port max"=72`)
	_ = mail[0].Close()
	testwait.Until(t, &w.log.sig, "a free place", func() bool { return w.g.conns.filter.Load() < filterConns })
	w.postfix()
	if got, want := w.g.conns.open.Load(), w.g.conns.clientMax(); got != want {
		t.Fatalf("%d connections count in the gate's cap, want %d", got, want)
	}
}

// The largest egress.json fits: every route with the longest name, eight filter gates
// and the largest list that control publishes.
func TestLargestEgressFile(t *testing.T) {
	w := newEncryptWorld(t)
	name := strings.Repeat("a", 63)
	routes := make([]egressEntry, 0, maxRoutes)
	for i := 0; len(routes) < maxRoutes; i++ {
		if i%4 != 3 {
			routes = append(routes, egressEntry{Port: 20000 + i, Remote: netip.AddrPortFrom(netip.MustParseAddr("fd00:1111:2222:3333:4444:5555:6666:7777"), routeRemotePort[i%4]).String(), Store: name + ".store.nuntius.internal"})
		}
	}
	var revoked []*x509.Certificate
	one := *w.cert.cert
	for len(revoked) < 900 {
		c := one
		c.SerialNumber = new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 126), big.NewInt(int64(len(revoked))))
		revoked = append(revoked, &c)
	}
	list := listDER(t, w.p.f.service, 1, w.fc.Now(), revoked...)
	for len(list) > pki.MaxListBytes {
		revoked = revoked[:len(revoked)-1]
		list = listDER(t, w.p.f.service, 1, w.fc.Now(), revoked...)
	}
	if len(list) < pki.MaxListBytes-100 {
		t.Fatalf("the list has only %d bytes", len(list))
	}
	part := w.filterPart(w.cert, list)
	part.Gates = nil
	for range maxFilters {
		part.Gates = append(part.Gates, map[string]string{"name": name + ".filter.nuntius.internal", "remote": "[fd00:1111:2222:3333:4444:5555:6666:7777]:7332"})
	}
	raw, err := json.Marshal(map[string]any{"version": 2, "listeners": routes, "filter": part})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the largest egress.json has %d of %d bytes", len(raw), MaxEgressFile)
	mesh := []netip.Prefix{netip.MustParsePrefix("fd00:1111::/32")}
	if got, err := ValidateEgress(raw, mesh, decodeClient); err != nil || len(got) != maxRoutes {
		t.Fatalf("%d routes, %v", len(got), err)
	}
	_, filter, err := parseEgress(raw, mesh)
	if err != nil {
		t.Fatal(err)
	}
	if gates, _, err := parseFilter(filter, mesh, decodeClient); err != nil || len(gates) != maxFilters {
		t.Fatalf("%d filter gates, %v", len(gates), err)
	}
	// The writer's check is strict where the gate closes only the filter's port.
	for what, change := range map[string]func(*filterJSON){
		"no gate": func(p *filterJSON) { p.Gates = nil },
		"another port": func(p *filterJSON) {
			p.Gates = []map[string]string{{"name": "a.filter", "remote": "[fd00:1111::1]:7143"}}
		},
		"outside the mesh": func(p *filterJSON) {
			p.Gates = []map[string]string{{"name": "a.filter", "remote": "[fd00:2222::1]:7332"}}
		},
		"no certificate": func(p *filterJSON) { p.Bundle = "" },
	} {
		bad := part
		change(&bad)
		file, err := json.Marshal(map[string]any{"version": 2, "listeners": routes[:1], "filter": bad})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := parseEgress(file, mesh); err != nil {
			t.Errorf("%s: the gate refuses the routes: %v", what, err)
		}
		if _, err := ValidateEgress(file, mesh, decodeClient); err == nil {
			t.Errorf("%s: the writer's check accepts it", what)
		}
	}
	if _, err := ValidateEgress(raw, mesh, nil); err == nil {
		t.Error("a filter part that nobody can read is accepted")
	}
	if _, err := ValidateEgress(append(raw, make([]byte, MaxEgressFile)...), mesh, decodeClient); err == nil {
		t.Fatal("a larger file is accepted")
	}
}
