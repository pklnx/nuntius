package gate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

// copyWorld is a filter gate, whose way to control goes to stand-ins.
type copyWorld struct {
	*proof
	cert issued
	gen  uint64
	// control is where the gate's connections to the control gate end.
	control atomic.Pointer[string]
}

func newCopyWorld(t testing.TB) *copyWorld {
	t.Helper()
	w := &copyWorld{proof: newProof(t, virusAnswer), gen: 1}
	w.wait()
	way := w.addr(w.ctrl, PortQuarantine)
	w.mu.Lock()
	next := w.dialHook
	w.dialHook = func(ctx context.Context, addr string) (net.Conn, error) {
		if to := w.control.Load(); addr == way && to != nil {
			return dialer.DialContext(ctx, "tcp", *to)
		}
		return next(ctx, addr)
	}
	w.mu.Unlock()
	w.cert = issue(t, w.f.service, clientLeaf(t, pki.PurposeFilter, 1), w.fc.Now())
	return w
}

func (w *copyWorld) copies() string { return w.addr(w.priv, PortQuarantine) }

// pem is quarantine.pem with the right anchor.
func (w *copyWorld) pem(cert issued, list []byte) []byte {
	w.t.Helper()
	service := w.f.service.Cert
	raw, err := gatebundle.EncodeClient(&gatebundle.Bundle{
		Chain: []*x509.Certificate{cert.cert, service}, Key: cert.key,
		Anchors: map[pki.AnchorName]*x509.Certificate{pki.AnchorService: service},
		Lists:   map[pki.AnchorName][]byte{pki.AnchorService: list},
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return raw
}

func (w *copyWorld) list(revoked ...*x509.Certificate) []byte {
	return listDER(w.t, w.f.service, int64(w.gen)+1, w.fc.Now(), revoked...)
}

// publish writes the next generation with this quarantine.pem (nil: none).
func (w *copyWorld) publish(client []byte) {
	w.t.Helper()
	name := filepath.Join(w.dir, QuarantineFileName)
	if err := os.RemoveAll(name); err != nil {
		w.t.Fatal(err)
	}
	if client != nil {
		if err := os.WriteFile(name, client, 0o600); err != nil {
			w.t.Fatal(err)
		}
	}
	w.gen++
	w.provide(w.gen, w.f.bundle(RoleFilter, w.f.lists(RoleFilter, int64(w.gen), w.fc.Now())))
	w.log.waitFor(w.t, `msg="applied generation `+strconv.FormatUint(w.gen, 10)+`"`, 1)
}

// controlAs is a stand-in for the control gate with the certificate leaf. It takes a
// client certificate only as the control gate does, echoes, and counts the bytes.
func (w *copyWorld) controlAs(leaf issued) (got *atomic.Int64) {
	w.t.Helper()
	ln, err := net.Listen("tcp", netip.AddrPortFrom(testIP(w.t), 0).String())
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = ln.Close() })
	got = &atomic.Int64{}
	list, err := pki.VerifyCRL(listDER(w.t, w.f.service, 1, w.fc.Now().Add(100*24*time.Hour)), w.f.service.Cert, nil, w.fc.Now().Add(100*24*time.Hour))
	if err != nil {
		w.t.Fatal(err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*leaf.tlsCert()}, Time: w.fc.Now, ClientAuth: tls.RequireAnyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := pki.VerifyClient(cs.PeerCertificates, w.f.service.Cert, []pki.Purpose{pki.PurposeFilter}, list, w.fc.Now())
			return err
		}}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				tc := tls.Server(raw, cfg)
				defer func() { _ = tc.Close() }()
				buf := make([]byte, 4096)
				for {
					n, err := tc.Read(buf)
					got.Add(int64(n))
					if err != nil {
						return
					}
					if _, err := tc.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	to := ln.Addr().String()
	w.control.Store(&to)
	return got
}

func (w *copyWorld) controlLeaf() issued {
	return issue(w.t, w.f.service, pki.ControlGateLeaf(), w.fc.Now())
}

// rspamd is a connection of rspamd to the listener.
func (w *copyWorld) rspamd() net.Conn { w.t.Helper(); return w.from(w.tgtIP) }

// from is a connection of the container at ip.
func (w *copyWorld) from(ip netip.Addr) net.Conn {
	w.t.Helper()
	c, err := (&net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 0))}).Dial("tcp", w.copies())
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(testwait.Limit(w.t)))
	return c
}

// mailGoesOn asserts that mail is checked, and that the gate says so.
func (w *copyWorld) mailGoesOn() {
	w.t.Helper()
	_ = w.edge(1).Close()
	if code, body := w.g.Health(); code != 200 || body != "ready" {
		w.t.Fatalf("health %d %q", code, body)
	}
	if s := w.g.Status(); !s.Ready || s.Mail != MailReady {
		w.t.Fatalf("status %+v", s)
	}
}

// rspamd's plaintext goes through the filter gate and the control gate to nuntius, which
// learns the filter's certificate from the control gate.
func TestCopiesReachControl(t *testing.T) {
	w := newCopyWorld(t)
	dialRefused(t, w.copies()) // no certificate yet
	control := newHarness(t, RoleControl)
	control.f.service = w.f.service
	control.f.newGateLeaf(RoleControl, control.fc.Now())
	nuntius := control.target(8083)
	control.startWith()
	to := control.addr(control.mesh, PortQuarantine)
	w.control.Store(&to)
	w.publish(w.pem(w.cert, w.list()))
	c := w.rspamd()
	if _, err := io.WriteString(c, "a refused mail"); err != nil {
		t.Fatal(err)
	}
	testwait.Until(t, &nuntius.sig, "nuntius has the copy", func() bool {
		return nuntius.count() == 1 && strings.HasSuffix(string(nuntius.conn(0).bytes()), "a refused mail")
	})
	if !strings.Contains(string(nuntius.conn(0).bytes()), string(w.cert.cert.Raw)) {
		t.Fatal("nuntius did not get the certificate of the filter")
	}
	_ = c.Close()
	control.log.waitLine(t, "connection closed", "identity=filter:1")
	w.mailGoesOn()
}

// Condition 10 of the plan (pklnx/nuntius#167): only the control gate gets a copy. Every
// other gate has a certificate of the same anchor.
func TestCopiesGoToControlOnly(t *testing.T) {
	w := newCopyWorld(t)
	w.publish(w.pem(w.cert, w.list()))
	now := w.fc.Now()
	store, err := pki.GateLeaf("store", "s1", 1)
	if err != nil {
		t.Fatal(err)
	}
	strange := newAnchor(t, pki.AnchorService, now)
	revoked := w.controlLeaf()
	for name, leaf := range map[string]issued{
		"the gate of a store":          issue(t, w.f.service, store, now),
		"this filter gate":             w.f.gate,
		"control of another anchor":    issue(t, strange, pki.ControlGateLeaf(), now),
		"a revoked certificate":        revoked,
		"a certificate of long before": issue(t, w.f.service, pki.ControlGateLeaf(), now.Add(-40*24*time.Hour)),
	} {
		if name == "a revoked certificate" {
			w.publish(w.pem(w.cert, w.list(revoked.cert)))
		}
		got := w.controlAs(leaf)
		c := w.rspamd()
		refused(t, c)
		if n := got.Load(); n != 0 {
			t.Errorf("%s: it got %d bytes", name, n)
		}
	}
	w.log.waitLine(t, "control gate not reached", "listener=quarantine")
	w.controlAs(w.controlLeaf())
	if err := echo(w.rspamd(), "a refused mail"); err != nil {
		t.Fatalf("the control gate: %v", err)
	}
}

// A fault in the certificate for control closes only this listener.
func TestCopyFaultLeavesMailAlone(t *testing.T) {
	w := newCopyWorld(t)
	w.controlAs(w.controlLeaf())
	now := w.fc.Now()
	edge := issue(t, w.f.service, clientLeaf(t, pki.PurposeEdge, 1), now)
	good := func() []byte { return w.pem(w.cert, w.list()) }
	for name, file := range map[string]func() []byte{
		"no file":           func() []byte { return nil },
		"an empty file":     func() []byte { return []byte{} },
		"cut off":           func() []byte { return good()[:900] },
		"purpose edge":      func() []byte { return w.pem(edge, w.list()) },
		"an expired list":   func() []byte { return w.pem(w.cert, listDER(t, w.f.service, 1, now.Add(-8*24*time.Hour))) },
		"revoked itself":    func() []byte { return w.pem(w.cert, w.list(w.cert.cert)) },
		"larger than 64 KB": func() []byte { return append(good(), make([]byte, maxQuarantineFile)...) },
	} {
		w.publish(good())
		open := w.rspamd()
		if err := echo(open, "a refused mail"); err != nil {
			t.Fatalf("before %s: %v", name, err)
		}
		mail := w.edge(1)
		w.publish(file())
		closed(t, open)
		dialRefused(t, w.copies())
		if err := greet(mail); err != nil {
			t.Fatalf("%s: an open connection for mail: %v", name, err)
		}
		w.mailGoesOn()
	}
}

// Condition 10: the agent brings a new certificate before the old one ends, and copies
// go on. With the old file they stop at its end, and mail goes on.
func TestCopiesGoOnWithANewCertificate(t *testing.T) {
	const day = 24 * time.Hour
	for _, renewed := range []bool{true, false} {
		w := newCopyWorld(t)
		w.publish(w.pem(w.cert, w.list()))
		start := w.fc.Now()
		first := w.cert.cert.NotAfter
		for _, at := range []time.Duration{6 * day, 12 * day, 18 * day, 24 * day, 29 * day} {
			w.fc.AdvanceTo(start.Add(at))
			w.f.newGateLeaf(RoleFilter, w.fc.Now())
			if at == 12*day && renewed {
				w.cert = issue(t, w.f.service, clientLeaf(t, pki.PurposeFilter, 1), w.fc.Now())
			}
			w.publish(w.pem(w.cert, w.list()))
		}
		w.controlAs(w.controlLeaf())
		if err := echo(w.rspamd(), "a refused mail"); err != nil {
			t.Fatalf("before the end of the first certificate: %v", err)
		}
		w.fc.AdvanceTo(first.Add(time.Second))
		if renewed {
			if err := echo(w.rspamd(), "a refused mail"); err != nil {
				t.Fatalf("after the end of the first certificate: %v", err)
			}
		} else {
			dialRefused(t, w.copies())
			w.log.waitLine(t, "refused mail leaves no copy", "the certificate for the quarantine has expired")
		}
		w.mailGoesOn()
	}
}

// Copies have four places of their own.
func TestCopyPlacesAreApart(t *testing.T) {
	w := newCopyWorld(t)
	w.controlAs(w.controlLeaf())
	w.publish(w.pem(w.cert, w.list()))
	var held []net.Conn
	for range copiesConns {
		c := w.rspamd()
		if err := echo(c, "a refused mail"); err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	refused(t, w.rspamd())
	if n := w.g.conns.open.Load(); n != 0 {
		t.Fatalf("copies hold %d places of mail", n)
	}
	w.mailGoesOn()
	_ = held[0].Close()
	testwait.Until(t, &w.log.sig, "a place is free", func() bool { return w.g.conns.copies.Load() < copiesConns })
	if err := echo(w.rspamd(), "a refused mail"); err != nil {
		t.Fatal(err)
	}
}

// The others on the private network have nothing to hand over, and take no place.
func TestCopiesComeFromRspamdOnly(t *testing.T) {
	w := newCopyWorld(t)
	got := w.controlAs(w.controlLeaf())
	w.publish(w.pem(w.cert, w.list()))
	for range copiesConns {
		if err := echo(w.rspamd(), "a refused mail"); err != nil {
			t.Fatal(err)
		}
	}
	before := got.Load()
	refused(t, w.from(testIP(t)))
	w.log.waitLine(t, "only rspamd hands over refused mail", "listener=quarantine")
	if n := got.Load(); n != before {
		t.Errorf("control got %d bytes of another container", n-before)
	}
	w.mailGoesOn()
}

// A copy that does not end gives its place back, as at the control gate.
func TestCopyEndsAfterItsTime(t *testing.T) {
	w := newCopyWorld(t)
	w.controlAs(w.controlLeaf())
	w.publish(w.pem(w.cert, w.list()))
	c := w.rspamd()
	if err := echo(c, "a refused mail"); err != nil {
		t.Fatal(err)
	}
	w.fc.Advance(quarantineLifetime - time.Second)
	if err := echo(c, "still"); err != nil {
		t.Fatalf("a copy ended early: %v", err)
	}
	w.fc.Advance(time.Second)
	closed(t, c)
	testwait.Until(t, &w.log.sig, "the place is free", func() bool { return w.g.conns.copies.Load() == 0 })
}
