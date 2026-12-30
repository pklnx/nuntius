package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/testwait"
)

// TestDovecotApplyNative is one phase of scripts/dovecot-apply-test.sh
// (pklnx/nuntius#40) against real edge and store Dovecots: the
// agent's Dovecot step with the real doveadm HTTP client and the real
// greeting probe, its journal and material on the fixture's volumes. Each
// phase is a new Agent (an agent restart); the script starts, restarts and
// signals the Dovecots between phases. Skipped unless the script runs it.
//
//	NUNTIUS_DOVECOT_APPLY_PHASE  the phase (below)
//	NUNTIUS_APPLY_STATE          the fixture's state directory (journal, material)
//	NUNTIUS_EDGE_IMAP, NUNTIUS_STORE_IMAP  the Dovecots' plain IMAP addresses
//	NUNTIUS_APPLY_PASSWORD       the fixture users' edge password
//	NUNTIUS_APPLY_MASTER         the store master user's password
//	NUNTIUS_EDGE_GATE            the edge gate's private address (port 20000)
//	NUNTIUS_MESH                 the mesh prefix and NUNTIUS_STORE_GATE_MESH the
//	                            store gate's mesh address (the edge gate's route)
//
// The gates' material is written at /gate/{edge,store} and their status
// read at /status/{edge,store}, as the agent does.
func TestDovecotApplyNative(t *testing.T) {
	phase := os.Getenv("NUNTIUS_DOVECOT_APPLY_PHASE")
	if phase == "" {
		t.Skip("run by scripts/dovecot-apply-test.sh")
	}
	n := newNative(t)
	switch phase {
	case "gates": // the store gate's bundle 1 and the edge gate's route
		n.storeBundle(1, nil)
		mesh, err := netip.ParsePrefix(os.Getenv("NUNTIUS_MESH"))
		must(t, err)
		raw := []byte(`{"version":1,"listeners":[{"port":20000,"remote":"` + os.Getenv("NUNTIUS_STORE_GATE_MESH") + `:7143","store":"s1.store.nuntius.internal"},{"port":20002,"remote":"` + os.Getenv("NUNTIUS_STORE_GATE_MESH") + `:7024","store":"s1.store.nuntius.internal"}]}`)
		routes, err := gate.ValidateEgress(raw, []netip.Prefix{mesh}, nil)
		must(t, err)
		g, err := gatebundle.PublishWithFloor("/gate/edge", "egress.json", raw, 0, 1, func(uint64) error { return nil })
		must(t, err)
		n.untilGate(EdgeGate, gate.RoleEdge, g, gate.RouteDigest(routes))
	case "migrate-write": // N9 and the first half of N1
		if _, err := os.Stat(filepath.Join(n.state, "flat")); err != nil {
			n.flat() // else kill-migration wrote them and was killed half-way
		}
		for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
			must(t, n.step(v, "m1"))
			if r := n.rec(v); r.Phase != PhasePointerWritten || n.a.DovecotStatus(v).Code != DovecotPending {
				t.Fatalf("%s before Dovecot: %+v %+v", v, r, n.a.DovecotStatus(v))
			}
			n.noFlat(v)
		}
		n.users("a@example.test", "b@example.test")
	case "first": // N1: observed without a reload
		for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
			must(t, n.step(v, "m1"))
			n.observed(v, 1)
		}
		n.reloads(0)
	case "data-only": // N3
		marker := n.rec(StoreDovecot).Marker
		n.users("a@example.test", "b@example.test", "c@example.test")
		for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
			must(t, n.step(v, "m1"))
			n.observed(v, 1)
		}
		n.reloads(0)
		if n.rec(StoreDovecot).Marker != marker {
			t.Fatal("a data-only G changed the store marker")
		}
		n.storeMaster("c@example.test", true)
		// Direct logins are refused with any password: the users file
		// carries none (the edge password, then the master's).
		n.storeLogin("c@example.test", "", false)
		n.storeLogin("c@example.test", n.pass, false)
		n.storeLogin("c@example.test", n.master, false)
	case "crypt": // N8: mail_crypt with the agent's PKCS#8 pair
		c := n.dial(StoreDovecot)
		if r := c.cmd("AUTHENTICATE PLAIN " + base64.StdEncoding.EncodeToString([]byte("a@example.test\x00master\x00"+n.master))); !strings.HasPrefix(r, "a OK") {
			t.Fatal(r)
		}
		msg := "Subject: crypt\r\n\r\nplaintext-marker-40\r\n"
		_, err := fmt.Fprintf(c.c, "a APPEND INBOX {%d}\r\n", len(msg))
		must(t, err)
		if l := c.line(); !strings.HasPrefix(l, "+") {
			t.Fatal(l)
		}
		_, err = fmt.Fprintf(c.c, "%s\r\n", msg)
		must(t, err)
		for {
			l := c.line()
			if strings.HasPrefix(l, "a ") {
				if !strings.HasPrefix(l, "a OK") {
					t.Fatal(l)
				}
				break
			}
		}
		if r := c.cmd("SELECT INBOX"); !strings.HasPrefix(r, "a OK") {
			t.Fatal(r)
		}
		_, err = fmt.Fprint(c.c, "a FETCH 1 BODY[TEXT]\r\n")
		must(t, err)
		seen := false
		for {
			l := c.line()
			seen = seen || strings.Contains(l, "plaintext-marker-40")
			if strings.HasPrefix(l, "a ") {
				break
			}
		}
		if !seen {
			t.Fatal("IMAP did not return the plaintext")
		}
		c.logout()
	case "proxy": // N2: through the edge gate and the store gate over TLS
		s := n.edgeSession("a@example.test")
		n.selected(s, "a proxied session")
		n.edgeMaterialShape()
		must(t, n.step(EdgeDovecot, "renew")) // a renewed leaf: a normal reload
		n.observed(EdgeDovecot, 2)
		n.reloads(1)
		n.selected(s, "the session after the reload")
		// The store gate revokes the leaf of set 1: a new session can only
		// pass with the renewed leaf the reload loaded.
		old := n.leaf("m1")
		n.storeBundle(2, []*x509.Certificate{old.cert})
		// The store gate closes the session that came in with the revoked
		// leaf; the edge proxy then ends it.
		for {
			if _, err := s.r.ReadString('\n'); err != nil {
				if !errors.Is(err, io.EOF) {
					t.Fatal("the session with the revoked leaf was not closed:", err)
				}
				break
			}
		}
		_ = s.c.Close()
		if err := n.gateTLS(old); err == nil {
			t.Fatal("the store gate accepted the revoked leaf")
		}
		must(t, n.gateTLS(n.leaf("renew")))
		s2 := n.edgeSession("b@example.test")
		n.selected(s2, "a new session after the revocation")
		n.edgeMaterialShape()
		s2.logout()
		n.untilNoOld()
	case "deferral": // N4
		s := n.edgeSession("a@example.test")
		must(t, n.step(EdgeDovecot, "m2")) // a current session does not defer
		n.observed(EdgeDovecot, 0)
		n.reloads(1)
		before := n.pointer(EdgeDovecot)
		must(t, n.step(EdgeDovecot, "m3")) // now it is old
		if st := n.a.DovecotStatus(EdgeDovecot); st.Code != DovecotDeferred || !bytes.Equal(n.pointer(EdgeDovecot), before) {
			t.Fatalf("an old-generation session did not defer: %+v", st)
		}
		n.reloads(1)
		s.logout()
		n.untilNoOld()
		must(t, n.step(EdgeDovecot, "m3"))
		n.observed(EdgeDovecot, 0)
		n.reloads(2)
	case "refused": // N5
		for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
			p, before := n.rec(v), n.pointer(v)
			n.a.hook = func(hv Volume, step string) error {
				if hv == v && step == PhasePointerWritten {
					name := "client.pem"
					if v == StoreDovecot {
						name = "mail-crypt-public.pem"
					}
					return n.removeFromSet(v, n.rec(v).Set, name)
				}
				return nil
			}
			must(t, n.step(v, "bad-"+string(v)))
			r := n.rec(v)
			if r.Phase != PhaseObserved || r.Set != p.Set || r.FailedSet == 0 || !bytes.Equal(n.pointer(v), before) || n.a.DovecotStatus(v).Code != DovecotApplyFailed {
				t.Fatalf("%s: refused set not rolled back by the pointer: %+v %+v", v, r, n.a.DovecotStatus(v))
			}
		}
		n.reloads(2)
	case "key-running": // N7, lost while the agent runs
		key := n.pointerKey(StoreDovecot)
		must(t, n.step(StoreDovecot, "m4"))
		n.observed(StoreDovecot, 0)
		must(t, os.Remove(filepath.Join(n.dir(StoreDovecot), "nuntius.conf")))
		must(t, n.step(StoreDovecot, "m5"))
		n.observed(StoreDovecot, 0)
		if n.pointerKey(StoreDovecot) != key {
			t.Fatal("a new key while one was held in memory")
		}
	case "key-down": // N7, lost while the agent is down
		key := n.pointerKey(StoreDovecot)
		must(t, os.Remove(filepath.Join(n.dir(StoreDovecot), "nuntius.conf")))
		n.restart()
		p := n.rec(StoreDovecot)
		must(t, n.step(StoreDovecot, "m6"))
		// Dovecot refused the reload (401): nuntius.conf names the previous
		// set again, with the new key, in the same pass.
		if r := n.rec(StoreDovecot); n.pointerKey(StoreDovecot) == key || n.a.DovecotStatus(StoreDovecot).Healthy || n.a.DovecotStatus(StoreDovecot).Code != DovecotApplyFailed || r.Set != p.Set || r.Phase != PhaseObserved {
			t.Fatalf("lost key not loud: %+v %+v", n.rec(StoreDovecot), n.a.DovecotStatus(StoreDovecot))
		}
	case "key-after-restart": // N7, after the Dovecot restart
		start := n.rec(StoreDovecot).Start
		must(t, n.step(StoreDovecot, "m6"))
		n.observed(StoreDovecot, 0)
		if n.rec(StoreDovecot).Start == start {
			t.Fatal("a Docker restart of the store kept S")
		}
	case "anvil-baseline": // N11: journals the baseline, prints anvil's pid
		must(t, n.step(EdgeDovecot, "m7"))
		n.observed(EdgeDovecot, 0)
		r := n.rec(EdgeDovecot)
		if r.AnvilPID == 0 {
			t.Fatal("no anvil baseline")
		}
		must(t, os.WriteFile(filepath.Join(n.state, "anvil.pid"), []byte(strconv.Itoa(r.AnvilPID)), 0o600))
	case "anvil-restarted": // N11, after the fixture killed anvil
		before := n.pointer(EdgeDovecot)
		must(t, n.step(EdgeDovecot, "m8"))
		st := n.a.DovecotStatus(EdgeDovecot)
		if st.Cause != causeAnvilRestarted || st.Healthy || !bytes.Equal(n.pointer(EdgeDovecot), before) {
			t.Fatalf("anvil restart not seen across an agent restart: %+v", st)
		}
		n.reloads(0)
	default:
		if !n.configPhase(phase) && !n.revokePhase(phase) && !n.publicPhase(phase) {
			n.needPhase(phase)
		}
	}
}

type native struct {
	t      *testing.T
	state  string
	a      *Agent
	j      *Journal
	n      atomic.Int64
	skew   atomic.Int64
	ips    map[Volume]netip.Addr
	pass   string
	master string
	// needs is what the need signals are judged against; nil is none.
	needs *needInput
	// public is the edge's public certificate, nil without one.
	public *publictls.Active
	// calls are the API calls so far; before and after run around each one.
	calls         []string
	before, after func(command string)
	done          int
}

func newNative(t *testing.T) *native {
	n := &native{t: t, state: os.Getenv("NUNTIUS_APPLY_STATE"), pass: os.Getenv("NUNTIUS_APPLY_PASSWORD"), master: os.Getenv("NUNTIUS_APPLY_MASTER"), ips: map[Volume]netip.Addr{}}
	for v, env := range map[Volume]string{EdgeDovecot: "NUNTIUS_EDGE_IMAP", StoreDovecot: "NUNTIUS_STORE_IMAP"} {
		ip, err := netip.ParseAddr(os.Getenv(env))
		must(t, err)
		n.ips[v] = ip
	}
	if os.Getenv("NUNTIUS_DOVECOT_APPLY_PHASE") != "hold" {
		n.restart() // the holder runs beside an agent, which holds the journal
	}
	return n
}

func (n *native) dir(v Volume) string { return "/var/lib/nuntius/" + string(v) }

// restart is an agent restart: memory is lost, the journal reopened.
func (n *native) restart() {
	if n.j != nil {
		_ = n.j.Close()
	}
	jdir := filepath.Join(n.state, "journal")
	if err := os.Mkdir(jdir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		n.t.Fatal(err)
	}
	j, err := OpenJournal(jdir, strings.Repeat("ab", 16), 1)
	must(n.t, err)
	if s := j.State(); s.HighestGeneration < 1000 {
		s.HighestGeneration = 1000
		must(n.t, j.Update(s))
	}
	n.j = j
	sdir := filepath.Join(n.state, "staging")
	if err := os.Mkdir(sdir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		n.t.Fatal(err)
	}
	staging, err := privatefile.Open(sdir)
	must(n.t, err)
	cfg := Config{Volumes: map[Volume]string{EdgeDovecot: n.dir(EdgeDovecot), StoreDovecot: n.dir(StoreDovecot), EdgeReplica: n.dir(EdgeReplica)}, DovecotIMAP: n.ips,
		EdgeGateIP: os.Getenv("NUNTIUS_EDGE_GATE"),
		Status:     map[Volume]string{EdgeGate: "/status/edge", StoreGate: "/status/store", EdgeReplica: "/run/nuntius-edge-status"},
		DovecotAPI: map[Volume]string{EdgeDovecot: "/run/nuntius/edge-dovecot-api/doveadm.sock", StoreDovecot: "/run/nuntius/store-dovecot-api/doveadm.sock"}}
	// The clock runs ahead by skew: a phase with two reloads skips the
	// 60 s spacing (TestApplyReloadSpacing proves it) without waiting.
	n.a = &Agent{cfg: cfg, journal: j, staging: staging, id: &identity{state: identityState{DeploymentID: strings.Repeat("ab", 16), ServerID: 1}}, now: func() time.Time { return time.Now().Add(time.Duration(n.skew.Load())) }, opt: Options{Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}}
	n.a.opt.DovecotAPI = func(v Volume, key string) (DovecotAPI, error) {
		role := dovecotapi.Edge
		if v == StoreDovecot {
			role = dovecotapi.Store
		}
		c, err := dovecotapi.New(cfg.DovecotAPI[v], key, role)
		if err != nil {
			return nil, err
		}
		return countingAPI{c, n}, nil
	}
	n.t.Cleanup(func() { _, _ = j.Close(), staging.Close() })
}

// countingAPI records every call to the real API and runs the phase's hooks
// around it.
type countingAPI struct {
	*dovecotapi.Client
	n *native
}

func (c countingAPI) around(command string, call func() error) error {
	if c.n.before != nil {
		c.n.before(command)
	}
	c.n.calls = append(c.n.calls, command)
	err := call()
	if c.n.after != nil {
		c.n.after(command)
	}
	return err
}

func (c countingAPI) Who(ctx context.Context) (out []dovecotapi.Session, err error) {
	err = c.around("who", func() error { out, err = c.Client.Who(ctx); return err })
	return out, err
}

func (c countingAPI) ProcessStatus(ctx context.Context, services []string) (out []dovecotapi.Process, err error) {
	err = c.around("processStatus", func() error { out, err = c.Client.ProcessStatus(ctx, services); return err })
	return out, err
}

func (c countingAPI) ProxyKick(ctx context.Context, users []string, ip netip.Addr) (count int, err error) {
	err = c.around("proxyKick", func() error { count, err = c.Client.ProxyKick(ctx, users, ip); return err })
	return count, err
}

func (c countingAPI) Reload(ctx context.Context) error {
	c.n.n.Add(1)
	return c.around("reload", func() error { return c.Client.Reload(ctx) })
}

func (c countingAPI) Stop(ctx context.Context) error {
	return c.around("stop", func() error { return c.Client.Stop(ctx) })
}

func (n *native) reloads(want int64) {
	n.t.Helper()
	if got := n.n.Load(); got != want {
		n.t.Fatalf("%d reloads, want %d", got, want)
	}
}

func (n *native) rec(v Volume) DovecotProgress { return n.a.journal.State().Dovecot[v] }

func (n *native) pointer(v Volume) []byte {
	raw, err := os.ReadFile(filepath.Join(n.dir(v), "nuntius.conf"))
	must(n.t, err)
	return raw
}

func (n *native) pointerKey(v Volume) string {
	p, err := dovecotset.ParsePointer(dovecotRole(v), n.pointer(v))
	must(n.t, err)
	return p.APIKey
}

// observed: the record is observed, the pointer names it and Dovecot greets
// with its marker. set 0 skips the set number.
func (n *native) observed(v Volume, set uint64) {
	n.t.Helper()
	r := n.rec(v)
	p, err := dovecotset.ParsePointer(dovecotRole(v), n.pointer(v))
	must(n.t, err)
	g, err := n.a.greeting(context.Background(), v)
	if err != nil || r.Phase != PhaseObserved || p.Marker != r.Marker || g.Marker != r.Marker || (set != 0 && r.Set != set) || n.a.DovecotStatus(v).Code != DovecotApplied {
		n.t.Fatalf("%s not observed at set %d: %+v, pointer %d, greeting %+v (%v), status %+v", v, set, r, p.Set, g, err, n.a.DovecotStatus(v))
	}
}

// material returns the named material, made once and kept in the state
// directory so that every phase sees the same bytes.
func (n *native) material(v Volume, name string) (dovecotset.Material, dovecotset.Trust) {
	n.t.Helper()
	now := time.Now()
	if v == StoreDovecot {
		path := filepath.Join(n.state, "store-"+name+".pem")
		raw, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			m := storeSet(n.t)
			raw = append(append([]byte{}, m.CryptPrivatePEM...), m.CryptPublicPEM...)
			must(n.t, os.WriteFile(path, raw, 0o600))
		} else {
			must(n.t, err)
		}
		i := bytes.Index(raw, []byte("-----BEGIN PUBLIC KEY-----"))
		return dovecotset.Material{Role: dovecotset.Store, CryptPrivatePEM: raw[:i], CryptPublicPEM: raw[i:]}, dovecotset.Trust{Now: now}
	}
	leaf := n.leaf(name)
	c := &candidate{edgeLeaf: leaf.cert, edgeKey: leaf.key, public: n.public, trust: []heldTrust{{Name: "service", Anchor: n.anchor(pki.AnchorService).Cert.Raw}, {Name: "store-client", Anchor: n.anchor(pki.AnchorStoreClient).Cert.Raw, List: n.list()}}}
	must(n.t, c.buildEdgeSet(now))
	return *c.edgeSet, c.edgeTrust
}

// anchor returns the fixture's anchor, made once (internal/pki, as the
// control plane makes it) and kept in the state directory.
func (n *native) anchor(name pki.AnchorName) *pki.Anchor {
	n.t.Helper()
	path := filepath.Join(n.state, "anchor-"+string(name)+".pem")
	if raw, err := os.ReadFile(path); err == nil {
		p := parsePair(n.t, raw)
		return &pki.Anchor{Name: name, Cert: p.cert, Signer: p.key}
	}
	a, err := pki.NewAnchor(name, bytes.Repeat([]byte{4}, 16), time.Now())
	must(n.t, err)
	must(n.t, os.WriteFile(path, pairPEM(n.t, &testPair{a.Cert, a.Signer.(*ecdsa.PrivateKey)}), 0o600))
	return a
}

// leaf returns the edge Dovecot leaf of the named step: issued once by the
// store-client anchor with the edge-dovecot profile, kept in the state
// directory.
func (n *native) leaf(name string) *testPair {
	n.t.Helper()
	path := filepath.Join(n.state, "edge-"+name+".pem")
	if raw, err := os.ReadFile(path); err == nil {
		return parsePair(n.t, raw)
	}
	profile, err := pki.ClientLeaf(pki.PurposeEdgeDovecot, 101)
	must(n.t, err)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(n.t, err)
	c, err := pki.Issue(n.anchor(pki.AnchorStoreClient), profile, k.Public(), time.Now())
	must(n.t, err)
	p := &testPair{c, k}
	must(n.t, os.WriteFile(path, pairPEM(n.t, p), 0o600))
	return p
}

// storeBundle publishes the store gate's bundle with list number number,
// revoking the given leaves, and waits until the gate serves it.
func (n *native) storeBundle(number int64, revoked []*x509.Certificate) {
	n.t.Helper()
	now := time.Now()
	service, client := n.anchor(pki.AnchorService), n.anchor(pki.AnchorStoreClient)
	profile, err := pki.GateLeaf("store", "s1", 1)
	must(n.t, err)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(n.t, err)
	server, err := pki.Issue(service, profile, k.Public(), now)
	must(n.t, err)
	var rev []pki.Revoked
	for _, c := range revoked {
		rev = append(rev, pki.Revoked{Serial: c.SerialNumber, NotAfter: c.NotAfter, RevokedAt: now, Reason: pki.ReasonCessationOfOperation})
	}
	list, err := pki.CreateCRL(client, number, rev, now)
	must(n.t, err)
	svc, err := pki.CreateCRL(service, number, nil, now)
	must(n.t, err)
	b := &gatebundle.Bundle{Chain: []*x509.Certificate{server, service.Cert}, Key: k,
		Anchors: map[pki.AnchorName]*x509.Certificate{pki.AnchorService: service.Cert, pki.AnchorStoreClient: client.Cert},
		Lists:   map[pki.AnchorName][]byte{pki.AnchorService: svc, pki.AnchorStoreClient: list}}
	g, err := gatebundle.Write("/gate/store", b)
	must(n.t, err)
	n.untilGate(StoreGate, gate.RoleStore, g, materialDigest(b))
}

// untilGate waits until the gate's status shows generation g with digest,
// through the agent's own observation.
func (n *native) untilGate(v Volume, role gate.Role, g uint64, digest string) {
	n.t.Helper()
	deadline := time.Now().Add(testwait.Limit(n.t))
	for n.a.observe(context.Background(), v, role, g, digest) != nil {
		if time.Now().After(deadline) {
			n.t.Fatalf("%s never served generation %d", v, g)
		}
		// No sleep: each round is one status request.
	}
}

// gateTLS dials the store gate through the edge gate's route with leaf, as
// edge Dovecot does, and reads the store's greeting.
func (n *native) gateTLS(leaf *testPair) error {
	roots := x509.NewCertPool()
	roots.AddCert(n.anchor(pki.AnchorService).Cert)
	d := &net.Dialer{Timeout: testwait.Limit(n.t)}
	c, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(os.Getenv("NUNTIUS_EDGE_GATE"), "20000"), &tls.Config{
		ServerName: "s1.store.nuntius.internal", RootCAs: roots, MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key, Leaf: leaf.cert}}})
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(testwait.Limit(n.t)))
	l, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(l, "* OK") {
		return fmt.Errorf("greeting %q", l)
	}
	return nil
}

// selected: the session reaches the store (the edge has no mail storage).
func (n *native) selected(c *imapConn, what string) {
	n.t.Helper()
	if r := c.cmd("SELECT INBOX"); !strings.HasPrefix(r, "a OK") {
		n.t.Fatalf("%s: SELECT INBOX: %s", what, r)
	}
}

// edgeMaterialShape: the loaded set's client.pem is key first and its
// trust.pem holds the service anchor only.
func (n *native) edgeMaterialShape() {
	n.t.Helper()
	dir := filepath.Join(n.dir(EdgeDovecot), "sets", strconv.FormatUint(n.rec(EdgeDovecot).Set, 10))
	client, err := os.ReadFile(filepath.Join(dir, "client.pem"))
	must(n.t, err)
	trust, err := os.ReadFile(filepath.Join(dir, "trust.pem"))
	must(n.t, err)
	first, _ := pem.Decode(client)
	tb, rest := pem.Decode(trust)
	if first == nil || first.Type != "PRIVATE KEY" || tb == nil || !bytes.Equal(tb.Bytes, n.anchor(pki.AnchorService).Cert.Raw) || len(bytes.TrimSpace(rest)) != 0 {
		n.t.Fatal("edge set material: client.pem not key first or trust.pem not the service anchor alone")
	}
}

func pairPEM(t testing.TB, p *testPair) []byte {
	key, err := keyPEM(p.key)
	must(t, err)
	return append(key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.cert.Raw})...)
}

func parsePair(t testing.TB, raw []byte) *testPair {
	kb, rest := pem.Decode(raw)
	cb, _ := pem.Decode(rest)
	if kb == nil || cb == nil {
		t.Fatal("bad fixture pair")
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	must(t, err)
	c, err := x509.ParseCertificate(cb.Bytes)
	must(t, err)
	return &testPair{c, k.(*ecdsa.PrivateKey)}
}

func (n *native) step(v Volume, name string) error {
	// Each step is over a minute after the last one, also across phases, so
	// neither the reload spacing nor that of the forced closes holds it back.
	n.advance(reloadSpacing + time.Second)
	m, tr := n.material(v, name)
	return n.a.dovecotStep(context.Background(), v, m, tr, n.needs, n.a.journal.State().HighestGeneration, func() error { n.done++; return nil })
}

// advance moves the agent's clock ahead, for this phase and the later ones.
func (n *native) advance(d time.Duration) {
	path := filepath.Join(n.state, "skew")
	raw, err := os.ReadFile(path)
	if err != nil {
		raw = []byte("0")
	}
	skew, err := strconv.ParseInt(string(raw), 10, 64)
	must(n.t, err)
	skew += int64(d)
	n.skew.Store(skew)
	must(n.t, os.WriteFile(path, strconv.AppendInt(nil, skew, 10), 0o600))
}

// flat writes main's flat files into both volumes (N9).
func (n *native) flat() {
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		d, err := privatefile.OpenDovecot(n.dir(v))
		must(n.t, err)
		names := map[string][]byte{"trust.pem": []byte("flat\n"), "nuntius.conf": dovecotsetOldRendering(v)}
		if v == EdgeDovecot {
			names["client.pem"] = []byte("flat\n")
		} else {
			names["mail-crypt-private.pem"], names["mail-crypt-public.pem"] = []byte("flat\n"), []byte("flat\n")
		}
		for name, raw := range names {
			must(n.t, d.Write(name, raw, 0o440))
		}
		_ = d.Close()
	}
}

// dovecotsetOldRendering is main's flat nuntius.conf of the role.
func dovecotsetOldRendering(v Volume) []byte {
	if v == EdgeDovecot {
		return []byte("# Agent material interface; service activation is incomplete.\nssl_client_cert_file = /var/lib/nuntius/edge-dovecot/client.pem\nssl_client_key_file = /var/lib/nuntius/edge-dovecot/client.pem\nssl_client_ca_file = /var/lib/nuntius/edge-dovecot/trust.pem\n")
	}
	return []byte("# Agent material interface; full mail policy belongs to role configuration.\nmail_uid = 1000\nmail_gid = 1000\n")
}

func (n *native) noFlat(v Volume) {
	for _, name := range []string{"trust.pem", "client.pem", "mail-crypt-private.pem", "mail-crypt-public.pem"} {
		if _, err := os.Lstat(filepath.Join(n.dir(v), name)); !errors.Is(err, os.ErrNotExist) {
			n.t.Fatalf("%s: flat %s left", v, name)
		}
	}
}

// users writes the store's users and master files as the agent does.
func (n *native) users(addresses ...string) {
	d, err := privatefile.OpenDovecot(n.dir(StoreDovecot))
	must(n.t, err)
	defer func() { _ = d.Close() }()
	var b []byte
	for i, a := range addresses {
		b = userLine(b, desiredstate.User{ID: int64(i + 1), Address: a, Quota: 1 << 20})
	}
	must(n.t, d.Write("users", b, 0o440))
	must(n.t, d.Write("master", []byte("master:{PLAIN}"+n.master+"\n"), 0o440))
}

func (n *native) removeFromSet(v Volume, set uint64, name string) error {
	path := filepath.Join(n.dir(v), "sets", strconv.FormatUint(set, 10), name)
	info, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if err := os.Chmod(filepath.Dir(path), info.Mode().Perm()|0o200); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return os.Chmod(filepath.Dir(path), info.Mode().Perm())
}

// imapConn is one plain IMAP session.
type imapConn struct {
	t testing.TB
	c net.Conn
	r *bufio.Reader
}

func (n *native) dial(v Volume) *imapConn {
	c, err := n.tryDial(v)
	must(n.t, err)
	return c
}

// tryDial connects and reads the greeting.
func (n *native) tryDial(v Volume) (*imapConn, error) {
	c, err := net.DialTimeout("tcp", netip.AddrPortFrom(n.ips[v], 143).String(), testwait.Limit(n.t))
	if err != nil {
		return nil, err
	}
	ic := &imapConn{n.t, c, bufio.NewReader(c)}
	_ = c.SetDeadline(time.Now().Add(testwait.Limit(n.t)))
	if _, err := ic.r.ReadString('\n'); err != nil {
		_ = c.Close()
		return nil, err
	}
	return ic, nil
}

func (c *imapConn) line() string {
	l, err := c.r.ReadString('\n')
	must(c.t, err)
	return l
}

// cmd sends one tagged command and returns the tagged reply.
func (c *imapConn) cmd(s string) string {
	_, err := fmt.Fprintf(c.c, "a %s\r\n", s)
	must(c.t, err)
	for {
		if l := c.line(); strings.HasPrefix(l, "a ") {
			return l
		}
	}
}

func (c *imapConn) logout() {
	c.cmd("LOGOUT")
	if _, err := c.r.ReadString(0); err == nil {
		c.t.Fatal("data after LOGOUT")
	}
	_ = c.c.Close()
}

func (n *native) edgeSession(user string) *imapConn {
	c := n.dial(EdgeDovecot)
	if r := c.cmd(fmt.Sprintf("LOGIN %q %q", user, n.pass)); !strings.HasPrefix(r, "a OK") {
		n.t.Fatalf("edge login %s: %s", user, r)
	}
	return c
}

// storeMaster logs in as user with the master user (SASL PLAIN authzid),
// as the edge proxy does.
func (n *native) storeMaster(user string, ok bool) {
	n.t.Helper()
	c := n.dial(StoreDovecot)
	defer func() { _ = c.c.Close() }()
	r := c.cmd("AUTHENTICATE PLAIN " + base64.StdEncoding.EncodeToString([]byte(user+"\x00master\x00"+n.master)))
	if strings.HasPrefix(r, "a OK") != ok {
		n.t.Fatalf("store master login %s: %s, want ok=%v", user, r, ok)
	}
}

func (n *native) storeLogin(user, pass string, ok bool) {
	n.t.Helper()
	c := n.dial(StoreDovecot)
	defer func() { _ = c.c.Close() }()
	r := c.cmd(fmt.Sprintf("LOGIN %q %q", user, pass))
	if strings.HasPrefix(r, "a OK") != ok {
		n.t.Fatalf("store login %s: %s, want ok=%v", user, r, ok)
	}
}

// untilNoOld waits until edge Dovecot lists no old-generation session: the
// login process reports the closed session to anvil after the proxy closed
// the connection (logout reads to EOF first).
func (n *native) untilNoOld() {
	n.t.Helper()
	deadline := time.Now().Add(testwait.Limit(n.t))
	for {
		api, err := n.a.dovecotAPI(EdgeDovecot, n.pointerKey(EdgeDovecot))
		must(n.t, err)
		p := &apply{a: n.a, v: EdgeDovecot, api: api}
		st, err := p.classifySessions(context.Background(), "")
		if err == nil && st.err == nil && len(st.old) == 0 {
			return
		}
		if time.Now().After(deadline) {
			n.t.Fatalf("old session still listed: %+v %v", st, err)
		}
		// No sleep: each round is one who and one processStatus request.
	}
}
