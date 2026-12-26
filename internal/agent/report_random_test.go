package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	rng "crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"math/big"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/edge"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
)

// TestReportRandomInterleavings runs random sequences of whole passes (every
// writer, the report) against fakes of the gates, nuntius-edge, both Dovecots,
// Postfix and control, with a crash at every hook. reportModel is a second,
// separate statement of what each report must say: it looks at the volumes and
// the fakes and never at report.go. fakeControl refuses what the real Observe
// refuses (the database test runs that one). Every event must have met every
// state, or the test fails: a sequence nobody ran proves nothing. The sequences
// share nothing and run in parallel; each depends on its seed alone.
// NUNTIUS_REPORT_SEEDS raises the number of sequences.
func TestReportRandomInterleavings(t *testing.T) {
	seeds := uint64(40)
	if s := os.Getenv("NUNTIUS_REPORT_SEEDS"); s != "" {
		n, e := strconv.ParseUint(s, 10, 64)
		must(t, e)
		seeds = n
	}
	var mu sync.Mutex
	seen, failed := map[string]int{}, 0
	t.Run("sequences", func(t *testing.T) {
		for seed := uint64(1); seed <= seeds; seed++ {
			t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
				t.Parallel()
				own := map[string]int{}
				msg := randomReports(t, seed, own)
				mu.Lock()
				defer mu.Unlock()
				for k, n := range own {
					seen[k] += n
				}
				if msg != "" {
					failed++
					t.Error(msg)
				}
			})
		}
	})
	if failed > 0 {
		t.Fatalf("%d of %d seeds failed", failed, seeds)
	}
	for _, event := range reportEvents {
		for _, state := range reportStates {
			if seen[event+" in "+state] == 0 {
				t.Errorf("never reached: %s in state %s", event, state)
			}
		}
	}
	for _, hook := range reportHooks {
		if seen["crashed at "+hook] == 0 {
			t.Errorf("never crashed at %s", hook)
		}
	}
	for _, code := range []string{"", "not_ready", "apply_failed"} {
		for _, role := range []string{"edge", "edge-dovecot", "store"} {
			if seen[role+" reported "+strconv.Quote(code)] == 0 {
				t.Errorf("%s never reported %q", role, code)
			}
		}
	}
}

var (
	reportEvents = []string{"data G", "routes G", "edge set G", "store set G", "store gate", "edge gate", "edge loads", "edge refuses", "edge lies", "edge restart", "edge down", "dovecot restart", "dovecot stop", "dovecot refuses", "session", "banner", "postfix blocked", "postfix wiped", "replica wiped", "same G set", "store file", "agent restart", "crash", "lost request", "lost answer", "tick"}
	// reportStates: G complete everywhere; G pending; the edge service, a
	// Dovecot or the Postfix volume behind G; a gate that does not answer.
	reportStates = []string{"complete", "pending", "edge behind", "dovecot behind", "postfix behind", "gate down"}
	reportHooks  = []string{"store-gate/gate-written", "edge-gate/gate-written", "store-dovecot/data-written", "edge-replica/kicks-journaled", "edge-replica/kicks-written", "edge-replica/reserved", "edge-replica/renamed", "edge-replica/kicks-passed", "store-dovecot/pointer-renamed", "edge-dovecot/pointer-renamed", "store-dovecot/observed", "edge-dovecot/observed", "postfix/reserved", "postfix/generation-written", "report/rows-journaled", "report/sent"}
)

// fakeEdge is nuntius-edge's status: a replica is loaded only when the test
// says so. lie replaces the answer.
type fakeEdge struct {
	dir     string
	now     func() time.Time
	down    bool
	refusal string
	applied uint64
	sha     string
	lie     func(edge.Status) edge.Status
}

// load applies the replica on the volume, as the service's poll does.
func (f *fakeEdge) load() {
	raw, e := os.ReadFile(filepath.Join(f.dir, "replica.json"))
	var r struct {
		Generation uint64 `json:"generation"`
	}
	if e != nil || json.Unmarshal(raw, &r) != nil || r.Generation < f.applied {
		return
	}
	f.applied, f.sha, f.refusal = r.Generation, sum(raw), ""
}
func (f *fakeEdge) restart() { f.applied, f.sha, f.refusal = 0, "", "" }

// refuse: nuntius-edge refuses its identity only before it has a replica.
func (f *fakeEdge) refuse(code string) {
	if code == edge.RefusalIdentityRefused {
		f.restart()
	}
	f.refusal = code
}

func (f *fakeEdge) status(context.Context, string) (edge.Status, error) {
	if f.down {
		return edge.Status{}, ErrNotReady
	}
	st := edge.Status{Schema: 1, RefusalCode: f.refusal}
	if f.applied > 0 {
		g := f.applied
		st.AppliedGeneration, st.ReplicaSHA256, st.StoreDeadline = &g, f.sha, f.now().Add(time.Hour).UTC().Format(time.RFC3339)
	} else if st.RefusalCode == "" {
		st.RefusalCode = edge.RefusalWaiting
	}
	st.Ready = st.RefusalCode == ""
	if f.lie != nil {
		st = f.lie(st)
	}
	return st, nil
}

// fakeControl keeps what control accepted, with the rules of store.Observe.
type fakeControl map[string]agentprotocol.StatusRequest

func (c fakeControl) observe(r agentprotocol.StatusRequest) error {
	if e := agentprotocol.ValidateStatus(r); e != nil {
		return e
	}
	old := c[r.RoleDigest.Kind]
	if r.Generation < old.Generation {
		return errors.New("a lower generation")
	}
	for _, o := range old.Components {
		i := slices.IndexFunc(r.Components, func(n agentprotocol.Component) bool { return n.Name == o.Name })
		if i < 0 {
			return fmt.Errorf("%s is left out", o.Name)
		}
		n := r.Components[i]
		if n.Written < o.Written || n.Counter < o.Counter || o.Applied != nil && *n.Applied < *o.Applied {
			return fmt.Errorf("%s goes back", o.Name)
		}
		if n.Counter == o.Counter && n.SHA256 != o.SHA256 {
			return fmt.Errorf("%s has another digest under the same counter", o.Name)
		}
	}
	c[r.RoleDigest.Kind] = r
	return nil
}

// reportWorld is one server: its volumes, the fakes and the agent.
type reportWorld struct {
	t    *testing.T
	cfg  Config
	id   *identity
	a    *Agent
	now  time.Time
	g    int64
	logs *logBuffer
	pki  edgePKI
	dc   map[Volume]*fakeDovecot
	edge *fakeEdge
	gate map[Volume]bool
	// banner is per volume: Postfix's SMTP, each Dovecot's LMTP.
	banner map[Volume]bool
	cand   candidate // this G's, without the pass's own fields
	users  string
	files  string // Postfix's fixture file
	// server is the edge's public certificate file, nil without one.
	server []byte
	// rows is the source of the next G's replica, signed is every G's bytes.
	rows    edgereplica.Payload
	anchor  *pki.Anchor
	signed  map[int64][]byte
	crashAt string
	crashed string
	control fakeControl
	// send decides what happens to one request; "", "request" or "answer" is
	// lost.
	lose string
	// blocked makes every write of Postfix's generation fail.
	blocked bool
	model   *reportModel
}

func newReportWorld(t *testing.T) *reportWorld {
	w := &reportWorld{t: t, cfg: configFixture(t, []string{"edge", "store"}), now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), logs: &logBuffer{}, control: fakeControl{}, users: "users 0", files: "one"}
	w.cfg.Status[EdgeReplica] = "/edge-status"
	w.pki = newEdgePKI(t, w.now)
	w.dc, w.gate, w.banner = map[Volume]*fakeDovecot{}, map[Volume]bool{StoreGate: true, EdgeGate: true}, map[Volume]bool{Postfix: true, EdgeDovecot: true, StoreDovecot: true}
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		w.dc[v] = newFakeDovecot(w.cfg.Volumes[v], dovecotRole(v))
	}
	w.edge = &fakeEdge{dir: w.cfg.Volumes[EdgeReplica], now: func() time.Time { return w.now }}
	d, e := privatefile.Open(w.cfg.IdentityDir)
	must(t, e)
	leaf := gateLeaf(t, w.pki.service, w.now)
	w.id = &identity{dir: d, state: identityState{Version: 1, DeploymentID: strings.Repeat("ab", 16), ServerID: 1, Trust: []heldTrust{}}}
	for _, kind := range []string{"agent", "edge-dovecot", "store-gate"} {
		w.id.state.Keys = append(w.id.state.Keys, localKey{Kind: kind, Certificate: leaf.cert.Raw})
	}
	store := storeSet(t)
	w.cand = candidate{trust: []heldTrust{}, certificates: map[string][]byte{"agent": leaf.cert.Raw, "store-gate": leaf.cert.Raw}, storeSet: &store,
		gateBundle: &gatebundle.Bundle{Chain: []*x509.Certificate{leaf.cert, w.pki.service.cert}, Key: leaf.key, Anchors: map[pki.AnchorName]*x509.Certificate{pki.AnchorService: w.pki.service.cert}, Lists: map[pki.AnchorName][]byte{pki.AnchorService: edgePKI{client: w.pki.service, revoked: w.pki.revoked, number: new(int64)}.list(t, w.now)}}}
	w.model = &reportModel{w: w, rows: map[string]Floor{}, content: map[string]string{}, digests: map[string]string{}, gateG: map[Volume]int64{}, gateApplied: map[Volume]int64{}, sent: map[string]modelSent{}}
	w.rows, w.signed = replicaRows(w.cfg.EdgeGateIP), map[int64][]byte{}
	w.anchor, e = pki.NewAnchor(pki.AnchorStoreClient, bytes.Repeat([]byte{0xab}, 16), w.now)
	must(t, e)
	w.newEdgeSet()
	w.newG()
	w.reopen()
	t.Cleanup(func() { _ = w.a.journal.Close(); _ = w.a.staging.Close(); _ = d.Close() })
	return w
}

// gateLeaf is a store gate's server certificate.
func gateLeaf(t testing.TB, ca *testPair, now time.Time) *testPair {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rng.Reader)
	must(t, e)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"one.store.nuntius.internal"}}
	der, e := x509.CreateCertificate(rng.Reader, tpl, ca.cert, &k.PublicKey, ca.key)
	must(t, e)
	c, e := x509.ParseCertificate(der)
	must(t, e)
	return &testPair{c, k}
}

func (w *reportWorld) newEdgeSet() {
	m, tr := w.pki.set(w.t, w.now)
	leaf, e := lastCertificate(m.ClientPEM)
	must(w.t, e)
	w.cand.edgeSet, w.cand.edgeTrust = &m, tr
	w.cand.certificates = maps.Clone(w.cand.certificates)
	w.cand.certificates["edge-dovecot"] = leaf.Raw
	w.cand.edgeNeeds = *w.pki.needs(w.t, w.now)
	w.public(w.server)
}

// public gives the edge set another public certificate, at the same G.
func (w *reportWorld) public(server []byte) {
	w.t.Helper()
	m := *w.cand.edgeSet
	w.server, m.ServerPEM, w.cand.edgeNeeds.server = server, server, nil
	if server != nil {
		leaf, e := firstCertificate(server)
		must(w.t, e)
		w.cand.edgeNeeds.server = leaf
	}
	w.cand.edgeSet = &m
}

func (w *reportWorld) newG() {
	w.g++
	w.signed[w.g], w.cand.users = w.sign(w.g, w.rows)
	w.cand.routes = []byte(w.routes())
	w.cand.routeDigest = sum(w.cand.routes)
	w.cand.materialDigest = materialDigest(w.cand.gateBundle)
	w.cand.manifest = agentprotocol.Manifest{Generation: w.g, Bundles: []agentprotocol.Bundle{
		{Kind: "agent", SHA256: sum(fmt.Appendf(nil, "agent %d", w.g))}, {Kind: "edge", SHA256: sum(w.replica())},
		{Kind: "edge-dovecot", SHA256: sum(fmt.Appendf(nil, "edge-dovecot %d", w.g))}, {Kind: "store", SHA256: sum(fmt.Appendf(nil, "store %d", w.g))}}}
}
func (w *reportWorld) replica() []byte { return w.signed[w.g] }

// sign makes a real replica of rows, as control does, and its user index.
func (w *reportWorld) sign(g int64, rows edgereplica.Payload) ([]byte, *edgereplica.UserIndex) {
	w.t.Helper()
	der, e := pki.CreateCRL(w.anchor, g, nil, w.now)
	must(w.t, e)
	rows.Role.StoreClientMaterial = edgereplica.Material{Generation: uint64(g), AnchorDER: base64.StdEncoding.EncodeToString(w.anchor.Cert.Raw), CRLDER: base64.StdEncoding.EncodeToString(der)} // #nosec G115 -- a test's small G.
	id := edgereplica.Identity{DeploymentID: w.id.state.DeploymentID, EdgeServerID: 1, EdgeGateIP: w.cfg.EdgeGateIP}
	raw, e := edgereplica.Encode(id, uint64(g), rows, w.now) // #nosec G115 -- a test's small G.
	must(w.t, e)
	info, e := edgereplica.Inspect(raw, id, w.now)
	must(w.t, e)
	return raw, info.Users
}

// replicaRows are four mailboxes of one domain on one store.
func replicaRows(edgeGate string) edgereplica.Payload {
	ip, port := "10.8.0.21", 20000
	p := edgereplica.Payload{Groups: []edgereplica.Group{{ID: 1, Name: "customer"}}, Domains: []edgereplica.Domain{{ID: 1, GroupID: 1, Name: "example.test", Active: true}}, AliasDomains: []edgereplica.AliasDomain{},
		Stores:  []edgereplica.Store{{ID: 1, ServerID: 1, GateName: "one.store.nuntius.internal", GateIPv4: &ip, EgressPort: &port, State: "active"}},
		Aliases: []edgereplica.Alias{}, SendAs: []edgereplica.SendAs{},
		Role: edgereplica.Role{EdgeGateIPv4: edgeGate, MasterUser: "nuntius-master", MasterPassword: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}}.WithoutSending()
	for i, local := range []string{"a", "b", "c", "d"} {
		p.Mailboxes = append(p.Mailboxes, edgereplica.Mailbox{ID: int64(i + 1), DomainID: 1, LocalPart: local, StoreID: 1, PasswordHash: testHash(0), IMAP: true, POP3: true, SMTP: true, State: "active"})
	}
	return p
}

// testHash is the stored form of a synthetic password hash.
func testHash(n int) string {
	return "{SSHA256}" + base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint64(make([]byte, 28), uint64(n))) // #nosec G115 -- a test's small number.
}
func (w *reportWorld) routes() string {
	if len(w.cand.routes) == 0 {
		return "routes 0"
	}
	return string(w.cand.routes)
}

// reopen is an agent restart: memory is lost, the volumes, the journal and the
// identity stay.
func (w *reportWorld) reopen() {
	if w.a != nil {
		must(w.t, w.a.journal.Close())
		must(w.t, w.a.staging.Close())
	}
	j, e := OpenJournal(w.cfg.JournalDir, w.id.state.DeploymentID, 1)
	must(w.t, e)
	staging, e := privatefile.Open(w.cfg.StagingDir)
	must(w.t, e)
	w.a = &Agent{cfg: w.cfg, id: w.id, journal: j, staging: staging, now: func() time.Time { return w.now },
		postfixFiles: []postfixFile{{"tls.pem", func(*candidate) ([]byte, error) { return []byte(w.files), nil }}}}
	w.a.opt = Options{
		Wait:       func(_ context.Context, d time.Duration) error { w.now = w.now.Add(d); return nil },
		DovecotAPI: func(v Volume, key string) (DovecotAPI, error) { return w.dc[v].API(v, key) },
		Greeting:   w.greet, Observe: w.observe, EdgeStatus: w.edge.status,
		Banner: func(_ context.Context, v Volume) error {
			if !w.banner[v] {
				return errBanner
			}
			return nil
		},
		Log: slog.New(slog.NewTextHandler(w.logs, nil)),
	}
	w.a.send = w.send
	w.a.hook = func(v Volume, step string) error {
		at := string(v) + "/" + step
		if at == w.crashAt {
			w.crashAt, w.crashed = "", at
		}
		w.model.step(at, w.crashed != "")
		if at == "postfix/reserved" && w.blocked && w.crashed == "" {
			must(w.t, os.Mkdir(w.blocker(), 0o700))
		}
		if w.crashed != "" {
			return errCrash
		}
		return nil
	}
	w.model.restart()
}

// blocker is a directory in the way of generation's temporary file.
func (w *reportWorld) blocker() string {
	return filepath.Join(w.cfg.Volumes[Postfix], "generation.tmp")
}

func (w *reportWorld) greet(ctx context.Context, v Volume) (dovecotapi.Greeting, error) {
	return w.dc[v].Greeting(ctx, v)
}

// observe is a gate that shows what is on its volume, if it is up.
func (w *reportWorld) observe(_ context.Context, path string) (gate.Status, error) {
	v, st := EdgeGate, gate.Status{Schema: 1, Role: gate.RoleEdge, Ready: true}
	if path == w.cfg.Status[StoreGate] {
		v = StoreGate
		st.Role, st.MaterialSHA256 = gate.RoleStore, w.cand.materialDigest
	} else {
		raw, _ := os.ReadFile(filepath.Join(w.cfg.Volumes[v], "egress.json"))
		st.RoutesSHA256 = sum(raw)
	}
	w.model.asked[v] = true
	n, e := gatebundle.ReadGeneration(w.cfg.Volumes[v])
	if e != nil || !w.gate[v] {
		return st, ErrNotReady
	}
	st.AppliedGeneration = &n
	w.model.shown[v] = n
	if w.model.gateG[v] == w.g {
		w.model.gateApplied[v] = w.g
	}
	return st, nil
}

func (w *reportWorld) send(_ context.Context, r agentprotocol.StatusRequest) error {
	lose := w.lose
	w.lose = ""
	w.model.report(r)
	if lose == "request" {
		w.model.lost = true
		return errTransport
	}
	if e := w.control.observe(r); e != nil {
		w.model.fail("control refuses %s at G=%d: %v", r.RoleDigest.Kind, r.Generation, e)
		return errChanged
	}
	if lose == "answer" {
		w.model.lost = true
		return errTransport
	}
	w.model.accepted(r)
	return nil
}

// pass is one Reconcile without the transport and the bundle validation: the
// early kick pass, then the writers, the late kick pass and the report.
func (w *reportWorld) pass() error {
	w.crashed = ""
	w.model.begin()
	c := w.cand
	c.postfixSet = nil
	must(w.t, w.a.clearStaging())
	for name, raw := range map[string]string{"edge.json": string(w.replica()), "store-users": w.users, "store-master": "master"} {
		must(w.t, w.a.staging.Write(name, []byte(raw), 0o600))
	}
	must(w.t, w.a.buildPostfixSet(&c))
	e := w.a.kickPass(context.Background())
	if e == nil {
		e = w.a.applyCandidate(context.Background(), &c)
	}
	_ = unix.Rmdir(w.blocker())
	w.model.end(e)
	return e
}

// reportModel says what every report must be. It keeps the rows a report
// carried or the agent journaled, from the hooks and the volumes alone.
type reportModel struct {
	w    *reportWorld
	rows map[string]Floor // by role/component
	// content and digests are the two directions of "one digest, one content
	// of a Dovecot volume": content by digest and digest by content.
	content, digests map[string]string
	// gateG is the G whose files the agent finished writing, gateApplied the
	// G the gate showed.
	gateG, gateApplied map[Volume]int64
	shown              map[Volume]uint64
	asked              map[Volume]bool
	sameG              bool // the pass began with this G complete
	dataG, replicaG    int64
	data               int
	reserved           uint64 // the replica's counter
	collected          bool
	want               map[string]modelReport
	got                []string
	lost               bool
	sent               map[string]modelSent
	broken             string
}
type modelSent struct {
	at      time.Time
	g       int64
	rows    []agentprotocol.Component
	healthy bool
}
type modelReport struct {
	components []agentprotocol.Component
	code       string
}

func (m *reportModel) fail(format string, args ...any) {
	if m.broken == "" {
		m.broken = fmt.Sprintf(format, args...)
	}
}
func (m *reportModel) restart() { m.sent = map[string]modelSent{} }
func (m *reportModel) begin() {
	m.shown, m.collected, m.got, m.lost, m.data = map[Volume]uint64{}, false, nil, false, 0
	m.asked = map[Volume]bool{}
	s := m.w.a.journal.State()
	m.sameG = s.HighestGeneration == m.w.g && s.PendingGeneration == 0
}

// step follows the durable steps. A write whose step is followed by a crash is
// not journaled and does not count.
func (m *reportModel) step(at string, crash bool) {
	switch at {
	case "store-gate/gate-written", "edge-gate/gate-written":
		v := Volume(strings.TrimSuffix(at, "/gate-written"))
		m.gateApplied[v] = 0 // a new number: the gate has to show it
		if !crash {
			m.gateG[v] = m.w.g
		}
	case "store-dovecot/data-written":
		m.data++
		switch {
		case crash:
			m.dataG = 0 // the files are of two generations, or not journaled
		case m.data == 2:
			m.dataG = m.w.g
		}
	case "edge-replica/reserved":
		m.reserved = max(m.reserved+1, uint64(m.w.g)) // #nosec G115 -- a test's small G.
	case "edge-replica/renamed":
		if !crash {
			m.replicaG = m.w.g
		}
	case "report/rows-journaled":
		m.collect()
	}
}

// next is the monotone rule in its own words.
func (m *reportModel) next(key string, written, applied int64, counter uint64, sha string) {
	old := m.rows[key]
	if counter == 0 { // the agent's own counter: one step per change
		counter = old.Counter
		if sha != old.SHA256 {
			counter++
		}
	}
	if applied < old.Applied {
		applied = old.Applied
	}
	if applied > 0 || key == postfixFloor {
		m.rows[key] = Floor{written, applied, counter, sha}
	}
}

func (m *reportModel) file(v Volume, name string) []byte {
	raw, _ := os.ReadFile(filepath.Join(m.w.cfg.Volumes[v], name))
	return raw
}

// collect computes every role's report from the volumes and the fakes.
func (m *reportModel) collect() {
	if m.collected {
		return
	}
	m.collected = true
	w, g := m.w, m.w.g
	healthy := map[string]bool{}
	failed := map[string]bool{}
	m.next("agent/agent", g, g, uint64(g), w.cand.manifest.Bundles[0].SHA256) // #nosec G115 -- a test's small G.
	healthy["agent/agent"] = w.a.journal.State().PendingGeneration == 0
	for v, key := range map[Volume]string{StoreGate: "store/store-gate", EdgeGate: "edge/edge-gate"} {
		n, _ := gatebundle.ReadGeneration(w.cfg.Volumes[v])
		if m.gateG[v] == g {
			applied, sha := int64(0), w.cand.materialDigest
			if v == EdgeGate {
				sha = sum(m.file(v, "egress.json"))
			}
			if m.gateApplied[v] == g { // maybe in a pass that then crashed
				applied = g
			}
			m.next(key, g, applied, n, sha)
		}
		healthy[key] = m.shown[v] == n && n > 0
	}
	// edge
	key, e := "edge/edge", w.edge
	honest := e.lie == nil && !e.down
	replica := m.file(EdgeReplica, "replica.json")
	if m.replicaG == g {
		applied := m.rows[key].Applied
		if honest {
			applied = max(applied, int64(e.applied)) // #nosec G115 -- a test's small G.
		}
		m.next(key, g, applied, m.reserved, sum(w.replica()))
		healthy[key] = honest && e.applied == uint64(g) && e.refusal == "" && bytes.Equal(replica, w.replica()) // #nosec G115 -- a test's small G.
	} else if old, ok := m.rows[key]; ok && honest && int64(e.applied) <= old.Written { // #nosec G115 -- a test's small G.
		m.next(key, old.Written, int64(e.applied), old.Counter, old.SHA256) // #nosec G115 -- a test's small G.
	}
	// As for a Dovecot's status below, the model takes the outcome of the kick
	// pass from the agent; revocation_pass_test.go says what it must be.
	kicks := w.a.kickCause(w.a.journal.State().Revocation) != ""
	healthy[key] = healthy[key] && !kicks
	failed["edge"] = kicks || honest && (e.refusal == edge.RefusalCandidateRefused || e.refusal == edge.RefusalIdentityRefused)
	// postfix: the number and the file on the volume are the last thing written
	n, _ := strconv.ParseUint(strings.TrimSpace(string(m.file(Postfix, "generation"))), 10, 64)
	complete := string(m.file(Postfix, "tls.pem")) == w.files && n > 0 && w.a.journal.State().Volumes[Postfix].Reserved == n
	if complete {
		m.next(postfixFloor, g, 0, n, postfixSetDigest([]postfixContent{{"tls.pem", []byte(w.files)}}))
	}
	healthy[postfixFloor] = complete && w.banner[Postfix]
	// dovecot
	for v, kind := range map[Volume]string{EdgeDovecot: "edge-dovecot", StoreDovecot: "store"} {
		m.dovecot(v, kind+"/dovecot", healthy)
		failed[kind] = w.a.DovecotStatus(v).Code == DovecotApplyFailed
	}
	m.want = map[string]modelReport{}
	for kind, names := range map[string][]string{"agent": {"agent"}, "edge": {"edge-gate", "edge", "postfix"}, "edge-dovecot": {"dovecot"}, "store": {"store-gate", "dovecot"}} {
		var r modelReport
		ok := true
		for _, name := range names {
			row, held := m.rows[kind+"/"+name]
			good := held && healthy[kind+"/"+name]
			ok = ok && good && row.Written == g && (name == "postfix" || row.Applied == g)
			if held {
				c := agentprotocol.Component{Name: name, Written: row.Written, Counter: row.Counter, SHA256: row.SHA256, Healthy: good}
				if name != "postfix" {
					c.Applied = &row.Applied
				}
				r.components = append(r.components, c)
			}
		}
		switch {
		case failed[kind]:
			r.code = "apply_failed"
		case !ok:
			r.code = "not_ready"
		}
		m.want[kind] = r
	}
}

// dovecot: the row describes the volume. The digest must name its content and
// nothing else; what the digest is made of is not the model's business.
func (m *reportModel) dovecot(v Volume, key string, healthy map[string]bool) {
	w := m.w
	ptr, e := dovecotset.ParsePointer(dovecotRole(v), m.file(v, "nuntius.conf"))
	if e != nil || v == StoreDovecot && m.dataG != w.g {
		return
	}
	set := filepath.Join("sets", strconv.FormatUint(ptr.Set, 10))
	content, current, waits := "", false, false
	if v == EdgeDovecot {
		content = string(m.file(v, filepath.Join(set, "client.pem")))
		current = content == string(w.cand.edgeSet.ClientPEM)
		// The public certificate is not G's. A new one may wait for sessions as
		// long as the loaded one is good for more than three days.
		server := m.file(v, filepath.Join(set, "server.pem"))
		content += string(server)
		if w.server != nil && !bytes.Equal(server, w.server) {
			waits = true
			if len(server) != 0 {
				loaded, e := firstCertificate(server)
				must(w.t, e)
				waits = loaded.NotAfter.Sub(w.now) <= 72*time.Hour
			}
		}
	} else {
		private := m.file(v, filepath.Join(set, "mail-crypt-private.pem"))
		users, master := string(m.file(v, "users")), string(m.file(v, "master"))
		current = bytes.Equal(private, w.cand.storeSet.CryptPrivatePEM) && users == w.users && master == "master"
		content = string(private) + users + master
	}
	journaled := w.a.journal.State().Floors[key].SHA256
	old := m.rows[key]
	shown := w.dc[v].up && w.dc[v].marker == ptr.Marker
	written, applied := old.Written, old.Applied
	if current {
		written = w.g
		if shown {
			applied = w.g
		}
	}
	if applied > 0 {
		if m.content[journaled] == "" && m.digests[content] == "" {
			m.content[journaled], m.digests[content] = content, journaled
		}
		if m.content[journaled] != content || m.digests[content] != journaled {
			m.fail("%s: digest %.8s does not name what is on the volume", key, journaled)
		}
		m.next(key, written, applied, 0, m.digests[content])
	}
	// A row that says G while the volume does not is never healthy.
	healthy[key] = shown && w.a.DovecotStatus(v).Healthy && w.banner[v] && (current || old.Written < w.g) && (!waits || !current)
}

// report compares one request.
func (m *reportModel) report(r agentprotocol.StatusRequest) {
	m.collect()
	kind := r.RoleDigest.Kind
	m.got = append(m.got, kind)
	want := m.want[kind]
	i := slices.IndexFunc(m.w.cand.manifest.Bundles, func(b agentprotocol.Bundle) bool { return b.Kind == kind })
	if r.Version != 1 || r.Generation != m.w.g || r.RoleDigest.SHA256 != m.w.cand.manifest.Bundles[i].SHA256 || r.ErrorCode != want.code || r.Healthy != (want.code == "") || !sameComponents(r.Components, want.components, true) {
		got, _ := json.Marshal(r)
		exp, _ := json.Marshal(want.components)
		m.fail("%s at G=%d says %s, want %q %s", kind, m.w.g, got, want.code, exp)
	}
}

func (m *reportModel) accepted(r agentprotocol.StatusRequest) {
	m.sent[r.RoleDigest.Kind] = modelSent{m.w.now, r.Generation, r.Components, r.Healthy}
}

func sameComponents(a, b []agentprotocol.Component, health bool) bool {
	return slices.EqualFunc(a, b, func(x, y agentprotocol.Component) bool {
		if (x.Applied == nil) != (y.Applied == nil) || x.Applied != nil && *x.Applied != *y.Applied {
			return false
		}
		return x.Name == y.Name && x.Written == y.Written && x.Counter == y.Counter && x.SHA256 == y.SHA256 && (!health || x.Healthy == y.Healthy)
	})
}

// end checks a finished pass: who reported, the journaled rows, the result.
func (m *reportModel) end(e error) {
	if m.w.crashed != "" {
		if !errors.Is(e, errCrash) {
			m.fail("the crash at %s was swallowed: %v", m.w.crashed, e)
		}
		return
	}
	if e != nil && !errors.Is(e, ErrNotReady) && !errors.Is(e, errTransport) {
		m.fail("the pass returned %v", e)
		return
	}
	m.collect()
	if m.sameG && (!m.asked[StoreGate] || !m.asked[EdgeGate]) {
		m.fail("not both gates were asked: %v", m.asked)
	}
	// all: healthy in this pass; reported: in each role's last report. Between
	// two reports the services are not asked, so reported alone may give nil.
	all, reported := true, true
	for kind, want := range m.want {
		last := m.sent[kind]
		reported = reported && last.healthy && last.g == m.w.g
		sent := slices.Contains(m.got, kind)
		if len(want.components) == 0 {
			all, reported = false, false
			if sent {
				m.fail("%s sent an empty report", kind)
			}
			continue
		}
		all = all && want.code == ""
		if !sent && (last.g != m.w.g || !sameComponents(last.rows, want.components, false) || m.w.now.Sub(last.at) >= 30*time.Second || m.w.now.Before(last.at)) {
			m.fail("%s did not report", kind)
		}
	}
	if len(m.got) > len(m.want) {
		m.fail("more than one report per role: %v", m.got)
	}
	if got := m.w.a.journal.State().Floors; !maps.Equal(got, m.rows) {
		m.fail("journaled rows %+v, want %+v", got, m.rows)
	}
	switch {
	case m.lost && !errors.Is(e, errTransport), !m.lost && all && reported && e != nil, !m.lost && !reported && !errors.Is(e, ErrNotReady):
		m.fail("the pass returned %v; lost %v, all healthy %v, reported %v", e, m.lost, all, reported)
	}
}

// states names what holds before an event; more than one may.
func (w *reportWorld) states() []string {
	s := w.a.journal.State()
	var out []string
	if s.PendingGeneration != 0 || s.HighestGeneration != w.g {
		out = append(out, "pending")
	}
	if w.edge.down || w.edge.applied != uint64(w.g) { // #nosec G115 -- a test's small G.
		out = append(out, "edge behind")
	}
	if s.Floors["store/dovecot"].Applied != w.g || s.Floors["edge-dovecot/dovecot"].Applied != w.g {
		out = append(out, "dovecot behind")
	}
	if s.Floors[postfixFloor].Written != w.g || !w.a.postfix.complete {
		out = append(out, "postfix behind")
	}
	if !w.gate[StoreGate] || !w.gate[EdgeGate] {
		out = append(out, "gate down")
	}
	if out == nil {
		out = append(out, "complete")
	}
	return out
}

func randomReports(t *testing.T, seed uint64, seen map[string]int) string {
	r := rand.New(rand.NewPCG(seed, 41)) // #nosec G404 -- a reproducible test.
	w := newReportWorld(t)
	var trace []string
	pass := func() string {
		lose := w.lose
		e := w.pass()
		if w.crashed != "" {
			seen["crashed at "+w.crashed]++
			trace = append(trace, "crashed at "+w.crashed)
			w.reopen()
		}
		for kind := range w.model.sent {
			seen[kind+" reported "+strconv.Quote(w.control[kind].ErrorCode)]++
		}
		w.now = w.now.Add(5 * time.Second)
		if w.model.broken != "" {
			return fmt.Sprintf("%s; lose %q, result %v; trace %v", w.model.broken, lose, e, trace)
		}
		return ""
	}
	// Half the sequences start with everything up, half with nothing.
	if r.IntN(2) == 0 {
		if msg := pass(); msg != "" {
			return msg
		}
		for _, d := range w.dc {
			d.Start()
		}
		w.edge.load()
	}
	settle := func() {
		w.gate[StoreGate], w.gate[EdgeGate] = true, true
		w.edge.down, w.edge.lie, w.edge.refusal, w.lose = false, nil, "", ""
		for v := range w.banner {
			w.banner[v] = true
		}
		w.blocked = false
		for _, d := range w.dc {
			d.refuse, d.hold, d.heldConf = false, false, nil
			d.CloseAll()
			d.Start()
		}
	}
	// Events come from shuffled decks, so each sequence has every event; the
	// crash hooks go round over the sequences.
	var deck []string
	crashes := int(seed) * 2 // #nosec G115 -- a test's small number.
	for range 45 {
		if len(deck) == 0 {
			deck = slices.Clone(reportEvents)
			r.Shuffle(len(deck), func(i, j int) { deck[i], deck[j] = deck[j], deck[i] })
		}
		event := deck[0]
		deck = deck[1:]
		if r.IntN(12) == 0 {
			// Back to a complete G, so events meet that state often enough.
			settle()
			trace = append(trace, "settle")
			for range 3 {
				w.now = w.now.Add(reloadSpacing)
				if msg := pass(); msg != "" {
					return msg
				}
				w.edge.load()
			}
			if msg := pass(); msg != "" {
				return msg
			}
		}
		for _, state := range w.states() {
			seen[event+" in "+state]++
		}
		trace = append(trace, event)
		v := []Volume{EdgeDovecot, StoreDovecot}[r.IntN(2)]
		switch event {
		case "data G", "routes G", "edge set G", "store set G":
			switch event {
			case "data G":
				if r.IntN(3) > 0 {
					w.users = fmt.Sprintf("users %d", w.g)
					w.rows.Mailboxes = slices.Clone(w.rows.Mailboxes)
					w.rows.Mailboxes[r.IntN(4)].PasswordHash = testHash(int(w.g))
				}
			case "routes G":
				w.cand.routes = fmt.Appendf(nil, "routes %d", w.g)
			case "edge set G":
				w.newEdgeSet()
			case "store set G":
				m := storeSet(t)
				w.cand.storeSet = &m
			}
			if r.IntN(4) == 0 {
				w.files = fmt.Sprintf("tls %d", w.g)
			}
			w.newG()
		case "store gate":
			w.gate[StoreGate] = !w.gate[StoreGate]
		case "edge gate":
			w.gate[EdgeGate] = !w.gate[EdgeGate]
		case "edge loads":
			w.edge.down = false
			w.edge.load()
		case "edge refuses":
			codes := []string{edge.RefusalCandidateRefused, edge.RefusalIdentityRefused, edge.RefusalExpired, edge.RefusalWaiting, edge.RefusalStopped}
			w.edge.refuse(codes[r.IntN(len(codes))])
		case "edge lies":
			if w.edge.lie = nil; r.IntN(3) > 0 {
				lie := edgeLies[r.IntN(len(edgeLies))]
				w.edge.lie = func(st edge.Status) edge.Status { return lie(st, uint64(w.g)) } // #nosec G115 -- a test's small G.
			}
		case "edge restart":
			w.edge.restart()
		case "edge down":
			w.edge.down = !w.edge.down
		case "dovecot restart":
			w.dc[v].heldConf = nil
			w.dc[v].Start()
		case "dovecot stop":
			w.dc[v].Stop()
		case "dovecot refuses":
			w.dc[v].refuse = !w.dc[v].refuse
		case "session":
			if w.dc[v].up {
				w.dc[v].Open([]string{"a", "b", "c", "d"}[r.IntN(4)]+"@example.test", "192.0.2.1")
			}
		case "banner":
			p := []Volume{Postfix, EdgeDovecot, StoreDovecot}[r.IntN(3)]
			w.banner[p] = !w.banner[p]
		case "postfix blocked":
			if w.blocked = !w.blocked; w.blocked {
				w.files = fmt.Sprintf("blocked %d", w.g) // forces a write
			}
		case "postfix wiped":
			for _, name := range []string{"generation", "tls.pem"} {
				if e := os.Remove(filepath.Join(w.cfg.Volumes[Postfix], name)); e != nil && !errors.Is(e, fs.ErrNotExist) {
					must(t, e)
				}
			}
		case "replica wiped":
			for _, name := range []string{"replica.json", "identity.json"} {
				if e := os.Remove(filepath.Join(w.cfg.Volumes[EdgeReplica], name)); e != nil && !errors.Is(e, fs.ErrNotExist) {
					must(t, e)
				}
			}
		case "same G set":
			switch {
			case v == StoreDovecot:
				m := storeSet(t)
				w.cand.storeSet = &m
			case r.IntN(3) == 0:
				w.newEdgeSet()
			case r.IntN(4) == 0:
				w.public(nil)
			default:
				end := w.now.Add([]time.Duration{60 * time.Hour, 80 * 24 * time.Hour}[r.IntN(2)])
				w.public((&candidate{public: tlsActiveUntil(t, 1, end)}).serverPEM())
			}
		case "store file":
			if w.model.dataG > 0 {
				replaceFile(t, w.cfg.Volumes[StoreDovecot], "users", fmt.Sprintf("foreign %d", w.g), 0o440)
			}
		case "agent restart":
			w.reopen()
		case "crash":
			// It stays armed until a pass comes by.
			w.crashAt = reportHooks[crashes%len(reportHooks)]
			crashes++
		case "lost request":
			w.lose = "request"
		case "lost answer":
			w.lose = "answer"
		case "tick":
			w.now = w.now.Add(time.Duration(r.IntN(70)) * time.Second)
		}
		if msg := pass(); msg != "" {
			return msg
		}
	}
	// Everything up again: every role becomes healthy, and stays so.
	settle()
	w.crashAt = ""
	w.reopen()
	w.newG()
	trace = append(trace, "end")
	var e error
	for range 6 {
		w.now = w.now.Add(reloadSpacing)
		if msg := pass(); msg != "" {
			return msg
		}
		w.edge.load()
	}
	if e = w.pass(); e != nil || w.model.broken != "" {
		return fmt.Sprintf("no healthy end: %v %s; trace %v\n%s", e, w.model.broken, trace, w.logs.b.String())
	}
	return ""
}

// edgeLies are answers a compromised nuntius-edge may give that the agent can
// tell are false. A lie about an older G is out of its reach: it can only
// raise applied up to written (docs/development/agent.md).
var edgeLies = []func(st edge.Status, g uint64) edge.Status{
	func(st edge.Status, g uint64) edge.Status { // a newer G than any
		g++
		st.AppliedGeneration, st.ReplicaSHA256 = &g, zeroMarker+zeroMarker
		return st
	},
	func(st edge.Status, _ uint64) edge.Status { // ready without a generation
		st.Ready, st.RefusalCode, st.AppliedGeneration, st.ReplicaSHA256 = true, "", nil, ""
		return st
	},
	func(st edge.Status, _ uint64) edge.Status { // an unknown code
		st.Ready, st.RefusalCode = false, "fine"
		return st
	},
	func(st edge.Status, _ uint64) edge.Status { // ready with a past deadline
		if st.Ready {
			st.StoreDeadline = "2026-01-01T00:00:00Z"
		} else {
			st.Schema = 2
		}
		return st
	},
}
