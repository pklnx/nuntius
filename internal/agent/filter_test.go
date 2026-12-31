package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

func init() { filterGroup = os.Getgid() }

// pass is one whole pass. The Dovecots of the fixture never answer, so a good one
// ends with ErrNotReady, with this generation in the journal and on the edge.
func (f *producerFixture) pass(what string) State {
	f.t.Helper()
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) || errors.Is(e, ErrRecovery) || errors.Is(e, ErrPublication) {
		f.t.Fatalf("%s: %v", what, e)
	}
	pub, e := f.p.Current(f.ctx)
	must(f.t, e)
	s := f.a.journal.State()
	if s.HighestGeneration != pub.Generation || s.PendingGeneration != 0 || !s.Volumes[EdgeGate].Applied || !s.Volumes[StoreGate].Applied {
		f.t.Fatalf("%s: the journal has generation %d of %d, pending %d", what, s.HighestGeneration, pub.Generation, s.PendingGeneration)
	}
	raw, e := os.ReadFile(filepath.Join(f.cfg.Volumes[EdgeReplica], "replica.json"))
	must(f.t, e)
	var env edgereplica.Envelope
	must(f.t, json.Unmarshal(raw, &env))
	if env.Generation != uint64(pub.Generation) {
		f.t.Fatalf("%s: the edge has generation %d of %d", what, env.Generation, pub.Generation)
	}
	return s
}

func (f *producerFixture) manifest() agentprotocol.Manifest {
	f.t.Helper()
	raw, e := f.a.manifest(f.ctx)
	must(f.t, e)
	var m agentprotocol.Manifest
	must(f.t, json.Unmarshal(raw, &m))
	return m
}

func digestOf(s State, kind string) string {
	for _, r := range s.Digests {
		if r.Kind == kind {
			return r.SHA256
		}
	}
	return ""
}

// change makes a new generation.
func (f *producerFixture) change(group string) {
	f.t.Helper()
	_, e := f.st.CreateGroup(f.ctx, group)
	must(f.t, e)
	f.publish()
}

// Control has the role filter for this server and the agent has not. The digest of
// that bundle is noted all the same: a later different one at the same generation is
// a rollback of control. Edge and store go on over a restart and new generations.
func TestAgentWithoutRoleFilter(t *testing.T) {
	t.Parallel()
	f := newRoleFixture(t, []string{"control", "edge", "store", "filter"})
	f.provision()
	logs, e := f.reopen()
	must(t, e)
	held := digestOf(f.pass("first pass"), "filter")
	f.pass("second pass")
	if held == "" || logs.count("COMPOSE_PROFILES has not") != 1 {
		t.Fatalf("digest %q, log:\n%s", held, logs.text())
	}

	// The journal of a release that did not note it, at the same generation.
	s := f.a.journal.state
	s.Digests = s.Digests[:len(s.Digests)-1]
	must(t, f.a.journal.save(s))
	_, e = f.reopen()
	must(t, e)
	if got := digestOf(f.pass("after the update of the agent"), "filter"); got != held {
		t.Fatalf("digest %q, want %q", got, held)
	}
	f.change("acme")
	if got := digestOf(f.pass("next generation"), "filter"); got == "" || got == held {
		t.Fatalf("digest %q after %q", got, held)
	}
	f.change("other")
	_, e = f.reopen()
	must(t, e)
	f.pass("restart and next generation")

	filter := slices.IndexFunc(f.manifest().Bundles, func(b agentprotocol.Bundle) bool { return b.Kind == "filter" })
	if filter < 0 {
		t.Fatal("control does not name the bundle filter")
	}
	check := func(what string, ok bool, change func(m *agentprotocol.Manifest)) {
		t.Helper()
		m := f.manifest()
		change(&m)
		raw, e := json.Marshal(m)
		must(t, e)
		if _, e = f.a.validateManifest(raw); (e == nil) != ok || errors.Is(e, ErrControlRollback) != (what == "another digest") {
			t.Errorf("%s: %v, want accepted: %v", what, e, ok)
		}
	}
	check("unchanged", true, func(*agentprotocol.Manifest) {})
	check("left out", true, func(m *agentprotocol.Manifest) { m.Bundles = slices.Delete(m.Bundles, filter, filter+1) })
	check("filter twice", false, func(m *agentprotocol.Manifest) { m.Bundles = append(m.Bundles, m.Bundles[filter]) })
	check("filter without bytes", false, func(m *agentprotocol.Manifest) { m.Bundles[filter].Bytes = 0 })
	check("filter too large", false, func(m *agentprotocol.Manifest) { m.Bundles[filter].Bytes = agentprotocol.MaxRoleResponse + 1 })
	check("filter with a digest in another form", false, func(m *agentprotocol.Manifest) { m.Bundles[filter].SHA256 = strings.Repeat("A", 64) })
	check("another unknown bundle", false, func(m *agentprotocol.Manifest) { m.Bundles[filter].Kind = "groupware" })
	check("another digest", false, func(m *agentprotocol.Manifest) { m.Bundles[filter].SHA256 = strings.Repeat("a", 64) })
}

// The rule of the journal about digests at one generation.
func TestDigestsOfOneGeneration(t *testing.T) {
	r := func(pairs ...string) []Receipt {
		out := []Receipt{}
		for _, p := range pairs {
			kind, sha, _ := strings.Cut(p, " ")
			out = append(out, Receipt{kind, sha})
		}
		return out
	}
	for _, tc := range []struct {
		held, next []Receipt
		ok         bool
	}{
		{r("agent a"), r("agent a"), true},
		{r("agent a"), r("agent a", "filter b"), true},
		{r("agent a", "filter b"), r("agent a", "filter b"), true},
		{r("agent a", "filter b"), r("agent a", "filter c"), false},
		{r("agent a", "filter b"), r("agent a"), false}, // noted keeps it
		{r("agent a"), r("agent b", "filter b"), false},
		{r("agent a"), r("agent a", "store b"), false},
	} {
		if sameDigests(tc.held, tc.next) != tc.ok {
			t.Errorf("%v after %v: want %v", tc.next, tc.held, tc.ok)
		}
	}
	m := agentprotocol.Manifest{Generation: 4, Bundles: []agentprotocol.Bundle{{Kind: "agent", SHA256: "a"}}}
	for g, want := range map[int64][]Receipt{4: r("agent a", "filter b"), 3: r("agent a")} {
		if got := noted(State{HighestGeneration: g, Digests: r("agent a", "filter b")}, m); !slices.Equal(got, want) {
			t.Errorf("after generation %d: %v, want %v", g, got, want)
		}
	}
}

// filterWorld is a server with the role filter on control, a signed domain, and a
// filter gate that shows what is on its volume.
type filterWorld struct {
	*producerFixture
	key    []byte
	passed bool // the filter refuses the test virus
	down   bool
}

func newFilterWorld(t *testing.T) *filterWorld {
	t.Helper()
	w := &filterWorld{producerFixture: newRoleFixture(t, []string{"control", "edge", "store", "filter"}), passed: true}
	f := w.producerFixture
	must(t, f.st.ConfigureServer(f.ctx, f.cfg.Name, store.DesiredConfig{Mesh: f.cfg.Mesh, FilterIPv4: netip.MustParseAddr("10.8.0.50")}))
	_, e := f.st.CreateGroup(f.ctx, "acme")
	must(t, e)
	_, e = f.st.CreateDomain(f.ctx, "example.test", "acme")
	must(t, e)
	k, e := secrets.AddDKIMKey(f.ctx, f.st, f.sec, "example.test", "one")
	must(t, e)
	_, e = f.st.ActivateDKIMKey(f.ctx, "example.test", "one", f.clock.Now())
	must(t, e)
	r := store.SecretRow{Name: store.DKIMSecretName(k.ID)}
	must(t, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		return tx.Tx.QueryRow(ctx, "SELECT version, public, kek_id, sealed FROM control_secrets WHERE name = $1", r.Name).Scan(&r.Version, &r.Public, &r.KEKID, &r.Sealed)
	}))
	w.key, e = f.kr.OpenMailKey(r)
	must(t, e)
	for _, v := range []Volume{FilterGate, FilterData} {
		f.a.cfg.Volumes[v] = ownDir(t) // the map of f.cfg, too
	}
	must(t, os.Chmod(f.cfg.Volumes[FilterData], 0o750)) // #nosec G302 -- the mode of the image.
	f.filterGate = func() (gate.Status, error) {
		n, e := gatebundle.ReadGeneration(f.cfg.Volumes[FilterGate])
		if w.down || e != nil {
			return gate.Status{}, ErrNotReady
		}
		b, e := gatebundle.Read(f.cfg.Volumes[FilterGate])
		must(t, e)
		st := gate.Status{Schema: 1, Role: gate.RoleFilter, Ready: true, AppliedGeneration: &n, MaterialSHA256: materialDigest(b), Mail: "no proof"}
		if w.passed {
			st.Mail = gate.MailReady
		}
		return st, nil
	}
	return w
}

// roles starts the agent again with this COMPOSE_PROFILES.
func (w *filterWorld) roles(list string) *logBuffer {
	w.t.Helper()
	w.a.cfg.Roles, _ = parseRoles(list)
	logs, e := w.reopen()
	must(w.t, e)
	return logs
}

// egress is the version of egress.json, its filter gates, and the name in the
// certificate for them.
func (w *filterWorld) egress() (version int, gates []egressGate, bundle string) {
	w.t.Helper()
	raw, e := os.ReadFile(filepath.Join(w.cfg.Volumes[EdgeGate], "egress.json"))
	must(w.t, e)
	var f struct {
		Version int           `json:"version"`
		Filter  *egressFilter `json:"filter"`
	}
	must(w.t, json.Unmarshal(raw, &f))
	if f.Filter == nil {
		return f.Version, nil, ""
	}
	return f.Version, f.Filter.Gates, f.Filter.Bundle
}

// The role comes to a joined server and goes again. The agent gets both
// certificates, writes both volumes last, and reports the gate.
func TestAgentFilterComesAndGoes(t *testing.T) {
	t.Parallel()
	const all = "control,edge,store,filter"
	w := newFilterWorld(t)
	w.provision()
	logs := w.roles(all)
	w.pass("the role came") // reads that control has the filter
	must(t, w.a.ensureCertificates(w.ctx))
	if s := w.a.journal.State(); s.Volumes[FilterGate].Reserved != 0 {
		t.Fatalf("the gate has a bundle without a certificate: %+v", s.Volumes[FilterGate])
	}
	w.publish()
	s := w.pass("certificates published")
	p := s.Volumes[FilterGate]
	if !p.Applied || s.Floors[filterFloor].Applied != s.HighestGeneration {
		t.Fatalf("filter gate: %+v, reported %+v\n%s", p, s.Floors[filterFloor], logs.text())
	}
	b, e := gatebundle.Read(w.cfg.Volumes[FilterGate])
	must(t, e)
	if got := b.Leaf().DNSNames; !slices.Equal(got, []string{"server-one.filter.nuntius.internal"}) || len(b.Anchors) != 1 {
		t.Fatalf("the filter gate has a certificate for %v and %d anchors", got, len(b.Anchors))
	}
	version, gates, bundle := w.egress()
	if version != 2 || !slices.Equal(gates, []egressGate{{"server-one.filter.nuntius.internal", "10.8.0.50:7332"}}) {
		t.Fatalf("egress.json: version %d, gates %v", version, gates)
	}
	client, e := gatebundle.DecodeClient([]byte(bundle))
	must(t, e)
	if client.Leaf().Equal(b.Leaf()) || w.gates[EdgeGate].Status().Mail == "" {
		t.Fatal("the edge gate has no certificate of its own")
	}
	for _, kind := range []string{agentprotocol.KindEdgeGate, string(FilterGate), filterClient} {
		if k := w.a.id.key(kind); len(k.Current) == 0 || len(k.Pending) != 0 {
			t.Errorf("the key %s is not in use", kind)
		}
	}
	reported := func() (healthy bool, code string) {
		t.Helper()
		must(t, w.st.PublicationTransaction(w.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			return tx.Tx.QueryRow(ctx, "SELECT healthy, error_code FROM agent_status WHERE role = 'filter'").Scan(&healthy, &code)
		}))
		return healthy, code
	}
	// applied is what control knows of the gate: the generation, 0 for none.
	applied := func() (g int64) {
		t.Helper()
		must(t, w.st.PublicationTransaction(w.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			return tx.Tx.QueryRow(ctx, "SELECT coalesce(applied_generation, 0) FROM agent_component_status WHERE component = 'filter-gate'").Scan(&g)
		}))
		return g
	}
	if healthy, code := reported(); !healthy || code != "" || applied() != s.HighestGeneration {
		t.Fatalf("control knows the filter as healthy=%v %q", healthy, code)
	}

	// The keys are in one place.
	data := filepath.Join(w.cfg.Volumes[FilterData], filterFile)
	var got filterData
	raw, e := os.ReadFile(data)
	must(t, e)
	must(t, json.Unmarshal(raw, &got))
	if len(got.DKIMKeys) != 1 || len(got.Domains) != 1 || got.Domains[0].Name != "example.test" || bytes.Contains(raw, []byte("certificate")) {
		t.Fatalf("filter.json: %d keys, domains %v", len(got.DKIMKeys), got.Domains)
	}
	if info, e := os.Stat(data); e != nil || info.Mode().Perm() != 0o440 {
		t.Fatalf("filter.json: %v, %v", info, e)
	}
	block, _ := pem.Decode([]byte(got.DKIMKeys[0].PrivateKey))
	if len(w.key) == 0 || block == nil || !bytes.Equal(block.Bytes, w.key) {
		t.Fatal("filter.json does not have the key of the domain")
	}
	line := strings.Split(got.DKIMKeys[0].PrivateKey, "\n")[2]
	dirs := []string{w.cfg.IdentityDir, w.cfg.JournalDir, w.cfg.StagingDir, w.cfg.Volumes[FilterGate], w.cfg.Status[FilterGate]}
	for _, v := range w.cfg.requiredVolumes() {
		dirs = append(dirs, w.cfg.Volumes[v])
	}
	for _, dir := range dirs {
		must(t, filepath.WalkDir(dir, func(path string, d os.DirEntry, e error) error {
			if e != nil || !d.Type().IsRegular() {
				return e
			}
			raw, e := os.ReadFile(path)
			if bytes.Contains(raw, []byte(line)) || bytes.Contains(raw, w.key) {
				t.Errorf("%s has the DKIM key", path)
			}
			return e
		}))
	}
	if strings.Contains(logs.text(), line) {
		t.Error("the log has the DKIM key")
	}

	// Without the proof the gate is applied but not healthy; without an answer edge
	// and store still go on.
	w.passed = false
	w.clock.seconds.Add(31)
	w.pass("no proof")
	if healthy, code := reported(); healthy || code != "not_ready" {
		t.Errorf("without the proof: healthy=%v %q", healthy, code)
	}
	w.passed, w.down = true, true
	w.change("two")
	if s = w.pass("the filter gate is down"); s.Volumes[FilterGate].Applied || s.Volumes[FilterGate].Reserved <= p.Reserved {
		t.Errorf("a gate without an answer: %+v", s.Volumes[FilterGate])
	}
	if g := applied(); g >= s.HighestGeneration {
		t.Errorf("the gate shows nothing, but control knows generation %d of %d as applied", g, s.HighestGeneration)
	}
	w.down = false
	if s = w.pass("it is back"); !s.Volumes[FilterGate].Applied {
		t.Error("the gate is not applied again")
	}

	// A copy of an older state on the volume is written again, above both counters.
	older := map[string][]byte{}
	for _, name := range []string{"bundle.pem", "generation"} {
		raw, e := os.ReadFile(filepath.Join(w.cfg.Volumes[FilterGate], name))
		must(t, e)
		older[name] = raw
	}
	w.change("older")
	before := w.pass("before the older copy").Volumes[FilterGate].Reserved
	for name, raw := range older {
		path := filepath.Join(w.cfg.Volumes[FilterGate], name)
		info, e := os.Stat(path)
		must(t, e)
		must(t, os.Remove(path))
		must(t, os.WriteFile(path, raw, info.Mode().Perm()))
	}
	if s = w.pass("an older copy"); !s.Volumes[FilterGate].Applied || s.Volumes[FilterGate].Reserved <= before {
		t.Errorf("after an older copy: %+v, before %d", s.Volumes[FilterGate], before)
	}

	// It goes: nothing is written there any more, and the rest goes on.
	before = s.Volumes[FilterGate].Reserved
	logs = w.roles("control,edge,store")
	w.change("three")
	if s = w.pass("the role went"); s.Volumes[FilterGate].Reserved != before || digestOf(s, "filter") == "" || logs.count("COMPOSE_PROFILES has not") != 1 {
		t.Errorf("without the role: %+v\n%s", s.Volumes[FilterGate], logs.text())
	}
	if _, e := os.Lstat(data); !errors.Is(e, fs.ErrNotExist) {
		t.Error("without the role filter.json with the DKIM keys is still there:", e)
	}
	// It comes back with new volumes: the counter does not go back.
	for _, v := range []Volume{FilterGate, FilterData} {
		clearDir(t, w.cfg.Volumes[v])
	}
	w.roles(all)
	if s = w.pass("the role came back"); !s.Volumes[FilterGate].Applied || s.Volumes[FilterGate].Reserved <= before {
		t.Errorf("after new volumes: %+v, before %d", s.Volumes[FilterGate], before)
	}
	if _, e := os.Stat(data); e != nil {
		t.Error("filter.json:", e)
	}

	// Control takes the role: the agent names both sides, and the edge loses its way.
	logs = w.roles(all)
	_, _, e = pki.RemoveFilterRole(w.ctx, w.st, w.kr, w.cfg.Name, w.clock.Now())
	must(t, e)
	w.publish()
	w.pass("control took the role")
	if version, gates, _ := w.egress(); version != 1 || gates != nil || logs.count("control sends no bundle for it") != 1 {
		t.Errorf("egress.json: version %d, %v\n%s", version, gates, logs.text())
	}
	// Control also leaves the bundle out after a fault of its own.
	if _, e := os.Stat(data); e != nil {
		t.Error("filter.json went although this server's setting has the filter:", e)
	}
	must(t, w.st.PublicationTransaction(w.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		var n int
		if e := tx.Tx.QueryRow(ctx, "SELECT count(*) FROM agent_status WHERE role = 'filter'").Scan(&n); e != nil || n != 0 {
			t.Errorf("control keeps %d reports of the role that went, %v", n, e)
		}
		return nil
	}))
}

// Control takes the role and gives it back: the old certificate is revoked, so the
// agent asks for one with a new key at once, also when it was off meanwhile.
func TestAgentFilterAgainOnControl(t *testing.T) {
	t.Parallel()
	const all = "control,edge,store,filter"
	for _, off := range []bool{false, true} {
		w := newFilterWorld(t)
		w.provision()
		logs := w.roles(all)
		w.pass("the role came")
		must(t, w.a.ensureCertificates(w.ctx))
		w.publish()
		w.pass("certificates published")
		held := map[string][]byte{}
		for _, k := range w.a.id.state.Keys {
			held[k.Kind] = k.Certificate
		}
		// More often than the limit of new certificates allows without a revocation.
		for round := range pki.MaxNewCertificates + 1 {
			first, e := gatebundle.Read(w.cfg.Volumes[FilterGate])
			must(t, e)
			_, revoked, e := pki.RemoveFilterRole(w.ctx, w.st, w.kr, w.cfg.Name, w.clock.Now())
			must(t, e)
			if revoked != 2 { // the gate's and its client certificate
				t.Fatalf("round %d: %d certificates revoked", round, revoked)
			}
			w.publish()
			if !off {
				w.pass("control took the role")
			}
			_, _, e = w.st.AddFilterRole(w.ctx, w.cfg.Name)
			must(t, e)
			must(t, w.st.ConfigureServer(w.ctx, w.cfg.Name, store.DesiredConfig{Mesh: w.cfg.Mesh, FilterIPv4: netip.MustParseAddr("10.8.0.50")}))
			w.publish()
			if off {
				logs = w.roles(all) // the agent starts and finds the role as before
			}
			w.pass("the role is back")
			must(t, w.a.ensureCertificates(w.ctx))
			calls := w.calls.Load()
			must(t, w.a.ensureCertificates(w.ctx))
			if n := w.calls.Load() - calls; n > 2 {
				t.Errorf("round %d: %d requests in one pass", round, n)
			}
			w.publish()
			if s := w.pass("the new certificate"); !s.Volumes[FilterGate].Applied || s.Floors[filterFloor].Applied != s.HighestGeneration {
				t.Fatalf("off %v, round %d: the filter gate has %+v\n%s", off, round, s.Volumes[FilterGate], logs.text())
			}
			b, e := gatebundle.Read(w.cfg.Volumes[FilterGate])
			must(t, e)
			if b.Leaf().SerialNumber.Cmp(first.Leaf().SerialNumber) == 0 || bytes.Equal(b.Leaf().RawSubjectPublicKeyInfo, first.Leaf().RawSubjectPublicKeyInfo) {
				t.Fatalf("round %d: the old certificate or key", round)
			}
			calls = w.calls.Load()
			must(t, w.a.ensureCertificates(w.ctx))
			if n := w.calls.Load() - calls; n != 0 {
				t.Errorf("round %d: %d requests with a good certificate", round, n)
			}
		}
		for _, k := range w.a.id.state.Keys {
			if same := bytes.Equal(held[k.Kind], k.Certificate); same != (k.Kind != string(FilterGate) && k.Kind != filterClient) {
				t.Errorf("certificate %s: still the first one: %v", k.Kind, same)
			}
		}
	}
}

// A certificate that was published but never written is revoked with the role: the
// agent does not wait for it.
func TestAgentFilterAgainBeforeTheFirstWrite(t *testing.T) {
	t.Parallel()
	w := newFilterWorld(t)
	w.provision()
	logs := w.roles("control,edge,store,filter")
	w.pass("the role came")
	must(t, w.a.ensureCertificates(w.ctx))
	w.publish()
	good := w.a.cfg.Volumes[FilterGate]
	w.a.cfg.Volumes[FilterGate] = ownDir(t)
	must(t, os.Chmod(w.a.cfg.Volumes[FilterGate], 0o755)) // #nosec G302 -- the refused mode.
	w.pass("the volume cannot be written")
	w.a.cfg.Volumes[FilterGate] = good
	_, _, e := pki.RemoveFilterRole(w.ctx, w.st, w.kr, w.cfg.Name, w.clock.Now())
	must(t, e)
	_, _, e = w.st.AddFilterRole(w.ctx, w.cfg.Name)
	must(t, e)
	w.publish()
	w.pass("the role is back")
	must(t, w.a.ensureCertificates(w.ctx))
	w.publish()
	if s := w.pass("the new certificate"); !s.Volumes[FilterGate].Applied {
		t.Errorf("the filter gate has %+v\n%s", s.Volumes[FilterGate], logs.text())
	}
	// Only now the agent sees that its client certificate went with the role, and asks again.
	must(t, w.a.ensureCertificates(w.ctx))
	w.publish()
	w.pass("the new client certificate")
	if w.quarantine() == nil {
		t.Error("there is no new certificate for the quarantine")
	}
}

// The limit of new certificates is reached: the log and the report's line name it.
func TestAgentFilterAtTheCertificateLimit(t *testing.T) {
	t.Parallel()
	w := newFilterWorld(t)
	w.provision()
	for range pki.MaxNewCertificates {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, e)
		_, e = pki.IssueForServer(w.ctx, w.st, w.kr, w.cfg.Name, pki.PurposeGate, roleFilter, key.Public(), w.clock.Now())
		must(t, e)
	}
	w.publish()
	logs := w.roles("control,edge,store,filter")
	w.pass("the role came")
	must(t, w.a.ensureCertificates(w.ctx))
	w.publish()
	w.clock.seconds.Add(31) // the next report is due
	w.pass("no certificate")
	const cause = "control issues no certificate of filter-gate now: this server has got 4 within ten days"
	if logs.count(cause) != 2 || logs.count("component=filter-gate") == 0 {
		t.Errorf("the cause is not in the log and the report:\n%s", logs.text())
	}
}

// quarantine is the filter gate's client certificate on its volume; nil when there is
// none.
func (w *filterWorld) quarantine() *x509.Certificate {
	w.t.Helper()
	raw, e := os.ReadFile(filepath.Join(w.cfg.Volumes[FilterGate], gatebundle.QuarantineFile))
	if errors.Is(e, fs.ErrNotExist) {
		return nil
	}
	must(w.t, e)
	b, e := gatebundle.DecodeClient(raw)
	must(w.t, e)
	must(w.t, pki.CheckClientChain(b.Chain[:1], b.Anchors[pki.AnchorService], []pki.Purpose{pki.PurposeFilter}, w.clock.Now()))
	return b.Leaf()
}

// The filter gate's client certificate for control: without it the filter works all the
// same, and the log names what is missing. It is renewed as the gate's own is, and the
// new one comes with the generation that brings it.
func TestAgentFilterClient(t *testing.T) {
	w := newFilterWorld(t)
	w.provision()
	for range pki.MaxNewCertificates {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, e)
		_, e = pki.IssueForServer(w.ctx, w.st, w.kr, w.cfg.Name, pki.PurposeFilter, roleFilter, key.Public(), w.clock.Now())
		must(t, e)
	}
	w.publish()
	logs := w.roles("control,edge,store,filter")
	w.pass("the role came")
	must(t, w.a.ensureCertificates(w.ctx))
	w.publish()
	s := w.pass("no client certificate")
	w.pass("still none")
	if !s.Volumes[FilterGate].Applied || s.Floors[filterFloor].Applied != s.HighestGeneration || w.quarantine() != nil {
		t.Fatalf("the gate without the certificate: %+v, quarantine.pem: %v", s.Volumes[FilterGate], w.quarantine() != nil)
	}
	const cause = "refused mail leaves no copy: no certificate for the quarantine"
	if logs.count(cause) != 1 || logs.count("refused mail leaves no copy until there is one") != 1 || logs.count("mail waits") != 0 {
		t.Errorf("the log:\n%s", logs.text())
	}

	must(t, w.st.PublicationTransaction(w.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		_, e := tx.Tx.Exec(ctx, "DELETE FROM certificates WHERE purpose = 'filter'")
		return e
	}))
	w.clock.seconds.Add(int64(certificateWait / time.Second))
	must(t, w.a.ensureCertificates(w.ctx))
	w.publish()
	s = w.pass("with the certificate")
	first := w.quarantine()
	if first == nil || !s.Volumes[FilterGate].Applied || len(w.a.id.key(filterClient).Pending) != 0 {
		t.Fatalf("quarantine.pem: %v, gate %+v\n%s", first != nil, s.Volumes[FilterGate], logs.text())
	}
	w.change("two")
	w.pass("a new generation")
	if !w.quarantine().Equal(first) {
		t.Error("another certificate long before the renewal")
	}

	for range 3 {
		w.clock.seconds.Add(int64(pki.RenewAfter / time.Second / 2))
		w.publish()
		must(t, w.a.ensureCertificates(w.ctx))
		w.publish()
		w.pass("days later")
	}
	next := w.quarantine()
	if next == nil || next.Equal(first) || bytes.Equal(next.RawSubjectPublicKeyInfo, first.RawSubjectPublicKeyInfo) || !next.NotAfter.After(first.NotAfter) {
		t.Error("quarantine.pem still has the first certificate")
	}
	if logs.count(cause) != 1 {
		t.Errorf("the log:\n%s", logs.text())
	}

	// The role goes on control and comes back: the old one must not stay.
	_, _, e := pki.RemoveFilterRole(w.ctx, w.st, w.kr, w.cfg.Name, w.clock.Now())
	must(t, e)
	w.publish()
	w.pass("the role went")
	_, _, e = w.st.AddFilterRole(w.ctx, w.cfg.Name)
	must(t, e)
	w.publish()
	w.pass("the role is back")
	must(t, w.a.ensureCertificates(w.ctx))
	w.publish()
	w.pass("new certificates")
	if last := w.quarantine(); last == nil || last.Equal(next) {
		t.Error("quarantine.pem has the revoked certificate")
	}
}

// What the agent refuses in the filter's bundle, although control's form is right.
func TestAgentRefusesTheFiltersBundle(t *testing.T) {
	t.Parallel()
	w := newFilterWorld(t)
	w.provision()
	w.roles("control,edge,store,filter")
	w.pass("the role came")
	pub, e := w.p.Current(w.ctx)
	must(t, e)
	raw, e := pub.Bundle("filter", w.a.id.state.ServerID, w.kr, w.clock.Now())
	must(t, e)
	good := agentprotocol.Bundle{Kind: "filter", Bytes: len(raw), SHA256: sum(raw)}
	for _, tc := range []struct {
		what   string
		change func(*candidate, *agentprotocol.Bundle)
		ok     bool
	}{
		{"as published", func(*candidate, *agentprotocol.Bundle) {}, true},
		{"another digest", func(_ *candidate, b *agentprotocol.Bundle) { b.SHA256 = sum([]byte("x")) }, false},
		{"another size", func(_ *candidate, b *agentprotocol.Bundle) { b.Bytes++ }, false},
		{"another list", func(c *candidate, _ *agentprotocol.Bundle) {
			for i := range c.trust {
				c.trust[i].List = slices.Concat(c.trust[i].List, []byte{0})
			}
		}, false},
		{"another anchor", func(c *candidate, _ *agentprotocol.Bundle) {
			for i := range c.trust {
				c.trust[i].Anchor = slices.Concat(c.trust[i].Anchor, []byte{0})
			}
		}, false},
	} {
		c, b := &candidate{manifest: w.manifest(), trust: slices.Clone(w.a.id.state.Trust)}, good
		tc.change(c, &b)
		var waits filterWaits
		if _, e := w.a.acceptFilter(c, b, raw); (e == nil) != tc.ok || e != nil && !errors.As(e, &waits) {
			t.Errorf("%s: %v", tc.what, e)
		}
	}
	c := &candidate{manifest: w.manifest(), trust: w.a.id.state.Trust}
	w.a.cfg.Name = "server-two"
	if _, e := w.a.acceptFilter(c, good, raw); e == nil {
		t.Error("the bundle for the gate of another server is accepted")
	}
}

// A volume of the filter that cannot be written is the filter's fault alone.
func TestAgentFilterVolumeFault(t *testing.T) {
	t.Parallel()
	w := newFilterWorld(t)
	w.provision()
	logs := w.roles("control,edge,store,filter")
	w.pass("the role came")
	must(t, w.a.ensureCertificates(w.ctx))
	w.publish()
	for _, v := range []Volume{FilterData, FilterGate} {
		good := w.a.cfg.Volumes[v]
		w.a.cfg.Volumes[v] = ownDir(t)
		must(t, os.Chmod(w.a.cfg.Volumes[v], 0o755)) // #nosec G302 -- the refused mode.
		w.clock.seconds.Add(31)                      // the next report is due
		w.pass("a fault in " + string(v))
		if logs.count("the volume "+string(v)) != 1 {
			t.Errorf("%s: no cause in the log:\n%s", v, logs.text())
		}
		w.a.cfg.Volumes[v] = good
	}
	if s := w.pass("both are good"); !s.Volumes[FilterGate].Applied {
		t.Errorf("the gate: %+v", s.Volumes[FilterGate])
	}
}

// Control issues no certificate for the way to the filter: the edge goes on, and the
// agent asks again after a minute, not in every pass.
func TestAgentWithoutCertificateForTheFilter(t *testing.T) {
	t.Parallel()
	w := newFilterWorld(t)
	must(t, w.a.transport.bootstrap(w.ctx))
	must(t, w.a.openJournal())
	for range pki.MaxNewCertificates {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, e)
		_, e = pki.IssueForServer(w.ctx, w.st, w.kr, w.cfg.Name, pki.PurposeEdge, "", key.Public(), w.clock.Now())
		must(t, e)
	}
	logs := w.roles("control,edge,store")
	must(t, w.a.ensureCertificates(w.ctx))
	w.publish()
	w.pass("no certificate")
	calls := w.calls.Load()
	must(t, w.a.ensureCertificates(w.ctx))
	if n := w.calls.Load() - calls; n != 0 {
		t.Errorf("%d requests right after the refusal", n)
	}
	if version, _, _ := w.egress(); version != 1 || logs.count("certificate of edge-gate") != 1 {
		t.Errorf("egress.json has version %d\n%s", version, logs.text())
	}
	w.clock.seconds.Add(int64(certificateWait / time.Second))
	must(t, w.a.ensureCertificates(w.ctx))
	if n := w.calls.Load() - calls; n != 1 {
		t.Errorf("%d requests after a minute, want 1", n)
	}
	// Ten days later they do not count any more.
	must(t, w.st.PublicationTransaction(w.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		_, e := tx.Tx.Exec(ctx, "DELETE FROM certificates WHERE purpose = 'edge'")
		return e
	}))
	w.clock.seconds.Add(int64(certificateWait / time.Second))
	must(t, w.a.ensureCertificates(w.ctx))
	w.publish()
	w.pass("with the certificate")
	if version, gates, _ := w.egress(); version != 2 || len(gates) != 1 {
		t.Errorf("egress.json has version %d, gates %v\n%s", version, gates, logs.text())
	}
}

// Which filter gates come into egress.json, and that the routes do not depend on it.
func TestEgressFilter(t *testing.T) {
	t.Parallel()
	w := newFilterWorld(t)
	w.provision()
	w.pass("certificate taken")
	logs := w.roles("control,edge,store")
	ptr := func(s string) *string { return &s }
	port := 20000
	stores := []edgereplica.Store{{State: "active", GateName: "s.store.nuntius.internal", GateIPv4: ptr("10.8.0.30"), EgressPort: &port}}
	key := w.a.id.key(agentprotocol.KindEdgeGate)
	leaf, e := x509.ParseCertificate(key.Certificate)
	must(t, e)
	private, e := parseKey(key.Current)
	must(t, e)
	service, ok := w.a.id.trust("service")
	if !ok {
		t.Fatal("no service anchor")
	}
	bundle, e := makeBundle(leaf, private, []desiredstate.Trust{{Anchor: "service", AnchorDER: base64.StdEncoding.EncodeToString(service.Anchor), CRLDER: base64.StdEncoding.EncodeToString(service.List)}})
	must(t, e)
	good := edgereplica.Filter{ServerID: 1, GateName: "a.filter.nuntius.internal", GateIPv4: ptr("10.8.0.50"), GateIPv6: ptr("fd00::1")}
	outside := edgereplica.Filter{ServerID: 2, GateName: "b.filter.nuntius.internal", GateIPv4: ptr("192.0.2.50")}
	routes := ""
	for _, tc := range []struct {
		what    string
		filters []edgereplica.Filter
		bundle  *gatebundle.Bundle
		gates   int
		log     string
	}{
		{"no filter", nil, bundle, 0, ""},
		{"no address", []edgereplica.Filter{{ServerID: 3, GateName: "c.filter.nuntius.internal"}}, bundle, 0, ""},
		{"no certificate", []edgereplica.Filter{good}, nil, 0, "no certificate of the edge gate"},
		{"one", []edgereplica.Filter{good}, bundle, 1, ""},
		{"one outside the mesh", []edgereplica.Filter{outside, good}, bundle, 1, "b.filter.nuntius.internal (192.0.2.50)"},
		{"another certificate", []edgereplica.Filter{good}, &gatebundle.Bundle{Chain: bundle.Chain, Key: bundle.Key}, 0, "is refused; mail waits"},
	} {
		c := &candidate{stores: stores, filters: tc.filters, edgeGate: tc.bundle}
		before := logs.count("level=WARN")
		must(t, w.a.buildEgress(c))
		_, part, e := gateParts(c.routes)
		must(t, e)
		if part != tc.gates || (tc.log != "") != (logs.count("level=WARN") > before) || !strings.Contains(logs.text(), tc.log) {
			t.Errorf("%s: %d gates, want %d\n%s", tc.what, part, tc.gates, logs.text())
		}
		if routes == "" {
			routes = c.routeDigest
		}
		if c.routeDigest != routes || routes == "" {
			t.Errorf("%s: another digest of the routes", tc.what)
		}
	}
}

func gateParts(raw []byte) (version, gates int, _ error) {
	var f struct {
		Version int           `json:"version"`
		Filter  *egressFilter `json:"filter"`
	}
	e := json.Unmarshal(raw, &f)
	if f.Filter != nil {
		gates = len(f.Filter.Gates)
	}
	return f.Version, gates, e
}

// An agent of 0.2.0 at this control gets no answer: it keeps every file, and
// control names its server. After the update it goes on.
func TestAgentOfAnOldRelease(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	old := snapshotOutputs(t, f.cfg)
	generation := f.a.journal.State().HighestGeneration
	_, e := f.st.CreateGroup(f.ctx, "acme")
	must(t, e)
	f.publish()
	release := f.a.cfg.Release
	set := func(release string) { f.a.cfg.Release, f.a.transport.cfg.Release = release, release }
	set("0.2.0")
	if e := f.a.Reconcile(f.ctx); e == nil || errors.Is(e, ErrRecovery) {
		t.Fatalf("a pass with the old release: %v", e)
	}
	requireOutputs(t, f.cfg, old)
	if got := f.a.journal.State().HighestGeneration; got != generation {
		t.Errorf("generation %d, want still %d", got, generation)
	}
	outdated := func() string {
		t.Helper()
		list, e := f.st.OutdatedServers(f.ctx)
		must(t, e)
		out := ""
		for _, s := range list {
			out += s.Name + " " + s.Release
		}
		return out
	}
	if got, want := outdated(), f.cfg.Name+" 0.2.0"; got != want {
		t.Errorf("servers that need the update: %q, want %q", got, want)
	}
	set(release)
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) || f.a.journal.State().HighestGeneration <= generation {
		t.Errorf("after the update: %v, generation %d", e, f.a.journal.State().HighestGeneration)
	}
	if got := outdated(); got != "" {
		t.Errorf("servers that need the update after it: %q", got)
	}
}
