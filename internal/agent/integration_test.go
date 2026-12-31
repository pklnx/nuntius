package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentapi"
	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/controlgate"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
	"github.com/pklnx/nuntius/internal/vmail"
)

func must(t testing.TB, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func ownDir(t testing.TB) string { t.Helper(); p := t.TempDir(); must(t, os.Chmod(p, 0700)); return p }

// fixtureGate stands for the gate of every role.
var fixtureGate = netip.MustParseAddr("10.2.0.20")

func configFixture(t testing.TB, roles []string) Config {
	t.Helper()
	c := Config{Name: "server-one", Roles: roles, Gates: map[string]netip.Addr{"control": fixtureGate, "edge": fixtureGate, "store": fixtureGate, "filter": fixtureGate}, Private: []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")}, Mesh: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")}, EdgeGateIP: "10.2.0.20", IdentityDir: ownDir(t), JournalDir: ownDir(t), StagingDir: ownDir(t), Volumes: map[Volume]string{}, Status: map[Volume]string{}, Release: "dev"}
	for _, v := range c.requiredVolumes() {
		p := ownDir(t)
		if v == EdgeDovecot || v == StoreDovecot {
			needDovecotGroup(t)
			must(t, os.Chown(p, -1, vmail.ID))
			must(t, os.Chmod(p, 0750))
		}
		if v == FilterData {
			must(t, os.Chmod(p, 0750))
		}
		c.Volumes[v] = p
	}
	c.Status[StoreGate] = ownDir(t)
	c.Status[EdgeGate] = ownDir(t)
	c.Status[FilterGate] = ownDir(t)
	return c
}

type signalLog struct{ events chan struct{} }

func (l signalLog) Write(p []byte) (int, error) {
	select {
	case l.events <- struct{}{}:
	default:
	}
	return len(p), nil
}

type fixtureClock struct{ seconds atomic.Int64 }

func (c *fixtureClock) Now() time.Time                                 { return time.Unix(c.seconds.Load(), 0).UTC() }
func (c *fixtureClock) AfterFunc(d time.Duration, f func()) gate.Timer { return time.AfterFunc(d, f) }

type replicaClock struct{ clock *fixtureClock }

func (c replicaClock) Now() time.Time { return c.clock.Now() }
func (c replicaClock) AfterFunc(d time.Duration, f func()) edgereplica.Timer {
	return time.AfterFunc(d, f)
}

type producerFixture struct {
	t       testing.TB
	ctx     context.Context
	cancel  context.CancelFunc
	cfg     Config
	a       *Agent
	st      *store.Store
	kr      *secrets.Keyring
	sec     secrets.Config
	p       *desiredstate.Publisher
	writer  *controlgate.Writer
	clock   *fixtureClock
	gates   map[Volume]*gate.Gate
	started map[Volume]*atomic.Uint32
	logs    chan struct{}
	calls   atomic.Int64
	storeID int64
	control netip.Addr // of the control gate
	// dc are the fake Dovecots (pklnx/nuntius#40); not started, they are
	// unreachable and every set stays pending.
	dc map[Volume]*fakeDovecot
	// filterGate answers for the filter gate; nil: it gives no answer.
	filterGate func() (gate.Status, error)
}

func loopback(t testing.TB) netip.Addr {
	t.Helper()
	var b [3]byte
	_, e := rand.Read(b[:])
	must(t, e)
	return netip.AddrFrom4([4]byte{127, 1 + b[0]%250, b[1], 1 + b[2]%250})
}
func newProducerFixture(t testing.TB, streams ...*nativeStreams) *producerFixture {
	t.Helper()
	return newRoleFixture(t, []string{"control", "edge", "store"}, streams...)
}

// newRoleFixture is a producer fixture whose server has other roles on control.
// Each has a database, folders and loopback addresses of its own, so its tests
// can run in parallel. Go runs those after all the other tests: a test that
// changes a variable of the package must not have t.Parallel.
func newRoleFixture(t testing.TB, roles []string, streams ...*nativeStreams) *producerFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f := &producerFixture{t: t, ctx: ctx, cancel: cancel, cfg: configFixture(t, []string{"control", "edge", "store"}), clock: &fixtureClock{}, gates: map[Volume]*gate.Gate{}, started: map[Volume]*atomic.Uint32{}, logs: make(chan struct{}, 128)}
	f.clock.seconds.Store(time.Now().Unix())
	f.st = storetest.New(t)
	due := len(streams) > 0 && streams[0].dueBootstrap
	anchorNow := f.clock.Now
	joinNow := f.clock.Now()
	if due {
		anchorNow = func() time.Time { return f.clock.Now().Add(-20 * 24 * time.Hour) }
		joinNow = joinNow.Add(-11 * 24 * time.Hour)
	}
	f.sec = secrets.Config{KEKFile: filepath.Join(ownDir(t), "kek"), Now: anchorNow}
	boot, e := secrets.Bootstrap(ctx, f.st, f.sec)
	must(t, e)
	f.kr = boot.Keyring
	// The first publication would compute the Argon2id hash of the store's
	// master password. Under the race detector that can take longer than the
	// rest of the fixture. No test here logs in with it, so a hash of the same
	// form stands for it. internal/desiredstate publishes with the real one.
	standIn := password.EncodeArgon2ID(password.Argon2ID{Memory: 64 << 10, Time: 3, Threads: 1, Salt: make([]byte, 16), Key: make([]byte, 32)})
	_, e = f.st.InstallMasterHash(ctx, f.kr.Versions()[secrets.NameStoreMaster], standIn)
	must(t, e)
	token, e := join.AddServer(ctx, f.st, f.kr.Anchor(pki.AnchorService).Cert, f.cfg.Name, roles, join.DefaultTTL, joinNow)
	must(t, e)
	desired := store.DesiredConfig{Mesh: f.cfg.Mesh, EdgePrivate: f.cfg.Private}
	if slices.Contains(roles, "edge") {
		desired.EdgeIPv4 = netip.MustParseAddr(f.cfg.EdgeGateIP)
	}
	if slices.Contains(roles, "store") {
		desired.StoreIPv4 = netip.MustParseAddr("10.8.0.30")
	}
	if desired.EdgeIPv4.IsValid() || desired.StoreIPv4.IsValid() {
		must(t, f.st.ConfigureServer(ctx, f.cfg.Name, desired))
	}
	if desired.StoreIPv4.IsValid() {
		rows, e := f.st.ListStores(ctx)
		must(t, e)
		if len(rows) != 1 {
			t.Fatal("store allocation")
		}
		f.storeID = rows[0].ID
	}
	tokenDir := ownDir(t)
	f.cfg.TokenFile = filepath.Join(tokenDir, "token")
	must(t, os.WriteFile(f.cfg.TokenFile, []byte(token.String()), 0600))
	f.p = &desiredstate.Publisher{Store: f.st, Keyring: f.kr, Now: f.clock.Now, Mesh: f.cfg.Mesh, EdgePrivate: f.cfg.Private}
	controlDir := ownDir(t)
	f.writer = &controlgate.Writer{Store: f.st, Anchors: f.kr, Dir: controlDir, Now: f.clock.Now, PublicationManaged: true, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	must(t, f.writer.Start(ctx))
	service, e := agentapi.New(f.st, f.kr, "dev")
	must(t, e)
	service.Now = f.clock.Now
	target, control, local := loopback(t), loopback(t), loopback(t)
	f.control = control
	for _, api := range []bool{true, false} {
		port := uint16(8082)
		if api {
			port = 8081
		}
		ln, e := net.Listen("tcp", netip.AddrPortFrom(target, port).String())
		must(t, e)
		if len(streams) > 0 {
			ln = signalListener{ln, streams[0], api}
		}
		selectedService := service
		if !api && due {
			selectedService, e = agentapi.New(f.st, f.kr, "dev")
			must(t, e)
			selectedService.Now = func() time.Time { return joinNow }
		}
		done := make(chan error, 1)
		go func() { done <- selectedService.Serve(ctx, ln, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, api) }()
		t.Cleanup(func() {
			cancel()
			select {
			case e := <-done:
				must(t, e)
			case <-time.After(testwait.Limit(t)):
				t.Error("API shutdown deadline")
			}
		})
	}
	f.startGate("control", gate.Config{Role: gate.RoleControl, Mesh: []netip.Addr{control}, Private: []netip.Addr{loopback(t)}, Target: target, Dir: controlDir, StatusDir: ownDir(t), MaxConns: 32})
	f.startGate(EdgeGate, gate.Config{Role: gate.RoleEdge, Private: []netip.Addr{local}, Control: control, MeshNet: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), f.cfg.Mesh[0]}, Dir: f.cfg.Volumes[EdgeGate], StatusDir: f.cfg.Status[EdgeGate], MaxConns: 32})
	f.startGate(StoreGate, gate.Config{Role: gate.RoleStore, Mesh: []netip.Addr{loopback(t)}, Private: []netip.Addr{loopback(t)}, Target: loopback(t), Control: control, MeshNet: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, Dir: f.cfg.Volumes[StoreGate], StatusDir: f.cfg.Status[StoreGate], MaxConns: 32})
	opt := Options{Now: f.clock.Now, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		dest, e := netip.ParseAddrPort(address)
		if e != nil || dest.Addr() != fixtureGate || (dest.Port() != 7400 && dest.Port() != 7401) {
			return nil, errors.New("nonlocal gate destination")
		}
		f.calls.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, network, netip.AddrPortFrom(local, dest.Port()).String())
	}, Observe: func(ctx context.Context, path string) (gate.Status, error) { return f.waitStatus(ctx, path) }}
	f.dc = map[Volume]*fakeDovecot{}
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		f.dc[v] = newFakeDovecot(f.cfg.Volumes[v], dovecotRole(v))
	}
	opt.DovecotAPI = func(v Volume, key string) (DovecotAPI, error) { return f.dc[v].API(v, key) }
	opt.Greeting = func(ctx context.Context, v Volume) (dovecotapi.Greeting, error) { return f.dc[v].Greeting(ctx, v) }
	opt.Wait = func(context.Context, time.Duration) error { f.clock.seconds.Add(1); return nil }
	f.a, e = Open(f.cfg, opt)
	must(t, e)
	t.Cleanup(func() { _ = f.a.Close() })
	f.waitGate("control", true)
	f.waitGate(EdgeGate, false)
	f.waitGate(StoreGate, false)
	return f
}

// Retain the listener signal as state: another gate may consume a shared
// wakeup first, so a wakeup alone is never the startup predicate.
type fixtureGateLog struct {
	signalLog
	started *atomic.Uint32
}

func (l fixtureGateLog) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("msg=listening")) {
		if bytes.Contains(p, []byte("listener=egress-agent-api ")) {
			l.started.Or(1)
		}
		if bytes.Contains(p, []byte("listener=egress-join ")) {
			l.started.Or(2)
		}
	}
	return l.signalLog.Write(p)
}
func gateBundle(b *gatebundle.Bundle, e error) (*gate.Bundle, error) {
	if e != nil {
		return nil, e
	}
	return &gate.Bundle{Chain: b.Chain, Key: b.Key, Anchors: b.Anchors, Lists: b.Lists}, nil
}
func (f *producerFixture) startGate(v Volume, c gate.Config) {
	t := f.t
	started := &atomic.Uint32{}
	f.started[v] = started
	g, e := gate.New(c, gate.Options{Clock: f.clock, Log: slog.New(slog.NewTextHandler(fixtureGateLog{signalLog{f.logs}, started}, nil)), HealthAddr: "127.0.0.1:0", ReadGeneration: gatebundle.ReadGeneration, LoadBundle: func(dir string) (*gate.Bundle, error) {
		return gateBundle(gatebundle.Read(dir))
	}, DecodeClient: func(pem []byte) (*gate.Bundle, error) { return gateBundle(gatebundle.DecodeClient(pem)) }})
	must(t, e)
	f.gates[v] = g
	done := make(chan error, 1)
	go func() { done <- g.Run(f.ctx) }()
	t.Cleanup(func() {
		f.cancel()
		select {
		case e := <-done:
			must(t, e)
		case <-time.After(testwait.Limit(t)):
			t.Error("gate shutdown deadline")
		}
	})
}
func (f *producerFixture) waitGate(v Volume, ready bool) {
	f.t.Helper()
	deadline := time.NewTimer(testwait.Limit(f.t))
	defer deadline.Stop()
	for {
		g := f.gates[v]
		s := g.Status()
		if ready && s.Ready {
			return
		}
		if !ready && s.RefusalCode == "waiting" && f.started[v].Load() == 3 {
			return
		}
		select {
		case <-f.logs:
		case <-deadline.C:
			f.t.Fatal("gate readiness deadline")
		}
	}
}
func (f *producerFixture) waitStatus(ctx context.Context, path string) (gate.Status, error) {
	deadline := time.NewTimer(testwait.Limit(f.t))
	defer deadline.Stop()
	if path == f.cfg.Status[FilterGate] {
		if f.filterGate == nil {
			return gate.Status{}, ErrNotReady
		}
		return f.filterGate()
	}
	v := EdgeGate
	if path == f.cfg.Status[StoreGate] {
		v = StoreGate
	}
	for {
		n, e := gatebundle.ReadGeneration(f.cfg.Volumes[v])
		s, se := readGateStatus(ctx, path)
		if e == nil && se == nil && s.Ready && s.AppliedGeneration != nil && *s.AppliedGeneration == n {
			return s, nil
		}
		select {
		case <-f.logs:
		case <-ctx.Done():
			return s, ctx.Err()
		case <-deadline.C:
			return s, errors.New("gate observation deadline")
		}
	}
}
func (f *producerFixture) publish() {
	f.t.Helper()
	_, e := f.p.Publish(f.ctx, f.clock.Now())
	must(f.t, e)
	_, _, e = f.writer.Reconcile(f.ctx)
	must(f.t, e)
	n, e := gatebundle.ReadGeneration(f.writer.Dir)
	must(f.t, e)
	deadline := time.NewTimer(testwait.Limit(f.t))
	defer deadline.Stop()
	for {
		s := f.gates["control"].Status()
		if s.Ready && s.AppliedGeneration != nil && *s.AppliedGeneration == n {
			return
		}
		select {
		case <-f.logs:
		case <-deadline.C:
			f.t.Fatal("control applied deadline")
		}
	}
}
func (f *producerFixture) provision() {
	f.t.Helper()
	must(f.t, f.a.transport.bootstrap(f.ctx))
	must(f.t, f.a.openJournal())
	must(f.t, f.a.ensureCertificates(f.ctx))
	f.publish()
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		f.t.Fatalf("publish: %v", e)
	}
	if f.a.journal.State().PendingGeneration != 0 {
		f.t.Fatal("publication left pending")
	}
}
func TestAgentProducerThroughGatesToReplica(t *testing.T) {
	t.Parallel()
	streamContext, stop := context.WithCancel(context.Background())
	defer stop()
	streams := &nativeStreams{ctx: streamContext, tb: t, dueBootstrap: true, changed: make(chan struct{}, 1), failure: make(chan error, 1)}
	f := newProducerFixture(t, streams)
	f.provision()
	state := f.a.journal.State()
	pub, e := f.p.Current(f.ctx)
	must(t, e)
	got, e := os.ReadFile(filepath.Join(f.cfg.Volumes[EdgeReplica], "replica.json"))
	must(t, e)
	want, e := pub.Bundle("edge", f.a.id.state.ServerID, f.kr, f.clock.Now())
	must(t, e)
	if !bytes.Equal(got, want) || state.HighestGeneration != pub.Generation || f.calls.Load() < 8 {
		t.Fatal("real producer bytes/G/local gate transport lost")
	}
	var env edgereplica.Envelope
	var payload edgereplica.Payload
	must(t, json.Unmarshal(got, &env))
	must(t, json.Unmarshal(env.Payload, &payload))
	rows, e := pki.CurrentLists(f.ctx, f.st)
	must(t, e)
	material, _ := base64.StdEncoding.DecodeString(payload.Role.StoreClientMaterial.CRLDER)
	if !bytes.Equal(material, rows[pki.AnchorStoreClient].DER) {
		t.Fatal("signed G material differs from producer")
	}
	loader, e := edgereplica.NewLoader(edgereplica.Identity{DeploymentID: pub.DeploymentID, EdgeServerID: f.a.id.state.ServerID, EdgeGateIP: f.cfg.EdgeGateIP}, replicaClock{f.clock})
	must(t, e)
	defer loader.Close()
	must(t, loader.Reload(f.cfg.Volumes[EdgeReplica]))
	if h := loader.Health(); !h.Loaded || h.Generation != uint64(pub.Generation) || !h.StoreReady {
		t.Fatal("shared consumer did not load publication")
	}
	for v, g := range f.gates {
		if v == EdgeGate || v == StoreGate {
			p := state.Volumes[v]
			if !p.Applied || g.Status().AppliedGeneration == nil || *g.Status().AppliedGeneration != p.Reserved {
				t.Fatal("gate applied mapping not observed")
			}
		}
	}
	files, e := os.ReadDir(f.cfg.Volumes[EdgeGate])
	must(t, e)
	for _, file := range files {
		if strings.Contains(file.Name(), "pem") || strings.Contains(file.Name(), "key") {
			t.Fatal("edge gate has key material")
		}
	}
	master, e := os.ReadFile(filepath.Join(f.cfg.Volumes[StoreDovecot], "master"))
	must(t, e)
	if bytes.Contains(master, []byte(f.kr.MasterPassword())) || !bytes.Contains(master, []byte("{ARGON2ID}")) {
		t.Fatal("store received plaintext master")
	}
	priv, _, e := f.kr.MailCrypt()
	must(t, e)
	for _, v := range []Volume{EdgeGate, EdgeReplica, EdgeDovecot} {
		must(t, filepath.WalkDir(f.cfg.Volumes[v], func(path string, d os.DirEntry, e error) error {
			if e != nil || d.IsDir() {
				return e
			}
			raw, e := os.ReadFile(path)
			if e == nil && bytes.Contains(raw, priv) {
				t.Fatal("mailcrypt crossed store boundary")
			}
			return e
		}))
	}
	if f.a.id.key("edge-dovecot").Pending == nil || f.a.id.key("edge-dovecot").Current != nil {
		t.Fatal("unacknowledged Dovecot key falsely activated")
	}
	// Same G resumes without additional active writes/counter reservations.
	before := f.a.journal.State()
	if e = f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	after := f.a.journal.State()
	b, _ := json.Marshal(before.Volumes)
	a, _ := json.Marshal(after.Volumes)
	if !bytes.Equal(a, b) {
		t.Fatal("unchanged G rewrote counters")
	}
	// Exercise the native stream wrapper under race without changing the real
	// publisher's transaction deadline or the separate maximum fixture's counts.
	must(t, f.st.SetStoreState(f.ctx, f.cfg.Name+".store.nuntius.internal", store.StoreActive))
	_, e = f.st.CreateGroup(f.ctx, "stream")
	must(t, e)
	domain := strings.Repeat("a", 59) + "." + strings.Repeat("b", 59) + "." + strings.Repeat("c", 59) + ".test"
	_, e = f.st.CreateDomain(f.ctx, domain, "stream")
	must(t, e)
	hash := "{SSHA256}" + base64.StdEncoding.EncodeToString(make([]byte, 36))
	for first := 1; first <= 2000; first += 250 {
		must(t, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			_, e := tx.Tx.Exec(ctx, `INSERT INTO mailboxes(domain_id,local_part,password_hash,quota_bytes,store_id) SELECT d.id,'u'||repeat('x',55)||lpad(n::text,5,'0'),$1,1024,$2 FROM domains d CROSS JOIN generate_series($3::integer,$4::integer) n`, hash, f.storeID, first, first+249)
			return e
		}))
	}
	f.publish()
	streams.arm.Store(2)
	pull, cancel := context.WithCancel(f.ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- f.a.Reconcile(pull) }()
	timer := time.NewTimer(testwait.Limit(t))
	defer timer.Stop()
	for streams.started.Load() != 2 {
		select {
		case <-streams.changed:
		case <-timer.C:
			t.Fatal("authenticated partial role was not observed")
		}
	}
	cancel()
	timer.Reset(min(testwait.Limit(t), 5*time.Second))
	select {
	case e = <-result:
		if e == nil || errors.Is(e, ErrNotReady) {
			t.Fatal("cancelled partial role accepted")
		}
	case <-timer.C:
		t.Fatal("partial role cancellation did not terminate")
	}
	waitNativeStream(t, streams, 2)
	unchanged, e := os.ReadFile(filepath.Join(f.cfg.Volumes[EdgeReplica], "replica.json"))
	must(t, e)
	if !bytes.Equal(unchanged, want) || f.a.journal.State().HighestGeneration != state.HighestGeneration {
		t.Fatal("partial cancellation changed active G/bytes")
	}
	if e = f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	if f.a.journal.State().HighestGeneration <= state.HighestGeneration {
		t.Fatal("partial cancellation retry did not advance")
	}
}
func TestAgentRestartRollbackAndConsumerFreshness(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	f.clock.seconds.Add(int64(24 * time.Hour / time.Second))
	f.publish()
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	original := f.a.journal.State()
	cfg, opt := f.a.cfg, f.a.opt
	must(t, f.a.Close())
	var e error
	f.a, e = Open(cfg, opt)
	must(t, e)
	if f.a.journal.State().HighestGeneration != original.HighestGeneration {
		t.Fatal("restart lost G")
	}
	old, e := os.ReadFile(filepath.Join(cfg.Volumes[EdgeReplica], "replica.json"))
	must(t, e)
	manifest := agentManifest(t, f)
	manifest.Generation--
	if manifest.Generation > 0 {
		raw, _ := json.Marshal(manifest)
		if _, e = f.a.validateManifest(raw); e == nil {
			t.Fatal("restored lower G accepted")
		}
	}
	manifest = agentManifest(t, f)
	manifest.Bundles[0].SHA256 = strings.Repeat("a", 64)
	raw, _ := json.Marshal(manifest)
	if _, e = f.a.validateManifest(raw); e == nil {
		t.Fatal("same-G changed digest accepted")
	}
	loader, e := edgereplica.NewLoader(edgereplica.Identity{DeploymentID: original.DeploymentID, EdgeServerID: original.ServerID, EdgeGateIP: cfg.EdgeGateIP}, replicaClock{f.clock})
	must(t, e)
	defer loader.Close()
	must(t, loader.Reload(cfg.Volumes[EdgeReplica]))
	f.clock.seconds.Add(int64(8 * 24 * time.Hour / time.Second))
	if loader.Health().StoreReady {
		t.Fatal("consumer freshness extended by agent state")
	}
	f.publish()
	must(t, f.a.transport.recoverLists(f.ctx, f.a.journal))
	if loader.Health().StoreReady {
		t.Fatal("public-list recovery refreshed old consumer publication")
	}
	current, e := os.ReadFile(filepath.Join(cfg.Volumes[EdgeReplica], "replica.json"))
	must(t, e)
	if !bytes.Equal(old, current) {
		t.Fatal("list recovery changed consumer bytes")
	}
	for _, tr := range f.a.journal.State().Trust {
		if tr.Number <= 0 {
			t.Fatal("recovery lost list floor")
		}
	}
}
func agentManifest(t testing.TB, f *producerFixture) agentprotocol.Manifest {
	t.Helper()
	raw, e := f.a.transport.small(f.ctx, false, [32]byte{}, nil, "GET", "/agent/v1/manifest", nil, agentprotocol.MaxManifest)
	must(t, e)
	m, e := f.a.validateManifest(raw)
	must(t, e)
	return m
}

func TestAgentRenewalRetainsPendingKeys(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	old := sum(f.a.id.key("agent").Current)
	oldStore := sum(f.a.id.key("store-gate").Current)
	f.clock.seconds.Add(int64(11 * 24 * time.Hour / time.Second))
	f.publish()
	f.publish()
	must(t, f.a.recoverExpired(f.ctx))
	must(t, f.a.ensureCertificates(f.ctx))
	pending := sum(f.a.id.key("agent").Pending)
	csr := sum(f.a.id.key("agent").CSR)
	if pending == old || sum(f.a.id.key("agent").Current) != old || sum(f.a.id.key("store-gate").Current) != oldStore {
		t.Fatal("renewal replaced active key before matching publication")
	}
	cfg, opt := f.a.cfg, f.a.opt
	must(t, f.a.Close())
	var e error
	f.a, e = Open(cfg, opt)
	must(t, e)
	must(t, f.a.ensureCertificates(f.ctx))
	if sum(f.a.id.key("agent").Pending) != pending || sum(f.a.id.key("agent").CSR) != csr {
		t.Fatal("restart discarded pending renewal CSR/key")
	}
	f.publish()
	if e = f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	if sum(f.a.id.key("agent").Current) != pending || sum(f.a.id.key("store-gate").Current) == oldStore {
		t.Fatal("validated renewed pair not installed")
	}
	if f.a.id.key("edge-dovecot").Current != nil || f.a.id.key("edge-dovecot").Pending == nil {
		t.Fatal("unacknowledged Dovecot pair discarded")
	}
}

func TestAgentChangedGenerationReportsImmediately(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	first := f.a.journal.State().HighestGeneration
	must(t, f.st.SetStoreState(f.ctx, f.cfg.Name+".store.nuntius.internal", store.StoreActive))
	f.publish()
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	generation := f.a.journal.State().HighestGeneration
	if generation <= first {
		t.Fatal("fixture did not change publication")
	}
	var count int
	var low, high int64
	// The reports carry evidence since pklnx/nuntius#41: the agent's own role is
	// healthy with a complete publication, edge and store are not_ready, because
	// no Dovecot, Postfix or nuntius-edge runs here.
	var truthful bool
	must(t, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		return tx.Tx.QueryRow(ctx, `SELECT count(*),coalesce(min(generation),0),coalesce(max(generation),0),coalesce(bool_and(healthy=(role='agent') AND error_code=CASE WHEN role='agent' THEN '' ELSE 'not_ready' END),false) FROM agent_status WHERE role IN ('agent','edge','store')`).Scan(&count, &low, &high, &truthful)
	}))
	if count != 3 || low != generation || high != generation || !truthful {
		t.Fatal("changed generation report was throttled or claimed health")
	}
}
