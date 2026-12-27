package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/vmail"
)

// fakeDovecot models what the apply relies on (pklnx/nuntius#40, measured in
// the plan): a reload rereads nuntius.conf through the config process (a set
// it cannot read refuses the whole configuration; the marker, S and pids
// stay), a new generation gets new login pids, old sessions keep their pids,
// processStatus lists only the current generation, anvil keeps its pid
// across reloads, a restart changes S and ends every session, a kick reaches
// every generation but only sessions in anvil's table, and stop ends the
// container, which its restart policy starts again under the same S and with
// the same pids.
type fakeDovecot struct {
	mu       sync.Mutex
	dir      string
	role     dovecotset.Role
	up       bool
	key      string
	marker   string
	start    string
	login    []int
	anvil    int
	nextPID  int
	sessions []dovecotapi.Session
	// refuse makes the next reloads fail to load; heldConf keeps the
	// nuntius.conf bytes of a reload held for later delivery.
	refuse   bool
	hold     bool
	heldConf [][]byte
	// reloadErr is returned after the reload was handled (a timeout).
	reloadErr, whoErr, procErr error
	calls                      []string
	afterCall                  func(name string)
	reloads                    int
	// hidden are open sessions an anvil restart dropped from its table: who
	// and proxyKick miss them.
	hidden []dovecotapi.Session
	// kicks are the masks of the effective proxyKick calls; kickErr answers
	// instead of kicking, kickMiss leaves the sessions open.
	kicks    []kickCall
	kickErr  error
	kickMiss bool
	// kickFail answers one call with its error instead of kicking.
	kickFail func(users []string) error
	noAnvil  bool // processStatus lists no anvil
	// Since Dovecot started, and while it showed one of the agent's markers:
	// anvilListed: processStatus listed anvil, so the agent could have
	// journaled its pid; whoAsked: who was asked while processStatus would
	// have answered.
	anvilListed, whoAsked bool
	// stopErr refuses the stop; stopLost takes it without effect; after a
	// stop the Dovecot is back after outage greeting probes, or never.
	stopErr            error
	stopLost, noReturn bool
	// greetErr is the greeting's answer while the API still answers.
	greetErr error
	// oldReturn makes the next return after a stop load this nuntius.conf
	// instead of the one on disk.
	oldReturn        []byte
	outage, downLeft int
	stops            int
	bootLogin        []int
	bootAnvil        int
}

func newFakeDovecot(dir string, role dovecotset.Role) *fakeDovecot {
	return &fakeDovecot{dir: dir, role: role, nextPID: 100}
}

func randomHex16() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (f *fakeDovecot) pid() int { f.nextPID++; return f.nextPID }

// loadConf applies one nuntius.conf rendering if every file it names is there.
func (f *fakeDovecot) loadConf(raw []byte) bool {
	p, err := dovecotset.ParsePointer(f.role, raw)
	if err != nil {
		return false
	}
	set := filepath.Join(f.dir, "sets", strconv.FormatUint(p.Set, 10))
	names := []string{"client.pem", "trust.pem"}
	if f.role == dovecotset.Store {
		names = []string{"mail-crypt-private.pem", "mail-crypt-public.pem"}
	}
	if bytes.Contains(raw, []byte("\nssl_server_cert_file = ")) {
		names = append(names, "server.pem")
	}
	for _, n := range names {
		if _, err := os.Stat(filepath.Join(set, n)); err != nil {
			return false
		}
	}
	f.key, f.marker = p.APIKey, p.Marker
	return true
}

func (f *fakeDovecot) readConf() []byte {
	raw, _ := os.ReadFile(filepath.Join(f.dir, "nuntius.conf"))
	return raw
}

func (f *fakeDovecot) newGeneration() { f.login = []int{f.pid(), f.pid()} }

// Start is a container start: a new S, no session, a new anvil, the pointer
// on disk loaded (or no marker without nuntius.conf).
func (f *fakeDovecot) Start() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.up, f.start, f.sessions, f.hidden, f.anvil = true, randomHex16(), nil, nil, f.pid()
	f.key, f.marker, f.anvilListed, f.whoAsked = dovecotset.StartKey, "", false, false
	f.loadConf(f.readConf())
	f.newGeneration()
	f.bootLogin, f.bootAnvil = slices.Clone(f.login), f.anvil
}

// returnLocked is the restart policy's start after a stop: the pointer on
// disk is loaded under a new S; the pids repeat.
func (f *fakeDovecot) returnLocked() {
	f.up, f.sessions, f.hidden, f.heldConf = true, nil, nil, nil
	f.key, f.marker, f.anvilListed, f.whoAsked = dovecotset.StartKey, "", false, false
	raw := f.readConf()
	if f.oldReturn != nil {
		raw, f.oldReturn = f.oldReturn, nil
	}
	f.loadConf(raw)
	f.login, f.anvil = slices.Clone(f.bootLogin), f.bootAnvil
	f.start = randomHex16()
}

// Stop stops the container; reloads it still held are lost.
func (f *fakeDovecot) Stop() { f.mu.Lock(); f.up, f.heldConf = false, nil; f.mu.Unlock() }

// Deliver applies the held reloads.
func (f *fakeDovecot) Deliver() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deliverLocked()
}

func (f *fakeDovecot) deliverLocked() {
	for _, raw := range f.heldConf {
		if f.loadConf(raw) {
			f.newGeneration()
		}
	}
	f.heldConf = nil
}

// Open opens a session in the current generation.
func (f *fakeDovecot) Open(user, ip string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := dovecotapi.Session{Username: user, Service: "imap", PID: f.login[0]}
	if ip != "" {
		s.IP = netip.MustParseAddr(ip)
	}
	f.sessions = append(f.sessions, s)
}

func (f *fakeDovecot) CloseAll() { f.mu.Lock(); f.sessions, f.hidden = nil, nil; f.mu.Unlock() }

// OpenOld opens a session of a generation before the current one.
func (f *fakeDovecot) OpenOld(user, ip string) {
	f.Open(user, ip)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[len(f.sessions)-1].PID = 7
}

// Users lists the open sessions as user@ip, sorted.
func (f *fakeDovecot) Users() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []string{}
	for _, s := range f.sessions {
		out = append(out, s.Username+" "+s.IP.String())
	}
	slices.Sort(out)
	return out
}

// RestartAnvil gives anvil a new pid under the same S; its table is lost.
func (f *fakeDovecot) RestartAnvil() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.anvil, f.hidden, f.sessions = f.pid(), append(f.hidden, f.sessions...), nil
}

func (f *fakeDovecot) record(name string) {
	f.calls = append(f.calls, name)
	if f.afterCall != nil {
		hook := f.afterCall
		f.mu.Unlock()
		hook(name)
		f.mu.Lock()
	}
}

func (f *fakeDovecot) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeDovecot) Greeting(context.Context, Volume) (dovecotapi.Greeting, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.up && f.downLeft > 0 {
		if f.downLeft--; f.downLeft == 0 {
			f.returnLocked()
		}
		return dovecotapi.Greeting{}, dovecotapi.ErrUnavailable
	}
	if !f.up || f.greetErr != nil {
		return dovecotapi.Greeting{}, cmp.Or(f.greetErr, dovecotapi.ErrUnavailable)
	}
	if f.marker == "" {
		return dovecotapi.Greeting{}, dovecotapi.ErrProtocol
	}
	return dovecotapi.Greeting{Marker: f.marker, Start: f.start}, nil
}

// client binds the fake to the key the agent authenticates with.
type fakeClient struct {
	f   *fakeDovecot
	key string
}

func (f *fakeDovecot) API(_ Volume, key string) (DovecotAPI, error) { return fakeClient{f, key}, nil }

// errSocketGone is the API of a Dovecot that is down: its master held the
// socket.
var errSocketGone = fmt.Errorf("%w: %w", dovecotapi.ErrUnavailable, syscall.ECONNREFUSED)

func (c fakeClient) check() error {
	if !c.f.up {
		return errSocketGone
	}
	if c.key != c.f.key {
		return dovecotapi.ErrUnauthorized
	}
	return nil
}

func (c fakeClient) Who(context.Context) ([]dovecotapi.Session, error) {
	f := c.f
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := c.check(); err != nil {
		return nil, err
	}
	out, err := slices.Clone(f.sessions), f.whoErr
	f.whoAsked = f.whoAsked || f.marker != "" && f.procErr == nil && !f.noAnvil
	f.record("who")
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (c fakeClient) ProcessStatus(_ context.Context, services []string) ([]dovecotapi.Process, error) {
	f := c.f
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := c.check(); err != nil {
		return nil, err
	}
	var out []dovecotapi.Process
	for _, p := range f.login {
		out = append(out, dovecotapi.Process{Service: "imap-login", PID: p})
	}
	if slices.Contains(services, "anvil") && !f.noAnvil {
		out = append(out, dovecotapi.Process{Service: "anvil", PID: f.anvil})
	}
	err := f.procErr
	if err == nil && !f.noAnvil && slices.Contains(services, "anvil") && f.marker != "" {
		f.anvilListed = true
	}
	f.record("processStatus")
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (c fakeClient) ProxyKick(_ context.Context, users []string, ip netip.Addr) (int, error) {
	f := c.f
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := c.check(); err != nil {
		return 0, err
	}
	name := "proxyKick"
	if slices.Contains(users, probeUser) {
		name = "probeKick"
	}
	err, n := f.kickErr, 0
	if err == nil && f.kickFail != nil {
		err = f.kickFail(users)
	}
	if err == nil {
		if name == "proxyKick" {
			f.kicks = append(f.kicks, kickCall{slices.Clone(users), ip})
		}
		f.sessions = slices.DeleteFunc(f.sessions, func(s dovecotapi.Session) bool {
			hit := (len(users) == 0 || slices.Contains(users, s.Username)) && (!ip.IsValid() || s.IP == ip)
			if hit {
				n++
			}
			return hit && !f.kickMiss
		})
	}
	f.record(name)
	return n, err
}

func (c fakeClient) Stop(context.Context) error {
	f := c.f
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := c.check(); err != nil {
		return err
	}
	f.stops++
	err := f.stopErr
	if err == nil {
		err = dovecotapi.ErrUnavailable // the connection drops
		if !f.stopLost {
			f.up, f.downLeft = false, f.outage
			if f.outage == 0 && !f.noReturn {
				f.returnLocked()
			}
		}
	}
	f.record("stop")
	return err
}

func (c fakeClient) Reload(context.Context) error {
	f := c.f
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := c.check(); err != nil {
		return err
	}
	f.reloads++
	raw := f.readConf()
	switch {
	case f.hold:
		f.heldConf = append(f.heldConf, raw)
	default:
		// Dovecot handles reloads in order: earlier held ones finish
		// before this one.
		f.deliverLocked()
		if !f.refuse && f.loadConf(raw) {
			f.newGeneration()
		}
	}
	err := f.reloadErr
	f.record("reload")
	return err
}

// testPair is a CA (parent nil) or a client leaf.
type testPair struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func issueTest(t testing.TB, name string, parent *testPair, now time.Time) *testPair {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	must(t, err)
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour)}
	signer, signKey := tpl, k
	if parent == nil {
		tpl.IsCA, tpl.BasicConstraintsValid, tpl.KeyUsage = true, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign
	} else {
		tpl.KeyUsage, tpl.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &k.PublicKey, signKey)
	must(t, err)
	c, err := x509.ParseCertificate(der)
	must(t, err)
	return &testPair{c, k}
}

func storeSet(t testing.TB) dovecotset.Material {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	priv, err := x509.MarshalPKCS8PrivateKey(k)
	must(t, err)
	pub, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	must(t, err)
	return dovecotset.Material{Role: dovecotset.Store, CryptPrivatePEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), CryptPublicPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})}
}

// edgePKI issues edge sets: a leaf under store-client, trust.pem the service
// anchor only. revoked and number make G's store-client list.
type edgePKI struct {
	client, service *testPair
	revoked         *[]*big.Int
	number          *int64
}

func newEdgePKI(t testing.TB, now time.Time) edgePKI {
	return edgePKI{issueTest(t, "store-client", nil, now), issueTest(t, "service", nil, now), new([]*big.Int), new(int64)}
}

// list signs the next store-client list with the revoked serials.
func (p edgePKI) list(t testing.TB, now time.Time) []byte {
	t.Helper()
	*p.number++
	tpl := &x509.RevocationList{Number: big.NewInt(*p.number), ThisUpdate: now, NextUpdate: now.Add(pki.CRLLifetime)}
	for _, s := range *p.revoked {
		tpl.RevokedCertificateEntries = append(tpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: now})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tpl, p.client.cert, p.client.key)
	must(t, err)
	return der
}

// needs is what G says now.
func (p edgePKI) needs(t testing.TB, now time.Time) *needInput {
	t.Helper()
	_, list, err := parseTrust(heldTrust{Name: "store-client", Anchor: p.client.cert.Raw, List: p.list(t, now)}, time.Time{})
	must(t, err)
	return &needInput{service: p.service.cert, issuer: p.client.cert, list: list}
}

// revoke puts the leaf of a set on the list.
func (p edgePKI) revoke(t testing.TB, m dovecotset.Material) {
	t.Helper()
	leaf, err := lastCertificate(m.ClientPEM)
	must(t, err)
	*p.revoked = append(*p.revoked, leaf.SerialNumber)
}

func (p edgePKI) set(t testing.TB, now time.Time) (dovecotset.Material, dovecotset.Trust) {
	t.Helper()
	leaf := issueTest(t, "edge-dovecot", p.client, now)
	c := &candidate{edgeLeaf: leaf.cert, edgeKey: leaf.key, trust: []heldTrust{{Name: "service", Anchor: p.service.cert.Raw}, {Name: "store-client", Anchor: p.client.cert.Raw, List: p.list(t, now)}}}
	must(t, c.buildEdgeSet(now))
	return *c.edgeSet, c.edgeTrust
}

// logBuffer records log lines.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *logBuffer) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), s)
}
func (l *logBuffer) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// applyFixture runs dovecotStep against a real volume and journal with the
// fake Dovecot. reopen is an agent restart: memory is lost, disk stays.
type applyFixture struct {
	t       *testing.T
	v       Volume
	cfg     Config
	jdir    string
	a       *Agent
	dc      *fakeDovecot
	now     time.Time
	g       int64
	logs    *logBuffer
	crashAt string
	onStep  func(step string) // before every step's crash
	done    int
	// loadedEdge is the edge set classifierFixture applied first.
	loadedEdge  dovecotset.Material
	loadedTrust dovecotset.Trust
	// needs is what the need signals are judged against; nil is none.
	needs *needInput
}

var errCrash = errors.New("injected crash")

// needDovecotGroup skips the test when the process may not give a file to
// group 61143, the group of the Dovecot volumes. In CI (CI set) it fails, so
// CI never passes with these tests skipped.
func needDovecotGroup(t testing.TB) {
	t.Helper()
	if os.Geteuid() == 0 || os.Getegid() == vmail.ID {
		return
	}
	groups, err := os.Getgroups()
	must(t, err)
	if slices.Contains(groups, vmail.ID) {
		return
	}
	const missing = "the Dovecot volumes need group 61143: run the test with it as a supplemental group"
	if os.Getenv("CI") != "" {
		t.Fatal(missing)
	}
	t.Skip(missing)
}

func dovecotVolume(t *testing.T) string {
	t.Helper()
	p := ownDir(t)
	needDovecotGroup(t)
	must(t, os.Chown(p, -1, vmail.ID))
	must(t, os.Chmod(p, 0o750))
	return p
}

func newApplyFixture(t *testing.T, v Volume) *applyFixture {
	t.Helper()
	f := &applyFixture{t: t, v: v, jdir: ownDir(t), now: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC), g: 1, logs: &logBuffer{}}
	f.cfg = Config{Volumes: map[Volume]string{v: dovecotVolume(t)}}
	f.dc = newFakeDovecot(f.cfg.Volumes[v], dovecotRole(v))
	f.reopen()
	return f
}

func (f *applyFixture) reopen() {
	f.t.Helper()
	if f.a != nil {
		_ = f.a.journal.Close()
	}
	j, err := OpenJournal(f.jdir, strings.Repeat("ab", 16), 1)
	must(f.t, err)
	s := j.State()
	if s.HighestGeneration < 1000 {
		s.HighestGeneration = 1000
		must(f.t, j.Update(s))
	}
	f.a = &Agent{cfg: f.cfg, journal: j, now: func() time.Time { return f.now }, opt: Options{
		Wait:       func(_ context.Context, d time.Duration) error { f.now = f.now.Add(d); return nil },
		DovecotAPI: f.dc.API,
		Greeting:   f.dc.Greeting,
		Log:        slog.New(slog.NewTextHandler(f.logs, nil)),
	}}
	f.a.hook = func(v Volume, step string) error {
		if v == f.v && f.onStep != nil {
			f.onStep(step)
		}
		if v == f.v && step == f.crashAt {
			f.crashAt = ""
			return errCrash
		}
		return nil
	}
	f.t.Cleanup(func() { _ = j.Close() })
}

// run is one pass's step with material m.
func (f *applyFixture) run(m dovecotset.Material, tr dovecotset.Trust) error {
	f.t.Helper()
	tr.Now = f.now
	return f.a.dovecotStep(context.Background(), f.v, m, tr, f.needs, f.g, func() error { f.done++; return nil })
}

func (f *applyFixture) rec() DovecotProgress { return f.a.journal.State().Dovecot[f.v] }

func (f *applyFixture) status() DovecotStatus { return f.a.DovecotStatus(f.v) }

func (f *applyFixture) pointer() []byte {
	raw, _ := os.ReadFile(filepath.Join(f.cfg.Volumes[f.v], "nuntius.conf"))
	return raw
}

func (f *applyFixture) sets() []string {
	entries, _ := os.ReadDir(filepath.Join(f.cfg.Volumes[f.v], "sets"))
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// requireObserved checks an observed record whose pointer names a complete
// set the fake has loaded.
func (f *applyFixture) requireObserved(what string) DovecotProgress {
	f.t.Helper()
	r := f.rec()
	ptr, err := dovecotset.ParsePointer(dovecotRole(f.v), f.pointer())
	if r.Phase != PhaseObserved || err != nil || ptr.Set != r.Set || ptr.Marker != r.Marker || f.dc.marker != r.Marker {
		f.t.Fatalf("%s: record %+v, pointer %v (%v), loaded %s", what, r, ptr, err, f.dc.marker)
	}
	return r
}

// first applies set 1 with Dovecot started after the pointer (N1).
func (f *applyFixture) first(m dovecotset.Material, tr dovecotset.Trust) {
	f.t.Helper()
	must(f.t, f.run(m, tr))
	if f.rec().Phase != PhasePointerWritten || f.status().Code != DovecotPending {
		f.t.Fatalf("first apply before Dovecot: %+v %+v", f.rec(), f.status())
	}
	f.dc.Start()
	must(f.t, f.run(m, tr))
	f.requireObserved("first apply")
	if f.dc.reloads != 0 {
		f.t.Fatalf("first apply reloaded %d times", f.dc.reloads)
	}
}
