package secrets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
	"github.com/pklnx/nuntius/internal/testwait"
)

func tlsFixture(t *testing.T) (*store.Store, Config, *pgx.Conn) {
	t.Helper()
	st, u := newDB(t)
	c := testConfig(t)
	c.Now = func() time.Time { return publictlsfixture.Now }
	bootstrap(t, st, c)
	db := conn(t, u)
	if _, e := db.Exec(t.Context(), `INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(101,'tls-edge','{edge}',now()),(102,'tls-other','{store}',now()),(103,'tls-unjoined','{edge}',NULL)`); e != nil {
		t.Fatal(e)
	}
	return st, c, db
}
func importedConfig() TLSConfiguration {
	return TLSConfiguration{Mode: "imported", Names: []string{"mail.example.org"}, Edges: []int64{101}}
}
func tlsMust(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func tlsState(t *testing.T, st *store.Store, c Config) store.TLSState {
	t.Helper()
	ss, _, e := tlsSession(t.Context(), st, c)
	tlsMust(t, e)
	defer ss.Close(t.Context())
	s, e := ss.TLSState(t.Context())
	tlsMust(t, e)
	return s
}
func stateBytes(t *testing.T, st *store.Store, c Config) []byte {
	t.Helper()
	b, e := json.Marshal(tlsState(t, st, c))
	tlsMust(t, e)
	return b
}
func TestTLSImportPrecommitPreservesAllState(t *testing.T) {
	st, c, db := tlsFixture(t)
	ctx := t.Context()
	tlsMust(t, ConfigureTLS(ctx, st, c, importedConfig()))
	bundle := publictlsfixture.Bundle(t, publictlsfixture.Key(t), importedConfig().Names, 0)
	tlsMust(t, ImportTLS(ctx, st, c, bundle))
	// A staged higher leaf/challenge and complete pending scheduler state must
	// remain untouched by a valid but undeliverable import.
	ss, sl, e := tlsSession(ctx, st, c)
	tlsMust(t, e)
	m, e := publictls.ParseBundle(publictlsfixture.Bundle(t, publictlsfixture.Key(t), importedConfig().Names, 0), importedConfig().Names, c.now())
	tlsMust(t, e)
	ss.Close(ctx)
	for _, r := range []store.SecretRow{{Name: "tls/edge", Version: 2}, {Name: "acme/challenge", Version: 1}} {
		sealed := sl.seal(r.Name, r.Version, m.PublicDER, m.KeyDER)
		_, e = db.Exec(ctx, `INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES($1,$2,$3,$4,$5)`, r.Name, r.Version, m.PublicDER, sl.id[:], sealed)
		tlsMust(t, e)
	}
	_, e = db.Exec(ctx, `UPDATE public_tls_profile SET next_due=now()+interval '1 day',retry_at=now()+interval '1 hour',attempted_at=now(),last_error='issuer_rate_limited'; INSERT INTO acme_order(revision,epoch,status,leaf_version,challenge_version,csr,csr_sha256,deadline,attempts) VALUES(1,2,'pending',2,1,'\x01',decode(repeat('00',32),'hex'),now()+interval '10 minutes',1)`)
	tlsMust(t, e)
	before := stateBytes(t, st, c)
	large := publictlsfixture.Bundle(t, publictlsfixture.Key(t), importedConfig().Names, 25*1024)
	valid, e := publictls.ParseBundle(large, importedConfig().Names, c.now())
	tlsMust(t, e)
	if len(large) >= publictls.MaxBundle || len(valid.Chain) <= publictls.MaxChain {
		t.Fatal("fixture does not cross encoded bound")
	}
	e = ImportTLS(ctx, st, c, large)
	if !bytes.Equal(before, stateBytes(t, st, c)) {
		selected := tlsState(t, st, c)
		session, sealer, err := tlsSession(ctx, st, c)
		tlsMust(t, err)
		active, err := selectedActive(ctx, session, sealer, selected)
		tlsMust(t, err)
		session.Close(ctx)
		consumerErr := preflightTLS(selected, active)
		t.Fatalf("producer committed oversized candidate: T=%d selected=%d pending=%t; intact consumer size refusal=%t", selected.Profile.Sequence, selected.Certificate.Version, len(selected.Order) > 0, errors.Is(consumerErr, publictls.ErrSize))
	}
	if !errors.Is(e, publictls.ErrSize) {
		t.Fatalf("oversized import error=%v", e)
	}
	s := tlsState(t, st, c)
	ss, sl, e = tlsSession(ctx, st, c)
	tlsMust(t, e)
	defer ss.Close(ctx)
	a, e := selectedActive(ctx, ss, sl, s)
	tlsMust(t, e)
	if a.CertificateVersion != 1 {
		t.Fatal("picked highest staged version")
	}
	tlsMust(t, preflightTLS(s, a))
	t.Logf("valid oversized chain=%d key=%d bundle=%d; unchanged active version1, pending version2", len(valid.Chain), len(valid.KeyPEM), len(large))
}
func TestTLSConfigurationAndImportLifecycle(t *testing.T) {
	st, c, db := tlsFixture(t)
	ctx := t.Context()
	for _, cfg := range []TLSConfiguration{{Mode: "acme", Names: importedConfig().Names, Edges: []int64{101}}, {Mode: "acme", Names: importedConfig().Names, Edges: []int64{101}, AgreeTerms: "https://terms.example.org/synthetic-terms.pdf"}, {Mode: "imported", Names: importedConfig().Names, Edges: []int64{102}}, {Mode: "imported", Names: importedConfig().Names, Edges: []int64{103}}} {
		if ConfigureTLS(ctx, st, c, cfg) == nil {
			t.Fatal("bad configuration accepted")
		}
	}
	if tlsState(t, st, c).Profile != nil {
		t.Fatal("refusal created profile")
	}
	tlsMust(t, ConfigureTLS(ctx, st, c, importedConfig()))
	b := publictlsfixture.Bundle(t, publictlsfixture.Key(t), importedConfig().Names, 0)
	tlsMust(t, ImportTLS(ctx, st, c, b))
	old := tlsState(t, st, c)
	cfg := importedConfig()
	cfg.Mode = "acme"
	cfg.AgreeTerms = "https://terms.example.org/synthetic-terms.pdf"
	issuer := newFakeIssuer(t, c.now)
	issuer.terms, c.Issuer = cfg.AgreeTerms, issuer
	tlsMust(t, ConfigureTLS(ctx, st, c, cfg))
	current := tlsState(t, st, c)
	if current.Profile.Mode != "acme" || current.Profile.Epoch != old.Profile.Epoch+1 || current.Profile.Sequence != old.Profile.Sequence+1 || current.Certificate.Version != 1 || current.Profile.TermsURL == nil {
		t.Fatal("configure lifecycle")
	}
	tlsMust(t, ImportTLS(ctx, st, c, b))
	again := bootstrap(t, st, c)
	if len(again.Keyring.Versions()) != 6 {
		t.Fatal("optional key contaminated base keyring")
	}
	status, e := TLSStatus(ctx, st, c)
	tlsMust(t, e)
	if !strings.Contains(status, "mode imported") || !strings.Contains(status, "terms_url https://terms.example.org/synthetic-terms.pdf") || strings.Contains(status, "PRIVATE KEY") {
		t.Fatal("status precedence/privacy")
	}
	before := stateBytes(t, st, c)
	_, e = TLSStatus(ctx, st, c)
	tlsMust(t, e)
	if !bytes.Equal(before, stateBytes(t, st, c)) {
		t.Fatal("status mutated state")
	}
	cfg = importedConfig()
	cfg.Names = []string{"replacement.example.org"}
	tlsMust(t, ConfigureTLS(ctx, st, c, cfg))
	status, e = TLSStatus(ctx, st, c)
	tlsMust(t, e)
	if !strings.Contains(status, "replacement_pending true") || !strings.Contains(status, "certificate_version 2") {
		t.Fatal("retained certificate incorrectly reported")
	}
	_, e = db.Exec(ctx, `UPDATE servers SET removed_at=now() WHERE id=101`)
	tlsMust(t, e)
	if ConfigureTLS(ctx, st, c, importedConfig()) == nil {
		t.Fatal("removed recipient accepted")
	}
}

// The TLS commands through a store with another actor write that one.
func TestTLSWritesHaveTheActorOfTheStore(t *testing.T) {
	st, c, db := tlsFixture(t)
	ctx := t.Context()
	anna, err := st.WithActor(store.AdminActor("anna"))
	tlsMust(t, err)
	tlsMust(t, ConfigureTLS(ctx, anna, c, importedConfig()))
	tlsMust(t, ImportTLS(ctx, anna, c, publictlsfixture.BundleAt(t, publictlsfixture.Key(t), importedConfig().Names, 0, c.now())))
	var got string
	tlsMust(t, db.QueryRow(ctx, `SELECT string_agg(actor||' '||action,', ' ORDER BY id) FROM audit_log WHERE action LIKE 'tls.%'`).Scan(&got))
	if want := "admin:anna tls.configure, admin:anna tls.import"; got != want {
		t.Errorf("audit rows %q, want %q", got, want)
	}

	// tls renew needs a certificate from ACME.
	x := newTLSWorld(t)
	anna, err = x.st.WithActor(store.AdminActor("anna"))
	tlsMust(t, err)
	tlsMust(t, RenewTLS(ctx, anna, x.c, false))
	tlsMust(t, x.db.QueryRow(ctx, `SELECT actor FROM audit_log WHERE action='tls.renew'`).Scan(&got))
	if got != "admin:anna" {
		t.Errorf("tls.renew by %q", got)
	}
}

func TestRetryTLSConflict(t *testing.T) {
	other := errors.New("other")
	for _, c := range []struct {
		conflicts, calls int
		then, want       error
	}{{0, 1, nil, nil}, {3, 4, nil, nil}, {9, 4, nil, store.ErrTLSConflict}, {1, 2, other, other}} {
		calls := 0
		err := RetryTLSConflict(func() error {
			if calls++; calls <= c.conflicts {
				return store.ErrTLSConflict
			}
			return c.then
		})
		if calls != c.calls || !errors.Is(err, c.want) {
			t.Errorf("%d conflicts: %d calls, %v", c.conflicts, calls, err)
		}
	}
}

func TestTLSFenceAndExhaustion(t *testing.T) {
	st, c, db := tlsFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	tlsMust(t, ConfigureTLS(ctx, st, c, importedConfig()))
	b := publictlsfixture.Bundle(t, publictlsfixture.Key(t), importedConfig().Names, 0)
	entered, release := make(chan struct{}), make(chan struct{})
	blocked := c
	blocked.beforeTLSCommit = func() {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
		}
	}
	done := make(chan error, 1)
	go func() { done <- ImportTLS(ctx, st, blocked, b) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("import did not reach fence")
	}
	tlsMust(t, ConfigureTLS(ctx, st, c, importedConfig()))
	close(release)
	select {
	case e := <-done:
		if !errors.Is(e, store.ErrTLSConflict) {
			t.Fatal("stale import accepted", e)
		}
	case <-ctx.Done():
		t.Fatal("import stuck")
	}
	if tlsState(t, st, c).Certificate != nil {
		t.Fatal("stale candidate selected")
	}
	advanced := c
	instant := c.now()
	advanced.Now = func() time.Time { return instant }
	advanced.beforeTLSCommit = func() { instant = instant.Add(100 * 24 * time.Hour) }
	prior := stateBytes(t, st, c)
	if e := ImportTLS(ctx, st, advanced, b); !errors.Is(e, publictls.ErrInvalid) {
		t.Fatal("expired while waiting committed", e)
	}
	if !bytes.Equal(prior, stateBytes(t, st, c)) {
		t.Fatal("expiry at commit changed state")
	}
	for _, column := range []string{"revision", "epoch", "tls_sequence"} {
		_, e := db.Exec(ctx, "UPDATE public_tls_profile SET "+column+"=$1", int64(math.MaxInt64))
		tlsMust(t, e)
		before := stateBytes(t, st, c)
		if ConfigureTLS(ctx, st, c, importedConfig()) == nil {
			t.Fatal("configure overflow")
		}
		if ImportTLS(ctx, st, c, b) == nil {
			t.Fatal("import overflow")
		}
		if !bytes.Equal(before, stateBytes(t, st, c)) {
			t.Fatal("overflow changed state")
		}
		_, e = db.Exec(ctx, "UPDATE public_tls_profile SET "+column+"=2")
		tlsMust(t, e)
	}
}
func TestTLSOptionalSealingAndExportRestore(t *testing.T) {
	st, c, db := tlsFixture(t)
	ctx := t.Context()
	tlsMust(t, ConfigureTLS(ctx, st, c, importedConfig()))
	b := publictlsfixture.Bundle(t, publictlsfixture.Key(t), importedConfig().Names, 0)
	tlsMust(t, ImportTLS(ctx, st, c, b))
	ss, sl, e := tlsSession(ctx, st, c)
	tlsMust(t, e)
	ss.Close(ctx)
	m, e := publictls.ParseBundle(b, importedConfig().Names, c.now())
	tlsMust(t, e)
	for _, name := range []string{string(NameACMEAccount), string(NameACMEChallenge)} {
		row := store.SecretRow{Name: name, Version: 1, Public: m.PublicDER, KEKID: sl.id[:], Sealed: sl.seal(name, 1, m.PublicDER, m.KeyDER)}
		_, e = db.Exec(ctx, `INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES($1,$2,$3,$4,$5)`, row.Name, row.Version, row.Public, row.KEKID, row.Sealed)
		tlsMust(t, e)
		_, e = openOptional(sl, row)
		tlsMust(t, e)
		for _, change := range []func(*store.SecretRow){func(r *store.SecretRow) { r.Public = []byte("swapped") }, func(r *store.SecretRow) { r.Name = "unknown/key" }, func(r *store.SecretRow) { r.Version++ }, func(r *store.SecretRow) { r.KEKID = make([]byte, 16) }} {
			r := row
			change(&r)
			if _, e := openOptional(sl, r); e == nil {
				t.Fatal("tampered optional key accepted")
			}
		}
	}
	before := bootstrap(t, st, c).Keyring.Versions()
	if len(before) != 6 {
		t.Fatal("base names")
	}
	var out bytes.Buffer
	pass := []byte("synthetic TLS export passphrase")
	tlsMust(t, Export(ctx, st, c, pass, &out))
	p, e := openExport(t, out.Bytes(), pass)
	tlsMust(t, e)
	if len(p.Secrets) != 9 {
		t.Fatal("optional keys missing from archive")
	}
	tlsMust(t, os.Remove(c.KEKFile))
	_, e = Restore(ctx, st, c, pass, out.Bytes())
	tlsMust(t, e)
	after := bootstrap(t, st, c).Keyring.Versions()
	if !slices.Equal(sortedVersions(before), sortedVersions(after)) {
		t.Fatal("restore altered base")
	}
	// An authenticated export must also validate every archived optional row.
	p.Secrets[len(p.Secrets)-1].Public = []byte("changed")
	plain, e := json.Marshal(p)
	tlsMust(t, e)
	h := exportHeader{salt: make([]byte, saltSize), kekID: sl.id, created: c.now()}
	forged, e := sealExport(h, deriveKey(pass, h.salt), plain)
	tlsMust(t, e)
	tlsMust(t, os.Remove(c.KEKFile))
	if _, e := Restore(ctx, st, c, pass, forged); e == nil {
		t.Fatal("optional archive authentication skipped")
	}
	if _, e := os.Stat(c.KEKFile); !os.IsNotExist(e) {
		t.Fatal("refused restore wrote KEK")
	}
}
func sortedVersions(m map[string]int) []string {
	var s []string
	for k := range m {
		s = append(s, k)
	}
	slices.Sort(s)
	return s
}
func TestTLSHistoryBoundBeforeHash(t *testing.T) {
	st, c, db := tlsFixture(t)
	ctx := t.Context()
	ss, sl, e := tlsSession(ctx, st, c)
	tlsMust(t, e)
	ss.Close(ctx)
	pass := []byte("synthetic TLS export passphrase")
	if e := Export(ctx, st, c, pass, tlsShortWriter{}); !errors.Is(e, io.ErrShortWrite) {
		t.Fatal("short export succeeded", e)
	}
	var archive bytes.Buffer
	tlsMust(t, Export(ctx, st, c, pass, &archive))
	_, e = db.Exec(ctx, `UPDATE secret_keyring SET last_export_at=NULL`)
	tlsMust(t, e)
	// Bounded immutable history: ~800KiB encrypted JSON, no huge row allocation.
	b := publictlsfixture.Bundle(t, publictlsfixture.Key(t), importedConfig().Names, 0)
	m, e := publictls.ParseBundle(b, importedConfig().Names, c.now())
	tlsMust(t, e)
	for i := 1; i <= 1800; i++ {
		_, e = db.Exec(ctx, `INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES('tls/edge',$1,$2,$3,$4)`, i, m.PublicDER, sl.id[:], sl.seal("tls/edge", i, m.PublicDER, m.KeyDER))
		tlsMust(t, e)
	}
	short, e := store.Open(ctx, db.Config().ConnString(), store.WithLockTimeout(50*time.Millisecond))
	tlsMust(t, e)
	defer short.Close()
	_, e = db.Exec(ctx, `SELECT pg_advisory_lock($1,0)`, store.LockClassHash)
	tlsMust(t, e)
	defer func() { _, _ = db.Exec(context.Background(), `SELECT pg_advisory_unlock_all()`) }()
	var out bytes.Buffer
	if e := Export(ctx, short, c, pass, &out); !errors.Is(e, ErrExportSize) {
		t.Fatal("history bound", e)
	}
	if out.Len() != 0 {
		t.Fatal("oversize export output")
	}
	var at *time.Time
	tlsMust(t, db.QueryRow(ctx, `SELECT last_export_at FROM secret_keyring`).Scan(&at))
	if at != nil {
		t.Fatal("oversize export timestamp")
	}
	tlsMust(t, os.Remove(c.KEKFile))
	if _, e := Restore(ctx, short, c, pass, archive.Bytes()); !errors.Is(e, ErrExportSize) {
		t.Fatal("restore history admission reached held hash lock", e)
	}
	if _, e := os.Stat(c.KEKFile); !os.IsNotExist(e) {
		t.Fatal("oversize history restore wrote KEK")
	}
	h := exportHeader{salt: make([]byte, 16), created: c.now()}
	plain := make([]byte, MaxExportInner)
	outBytes, e := sealExport(h, make([]byte, 32), plain)
	tlsMust(t, e)
	if len(outBytes) != exportSize(h, len(plain)) || len(outBytes) > MaxExport {
		t.Fatal("exact outer sizing")
	}
	if _, e := parseExport(make([]byte, MaxExport+1)); !errors.Is(e, ErrExportSize) {
		t.Fatal("restore bound")
	}
	// Hash serves only as a nonsecret check that the fixture was finite.
	t.Logf("bounded history rows=1800 archive_cap=%d synthetic_digest=%x", MaxExportInner, sha256.Sum256(plain))
}

func TestTLSBoundaryPromotion(t *testing.T) {
	st, c, _ := tlsFixture(t)
	tlsMust(t, ConfigureTLS(t.Context(), st, c, importedConfig()))
	k := publictlsfixture.Key(t)
	var best []byte
	size := 0
	lo, hi := 0, 25000
	for lo <= hi {
		n := (lo + hi) / 2
		b := publictlsfixture.Bundle(t, k, importedConfig().Names, n)
		m, e := publictls.ParseBundle(b, importedConfig().Names, c.now())
		tlsMust(t, e)
		if len(m.Chain) <= publictls.MaxChain {
			if len(m.Chain) > size {
				best = b
				size = len(m.Chain)
			}
			lo = n + 1
		} else {
			hi = n - 1
		}
	}
	if size < publictls.MaxChain-8 {
		t.Fatalf("boundary too small %d", size)
	}
	tlsMust(t, ImportTLS(t.Context(), st, c, best))
	ss, sl, e := tlsSession(t.Context(), st, c)
	tlsMust(t, e)
	defer ss.Close(t.Context())
	s, e := ss.TLSState(t.Context())
	tlsMust(t, e)
	a, e := selectedActive(t.Context(), ss, sl, s)
	tlsMust(t, e)
	env, e := tlsEnvelope(s, 101, a, nil)
	tlsMust(t, e)
	out, e := publictls.Preflight(env)
	tlsMust(t, e)
	_, e = publictls.Decode(out)
	tlsMust(t, e)
	if len(a.Chain) != size || a.CertificateVersion != 1 {
		t.Fatal("boundary candidate not selected")
	}
}

func TestTLSContentionCancellationPreservesState(t *testing.T) {
	st, c, db := tlsFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	tlsMust(t, ConfigureTLS(ctx, st, c, importedConfig()))
	before := stateBytes(t, st, c)
	tx, e := db.Begin(ctx)
	tlsMust(t, e)
	defer func() { _ = tx.Rollback(context.Background()) }()
	_, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(9801,0)`)
	tlsMust(t, e)
	importCtx, stop := context.WithCancel(ctx)
	defer stop()
	b := publictlsfixture.Bundle(t, publictlsfixture.Key(t), importedConfig().Names, 0)
	done := make(chan error, 1)
	go func() { done <- ImportTLS(importCtx, st, c, b) }()
	observer, e := pgx.Connect(ctx, db.Config().ConnString())
	tlsMust(t, e)
	defer func() { _ = observer.Close(context.Background()) }()
	for {
		var waiting bool
		tlsMust(t, observer.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND classid=9801 AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))`).Scan(&waiting))
		if waiting {
			break
		}
		select {
		case e := <-done:
			t.Fatalf("import bypassed held lock: %v", e)
		default:
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
	}
	stop()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("cancelled contention succeeded")
		}
	case <-ctx.Done():
		t.Fatal("cancelled lock wait hung")
	}
	tlsMust(t, tx.Rollback(ctx))
	if !bytes.Equal(before, stateBytes(t, st, c)) {
		t.Fatal("contention refusal changed prior state")
	}
}

type tlsShortWriter struct{}

func (tlsShortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
