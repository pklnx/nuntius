package secrets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
)

// answer is what the agent API sends the edge id, decoded as the edge does it.
func answer(t *testing.T, st *store.Store, c Config, id int64) (publictls.Envelope, []byte) {
	t.Helper()
	r, err := Read(t.Context(), st, c)
	tlsMust(t, err)
	d, err := st.TLSDelivery(t.Context(), id)
	tlsMust(t, err)
	b, err := r.TLSEnvelope(d, id)
	tlsMust(t, err)
	e, err := publictls.Decode(b)
	tlsMust(t, err)
	return e, b
}
func tlsImport(t *testing.T, st *store.Store, c Config, names []string) {
	t.Helper()
	tlsMust(t, ImportTLS(t.Context(), st, c, publictlsfixture.BundleAt(t, publictlsfixture.Key(t), names, 0, c.now())))
}
func removeServer(t *testing.T, st *store.Store, id int64) {
	t.Helper()
	tlsMust(t, st.PKIWrite(t.Context(), "server.remove", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		return "fixture", nil, tx.SetServerRemoved(ctx, id, time.Now())
	}))
}

// The operator's writes: which raise T, and that an edge loses its certificate
// only by name.
func TestTLSOperatorWritesAndT(t *testing.T) {
	st, c, db := tlsFixture(t)
	ctx := t.Context()
	_, err := db.Exec(ctx, `UPDATE servers SET joined_at=now() WHERE id=103`)
	tlsMust(t, err)
	both := importedConfig()
	both.Edges = []int64{101, 103}
	step := func(name string, want int64, wantErr error, do func() error) {
		t.Helper()
		var before []byte
		if wantErr != nil {
			before = stateBytes(t, st, c)
		}
		if err := do(); !errors.Is(err, wantErr) {
			t.Fatalf("%s: %v, want %v", name, err, wantErr)
		}
		if got := tlsState(t, st, c).Profile.Sequence; got != want {
			t.Fatalf("%s: T is %d, want %d", name, got, want)
		}
		if wantErr != nil && !bytes.Equal(before, stateBytes(t, st, c)) {
			t.Fatalf("%s: the refusal changed state", name)
		}
	}
	configure := func(change func(*TLSConfiguration)) func() error {
		return func() error { cfg := both; change(&cfg); return ConfigureTLS(ctx, st, c, cfg) }
	}
	step("first configuration", 1, nil, configure(func(*TLSConfiguration) {}))
	step("the same again", 1, nil, configure(func(*TLSConfiguration) {}))
	step("import", 2, nil, func() error { tlsImport(t, st, c, both.Names); return nil })
	step("the same names and edges", 2, nil, configure(func(*TLSConfiguration) {}))
	step("other names", 3, nil, configure(func(cfg *TLSConfiguration) { cfg.Names = []string{"new.example.org"} }))
	step("names back", 4, nil, configure(func(*TLSConfiguration) {}))
	step("an assigned edge left out", 4, store.ErrTLSDropEdge, configure(func(cfg *TLSConfiguration) { cfg.Edges = []int64{101} }))
	step("an edge kept and dropped", 4, publictls.ErrInvalid, configure(func(cfg *TLSConfiguration) { cfg.DropEdges = []int64{103} }))
	step("an unknown server dropped", 4, publictls.ErrInvalid, configure(func(cfg *TLSConfiguration) { cfg.DropEdges = []int64{999} }))
	step("an edge dropped twice in one call", 4, publictls.ErrInvalid, configure(func(cfg *TLSConfiguration) { cfg.Edges, cfg.DropEdges = []int64{101}, []int64{103, 103} }))
	step("an edge dropped", 5, nil, configure(func(cfg *TLSConfiguration) { cfg.Edges, cfg.DropEdges = []int64{101}, []int64{103} }))
	step("the drop stays without being named again", 5, nil, configure(func(cfg *TLSConfiguration) { cfg.Edges = []int64{101} }))
	if s := tlsState(t, st, c); !slices.Equal(s.Dropped, []int64{103}) || !slices.Equal(s.Edges, []int64{101}) {
		t.Fatalf("edges %v dropped %v", s.Edges, s.Dropped)
	}
	// A drop named again is a new one, so an edge that kept its certificate
	// after a restore can still be told to give it up.
	step("the drop named again", 6, nil, configure(func(cfg *TLSConfiguration) { cfg.Edges, cfg.DropEdges = []int64{101}, []int64{103} }))
	if s := tlsState(t, st, c); !slices.Equal(s.Dropped, []int64{103}) || !slices.Equal(s.DropSequences, []int64{6}) {
		t.Fatalf("dropped %v at T %v", s.Dropped, s.DropSequences)
	}
	step("the dropped edge assigned again", 7, nil, configure(func(*TLSConfiguration) {}))
	if s := tlsState(t, st, c); len(s.Dropped) != 0 {
		t.Fatalf("assigned edge still dropped: %v", s.Dropped)
	}
	status, err := TLSStatus(ctx, st, c)
	tlsMust(t, err)
	if !strings.Contains(status, "content_id ") || !strings.Contains(status, "dropped_edges []") {
		t.Fatal(status)
	}
}

// Without the exclusion of removed servers, every import after the removal of
// an edge is refused, and so is every renewal.
func TestTLSImportAfterServerRemove(t *testing.T) {
	st, c, db := tlsFixture(t)
	_, err := db.Exec(t.Context(), `UPDATE servers SET joined_at=now() WHERE id=103`)
	tlsMust(t, err)
	cfg := importedConfig()
	cfg.Edges = []int64{101, 103}
	tlsMust(t, ConfigureTLS(t.Context(), st, c, cfg))
	tlsImport(t, st, c, cfg.Names)
	before, _ := answer(t, st, c, 101)
	removeServer(t, st, 103)
	after, _ := answer(t, st, c, 101)
	if after.ContentID == before.ContentID || after.Sequence != before.Sequence+1 {
		t.Errorf("the edge that stays: T %d -> %d, content ID changed=%t", before.Sequence, after.Sequence, after.ContentID != before.ContentID)
	}
	tlsImport(t, st, c, cfg.Names)
	if s := tlsState(t, st, c); s.Certificate.Version != 2 || !slices.Equal(s.Edges, []int64{101}) {
		t.Fatal("import after server remove not selected")
	}
	// The edge that is gone needs no --drop-edge.
	tlsMust(t, ConfigureTLS(t.Context(), st, c, importedConfig()))
	var n int
	tlsMust(t, db.QueryRow(t.Context(), `SELECT count(*) FROM public_tls_edge`).Scan(&n))
	if n != 1 {
		t.Fatalf("%d edge rows, want the removed server's row gone", n)
	}
	removeServer(t, st, 101)
	if err := ImportTLS(t.Context(), st, c, publictlsfixture.Bundle(t, publictlsfixture.Key(t), cfg.Names, 0)); !errors.Is(err, ErrNoTLSEdge) {
		t.Fatalf("import without an edge: %v, want %v", err, ErrNoTLSEdge)
	}
}

// The certificate stays deliverable when it has expired and when the names have
// changed, together with the challenge that replaces it. No other edge gets a
// key or a challenge.
func TestTLSDeliveryExpiredRenamedChallenge(t *testing.T) {
	st, c, db := tlsFixture(t)
	ctx := t.Context()
	tlsMust(t, ConfigureTLS(ctx, st, c, importedConfig()))
	tlsImport(t, st, c, importedConfig().Names)
	later := c
	later.Now = func() time.Time { return publictlsfixture.Now.Add(200 * 24 * time.Hour) }
	if s := tlsState(t, st, c); s.Certificate.NotAfter.After(later.now()) {
		t.Fatal("fixture has not expired")
	}
	renamed := importedConfig()
	renamed.Names = []string{"new.example.org"}
	tlsMust(t, ConfigureTLS(ctx, st, later, renamed))
	ss, sl, err := tlsSession(ctx, st, later)
	tlsMust(t, err)
	ss.Close(ctx)
	m, err := publictls.ParseBundle(publictlsfixture.Bundle(t, publictlsfixture.Key(t), renamed.Names, 0), renamed.Names, publictlsfixture.Now)
	tlsMust(t, err)
	// The staged mail key has the same version as the challenge key. It must
	// never travel in the challenge: that key goes to the public responder.
	staged, err := publictls.ParseBundle(publictlsfixture.Bundle(t, publictlsfixture.Key(t), renamed.Names, 0), renamed.Names, publictlsfixture.Now)
	tlsMust(t, err)
	for name, k := range map[string]*publictls.Material{"tls/edge": staged, "acme/challenge": m} {
		_, err = db.Exec(ctx, `INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES($1,9,$2,$3,$4)`, name, k.PublicDER, sl.id[:], sl.seal(name, 9, k.PublicDER, k.KeyDER))
		tlsMust(t, err)
	}
	der := []byte("synthetic challenge certificate")
	digest := sha256.Sum256(der)
	challenges, err := json.Marshal([]publictls.ChallengeCertificate{{Name: renamed.Names[0], DER: base64.StdEncoding.EncodeToString(der), Digest: hex.EncodeToString(digest[:])}})
	tlsMust(t, err)
	_, err = db.Exec(ctx, `INSERT INTO acme_order(revision,epoch,status,leaf_version,challenge_version,csr,csr_sha256,deadline,attempts,challenges) VALUES(2,3,'pending',9,9,'\x01',decode(repeat('00',32),'hex'),'2020-01-01T00:00:00Z',1,$1)`, challenges)
	tlsMust(t, err)

	e, raw := answer(t, st, later, 101)
	if e.State != publictls.StateCertificate || e.Active == nil || e.Active.CertificateVersion != 1 || !slices.Equal(e.Active.Names, importedConfig().Names) || !slices.Equal(e.Names, renamed.Names) {
		t.Fatal("the expired certificate with the old names is not delivered")
	}
	// The deadline passed long ago: the edge judges it, not control.
	if e.Challenge == nil || e.Challenge.Key != string(m.KeyPEM) || e.Challenge.Expires != "2020-01-01T00:00:00Z" {
		t.Fatal("the challenge is not delivered with it")
	}
	if id, err := tlsState(t, st, c).ContentID(); err != nil || id != e.ContentID || e.DeploymentID != hex.EncodeToString(tlsState(t, st, c).DeploymentID) {
		t.Fatal("the answer does not carry the state's content ID", err)
	}
	if _, again := answer(t, st, later, 101); !bytes.Equal(raw, again) {
		t.Fatal("the same state gave other bytes")
	}
	other, raw := answer(t, st, later, 103)
	if other.State != publictls.StateNotAssigned || bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, []byte("example.org")) {
		t.Fatalf("an edge that is not assigned got state %q and more than that", other.State)
	}
	if d, err := st.TLSDelivery(ctx, 103); err != nil || d.CertificateKey != nil || d.Challenge != nil {
		t.Fatal("sealed keys read for an edge that is not assigned", err)
	}
}
