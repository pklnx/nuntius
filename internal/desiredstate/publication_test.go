package desiredstate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// A joining store still belongs to the complete source. Without a configured
// edge or joined agent, validation must not depend on whether Bundle is called.
func TestPublicationValidatesSourceBeforeAnyEdgeJoins(t *testing.T) {
	ctx := context.Background()
	st := storetest.New(t)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	keys, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	p := &Publisher{Store: st, Keyring: keys.Keyring, Now: func() time.Time { return now }, Mesh: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}}
	if changed, err := p.Publish(ctx, now); err != nil || !changed {
		t.Fatalf("initial publication: changed=%v err=%v", changed, err)
	}
	if _, err := st.CreateServer(ctx, "store-one", []string{"store"}); err != nil {
		t.Fatal(err)
	}
	const gateName = "store-one.store.nuntius.internal"
	if _, err := st.CreateStore(ctx, store.NewStore{Server: "store-one", GateName: gateName, EgressPort: 2000}); err != nil {
		t.Fatal(err)
	}
	if changed, err := p.Publish(ctx, now); !errors.Is(err, ErrInvalid) || changed {
		t.Fatalf("unjoined invalid source published: changed=%v err=%v", changed, err)
	}
	if _, err := p.Current(ctx); !errors.Is(err, store.ErrDesiredStateUnavailable) {
		t.Fatalf("dirty source served its old publication: %v", err)
	}
	if err := st.SetStoreRouting(ctx, gateName, store.GateRouting{EgressPort: 20000}); err != nil {
		t.Fatal(err)
	}
	if changed, err := p.Publish(ctx, now); err != nil || !changed {
		t.Fatalf("repaired source: changed=%v err=%v", changed, err)
	}
	current, err := p.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if current.Generation != 2 {
		t.Fatalf("failed publication advanced generation: %d", current.Generation)
	}
}

func TestPublicationRefusesUnpreparedAnchorChange(t *testing.T) {
	ctx := context.Background()
	st := storetest.New(t)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	keys, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	p := &Publisher{Store: st, Keyring: keys.Keyring, Now: func() time.Time { return now }}
	if _, err := p.Publish(ctx, now); err != nil {
		t.Fatal(err)
	}
	first, err := p.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	original, err := json.Marshal(first.material)
	if err != nil {
		t.Fatal(err)
	}
	// A different real CA and its matching signed CRL, under the same deployment
	// identity, model a persisted generation from an unprepared anchor transition.
	other, err := pki.NewAnchor(pki.AnchorService, keys.Keyring.DeploymentID(), now)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := pki.CreateCRL(other, 1, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	for i := range first.material.Trust {
		if first.material.Trust[i].Anchor == "service" {
			first.material.Trust[i].AnchorDER = base64.StdEncoding.EncodeToString(other.Cert.Raw)
			first.material.Trust[i].CRLDER = base64.StdEncoding.EncodeToString(crl)
		}
	}
	if _, err := validateTrust(first.material.Trust, first.DeploymentID, 1, []string{"agent", "groupware-client", "service", "store-client"}, now); err != nil {
		t.Fatalf("alternate material is not valid: %v", err)
	}
	changed, err := json.Marshal(first.material)
	if err != nil {
		t.Fatal(err)
	}
	install := func(raw []byte) {
		t.Helper()
		if err := st.PublicationTransaction(ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			_, err := tx.Tx.Exec(ctx, `UPDATE desired_state_publication SET public_material=$1 WHERE id`, raw)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	install(changed)
	if _, err := p.Current(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("current accepted a changed anchor under unchanged versions: %v", err)
	}
	if _, err := st.CreateGroup(ctx, "customer"); err != nil {
		t.Fatal(err)
	}
	if wrote, err := p.Publish(ctx, now.Add(time.Second)); !errors.Is(err, ErrInvalid) || wrote {
		t.Fatalf("unprepared anchor change published: wrote=%v err=%v", wrote, err)
	}
	install(original)
	if wrote, err := p.Publish(ctx, now.Add(time.Second)); err != nil || !wrote {
		t.Fatalf("restored original anchors: wrote=%v err=%v", wrote, err)
	}
	current, err := p.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if current.Generation != 2 {
		t.Fatalf("refused transition advanced G: %d", current.Generation)
	}
}

func newEdgePublisher(t *testing.T) (*Publisher, store.Server, time.Time) {
	t.Helper()
	ctx := context.Background()
	st := storetest.New(t)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	keys, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	edgePrefix := netip.MustParsePrefix("172.20.0.0/24")
	p := &Publisher{Store: st, Keyring: keys.Keyring, Now: func() time.Time { return now }, EdgePrivate: []netip.Prefix{edgePrefix}}
	sv, err := st.CreateServer(ctx, "edge-one", []string{"edge"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ConfigureServer(ctx, sv.Name, store.DesiredConfig{EdgeIPv4: netip.MustParseAddr("172.20.0.2"), EdgePrivate: p.EdgePrivate}); err != nil {
		t.Fatal(err)
	}
	if err := st.PKIWrite(ctx, "fixture.join", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		return sv.Name, nil, tx.SetServerJoined(ctx, sv.ID, now)
	}); err != nil {
		t.Fatal(err)
	}
	return p, sv, now
}

func TestPublicationRejectsRealOtherGenerationCRL(t *testing.T) {
	ctx := context.Background()
	p, _, now := newEdgePublisher(t)
	st := p.Store
	if changed, err := p.Publish(ctx, now); err != nil || !changed {
		t.Fatalf("first generation: changed=%v err=%v", changed, err)
	}
	first, err := p.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	oldDER := first.trust("store-client").CRLDER
	oldLists, err := pki.CurrentLists(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateGroup(ctx, "customer"); err != nil {
		t.Fatal(err)
	}
	injected := false
	p.project = func(pub *Publication, kind string, server int64, kr *secrets.Keyring, at time.Time) ([]byte, error) {
		raw, err := pub.Bundle(kind, server, kr, at)
		if err != nil || kind != "edge" {
			return raw, err
		}
		var envelope edgereplica.Envelope
		var payload edgereplica.Payload
		if err := json.Unmarshal(raw, &envelope); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(envelope.Payload, &payload); err != nil {
			return nil, err
		}
		payload.Role.StoreClientMaterial.CRLDER = oldDER
		// Encode proves the real earlier CRL still verifies cryptographically,
		// while carrying the new G, counts and checksum. Only provenance differs.
		raw, err = edgereplica.Encode(edgereplica.Identity{DeploymentID: envelope.DeploymentID, EdgeServerID: server, EdgeGateIP: payload.Role.EdgeGateIPv4}, envelope.Generation, payload, at)
		injected = err == nil
		return raw, err
	}
	if changed, err := p.Publish(ctx, now.Add(time.Second)); !injected || !errors.Is(err, ErrInvalid) || changed {
		t.Fatalf("mixed publication: injected=%v changed=%v err=%v", injected, changed, err)
	}
	if _, err := p.Current(ctx); !errors.Is(err, store.ErrDesiredStateUnavailable) {
		t.Fatalf("mixed attempt made a stale publication current: %v", err)
	}
	afterFailure, err := pki.CurrentLists(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	for _, anchor := range pki.Anchors {
		if string(oldLists[anchor].DER) != string(afterFailure[anchor].DER) {
			t.Fatalf("failed publication committed %s CRL", anchor)
		}
	}
	p.project = nil
	if changed, err := p.Publish(ctx, now.Add(time.Second)); err != nil || !changed {
		t.Fatalf("restored projection: changed=%v err=%v", changed, err)
	}
	second, err := p.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second.Generation != 2 || second.trust("store-client").CRLDER == oldDER {
		t.Fatal("restored publication reused G or old DER")
	}
}

func TestPublicationStopsRenderingAfterCancellation(t *testing.T) {
	p, _, now := newEdgePublisher(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	p.project = func(pub *Publication, kind string, server int64, kr *secrets.Keyring, at time.Time) ([]byte, error) {
		calls++
		cancel()
		return pub.Bundle(kind, server, kr, at)
	}
	if wrote, err := p.Publish(ctx, now); wrote || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled publication: wrote=%v err=%v", wrote, err)
	}
	if calls != 1 {
		t.Fatalf("rendered %d roles after cancellation; want only the first", calls)
	}
	if _, err := p.Current(context.Background()); !errors.Is(err, store.ErrDesiredStateUnavailable) {
		t.Fatalf("canceled publication became current: %v", err)
	}
}
