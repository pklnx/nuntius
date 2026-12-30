package desiredstate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

func TestPublicationSeparatesMaterialOnAllRoleServer(t *testing.T) {
	ctx := context.Background()
	st := storetest.New(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	keys, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: func() time.Time { return now }})
	check(err)
	sv, err := st.CreateServer(ctx, "all-roles", []string{"control", "edge", "store", "filter", "groupware"})
	check(err)
	p := &Publisher{Store: st, Keyring: keys.Keyring, Now: func() time.Time { return now }, Mesh: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}, EdgePrivate: []netip.Prefix{netip.MustParsePrefix("172.20.0.0/24")}}
	check(st.ConfigureServer(ctx, sv.Name, store.DesiredConfig{StoreIPv4: netip.MustParseAddr("10.20.0.2"), EdgeIPv4: netip.MustParseAddr("172.20.0.2"), Mesh: p.Mesh, EdgePrivate: p.EdgePrivate}))
	check(st.PKIWrite(ctx, "fixture.join", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		return sv.Name, nil, tx.SetServerJoined(ctx, sv.ID, now)
	}))
	for _, kind := range []pki.Purpose{pki.PurposeAgent, pki.PurposeGate, pki.PurposeEdgeDovecot, pki.PurposeEdge} {
		_, key := pkitest.CSR(t)
		role := ""
		if kind == pki.PurposeGate {
			role = "store"
		}
		_, err := pki.IssueForServer(ctx, st, keys.Keyring, sv.Name, kind, role, key.Public(), now)
		check(err)
	}
	if wrote, err := p.Publish(ctx, now); err != nil || !wrote {
		t.Fatalf("all-role publication: wrote=%v err=%v", wrote, err)
	}
	pub, err := p.Current(ctx)
	check(err)
	priv, _, err := keys.Keyring.MailCrypt()
	check(err)
	for _, kind := range []string{"agent", "edge", "edge-dovecot", KindEdgeGate, "store"} {
		raw, err := pub.Bundle(kind, sv.ID, keys.Keyring, now)
		check(err)
		again, err := pub.Bundle(kind, sv.ID, keys.Keyring, now)
		check(err)
		if !bytes.Equal(raw, again) {
			t.Fatalf("%s changed bytes within the same publication", kind)
		}
		if _, err := pub.Bundle(kind, sv.ID+1, keys.Keyring, now); !errors.Is(err, ErrConfiguration) {
			t.Fatalf("%s for absent server: %v", kind, err)
		}
		if kind == "edge" || kind == "store" {
			continue // Each Bundle already invokes its complete shared validator.
		}
		var e TLSEnvelope
		check(json.Unmarshal(raw, &e))
		var payload TLSPayload
		check(json.Unmarshal(e.Payload, &payload))
		wantTrust := []string{"agent", "service"}
		wantPurpose := kind
		switch kind {
		case "edge-dovecot":
			wantTrust = []string{"service", "store-client"}
		case KindEdgeGate:
			wantTrust, wantPurpose = []string{"service"}, "edge"
		}
		var trust []string
		for _, v := range payload.Trust {
			trust = append(trust, v.Anchor)
		}
		if !slices.Equal(trust, wantTrust) || len(payload.Certificates) != 1 || payload.Certificates[0].Role != kind || payload.Certificates[0].Purpose != wantPurpose {
			t.Fatalf("%s received another role's certificate or trust", kind)
		}
		if bytes.Contains(raw, []byte(keys.Keyring.MasterPassword())) || bytes.Contains(raw, priv) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
			t.Fatalf("%s public TLS object contains role secret material", kind)
		}
		check(ValidateTLS(raw, pub.DeploymentID, sv.ID, pub.Generation, kind, now))
		if kind == KindEdgeGate {
			// The certificate of the store's gate has the same anchor.
			stored, err := pub.Bundle("store", sv.ID, keys.Keyring, now)
			check(err)
			var s StoreEnvelope
			var other StorePayload
			check(json.Unmarshal(stored, &s))
			check(json.Unmarshal(s.Payload, &other))
			storeGate, err := pki.GateName(sv.Name, "store")
			check(err)
			wrong := other.Certificates[0]
			wrong.Role = kind
			if err := validateCerts([]Certificate{wrong}, payload.Trust, sv.ID, kind, storeGate, now); err == nil {
				t.Error("the bundle edge-gate may hold the certificate of a store gate")
			}
		}
		if ValidateTLS(raw, pub.DeploymentID, sv.ID, pub.Generation, "store", now) == nil || ValidateTLS(raw, pub.DeploymentID, sv.ID+1, pub.Generation, kind, now) == nil {
			t.Fatal("TLS projection accepted the wrong pinned role/server")
		}
		max := append(bytes.Clone(raw), bytes.Repeat([]byte{' '}, (256<<10)-len(raw))...)
		check(ValidateTLS(max, pub.DeploymentID, sv.ID, pub.Generation, kind, now))
		if ValidateTLS(append(max, ' '), pub.DeploymentID, sv.ID, pub.Generation, kind, now) == nil {
			t.Fatal("TLS projection accepted more than256KiB")
		}
	}
}
