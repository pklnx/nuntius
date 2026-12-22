package desiredstate

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

func TestPublicationRefusesOversizedStoreGate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	st := storetest.New(t)
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	boot, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	p := &Publisher{Store: st, Keyring: boot.Keyring, Now: func() time.Time { return now }, Mesh: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}}
	server, err := st.CreateServer(ctx, "store-one", []string{"store"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ConfigureServer(ctx, server.Name, store.DesiredConfig{StoreIPv4: netip.MustParseAddr("10.20.0.2"), Mesh: p.Mesh}); err != nil {
		t.Fatal(err)
	}
	retired, err := st.CreateServer(ctx, "retired", []string{"store", "edge"})
	if err != nil {
		t.Fatal(err)
	}
	_, key := pkitest.CSR(t)
	profile, err := pki.GateLeaf("store", server.Name, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pki.Issue(boot.Keyring.Anchor(pki.AnchorService), profile, key.Public(), now)
	if err != nil {
		t.Fatal(err)
	}
	row := func(cert *x509.Certificate, anchor pki.AnchorName, sid int64, purpose pki.Purpose) store.CertificateRow {
		sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		dns := ""
		if len(cert.DNSNames) > 0 {
			dns = cert.DNSNames[0]
		}
		return store.CertificateRow{Serial: cert.SerialNumber.Bytes(), Anchor: string(anchor), ServerID: sid, Purpose: string(purpose), DNSName: dns, SPKISHA256: sum[:], NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, DER: cert.Raw}
	}
	if err := st.PKIWrite(ctx, "fixture.join", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		if _, err := tx.LockServer(ctx, server.Name, true); err != nil {
			return "", nil, err
		}
		if err := tx.SetServerJoined(ctx, server.ID, now); err != nil {
			return "", nil, err
		}
		return server.Name, nil, tx.InsertCertificate(ctx, row(leaf, pki.AnchorService, server.ID, pki.PurposeGate))
	}); err != nil {
		t.Fatal(err)
	}

	// Create genuine leaves outside publication/DB locks, then revoke them on the
	// disposable server. The publisher itself signs the resulting real CRLs.
	seedRevoked := func(count int) [][]byte {
		t.Helper()
		var rows []store.CertificateRow
		var serials [][]byte
		for _, anchor := range []pki.AnchorName{pki.AnchorService, pki.AnchorStoreClient} {
			profile, err := pki.GateLeaf("store", retired.Name, retired.ID)
			if anchor == pki.AnchorStoreClient {
				profile, err = pki.ClientLeaf(pki.PurposeEdgeDovecot, retired.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			for range count {
				cert, err := pki.Issue(boot.Keyring.Anchor(anchor), profile, key.Public(), now)
				if err != nil {
					t.Fatal(err)
				}
				rows = append(rows, row(cert, anchor, retired.ID, profile.Purpose))
				serials = append(serials, cert.SerialNumber.Bytes())
			}
		}
		err := st.PKIWrite(ctx, "fixture.revoked", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
			if _, err := tx.LockServer(ctx, retired.Name, true); err != nil {
				return "", nil, err
			}
			if err := tx.LockCRL(ctx); err != nil {
				return "", nil, err
			}
			for _, r := range rows {
				if err := tx.InsertCertificate(ctx, r); err != nil {
					return "", nil, err
				}
			}
			_, err := tx.RevokeServerCertificates(ctx, retired.ID, now, pki.ReasonCessationOfOperation)
			return retired.Name, nil, err
		})
		if err != nil {
			t.Fatal(err)
		}
		return serials
	}
	seedRevoked(400)
	if wrote, err := p.Publish(ctx, now); err != nil || !wrote {
		t.Fatalf("valid aggregate publication: %v %v", wrote, err)
	}
	first, err := p.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Bundle("store", server.ID, p.Keyring, now); err != nil {
		t.Fatalf("valid store projection: %v", err)
	}
	extra := seedRevoked(100)
	snapshot := func() string {
		t.Helper()
		var result string
		err := st.PublicationTransaction(ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			return tx.Tx.QueryRow(ctx, `SELECT jsonb_build_object(
    'head',(SELECT to_jsonb(h) FROM desired_state_head h),
    'publication',(SELECT to_jsonb(p) FROM desired_state_publication p),
    'crls',(SELECT jsonb_agg(to_jsonb(c) ORDER BY anchor) FROM anchor_crls c))::text`).Scan(&result)
		})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	before := snapshot()
	checked := false
	p.project = func(pub *Publication, kind string, sid int64, kr *secrets.Keyring, at time.Time) ([]byte, error) {
		if kind == "store" {
			tls := pub.roleTLS(sid, kind)
			entries, err := validateTrust(tls.Trust, pub.DeploymentID, pub.Generation, []string{"service", "store-client"}, at)
			if err != nil || entries != 1000 {
				return nil, errors.New("fixture trust did not satisfy individual bounds")
			}
			if validateCerts(tls.Certificates, tls.Trust, sid, "store", profile.DNSName, at) != nil {
				return nil, errors.New("fixture gate certificate did not validate")
			}
			b := &gatebundle.Bundle{Chain: []*x509.Certificate{leaf, kr.Anchor(pki.AnchorService).Cert}, Anchors: map[pki.AnchorName]*x509.Certificate{}, Lists: map[pki.AnchorName][]byte{}}
			for _, tr := range tls.Trust {
				raw, err := base64.StdEncoding.DecodeString(tr.CRLDER)
				if err != nil || len(raw) > 32768 {
					return nil, errors.New("fixture individual CRL too large")
				}
				name := pki.AnchorName(tr.Anchor)
				b.Anchors[name], b.Lists[name] = kr.Anchor(name).Cert, raw
			}
			if !errors.Is(gatebundle.CheckPublicSize(b), gatebundle.ErrRefused) {
				return nil, errors.New("fixture aggregate did not exceed encoded bound")
			}
			checked = true
		}
		return pub.Bundle(kind, sid, kr, at)
	}
	if wrote, err := p.Publish(ctx, now.Add(time.Second)); !checked || wrote || !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized aggregate publication: checked=%v wrote=%v err=%v", checked, wrote, err)
	}
	if after := snapshot(); after != before {
		t.Fatal("oversized candidate changed committed G, source, head or CRLs")
	}
	if _, err := p.Current(ctx); !errors.Is(err, store.ErrDesiredStateUnavailable) {
		t.Fatalf("dirty source after rejected candidate was served: %v", err)
	}

	// Remove only the extra synthetic fixture rows, then show the same publisher
	// can commit the next G and freshly signed CRLs after the candidate fits.
	if err := st.PublicationTransaction(ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		for _, serial := range extra {
			if _, err := tx.Tx.Exec(ctx, "DELETE FROM certificates WHERE serial=$1", serial); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p.project = nil
	if wrote, err := p.Publish(ctx, now.Add(time.Second)); err != nil || !wrote {
		t.Fatalf("fitting retry: %v %v", wrote, err)
	}
	second, err := p.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second.Generation != first.Generation+1 || first.trust("service").CRLDER == second.trust("service").CRLDER {
		t.Fatal("retry reused generation or signed material")
	}

	// The per-anchor row budget must refuse before projection/signing work can
	// build an oversized list, preserving the complete last good publication.
	seedRevoked(700) // now1100 genuine revocations per affected anchor
	before = snapshot()
	if wrote, err := p.Publish(ctx, now.Add(2*time.Second)); wrote || !errors.Is(err, pki.ErrPublicationCRLLimit) {
		t.Fatalf("revocation rows were not refused at admission: wrote=%v err=%v", wrote, err)
	}
	if snapshot() != before {
		t.Fatal("revocation admission failure changed committed head/source/CRLs")
	}
}
