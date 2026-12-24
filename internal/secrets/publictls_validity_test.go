package secrets

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
	"github.com/pklnx/nuntius/internal/testwait"
)

// validityBundle supplies a real signed leaf/intermediate/root chain with
// independently bounded issuer validity. No trust lookup is involved.
func validityBundle(t *testing.T, rootFirst, omitRoot bool) ([]byte, time.Time, time.Time) {
	t.Helper()
	now := publictlsfixture.Now
	end := now.Add(300 * 24 * time.Hour)
	start := now.Add(-15 * time.Minute)
	certs := []*x509.Certificate{
		{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic leaf"}, DNSNames: importedConfig().Names, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(400 * 24 * time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "synthetic intermediate"}, NotBefore: now.Add(-30 * time.Minute), NotAfter: now.Add(390 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLenZero: true},
		{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "synthetic root"}, NotBefore: now.Add(-30 * time.Minute), NotAfter: now.Add(390 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: 1},
	}
	issuer := 1
	if rootFirst {
		issuer = 2
	}
	certs[issuer].NotBefore, certs[issuer].NotAfter = start, end
	keys := []*ecdsa.PrivateKey{publictlsfixture.Key(t), publictlsfixture.Key(t), publictlsfixture.Key(t)}
	key, err := x509.MarshalPKCS8PrivateKey(keys[0])
	tlsMust(t, err)
	bundle := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	for i, cert := range certs {
		parent := min(i+1, len(certs)-1)
		der, err := x509.CreateCertificate(rand.Reader, cert, certs[parent], keys[i].Public(), keys[parent])
		tlsMust(t, err)
		if i != 2 || !omitRoot {
			bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
	}
	return bundle, start, end
}

func TestTLSChainValidityAtCommit(t *testing.T) {
	for _, chain := range []struct {
		name                string
		rootFirst, omitRoot bool
	}{{"root", true, false}, {"intermediate", false, false}, {"omitted-root", false, true}} {
		for _, boundary := range []string{"expired", "not-yet-valid", "valid-start", "valid-before-expiry"} {
			t.Run(chain.name+"/"+boundary, func(t *testing.T) {
				st, c, db := tlsFixture(t)
				ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
				defer cancel()
				tlsMust(t, ConfigureTLS(ctx, st, c, importedConfig()))
				initial := publictlsfixture.Bundle(t, publictlsfixture.Key(t), importedConfig().Names, 0)
				tlsMust(t, ImportTLS(ctx, st, c, initial))
				// Preserve an existing selection and real sealed pending versions,
				// including all scheduler fields, on a commit-time refusal.
				ss, sl, err := tlsSession(ctx, st, c)
				tlsMust(t, err)
				ss.Close(ctx)
				material, err := publictls.ParseBundle(initial, importedConfig().Names, c.now())
				tlsMust(t, err)
				for _, r := range []store.SecretRow{{Name: "tls/edge", Version: 2}, {Name: "acme/challenge", Version: 1}} {
					_, err = db.Exec(ctx, `INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES($1,$2,$3,$4,$5)`, r.Name, r.Version, material.PublicDER, sl.id[:], sl.seal(r.Name, r.Version, material.PublicDER, material.KeyDER))
					tlsMust(t, err)
				}
				_, err = db.Exec(ctx, `UPDATE public_tls_profile SET next_due=now()+interval '1 day',retry_at=now()+interval '1 hour',attempted_at=now(),last_error='issuer_rate_limited'; INSERT INTO acme_order(revision,epoch,status,leaf_version,challenge_version,csr,csr_sha256,deadline,attempts) VALUES(1,2,'pending',2,1,'\x01',decode(repeat('00',32),'hex'),now()+interval '10 minutes',1)`)
				tlsMust(t, err)
				before := stateBytes(t, st, c)
				var countsBefore, countsAfter [3]int
				counts := func(out *[3]int) {
					tlsMust(t, db.QueryRow(ctx, `SELECT (SELECT count(*) FROM control_secrets),(SELECT count(*) FROM public_tls_certificate),(SELECT count(*) FROM audit_log)`).Scan(&out[0], &out[1], &out[2]))
				}
				counts(&countsBefore)
				bundle, start, end := validityBundle(t, chain.rootFirst, chain.omitRoot)
				candidate, err := publictls.ParseBundle(bundle, importedConfig().Names, c.now())
				tlsMust(t, err)
				commitAt := end
				valid := false
				switch boundary {
				case "not-yet-valid":
					commitAt = start.Add(-time.Second)
				case "valid-start":
					commitAt, valid = start, true
				case "valid-before-expiry":
					commitAt, valid = end.Add(-time.Second), true
				}
				// The leaf remains valid in every case, so only a check of all
				// supplied issuers can distinguish the refused cases.
				if commitAt.Before(candidate.Leaf.NotBefore) || !commitAt.Before(candidate.Leaf.NotAfter) {
					t.Fatal("fixture leaf invalid at commit")
				}
				instant := c.now()
				advanced := c
				advanced.Now = func() time.Time { return instant }
				advanced.beforeTLSCommit = func() { instant = commitAt }
				err = ImportTLS(ctx, st, advanced, bundle)
				if !valid {
					counts(&countsAfter)
					unchanged := bytes.Equal(before, stateBytes(t, st, c)) && countsBefore == countsAfter
					if !errors.Is(err, publictls.ErrInvalid) || !unchanged {
						t.Fatalf("issuer invalid at commit: err=%v state_unchanged=%t; leaf still valid", err, unchanged)
					}
					return
				}
				tlsMust(t, err)
				selected := tlsState(t, st, c)
				if selected.Certificate == nil || selected.Certificate.Version != 3 || selected.Profile.Sequence != 3 || selected.Profile.Epoch != 3 || len(selected.Order) != 0 || selected.Profile.NextDue != nil || selected.Profile.RetryAt != nil || selected.Profile.AttemptedAt != nil || selected.Profile.LastError != nil {
					t.Fatal("valid chain was not selected atomically")
				}
				if !selected.Certificate.NotBefore.Equal(candidate.Leaf.NotBefore) || !selected.Certificate.NotAfter.Equal(candidate.Leaf.NotAfter) || !bytes.Equal(selected.Certificate.Chain, candidate.Chain) {
					t.Fatal("chain validity replaced leaf metadata or supplied chain")
				}
			})
		}
	}
}

func TestTLSPreparedChainValidityFence(t *testing.T) {
	st, c, _ := tlsFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	tlsMust(t, ConfigureTLS(ctx, st, c, importedConfig()))
	bundle, _, _ := validityBundle(t, false, false)
	m, err := publictls.ParseBundle(bundle, importedConfig().Names, c.now())
	tlsMust(t, err)
	ss, sl, err := tlsSession(ctx, st, c)
	tlsMust(t, err)
	defer ss.Close(ctx)
	before, err := ss.TLSState(ctx)
	tlsMust(t, err)
	candidate := before
	profile := *before.Profile
	candidate.Profile = &profile
	profile.Sequence++
	candidate.Certificate = &store.TLSCertificate{Version: before.NextVersion, Names: m.Names, Fingerprint: m.Fingerprint}
	tlsMust(t, preflightTLS(candidate, publictls.NewActive(m, before.NextVersion)))
	prepared := store.TLSImport{
		Certificate: store.TLSCertificate{Version: before.NextVersion, Chain: m.Chain, Names: importedConfig().Names, Fingerprint: m.Fingerprint, Serial: m.Leaf.SerialNumber.Text(16), NotBefore: m.Leaf.NotBefore, NotAfter: m.Leaf.NotAfter},
		Secret:      store.SecretRow{Name: "tls/edge", Version: before.NextVersion, Public: m.PublicDER, KEKID: sl.id[:], Sealed: sl.seal("tls/edge", before.NextVersion, m.PublicDER, m.KeyDER)},
		ValidFrom:   m.ValidFrom, ValidUntil: m.ValidUntil,
	}
	digest := prepared.Fingerprint()
	for _, field := range []string{"start", "end"} {
		changed := prepared
		if field == "start" {
			changed.ValidFrom = changed.ValidFrom.Add(-time.Hour)
		} else {
			changed.ValidUntil = changed.ValidUntil.Add(time.Hour)
		}
		err := ss.ImportTLS(ctx, before, changed, digest, c.now)
		if !errors.Is(err, publictls.ErrInvalid) {
			t.Fatalf("changed prepared %s validity accepted: %v", field, err)
		}
		after, err := ss.TLSState(ctx)
		tlsMust(t, err)
		if after.Certificate != nil || after.NextVersion != before.NextVersion || after.Profile.Sequence != before.Profile.Sequence || after.Profile.Epoch != before.Profile.Epoch {
			t.Fatal("changed prepared validity mutated state")
		}
	}
	tlsMust(t, ss.ImportTLS(ctx, before, prepared, digest, c.now))
}
