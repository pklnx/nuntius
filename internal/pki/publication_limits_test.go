package pki_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testwait"
)

func TestPublicationRevocationAdmissionBeforeSigning(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	sv, err := e.st.CreateServer(ctx, "retired", []string{"edge"})
	check(err)
	_, key := pkitest.CSR(t)
	profile, err := pki.ClientLeaf(pki.PurposeAgent, sv.ID)
	check(err)
	seed := func(n int) {
		t.Helper()
		rows := make([]store.CertificateRow, 0, n)
		for range n {
			cert, err := pki.Issue(e.keys.Anchor(pki.AnchorAgent), profile, key.Public(), dbNow)
			check(err)
			hash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			rows = append(rows, store.CertificateRow{Serial: cert.SerialNumber.Bytes(), Anchor: "agent", ServerID: sv.ID, Purpose: "agent", SPKISHA256: hash[:], NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, DER: cert.Raw})
		}
		check(e.st.PKIWrite(ctx, "fixture.revocations", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
			for _, row := range rows {
				if err := tx.InsertCertificate(ctx, row); err != nil {
					return "", nil, err
				}
			}
			_, err := tx.RevokeServerCertificates(ctx, sv.ID, dbNow, pki.ReasonCessationOfOperation)
			return sv.Name, nil, err
		}))
	}
	signed, entries := 0, 0
	ctx = pki.WithHooks(ctx, pki.Hooks{Signed: func(_ pki.AnchorName, _ int64, serials []*big.Int) { signed++; entries += len(serials) }})
	issue := func(budget int) error {
		signed, entries = 0, 0
		return e.st.PublicationTransaction(ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			_, err := pki.ReissueInPublication(ctx, tx.PKI, e.keys, dbNow, budget)
			return err
		})
	}
	check(issue(0)) // Zero remaining budget still admits genuinely empty lists.
	if signed != 4 || entries != 0 {
		t.Fatal("empty-list boundary failed")
	}
	seed(1024)
	check(e.st.PKITransaction(ctx, func(ctx context.Context, tx *store.PKITx) error {
		rows, err := tx.RevokedCertificatesLimit(ctx, "agent", dbNow, 3)
		if err != nil {
			return err
		}
		if len(rows) != 3 {
			return errors.New("SQL revocation reader did not bound rows before allocation")
		}
		return nil
	}))
	snapshot := func() string {
		t.Helper()
		var s string
		check(e.obs.QueryRow(ctx, `SELECT jsonb_build_object('head',(SELECT to_jsonb(h) FROM desired_state_head h),'crls',(SELECT jsonb_agg(to_jsonb(c) ORDER BY anchor) FROM anchor_crls c))::text`).Scan(&s))
		return s
	}
	for _, budget := range []int{-1, 0, 1023} {
		before := snapshot()
		if err := issue(budget); !errors.Is(err, pki.ErrPublicationCRLLimit) || signed != 0 {
			t.Fatalf("budget%d signed%d lists before refusal: %v", budget, signed, err)
		}
		if snapshot() != before {
			t.Fatal("budget refusal changed durable state")
		}
	}
	check(issue(1024))
	if signed != 4 || entries != 1024 {
		t.Fatal("exact entry boundary lost/truncated revocations")
	}
	// This tests entry admission, not the separate DER/file size constraints
	// enforced by the producer after bounded signing.
	seed(1)
	before := snapshot()
	if err := issue(4096); !errors.Is(err, pki.ErrPublicationCRLLimit) || signed != 0 {
		t.Fatalf("per-anchor overflow signed%d lists before refusal: %v", signed, err)
	}
	if snapshot() != before {
		t.Fatal("per-anchor refusal changed durable state")
	}
	// Immediate revocation keeps its existing complete-list behavior; the
	// publication cap must never silently prune that path.
	signed, entries = 0, 0
	check(pki.Reissue(ctx, e.st, e.keys, dbNow))
	if signed != 4 || entries != 1025 {
		t.Fatal("ordinary reissue truncated or refused revocations")
	}
}
