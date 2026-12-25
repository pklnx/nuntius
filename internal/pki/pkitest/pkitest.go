// Package pkitest provides anchors and certificate requests for tests,
// generated at run time (no key is ever committed). Only tests import it.
package pkitest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/store"
)

// Keys is a set of the four anchors with their keys (pki.AnchorKeys).
type Keys map[pki.AnchorName]*pki.Anchor

// Anchor returns the anchor name.
func (k Keys) Anchor(name pki.AnchorName) *pki.Anchor { return k[name] }

// NewKeys creates the four anchors of a new deployment at now.
func NewKeys(tb testing.TB, now time.Time) Keys {
	tb.Helper()
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		tb.Fatal(err)
	}
	k := Keys{}
	for _, name := range pki.Anchors {
		a, err := pki.NewAnchor(name, id, now)
		if err != nil {
			tb.Fatal(err)
		}
		k[name] = a
	}
	return k
}

// CSR returns a P-256 certificate request (DER) and its key. It asks for
// a DNS name and a URI, which issuance must ignore (CD15).
func CSR(tb testing.TB) ([]byte, *ecdsa.PrivateKey) {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "control.nuntius.internal"},
		DNSNames: []string{"control.nuntius.internal"},
	}, key)
	if err != nil {
		tb.Fatal(err)
	}
	return der, key
}

// Fill gives the server n more agent certificates, past the limit
// of IssueInTx: a deployment from before that limit.
func Fill(tb testing.TB, st *store.Store, keys pki.AnchorKeys, server string, n int, now time.Time) {
	tb.Helper()
	_, key := CSR(tb)
	if err := st.PKIWrite(context.Background(), "fixture.certificates", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		sv, err := tx.LockServer(ctx, server, true)
		if err != nil {
			return "", nil, err
		}
		profile, err := pki.ClientLeaf(pki.PurposeAgent, sv.ID)
		if err != nil {
			return "", nil, err
		}
		anchor := keys.Anchor(pki.AnchorAgent)
		for range n {
			c, err := pki.Issue(anchor, profile, &key.PublicKey, now)
			if err != nil {
				return "", nil, err
			}
			spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
			if err := tx.InsertCertificate(ctx, store.CertificateRow{Serial: c.SerialNumber.Bytes(), Anchor: string(pki.AnchorAgent), ServerID: sv.ID, Purpose: string(pki.PurposeAgent), SPKISHA256: spki[:], NotBefore: c.NotBefore, NotAfter: c.NotAfter, DER: c.Raw}); err != nil {
				return "", nil, err
			}
		}
		return server, nil, nil
	}); err != nil {
		tb.Fatal(err)
	}
}

// List is a revocation list (DER) of the anchor name with n entries of the
// longest serial.
func List(tb testing.TB, keys pki.AnchorKeys, name pki.AnchorName, n int, now time.Time) []byte {
	tb.Helper()
	revoked := make([]pki.Revoked, n)
	for i := range revoked {
		serial := new(big.Int).Lsh(big.NewInt(255), 120)
		revoked[i] = pki.Revoked{Serial: serial.Add(serial, big.NewInt(int64(i))), RevokedAt: now, Reason: pki.ReasonSuperseded, NotAfter: now.Add(pki.LeafLifetime)}
	}
	der, err := pki.CreateCRL(keys.Anchor(name), 1<<40, revoked, now)
	if err != nil {
		tb.Fatal(err)
	}
	return der
}
