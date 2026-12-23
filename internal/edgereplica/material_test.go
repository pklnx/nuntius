package edgereplica

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
)

func TestReplicaAnchorProfileAndCRLLifetime(t *testing.T) {
	for name, change := range map[string]func(*x509.Certificate){
		"name":          func(c *x509.Certificate) { c.Subject.CommonName = "Keepia Mail service anchor" },
		"usage":         func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageDigitalSignature },
		"ca":            func(c *x509.Certificate) { c.IsCA = false; c.MaxPathLen = -1; c.MaxPathLenZero = false },
		"pathlen":       func(c *x509.Certificate) { c.MaxPathLen = 1; c.MaxPathLenZero = false },
		"expired":       func(c *x509.Certificate) { c.NotAfter = fixtureTime },
		"not-yet-valid": func(c *x509.Certificate) { c.NotBefore = fixtureTime.Add(time.Second) },
		"lifetime":      func(c *x509.Certificate) { c.NotAfter = c.NotAfter.Add(time.Second) },
		"key-id":        func(c *x509.Certificate) { c.SubjectKeyId = make([]byte, 20) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			tmpl := *f.a.Cert
			change(&tmpl)
			tmpl.RawSubject = nil
			der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, f.a.Cert.PublicKey, f.a.Signer)
			if err != nil {
				t.Fatal(err)
			}
			f.p.Role.StoreClientMaterial.AnchorDER = base64.StdEncoding.EncodeToString(der)
			if Validate(f.wire(t), f.id, fixtureTime) == nil {
				t.Fatal("anchor profile accepted")
			}
		})
	}
	for _, lifetime := range []time.Duration{pki.CRLLifetime - time.Second, pki.CRLLifetime + time.Second} {
		t.Run(lifetime.String(), func(t *testing.T) {
			f := newFixture(t)
			tmpl := &x509.RevocationList{SignatureAlgorithm: x509.ECDSAWithSHA256, Number: big.NewInt(1), ThisUpdate: fixtureTime, NextUpdate: fixtureTime.Add(lifetime)}
			der, err := x509.CreateRevocationList(rand.Reader, tmpl, f.a.Cert, f.a.Signer)
			if err != nil {
				t.Fatal(err)
			}
			f.p.Role.StoreClientMaterial.CRLDER = base64.StdEncoding.EncodeToString(der)
			if Validate(f.wire(t), f.id, fixtureTime) == nil {
				t.Fatal("non-seven-day CRL accepted")
			}
		})
	}
}
func TestReplicaCRLEntryBounds(t *testing.T) {
	f := newFixture(t)
	revoked := make([]pki.Revoked, MaxCRLEntries+1)
	for i := range revoked {
		revoked[i] = pki.Revoked{Serial: big.NewInt(int64(i + 1)), RevokedAt: fixtureTime, Reason: 0, NotAfter: fixtureTime.Add(pki.LeafLifetime)}
	}
	der, err := pki.CreateCRL(f.a, 1, revoked, fixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	if len(der) > MaxCRLBytes {
		t.Fatal("entry-bound fixture must stay inside byte bound")
	}
	f.p.Role.StoreClientMaterial.CRLDER = base64.StdEncoding.EncodeToString(der)
	if Validate(f.wire(t), f.id, fixtureTime) == nil {
		t.Fatal("too many signed revoked entries")
	}
	der, err = pki.CreateCRL(f.a, 1, revoked[:MaxCRLEntries], fixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	// Each limit applies independently; 1024 ordinary entries may exceed32KiB.
	if len(der) <= MaxCRLBytes {
		f.p.Role.StoreClientMaterial.CRLDER = base64.StdEncoding.EncodeToString(der)
		if Validate(f.wire(t), f.id, fixtureTime) != nil {
			t.Fatal("bounded CRL rejected")
		}
	}
}
