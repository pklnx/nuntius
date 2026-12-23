package desiredstate

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
)

func TestStoreCertificateMustMatchPublishedGate(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	keys := pkitest.NewKeys(t, now)
	a := keys[pki.AnchorService]
	_, key := pkitest.CSR(t)
	profile, err := pki.GateLeaf("store", "store-one", 1)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pki.Issue(a, profile, key.Public(), now)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := pki.CreateCRL(a, 1, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	certs := []Certificate{{Purpose: "gate", Role: "store", LeafDER: base64.StdEncoding.EncodeToString(leaf.Raw), SPKI: digest(leaf.RawSubjectPublicKeyInfo)}}
	trust := []Trust{{Anchor: "service", AnchorDER: base64.StdEncoding.EncodeToString(a.Cert.Raw), CRLDER: base64.StdEncoding.EncodeToString(crl), Generation: 1}}
	if err := validateCerts(certs, trust, 1, "store", profile.DNSName, now); err != nil {
		t.Fatalf("matching certificate: %v", err)
	}
	if err := validateCerts(certs, trust, 1, "store", "store-two.store.nuntius.internal", now); err == nil {
		t.Fatal("a valid certificate for another gate was accepted")
	}
}

func TestBundleRejectsNonpositiveGeneration(t *testing.T) {
	ctx := context.Background()
	publisher, server, now := newEdgePublisher(t)
	if _, err := publisher.Publish(ctx, now); err != nil {
		t.Fatal(err)
	}
	p, err := publisher.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Bundle("edge", server.ID, publisher.Keyring, now); err != nil {
		t.Fatalf("valid edge projection: %v", err)
	}
	for _, g := range []int64{0, -1, math.MinInt64} {
		p.Generation = g
		if _, err := p.Bundle("edge", server.ID, publisher.Keyring, now); !errors.Is(err, ErrInvalid) {
			t.Fatalf("generation %d: got %v, want invalid before hydration", g, err)
		}
	}
}
