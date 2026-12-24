package publictls_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/testfixtures/acmefixture"
)

var challengeExpiry = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func newChallenge(t *testing.T, names ...string) *publictls.Challenge {
	t.Helper()
	c, err := acmefixture.Challenge(names, 7, challengeExpiry)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestChallengeRoundTrip(t *testing.T) {
	c := newChallenge(t, "imap.example.org", "mail.example.org")
	b, err := publictls.EncodeChallenge(c)
	if err != nil {
		t.Fatal(err)
	}
	got, certs, err := publictls.DecodeChallenge(b)
	if err != nil || got.ID() != c.ID() || len(certs) != 2 || certs["mail.example.org"].Leaf.DNSNames[0] != "mail.example.org" {
		t.Fatalf("round trip: %v, %d certificates", err, len(certs))
	}
	for name, bad := range map[string][]byte{
		"empty":         {},
		"null":          []byte("null"),
		"trailing":      append(bytes.Clone(b), '\n'),
		"unknown field": bytes.Replace(b, []byte("{"), []byte(`{"x":1,`), 1),
		"other key":     bytes.Replace(b, []byte("order_epoch"), []byte("Order_epoch"), 1),
		"other digest":  bytes.Replace(b, []byte(c.Certificates[0].Digest), []byte(strings.Repeat("0", 64)), 1),
		"too long":      make([]byte, publictls.MaxChallengeFile+1),
	} {
		if _, _, err := publictls.DecodeChallenge(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The largest challenge that the envelope admits fits the file bound.
func TestChallengeFileBound(t *testing.T) {
	var names []string
	for i := range publictls.MaxNames {
		names = append(names, fmt.Sprintf("%d%s.%s.%s.%s", i, strings.Repeat("a", 62), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 61)))
	}
	c := newChallenge(t, names...)
	if _, err := publictls.EncodeChallenge(c); err != nil {
		t.Fatal(err)
	}
	b, _ := publictls.EncodeChallenge(c)
	grow := 0
	for _, v := range c.Certificates {
		grow += (publictls.MaxChallengeDER+2)/3*4 - len(v.DER)
	}
	// Each newline of the key takes two bytes in JSON.
	if most := len(b) + grow + 2*publictls.MaxKey; most > publictls.MaxChallengeFile {
		t.Fatalf("a challenge can have %d bytes, more than %d", most, publictls.MaxChallengeFile)
	}
}

func TestChallengeCertificateRefusals(t *testing.T) {
	const name = "mail.example.org"
	oid := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identifier := func(critical bool, value []byte) []pkix.Extension {
		return []pkix.Extension{{Id: oid, Critical: critical, Value: value}}
	}
	good, err := asn1.Marshal(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	build := func(signer *ecdsa.PrivateKey, change func(*x509.Certificate)) *publictls.Challenge {
		leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: challengeExpiry, NotAfter: challengeExpiry.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtraExtensions: identifier(true, good)}
		change(leaf)
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &signer.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return &publictls.Challenge{Epoch: 1, Expires: challengeExpiry.Format(time.RFC3339), Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})), Certificates: []publictls.ChallengeCertificate{acmefixture.Certificate(name, der)}}
	}
	if _, err := build(key, func(*x509.Certificate) {}).Certs(); err != nil {
		t.Fatalf("the unchanged certificate is refused: %v", err)
	}
	for what, change := range map[string]func(*x509.Certificate){
		"no identifier":           func(c *x509.Certificate) { c.ExtraExtensions = nil },
		"identifier not critical": func(c *x509.Certificate) { c.ExtraExtensions = identifier(false, good) },
		"identifier of 31 bytes": func(c *x509.Certificate) {
			c.ExtraExtensions = identifier(true, append([]byte{4, 31}, make([]byte, 31)...))
		},
		"identifier with a trailing byte": func(c *x509.Certificate) {
			c.ExtraExtensions = identifier(true, append(append([]byte{}, good...), 0))
		},
		"identifier not an octet string": func(c *x509.Certificate) {
			c.ExtraExtensions = identifier(true, append([]byte{12, 32}, make([]byte, 32)...))
		},
		"another critical extension": func(c *x509.Certificate) {
			c.ExtraExtensions = append(identifier(true, good), pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}, Critical: true, Value: []byte{5, 0}})
		},
		"two names":  func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "imap.example.org") },
		"other name": func(c *x509.Certificate) { c.DNSNames = []string{"imap.example.org"} },
		"wildcard":   func(c *x509.Certificate) { c.DNSNames = []string{"*.example.org"} },
		"an address": func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(192, 0, 2, 1)} },
		"a CA":       func(c *x509.Certificate) { c.IsCA = true; c.KeyUsage |= x509.KeyUsageCertSign },
	} {
		if _, err := build(key, change).Certs(); err == nil {
			t.Errorf("%s accepted", what)
		}
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := build(other, func(*x509.Certificate) {}).Certs(); err == nil {
		t.Error("a certificate for another key accepted")
	}
	for what, change := range map[string]func(*publictls.Challenge){
		"no key":        func(c *publictls.Challenge) { c.Key = "" },
		"two keys":      func(c *publictls.Challenge) { c.Key += c.Key },
		"no epoch":      func(c *publictls.Challenge) { c.Epoch = 0 },
		"no deadline":   func(c *publictls.Challenge) { c.Expires = "" },
		"no names":      func(c *publictls.Challenge) { c.Certificates = nil },
		"a name twice":  func(c *publictls.Challenge) { c.Certificates = append(c.Certificates, c.Certificates[0]) },
		"upper case":    func(c *publictls.Challenge) { c.Certificates[0].Name = "MAIL.example.org" },
		"internal name": func(c *publictls.Challenge) { c.Certificates[0].Name = "mail.internal" },
	} {
		c := build(key, func(*x509.Certificate) {})
		change(c)
		if _, err := publictls.EncodeChallenge(c); err == nil {
			t.Errorf("%s accepted", what)
		}
	}
}
