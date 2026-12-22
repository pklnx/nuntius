package publictls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
)

var names = []string{"mail.example.org"}

func envelope(m *Material) Envelope {
	return Envelope{Version: 1, DeploymentID: strings.Repeat("a", 32), ServerID: 1, Sequence: 1, Revision: 1, Mode: "imported", Names: names, Active: NewActive(m, 1)}
}
func TestPublicTLSCanonicalRoundTrip(t *testing.T) {
	keys := []any{publictlsfixture.Key(t)}
	p384, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	keys = append(keys, p384)
	for _, bits := range []int{2048, 4096} {
		k, e := rsa.GenerateKey(rand.Reader, bits)
		if e != nil {
			t.Fatal(e)
		}
		keys = append(keys, k)
	}
	for _, k := range keys {
		signer, e := SupportedKey(k)
		if e != nil {
			t.Fatal(e)
		}
		b := publictlsfixture.Bundle(t, signer, names, 0)
		m, e := ParseBundle(b, names, publictlsfixture.Now)
		if e != nil {
			t.Fatal(e)
		}
		out, e := Preflight(envelope(m), publictlsfixture.Now)
		if e != nil {
			t.Fatal(e)
		}
		got, e := Decode(out, publictlsfixture.Now)
		if e != nil || got.Active.Fingerprint != m.Fingerprint {
			t.Fatal("canonical consumer", e)
		}
		combined, post, dove, e := NativeFiles(got.Active, 1)
		if e != nil || !bytes.Equal(combined, append(m.KeyPEM, m.Chain...)) || !bytes.Contains(post, []byte("slot1.pem")) || !bytes.Contains(dove, []byte("slot1-key.pem")) {
			t.Fatal("native encoders", e)
		}
		// A normally omitted root remains valid structural import.
		_, tail := pem.Decode(b)
		leaf, _ := pem.Decode(tail)
		rootless := append(append([]byte{}, m.KeyPEM...), pem.EncodeToMemory(leaf)...)
		if _, e := ParseBundle(rootless, names, publictlsfixture.Now); e != nil {
			t.Fatal("root omission", e)
		}
	}
}
func TestPublicTLSRefusals(t *testing.T) {
	if admitJSON([]byte(`[0,0,0,0,0,0,0,0,0,0,0]`)) == nil {
		t.Fatal("unbounded array admission")
	}
	if admitJSON([]byte(`[0,0,0,0,0,0,0,0,0,0]`)) != nil {
		t.Fatal("maximum array refused")
	}
	k := publictlsfixture.Key(t)
	b := publictlsfixture.Bundle(t, k, names, 0)
	m, e := ParseBundle(b, names, publictlsfixture.Now)
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{append([]byte("-----BEGIN CERTIFICATE-----\nnot-base64!\n-----END CERTIFICATE-----\n"), b...), append([]byte("-----BEGIN PRIVATE KEY-----\nnot-base64!\n-----END PRIVATE KEY-----\n"), b...), append(append([]byte{}, b...), m.KeyPEM...), append([]byte("garbage"), b...), bytes.Replace(b, []byte("PRIVATE KEY"), []byte("ENCRYPTED PRIVATE KEY"), 1)} {
		if _, e := ParseBundle(bad, names, publictlsfixture.Now); e == nil {
			t.Fatal("malformed bundle accepted")
		}
	}
	if _, e := ParseBundle(b, []string{"other.example.org"}, publictlsfixture.Now); e == nil {
		t.Fatal("SAN mismatch")
	}
	if _, e := ParseBundle(b, names, publictlsfixture.Now.Add(100*24*time.Hour)); e == nil {
		t.Fatal("expired")
	}
	out, e := Preflight(envelope(m), publictlsfixture.Now)
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{append(out, '\n'), bytes.Replace(out, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1), bytes.Replace(out, []byte(`"version":1`), []byte(`"version":1,"unknown":0`), 1), bytes.Replace(out, []byte(`"challenge":null,`), nil, 1)} {
		if _, e := Decode(bad, publictlsfixture.Now); e == nil {
			t.Fatal("noncanonical wire accepted")
		}
	}
	var v map[string]any
	if e := json.Unmarshal(out, &v); e != nil {
		t.Fatal(e)
	}
	for _, n := range [][]string{{"K.example.org"}, {"mail.local"}, {"*.example.org"}, {"127.0.0.1"}, {"mail.example.org", "MAIL.EXAMPLE.ORG"}, {"a..org"}, {"mail"}} {
		if _, e := Names(n); e == nil {
			t.Fatal("invalid names")
		}
	}
	if _, e := Edges([]int64{1, 1}); e == nil {
		t.Fatal("duplicate edge")
	}
}
func TestPublicTLSExactLimits(t *testing.T) {
	for i, cap := range []int{MaxChain, MaxKey, MaxCombined, MaxSelector, MaxResponse} {
		v := [5]int{}
		v[i] = cap
		if e := CheckLengths(v[0], v[1], v[2], v[3], v[4]); e != nil {
			t.Fatal("cap", i, e)
		}
		v[i]++
		if !errors.Is(CheckLengths(v[0], v[1], v[2], v[3], v[4]), ErrSize) {
			t.Fatal("cap+1", i)
		}
	}
}
func TestPublicTLSValidPEMBoundary(t *testing.T) {
	k := publictlsfixture.Key(t)
	// DER->PEM line wrapping permits discrete lengths. Locate the exact largest
	// size and next representable size using genuine signed candidates.
	var below, above *Material
	lo, hi := 0, 25000
	for lo <= hi {
		mid := (lo + hi) / 2
		b := publictlsfixture.Bundle(t, k, names, mid)
		m, e := ParseBundle(b, names, publictlsfixture.Now)
		if e != nil {
			t.Fatal(e)
		}
		if len(m.Chain) <= MaxChain {
			below = m
			lo = mid + 1
		} else {
			above = m
			hi = mid - 1
		}
	}
	for n := max(0, hi-8); n <= lo+8; n++ {
		for range 4 {
			m, e := ParseBundle(publictlsfixture.Bundle(t, k, names, n), names, publictlsfixture.Now)
			if e != nil {
				t.Fatal(e)
			}
			if len(m.Chain) <= MaxChain && (below == nil || len(m.Chain) > len(below.Chain)) {
				below = m
			}
			if len(m.Chain) > MaxChain && (above == nil || len(m.Chain) < len(above.Chain)) {
				above = m
			}
		}
	}
	if below == nil || above == nil || len(below.Chain) < MaxChain-3 || len(above.Chain) != len(below.Chain)+4 {
		t.Fatalf("boundary sizes %d/%d", len(below.Chain), len(above.Chain))
	}
	if _, e := Preflight(envelope(below), publictlsfixture.Now); e != nil {
		t.Fatal(e)
	}
	if _, e := Preflight(envelope(above), publictlsfixture.Now); !errors.Is(e, ErrSize) {
		t.Fatal("valid next-size chain accepted", e)
	}
	t.Logf("valid canonical chain boundary=%d next=%d", len(below.Chain), len(above.Chain))
}

func TestPublicTLSCertificateValidation(t *testing.T) {
	k := publictlsfixture.Key(t)
	for _, modify := range []func(*x509.Certificate){
		func(c *x509.Certificate) { c.IsCA = true },
		func(c *x509.Certificate) { c.BasicConstraintsValid = false },
		func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
		func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment },
		func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("192.0.2.1")} },
		func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "other.example.org") },
		func(c *x509.Certificate) { c.NotBefore = publictlsfixture.Now.Add(time.Hour) },
		func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{1}}}
		},
	} {
		b := publictlsfixture.BundleWithLeaf(t, k, names, 0, publictlsfixture.Now, modify)
		if _, e := ParseBundle(b, names, publictlsfixture.Now); e == nil {
			t.Fatal("invalid signed leaf accepted")
		}
	}
	b := publictlsfixture.Bundle(t, k, names, 0)
	key, rest := pem.Decode(b)
	leaf, rest := pem.Decode(rest)
	root, _ := pem.Decode(rest)
	for _, certs := range [][]*pem.Block{{root, leaf}, {leaf, leaf, root}} {
		bad := pem.EncodeToMemory(key)
		for _, c := range certs {
			bad = append(bad, pem.EncodeToMemory(c)...)
		}
		if _, e := ParseBundle(bad, names, publictlsfixture.Now); e == nil {
			t.Fatal("chain order/duplicate accepted")
		}
	}
	leaf.Bytes[len(leaf.Bytes)-1] ^= 1
	bad := pem.EncodeToMemory(key)
	bad = append(bad, pem.EncodeToMemory(leaf)...)
	bad = append(bad, pem.EncodeToMemory(root)...)
	if _, e := ParseBundle(bad, names, publictlsfixture.Now); e == nil {
		t.Fatal("invalid signature accepted")
	}
	p521, e := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := ParseBundle(publictlsfixture.Bundle(t, p521, names, 0), names, publictlsfixture.Now); e == nil {
		t.Fatal("unsupported key accepted")
	}
}

// The maximum envelope uses genuine signed challenge DER and canonical keys;
// RFC8737 activation/ACK semantics are deliberately part 2's separate gate.
func TestPublicTLSMaximumEnvelope(t *testing.T) {
	maxNames := make([]string, MaxNames)
	for i := range maxNames {
		maxNames[i] = fmt.Sprintf("%d%s.%s.%s.%s", i, strings.Repeat("a", 62), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 61))
	}
	k := publictlsfixture.Key(t)
	m, err := ParseBundle(publictlsfixture.Bundle(t, k, maxNames, 0), maxNames, publictlsfixture.Now)
	if err != nil {
		t.Fatal(err)
	}
	e := envelope(m)
	e.Names = maxNames
	e.ServerID = math.MaxInt64
	e.Sequence = math.MaxInt64
	e.Revision = math.MaxInt64
	e.Challenge = &Challenge{Epoch: math.MaxInt64, Expires: publictlsfixture.Now.Add(time.Hour).Format(time.RFC3339), Key: string(m.KeyPEM)}
	for _, name := range maxNames {
		var der []byte
		lo, hi := 0, 4096
		for lo <= hi {
			padding := (lo + hi) / 2
			b := publictlsfixture.BundleWithLeaf(t, k, []string{name}, padding, publictlsfixture.Now, func(c *x509.Certificate) {
				c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}, Critical: true, Value: append([]byte{4, 32}, make([]byte, 32)...)})
			})
			_, rest := pem.Decode(b)
			leaf, _ := pem.Decode(rest)
			if len(leaf.Bytes) <= MaxChallengeDER {
				der = leaf.Bytes
				lo = padding + 1
			} else {
				hi = padding - 1
			}
		}
		if len(der) < MaxChallengeDER-4 {
			t.Fatalf("challenge not at boundary: %d", len(der))
		}
		if _, err := x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
		e.Challenge.Certificates = append(e.Challenge.Certificates, ChallengeCertificate{Name: name, DER: base64.StdEncoding.EncodeToString(der), Digest: hash(der)})
	}
	out, err := Preflight(e, publictlsfixture.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(out, publictlsfixture.Now); err != nil {
		t.Fatal(err)
	}
	bad := make([]byte, MaxChallengeDER+1)
	e.Challenge.Certificates[0].DER = base64.StdEncoding.EncodeToString(bad)
	e.Challenge.Certificates[0].Digest = hash(bad)
	if _, err := Preflight(e, publictlsfixture.Now); err == nil {
		t.Fatal("oversized challenge DER accepted")
	}
	t.Logf("maximum names=10 characters=253 challenges=10 DER<=4096 final_json=%d", len(out))
}
