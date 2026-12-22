package publictls

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
)

func sanDER(t *testing.T, extra ...asn1.RawValue) []byte {
	t.Helper()
	values := append([]asn1.RawValue{{Class: 2, Tag: 2, Bytes: []byte(names[0])}}, extra...)
	der, err := asn1.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestPublicTLSRawSANContract(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra []asn1.RawValue
	}{
		{"dns-only", nil},
		{"registered-id", []asn1.RawValue{{Class: 2, Tag: 8, Bytes: []byte{42, 3, 4}}}},
		{"other-name", []asn1.RawValue{{Class: 2, Tag: 0, IsCompound: true, Bytes: []byte{6, 3, 42, 3, 4, 160, 3, 12, 1, 'x'}}}},
		{"directory-name", []asn1.RawValue{{Class: 2, Tag: 4, IsCompound: true, Bytes: []byte{48, 0}}}},
		{"x400-address", []asn1.RawValue{{Class: 2, Tag: 3, IsCompound: true, Bytes: []byte{48, 0}}}},
		{"edi-party-name", []asn1.RawValue{{Class: 2, Tag: 5, IsCompound: true, Bytes: []byte{161, 3, 12, 1, 'x'}}}},
		{"unknown", []asn1.RawValue{{Class: 2, Tag: 9, Bytes: []byte{1}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle := publictlsfixture.BundleWithLeaf(t, publictlsfixture.Key(t), names, 0, publictlsfixture.Now, func(c *x509.Certificate) {
				c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: sanDER(t, tc.extra...)}}
			})
			key, chain := pem.Decode(bundle)
			block, rootPEM := pem.Decode(chain)
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal("signed fixture must parse", err)
			}
			rootBlock, _ := pem.Decode(rootPEM)
			root, err := x509.ParseCertificate(rootBlock.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if err = leaf.CheckSignatureFrom(root); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(leaf.Raw)
			// Construct the actual wire candidate independently of ParseBundle so a
			// producer refusal cannot hide a separate consumer acceptance.
			m := &Material{Chain: chain, KeyPEM: pem.EncodeToMemory(key), Leaf: leaf, Fingerprint: hex.EncodeToString(digest[:])}
			wire, err := encode(envelope(m))
			if err != nil {
				t.Fatal(err)
			}
			_, parseErr := ParseBundle(bundle, names, publictlsfixture.Now)
			_, producerErr := Preflight(envelope(m), publictlsfixture.Now)
			_, consumerErr := Decode(wire, publictlsfixture.Now)
			for path, err := range map[string]error{"parser": parseErr, "producer": producerErr, "consumer": consumerErr} {
				if tc.extra == nil {
					if err != nil {
						t.Errorf("%s valid DNS refused: %v", path, err)
					}
				} else if !errors.Is(err, ErrInvalid) {
					t.Errorf("%s additional SAN accepted: %v", path, err)
				}
			}
		})
	}
}

func TestPublicTLSRawSANEncoding(t *testing.T) {
	good := sanDER(t)
	for _, tc := range []struct {
		name  string
		value []byte
	}{
		{"missing", nil}, {"empty-sequence", []byte{48, 0}},
		{"trailing-extension", append(append([]byte{}, good...), 0)},
		{"trailing-general-name", append(append([]byte{48, byte(len(good) - 1)}, good[2:]...), 0)},
		{"truncated", good[:len(good)-1]},
		{"indefinite", []byte{48, 128, 130, 1, 'a', 0, 0}},
		{"outer-set", append([]byte{49}, good[1:]...)},
		{"primitive-sequence", append([]byte{16}, good[1:]...)},
		{"constructed-dns", sanDER(t, asn1.RawValue{Class: 2, Tag: 2, IsCompound: true, Bytes: []byte{22, 1, 'a'}})},
		{"universal-ia5", sanDER(t, asn1.RawValue{Class: 0, Tag: 22, Bytes: []byte("other.example.org")})},
		{"application-dns", sanDER(t, asn1.RawValue{Class: 1, Tag: 2, Bytes: []byte("other.example.org")})},
		{"private-dns", sanDER(t, asn1.RawValue{Class: 3, Tag: 2, Bytes: []byte("other.example.org")})},
		{"email", sanDER(t, asn1.RawValue{Class: 2, Tag: 1, Bytes: []byte("x@example.org")})},
		{"uri", sanDER(t, asn1.RawValue{Class: 2, Tag: 6, Bytes: []byte("https://example.org")})},
		{"ip", sanDER(t, asn1.RawValue{Class: 2, Tag: 7, Bytes: []byte{192, 0, 2, 1}})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &x509.Certificate{}
			if tc.value != nil {
				c.Extensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: tc.value}}
			}
			if dnsOnlySAN(c) {
				t.Fatal("invalid raw GeneralNames admitted")
			}
		})
	}
}
