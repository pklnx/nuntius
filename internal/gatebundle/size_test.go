package gatebundle

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/store"
)

// This independent file-format fixture measures real PKCS#8/PEM bytes, rather
// than asking the limit checker whether its own output is small enough.
func bundlePEMForSizeTest(t *testing.T, b *Bundle) []byte {
	t.Helper()
	key, err := x509.MarshalPKCS8PrivateKey(b.Key)
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	for _, block := range []*pem.Block{
		{Type: "CERTIFICATE", Bytes: b.Chain[0].Raw},
		{Type: "CERTIFICATE", Bytes: b.Chain[1].Raw},
		{Type: "PRIVATE KEY", Bytes: key},
	} {
		out = append(out, pem.EncodeToMemory(block)...)
	}
	for _, name := range sortedNames(b.Anchors) {
		header := map[string]string{"Nuntius-Anchor": string(name)}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: header, Bytes: b.Anchors[name].Raw})...)
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Headers: header, Bytes: b.Lists[name]})...)
	}
	return out
}

// A noncritical, DER-encoded private extension gives byte-level control without
// invalidating the signed CRL. Signature lengths vary by a few bytes; target a
// narrow band on each side of 64 KiB, never an exact random signature length.
func nearSizeBundle(t *testing.T, keys pkitest.Keys, target int) *Bundle {
	t.Helper()
	b := controlBundle(t, keys)
	makeList := func(name pki.AnchorName, padding int) []byte {
		t.Helper()
		ext, err := asn1.Marshal(make([]byte, padding))
		if err != nil {
			t.Fatal(err)
		}
		a := keys.Anchor(name)
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: testNow, NextUpdate: testNow.Add(pki.CRLLifetime),
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}, Value: ext}},
		}, a.Cert, a.Signer)
		if err != nil {
			t.Fatal(err)
		}
		if len(der) > 32768 {
			t.Fatalf("fixture individual CRL exceeds 32 KiB: %d", len(der))
		}
		if _, err := pki.VerifyCRL(der, a.Cert, nil, testNow); err != nil {
			t.Fatalf("fixture CRL does not verify: %v", err)
		}
		return der
	}
	b.Lists[pki.AnchorAgent] = makeList(pki.AnchorAgent, 22000)
	padding := 22000
	for range 6 {
		b.Lists[pki.AnchorService] = makeList(pki.AnchorService, padding)
		size := len(bundlePEMForSizeTest(t, b))
		if size >= target-8 && size <= target+8 {
			return b
		}
		padding += (target - size) * 3 / 4
	}
	t.Fatal("could not construct bounded signed size fixture")
	return nil
}

func TestPublicBundleSizeP256(t *testing.T) {
	keys := pkitest.NewKeys(t, testNow)
	b := controlBundle(t, keys)
	// Exercise short and full-width scalars as well as generated keys. All are
	// actual P-256 private keys; PKCS#8 uses fixed-width scalar/public encodings.
	for _, scalar := range []*big.Int{big.NewInt(1), big.NewInt(255), new(big.Int).Sub(elliptic.P256().Params().N, big.NewInt(1))} {
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar.FillBytes(make([]byte, 32)))
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil || len(der) != p256PKCS8Bytes {
			t.Fatalf("actual P-256 PKCS#8 size=%d, expected %d: %v", len(der), p256PKCS8Bytes, err)
		}
		b.Key = key
		leaf, err := pki.Issue(keys.Anchor(pki.AnchorService), pki.ControlGateLeaf(), key.Public(), testNow)
		if err != nil {
			t.Fatal(err)
		}
		b.Chain[0] = leaf
		real, err := encode(b)
		if err != nil {
			t.Fatal(err)
		}
		public, err := encodePEM(b, make([]byte, p256PKCS8Bytes))
		if err != nil || len(real) != len(public) || !bytes.Equal(real, bundlePEMForSizeTest(t, b)) {
			t.Fatal("public preflight and actual key/file encoding differ")
		}
		b.Key = nil
		if err := CheckPublicSize(b); err != nil {
			t.Fatalf("preflight requires a private key: %v", err)
		}
	}
	for _, target := range []int{65512, 65560} {
		b = nearSizeBundle(t, keys, target)
		size := len(bundlePEMForSizeTest(t, b))
		b.Key = nil
		err := CheckPublicSize(b)
		if (size <= 65536 && err != nil) || (size > 65536 && !errors.Is(err, ErrRefused)) {
			t.Fatalf("public encoded size %d: %v", size, err)
		}
	}
	if err := CheckPublicSize(nil); !errors.Is(err, ErrRefused) {
		t.Fatalf("nil public bundle: %v", err)
	}
}

func TestGateBundleEncodedWriteBound(t *testing.T) {
	keys := pkitest.NewKeys(t, testNow)
	small := nearSizeBundle(t, keys, 65512)
	large := nearSizeBundle(t, keys, 65560)
	smallSize, largeSize := len(bundlePEMForSizeTest(t, small)), len(bundlePEMForSizeTest(t, large))
	if smallSize < 65504 || smallSize > 65536 || largeSize <= 65536 || largeSize > 65568 {
		t.Fatalf("fixture sizes %d / %d do not straddle bound", smallSize, largeSize)
	}
	t.Logf("real signed near-boundary bundles: %d / %d bytes", smallSize, largeSize)
	for _, agent := range []bool{false, true} {
		name := "control"
		if agent {
			name = "agent"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			reservations := 0
			reserve := func(uint64) error { reservations++; return nil }
			write := func(b *Bundle) (uint64, error) {
				if agent {
					return WriteWithFloor(dir, b, 0, 1, reserve)
				}
				return Write(dir, b)
			}
			if n, err := write(small); err != nil || n != 1 {
				t.Fatalf("near-boundary valid write: %d %v", n, err)
			}
			actual, err := os.ReadFile(filepath.Join(dir, BundleFile))
			if err != nil || !bytes.Equal(actual, bundlePEMForSizeTest(t, small)) {
				t.Fatal("real on-disk bundle differs from measured encoding")
			}
			if _, err := Read(dir); err != nil {
				t.Fatalf("near-boundary file cannot be read: %v", err)
			}
			// Refusal must precede even stale-marker/temp cleanup and reservation.
			for _, file := range []string{pendingFile, BundleFile + ".tmp", GenerationFile + ".tmp"} {
				perm := os.FileMode(0o400)
				if file == GenerationFile+".tmp" {
					perm = 0o444
				}
				if err := os.WriteFile(filepath.Join(dir, file), []byte("unchanged"), perm); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(filepath.Join(dir, file), perm); err != nil {
					t.Fatal(err)
				}
			}
			snapshot := func() map[string]string {
				t.Helper()
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				out := map[string]string{}
				for _, entry := range entries {
					raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
					if err != nil {
						t.Fatal(err)
					}
					out[entry.Name()] = string(raw) + mode(t, filepath.Join(dir, entry.Name())).String()
				}
				return out
			}
			before := snapshot()
			count := reservations
			if n, err := write(large); n != 0 || !errors.Is(err, ErrRefused) {
				t.Fatalf("oversized encoded write: generation %d, %v", n, err)
			}
			after := snapshot()
			if len(after) != len(before) || reservations != count {
				t.Fatal("oversized write changed names or reserved a generation")
			}
			for file, want := range before {
				if after[file] != want {
					t.Fatalf("oversized write changed %s", file)
				}
			}
		})
	}
}

// The removal of 25 servers with one role within 30 days, or of 9 with the roles
// edge, store and filter, each with the most certificates it can have, still fits
// into both gates' files and into the 32 KiB of a published list.
func TestListsHoldTheCertificatesOfManyServers(t *testing.T) {
	keys := pkitest.NewKeys(t, testNow)
	for _, tc := range []struct{ servers, service int }{{25, 1}, {9, 4}} {
		b := controlBundle(t, keys)
		for name := range b.Anchors {
			n := tc.servers * pki.MaxServerCertificates
			if name == pki.AnchorService {
				n *= tc.service // the store gate, the filter gate and the purposes edge and filter
			}
			der := pkitest.List(t, keys, name, n, testNow)
			if n > pki.MaxPublicationCRLEntries || len(der) > pki.MaxListBytes {
				t.Fatalf("%s: %d entries are %d bytes", name, n, len(der))
			}
			b.Lists[name] = der
		}
		size := len(bundlePEMForSizeTest(t, b))
		t.Logf("%d servers with %d certificates of the service anchor each: a file of %d bytes", tc.servers, tc.service*pki.MaxServerCertificates, size)
		if err := CheckPublicSize(b); err != nil {
			t.Fatalf("%d bytes: %v", size, err)
		}
	}
}

// A removal is refused with pki.CheckPublishable, before anything writes the
// file: what it lets through must always fit, and it must not refuse much more.
func TestPublishableListsFitTheFile(t *testing.T) {
	keys := pkitest.NewKeys(t, testNow)
	b := controlBundle(t, keys)
	largest := 0
	for n := 400; ; n += 5 {
		var rows []store.CRLRow
		for name := range b.Anchors {
			b.Lists[name] = pkitest.List(t, keys, name, n, testNow)
			rows = append(rows, store.CRLRow{Anchor: string(name), DER: b.Lists[name]})
		}
		if err := pki.CheckPublishable(rows); err != nil {
			break
		}
		if err := CheckPublicSize(b); err != nil {
			t.Fatalf("%d entries on each list: %v", n, err)
		}
		largest = n
	}
	if largest < 400 {
		t.Fatal("400 entries on each list are refused")
	}
	t.Logf("at most %d entries on each list", largest)
}
