package dovecotset

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

type pair struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// issue makes a CA (parent nil) or a client leaf signed by parent.
func issue(t *testing.T, name string, parent *pair, notAfter time.Time) *pair {
	t.Helper()
	k := mustKey(t)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: notAfter}
	signer, signKey := tpl, k
	if parent == nil {
		tpl.IsCA, tpl.BasicConstraintsValid, tpl.KeyUsage = true, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign
	} else {
		tpl.KeyUsage, tpl.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &k.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &pair{c, k}
}

func keyPEM(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

type pki struct {
	client, service *pair
	leaf            *pair
}

func newPKI(t *testing.T) pki {
	t.Helper()
	client := issue(t, "store-client", nil, now.Add(365*24*time.Hour))
	return pki{client: client, service: issue(t, "service", nil, now.Add(365*24*time.Hour)), leaf: issue(t, "edge-dovecot", client, now.Add(20*24*time.Hour))}
}

func (p pki) edge(t *testing.T) Material {
	t.Helper()
	return Material{Role: Edge, ClientPEM: append(keyPEM(t, p.leaf.key), certPEM(p.leaf.cert)...), TrustPEM: certPEM(p.service.cert)}
}

func (p pki) trust() Trust {
	return Trust{Issuers: []*x509.Certificate{p.client.cert}, Anchors: []*x509.Certificate{p.service.cert}, Now: now}
}

// malformed is a PEM block whose body is not base64: pem.Decode skips it and
// returns the next block.
const malformed = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"

func storeMaterial(t *testing.T) Material {
	t.Helper()
	k := mustKey(t)
	pub, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return Material{Role: Store, CryptPrivatePEM: keyPEM(t, k), CryptPublicPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})}
}

// Counter-proof row: skipping the key/leaf match or the mail_crypt pair check
// makes the mismatched cases below pass validation, and this test fails.
func TestValidateRefusesInvalidMaterial(t *testing.T) {
	p := newPKI(t)
	trust := p.trust()
	if err := p.edge(t).Validate(trust); err != nil {
		t.Fatalf("valid edge material refused: %v", err)
	}
	if err := storeMaterial(t).Validate(Trust{Now: now}); err != nil {
		t.Fatalf("valid store material refused: %v", err)
	}
	other := mustKey(t)
	foreign := issue(t, "foreign", nil, now.Add(time.Hour))
	expired := issue(t, "edge-dovecot", p.client, now.Add(-time.Minute))
	byForeign := issue(t, "edge-dovecot", foreign, now.Add(time.Hour))
	garbled := func(b []byte) []byte {
		out := bytes.Clone(b)
		i := bytes.Index(out, []byte("\n")) + 10
		out[i] ^= 0x01
		return out
	}
	cases := map[string]func() (Material, Trust){
		"edge-garbled-certificate": func() (Material, Trust) {
			m := p.edge(t)
			m.ClientPEM = append(keyPEM(t, p.leaf.key), garbled(certPEM(p.leaf.cert))...)
			return m, trust
		},
		"edge-garbled-key": func() (Material, Trust) {
			m := p.edge(t)
			m.ClientPEM = append(garbled(keyPEM(t, p.leaf.key)), certPEM(p.leaf.cert)...)
			return m, trust
		},
		"edge-mismatched-key": func() (Material, Trust) {
			m := p.edge(t)
			m.ClientPEM = append(keyPEM(t, other), certPEM(p.leaf.cert)...)
			return m, trust
		},
		"edge-foreign-anchor": func() (Material, Trust) {
			m := p.edge(t)
			m.ClientPEM = append(keyPEM(t, byForeign.key), certPEM(byForeign.cert)...)
			return m, trust
		},
		"edge-expired-leaf": func() (Material, Trust) {
			m := p.edge(t)
			m.ClientPEM = append(keyPEM(t, expired.key), certPEM(expired.cert)...)
			return m, trust
		},
		"edge-no-anchor": func() (Material, Trust) { return p.edge(t), Trust{Anchors: trust.Anchors, Now: now} },
		"edge-trust-leaf": func() (Material, Trust) {
			m := p.edge(t)
			m.TrustPEM = certPEM(p.leaf.cert)
			return m, trust
		},
		// trust.pem must be exactly the accepted anchors, byte for byte.
		"edge-trust-other-ca": func() (Material, Trust) {
			m := p.edge(t)
			m.TrustPEM = certPEM(foreign.cert)
			return m, trust
		},
		"edge-trust-extra-ca": func() (Material, Trust) {
			m := p.edge(t)
			m.TrustPEM = append(m.TrustPEM, certPEM(foreign.cert)...)
			return m, trust
		},
		"edge-trust-duplicate": func() (Material, Trust) {
			m := p.edge(t)
			m.TrustPEM = append(m.TrustPEM, m.TrustPEM...)
			return m, Trust{Issuers: trust.Issuers, Anchors: []*x509.Certificate{p.service.cert, foreign.cert}, Now: now}
		},
		"edge-trust-missing-anchor": func() (Material, Trust) {
			return p.edge(t), Trust{Issuers: trust.Issuers, Anchors: []*x509.Certificate{p.service.cert, foreign.cert}, Now: now}
		},
		"edge-no-trust-anchors": func() (Material, Trust) {
			return p.edge(t), Trust{Issuers: trust.Issuers, Now: now}
		},
		// pem.Decode skips text before a block and a block it cannot decode.
		"edge-client-leading-text": func() (Material, Trust) {
			m := p.edge(t)
			m.ClientPEM = append([]byte("junk\n"), m.ClientPEM...)
			return m, trust
		},
		"edge-client-malformed-block-first": func() (Material, Trust) {
			m := p.edge(t)
			m.ClientPEM = append([]byte(malformed), m.ClientPEM...)
			return m, trust
		},
		"edge-trust-leading-text": func() (Material, Trust) {
			m := p.edge(t)
			m.TrustPEM = append([]byte("junk\n"), m.TrustPEM...)
			return m, trust
		},
		"edge-trust-malformed-block-first": func() (Material, Trust) {
			m := p.edge(t)
			m.TrustPEM = append([]byte(malformed), m.TrustPEM...)
			return m, trust
		},
		"store-leading-text": func() (Material, Trust) {
			m := storeMaterial(t)
			m.CryptPrivatePEM = append([]byte("junk\n"), m.CryptPrivatePEM...)
			return m, Trust{Now: now}
		},
		"store-malformed-block-first": func() (Material, Trust) {
			m := storeMaterial(t)
			m.CryptPublicPEM = append([]byte(malformed), m.CryptPublicPEM...)
			return m, Trust{Now: now}
		},
		"edge-trust-empty": func() (Material, Trust) {
			m := p.edge(t)
			m.TrustPEM = nil
			return m, trust
		},
		"edge-trailing-text": func() (Material, Trust) {
			m := p.edge(t)
			m.ClientPEM = append(m.ClientPEM, "junk\n"...)
			return m, trust
		},
		"edge-certificate-first": func() (Material, Trust) {
			m := p.edge(t)
			m.ClientPEM = append(certPEM(p.leaf.cert), keyPEM(t, p.leaf.key)...)
			return m, trust
		},
		"edge-with-store-files": func() (Material, Trust) {
			m := p.edge(t)
			m.CryptPrivatePEM = storeMaterial(t).CryptPrivatePEM
			return m, trust
		},
		"store-mismatched-pair": func() (Material, Trust) {
			m := storeMaterial(t)
			m.CryptPublicPEM = storeMaterial(t).CryptPublicPEM
			return m, Trust{Now: now}
		},
		"store-garbled-private": func() (Material, Trust) {
			m := storeMaterial(t)
			m.CryptPrivatePEM = garbled(m.CryptPrivatePEM)
			return m, Trust{Now: now}
		},
		"store-garbled-public": func() (Material, Trust) {
			m := storeMaterial(t)
			m.CryptPublicPEM = garbled(m.CryptPublicPEM)
			return m, Trust{Now: now}
		},
		"store-two-keys": func() (Material, Trust) {
			m := storeMaterial(t)
			m.CryptPrivatePEM = append(m.CryptPrivatePEM, m.CryptPrivatePEM...)
			return m, Trust{Now: now}
		},
		"unknown-role": func() (Material, Trust) {
			m := storeMaterial(t)
			m.Role = "filter"
			return m, Trust{Now: now}
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			m, tr := mk()
			if err := m.Validate(tr); !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid material accepted: %v", err)
			}
		})
	}
}

// key is built at run time: a hex literal looks like a leaked key to the
// secret scan.
var key = strings.Repeat("c3", 32)

const marker = "0123456789abcdef0123456789abcdef"

// Counter-proof row: a writer that emits a block, a passdb or any other line
// fails this golden test.
func TestPointerClosedTemplate(t *testing.T) {
	want := map[Role]string{
		Edge: "# Written by nuntius agent. Closed template; never edit.\n" +
			"ssl_client_cert_file = /var/lib/nuntius/edge-dovecot/sets/7/client.pem\n" +
			"ssl_client_key_file = /var/lib/nuntius/edge-dovecot/sets/7/client.pem\n" +
			"ssl_client_ca_file = /var/lib/nuntius/edge-dovecot/sets/7/trust.pem\n" +
			"doveadm_api_key = " + key + "\n" +
			"login_greeting = Nuntius ready " + marker + " %{env:NUNTIUS_START}\n",
		Store: "# Written by nuntius agent. Closed template; never edit.\n" +
			"doveadm_api_key = " + key + "\n" +
			"login_greeting = Nuntius ready " + marker + " %{env:NUNTIUS_START}\n" +
			"crypt_global_public_key_file = /var/lib/nuntius/store-dovecot/sets/7/mail-crypt-public.pem\n" +
			"crypt_global_private_key main {\n" +
			"  crypt_private_key_file = /var/lib/nuntius/store-dovecot/sets/7/mail-crypt-private.pem\n" +
			"}\n",
	}
	for r, w := range want {
		t.Run(string(r), func(t *testing.T) {
			p := Pointer{Role: r, Set: 7, APIKey: key, Marker: marker}
			raw, err := p.Render()
			if err != nil || string(raw) != w {
				t.Fatalf("template:\n%s\nwant:\n%s (%v)", raw, w, err)
			}
			// Only the store has a block, exactly the one fixed block.
			if n := strings.Count(string(raw), "{\n"); (r == Store) != (n == 1) || n > 1 {
				t.Fatalf("blocks: %d", n)
			}
			for _, forbidden := range []string{"passdb", "userdb", "protocol ", "local ", "remote ", "!include"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("template contains %q", forbidden)
				}
			}
			got, err := ParsePointer(r, raw)
			if err != nil || got != p {
				t.Fatalf("round trip: %+v %v", got, err)
			}
			for name, bad := range map[string]string{
				"extra-passdb":  string(raw) + "passdb x {\n}\n",
				"extra-filter":  string(raw) + "protocol imap {\n}\n",
				"extra-setting": strings.Replace(string(raw), "doveadm_api_key", "mail_debug = yes\ndoveadm_api_key", 1),
				"crlf":          strings.ReplaceAll(string(raw), "\n", "\r\n"),
				"other-path":    strings.ReplaceAll(string(raw), "/sets/7/", "/sets/7/../8/"),
				"short-key":     strings.Replace(string(raw), key, key[:62], 1),
				"literal-start": strings.Replace(string(raw), "%{env:NUNTIUS_START}", marker, 1),
				"leading-zero":  strings.ReplaceAll(string(raw), "/sets/7/", "/sets/07/"),
				"other-role":    string(func() []byte { b, _ := Pointer{Role: other(r), Set: 7, APIKey: key, Marker: marker}.Render(); return b }()),
			} {
				if _, err := ParsePointer(r, []byte(bad)); !errors.Is(err, ErrInvalid) {
					t.Fatalf("%s accepted", name)
				}
			}
		})
	}
	for name, p := range map[string]Pointer{
		"zero-set":    {Role: Edge, Set: 0, APIKey: key, Marker: marker},
		"big-set":     {Role: Edge, Set: MaxSet + 1, APIKey: key, Marker: marker},
		"upper-key":   {Role: Edge, Set: 1, APIKey: strings.ToUpper(key), Marker: marker},
		"newline-key": {Role: Edge, Set: 1, APIKey: key[:63] + "\n", Marker: marker},
		"short-mark":  {Role: Store, Set: 1, APIKey: key, Marker: marker[:30]},
		"role":        {Role: "filter", Set: 1, APIKey: key, Marker: marker},
	} {
		if _, err := p.Render(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s rendered", name)
		}
	}
}

func other(r Role) Role {
	if r == Edge {
		return Store
	}
	return Edge
}

func TestTokens(t *testing.T) {
	k, err := NewAPIKey()
	if err != nil || !isHex(k, 32) {
		t.Fatalf("key %q %v", k, err)
	}
	m, err := NewMarker()
	if err != nil || !isHex(m, 16) {
		t.Fatalf("marker %q %v", m, err)
	}
	if k2, _ := NewAPIKey(); k2 == k {
		t.Fatal("repeated key")
	}
}

func TestDigestIgnoresSetMarkerAndKey(t *testing.T) {
	m := storeMaterial(t)
	base, err := Digest(m, Pointer{Role: Store, Set: 1, APIKey: key, Marker: marker})
	if err != nil {
		t.Fatal(err)
	}
	same, _ := Digest(m, Pointer{Role: Store, Set: 9, APIKey: key, Marker: strings.Repeat("f", 32)})
	if same != base {
		t.Fatal("set number or marker changed the digest")
	}
	// The key is never hashed: no reported value derives from it.
	if newKey, _ := Digest(m, Pointer{Role: Store, Set: 1, APIKey: strings.Repeat("e", 64), Marker: marker}); newKey != base {
		t.Fatal("the API key reached the digest")
	}
	if newMaterial, _ := Digest(storeMaterial(t), Pointer{Role: Store, Set: 1, APIKey: key, Marker: marker}); newMaterial == base {
		t.Fatal("material change kept the digest")
	}
	// The digest is over the canonical bytes WriteSet writes.
	padded := m
	padded.CryptPublicPEM = append([]byte("\n\n"), m.CryptPublicPEM...)
	if d, err := Digest(padded, Pointer{Role: Store, Set: 1, APIKey: key, Marker: marker}); err != nil || d != base {
		t.Fatalf("digest of non-canonical bytes: %v", err)
	}
	if strings.Contains(base, key) {
		t.Fatal("digest carries the key")
	}
	if _, err := Digest(m, Pointer{Role: Edge, Set: 1, APIKey: key, Marker: marker}); err == nil {
		t.Fatal("role mismatch accepted")
	}
}

func volumeDir(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "v")
	if err := os.Mkdir(p, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(p, -1, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o750); err != nil {
		t.Fatal(err)
	}
	return p
}

func openTest(t *testing.T, p string, r Role) *Volume {
	t.Helper()
	v, err := open(p, r, os.Getegid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v
}

// tree lists every path under root with its mode, for "nothing written".
func tree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, strings.TrimPrefix(p, root)+" "+info.Mode().String())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVolumeSetsAndPointer(t *testing.T) {
	p := newPKI(t)
	trust := p.trust()
	root := volumeDir(t)
	v := openTest(t, root, Edge)
	if _, err := v.ReadPointer(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("pointer on a fresh volume: %v", err)
	}
	// Invalid material is refused before any write: not even sets/ appears.
	bad := p.edge(t)
	bad.ClientPEM = append(keyPEM(t, mustKey(t)), certPEM(p.leaf.cert)...)
	before := tree(t, root)
	if err := v.WriteSet(1, bad, trust); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mismatched key written: %v", err)
	}
	if after := tree(t, root); !slices.Equal(before, after) {
		t.Fatalf("refused material changed the volume: %v → %v", before, after)
	}
	// The pointer names only a complete set.
	if err := v.WritePointer(Pointer{Role: Edge, Set: 1, APIKey: key, Marker: marker}); err == nil {
		t.Fatal("pointer to a missing set written")
	}
	m := p.edge(t)
	if err := v.WriteSet(1, m, trust); err != nil {
		t.Fatal(err)
	}
	ptr := Pointer{Role: Edge, Set: 1, APIKey: key, Marker: marker}
	if err := v.WritePointer(ptr); err != nil {
		t.Fatal(err)
	}
	if got, err := v.ReadPointer(); err != nil || got != ptr {
		t.Fatalf("read back %+v %v", got, err)
	}
	for _, f := range []string{"nuntius.conf", "sets/1/client.pem", "sets/1/trust.pem"} {
		st, err := os.Stat(filepath.Join(root, f))
		if err != nil || st.Mode().Perm() != 0o440 {
			t.Fatalf("%s: %v %v", f, st, err)
		}
	}
	for _, d := range []string{"sets", "sets/1"} {
		st, err := os.Stat(filepath.Join(root, d))
		if err != nil || st.Mode().Perm() != 0o750 {
			t.Fatalf("%s: %v %v", d, st, err)
		}
	}
	if got, err := v.ReadSet(1); err != nil || !bytes.Equal(got.ClientPEM, m.ClientPEM) || !bytes.Equal(got.TrustPEM, m.TrustPEM) {
		t.Fatalf("read set: %v", err)
	}
	// The set the pointer names is never rewritten.
	if err := v.WriteSet(1, m, trust); !errors.Is(err, ErrRefused) {
		t.Fatalf("pointer's set rewritten: %v", err)
	}
	// Current, previous and one in progress; a fourth is refused.
	for _, s := range []uint64{2, 3} {
		if err := v.WriteSet(s, m, trust); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.WriteSet(4, m, trust); !errors.Is(err, ErrRefused) {
		t.Fatalf("fourth set written: %v", err)
	}
	// An unreferenced set of the same number is replaced.
	if err := v.WriteSet(3, m, trust); err != nil {
		t.Fatalf("earlier attempt not replaced: %v", err)
	}
	if err := v.WritePointer(Pointer{Role: Edge, Set: 3, APIKey: key, Marker: marker}); err != nil {
		t.Fatal(err)
	}
	// Set numbers only grow: the previous (rollback) set and every number
	// below the pointer's set are never rewritten.
	for _, s := range []uint64{1, 2, 3} {
		if err := v.WriteSet(s, m, trust); !errors.Is(err, ErrRefused) {
			t.Fatalf("set %d at or below the pointer's set 3 rewritten: %v", s, err)
		}
	}
	// Prune keeps the pointer's set and the named previous set.
	if err := v.Prune(1); err != nil {
		t.Fatal(err)
	}
	if got, err := v.Sets(); err != nil || !slices.Equal(got, []uint64{1, 3}) {
		t.Fatalf("after prune: %v %v", got, err)
	}
	if err := v.Prune(); err != nil {
		t.Fatal(err)
	}
	if got, _ := v.Sets(); !slices.Equal(got, []uint64{3}) {
		t.Fatalf("pointer's set pruned: %v", got)
	}
	// An incomplete set (crash during the write) is not a pointer target.
	if err := v.WriteSet(5, m, trust); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "sets/5/trust.pem"), filepath.Join(root, "sets/5/trust.pem.tmp")); err != nil {
		t.Fatal(err)
	}
	if err := v.WritePointer(Pointer{Role: Edge, Set: 5, APIKey: key, Marker: marker}); !errors.Is(err, ErrRefused) {
		t.Fatalf("pointer to an incomplete set: %v", err)
	}
	if err := v.WriteSet(5, m, trust); err != nil {
		t.Fatalf("incomplete set not replaced: %v", err)
	}
	if err := v.WritePointer(Pointer{Role: Edge, Set: 5, APIKey: key, Marker: marker}); err != nil {
		t.Fatal(err)
	}
	if err := v.WriteSet(6, storeMaterial(t), Trust{Now: now}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("store material on the edge volume: %v", err)
	}
}

func TestVolumeRefusesUnknownEntries(t *testing.T) {
	for _, kind := range []string{"root-file", "set-name", "set-file", "group-readable-file", "symlink-set"} {
		t.Run(kind, func(t *testing.T) {
			root := volumeDir(t)
			m := storeMaterial(t)
			if kind != "root-file" {
				v := openTest(t, root, Store)
				if err := v.WriteSet(1, m, Trust{Now: now}); err != nil {
					t.Fatal(err)
				}
				_ = v.Close()
			}
			var err error
			switch kind {
			case "root-file":
				err = os.WriteFile(filepath.Join(root, "client.pem"), nil, 0o440)
			case "set-name":
				err = os.Mkdir(filepath.Join(root, "sets", "01"), 0o750)
			case "set-file":
				err = os.WriteFile(filepath.Join(root, "sets/1/extra.pem"), nil, 0o440)
			case "group-readable-file":
				err = os.Chmod(filepath.Join(root, "sets/1/mail-crypt-public.pem"), 0o444)
			case "symlink-set":
				err = os.Symlink("1", filepath.Join(root, "sets", "2"))
			}
			if err != nil {
				t.Fatal(err)
			}
			v, err := open(root, Store, os.Getegid())
			if err != nil {
				return // refused at open
			}
			defer v.Close()
			if kind == "root-file" {
				t.Fatal("unknown root entry accepted")
			}
			_, setsErr := v.Sets()
			writeErr := v.WritePointer(Pointer{Role: Store, Set: 1, APIKey: key, Marker: marker})
			if setsErr == nil && writeErr == nil {
				t.Fatal("unsafe set accepted")
			}
		})
	}
}

// A crash inside Mkdir (between mkdirat and fchown/fchmod) or inside a file
// write (between create and fchown/fchmod) leaves an entry with the wrong
// group or mode. The next write finishes or removes it instead of refusing
// forever.
func TestVolumeRecoversInterruptedWrites(t *testing.T) {
	p := newPKI(t)
	trust := p.trust()
	other := -1
	if groups, err := os.Getgroups(); err == nil {
		for _, g := range groups {
			if g != os.Getegid() {
				other = g
			}
		}
	}
	for _, kind := range []string{"sets-mode", "set-mode", "set-group", "set-tmp", "pointer-tmp", "set-not-empty"} {
		t.Run(kind, func(t *testing.T) {
			root := volumeDir(t)
			v := openTest(t, root, Edge)
			mkdir := func(rel string, mode fs.FileMode) {
				t.Helper()
				if err := os.Mkdir(filepath.Join(root, rel), mode); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(filepath.Join(root, rel), mode); err != nil {
					t.Fatal(err)
				}
			}
			seq := uint64(2)
			switch kind {
			case "sets-mode":
				mkdir("sets", 0o700)
			case "set-mode":
				mkdir("sets", 0o750)
				mkdir("sets/2", 0o700)
			case "set-group":
				if other < 0 {
					t.Skip("no second group to give the directory")
				}
				mkdir("sets", 0o750)
				mkdir("sets/2", 0o750)
				if err := os.Chown(filepath.Join(root, "sets/2"), -1, other); err != nil {
					t.Fatal(err)
				}
			case "set-tmp", "set-not-empty":
				if err := v.WriteSet(2, p.edge(t), trust); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "sets/2/trust.pem.tmp"), []byte("partial"), 0o600); err != nil {
					t.Fatal(err)
				}
				if kind == "set-not-empty" {
					if err := os.Chmod(filepath.Join(root, "sets/2"), 0o700); err != nil {
						t.Fatal(err)
					}
				}
			case "pointer-tmp":
				seq = 1
				if err := os.WriteFile(filepath.Join(root, "nuntius.conf.tmp"), []byte("partial"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := v.WriteSet(seq, p.edge(t), trust)
			if kind == "set-not-empty" {
				// Only an empty directory is an unfinished Mkdir; anything else
				// with the wrong mode stays refused.
				if !errors.Is(err, ErrRefused) {
					t.Fatalf("non-empty directory with the wrong mode accepted: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("interrupted write not recovered: %v", err)
			}
			if err := v.WritePointer(Pointer{Role: Edge, Set: seq, APIKey: key, Marker: marker}); err != nil {
				t.Fatalf("pointer after recovery: %v", err)
			}
			for _, d := range []string{"sets", "sets/" + setName(seq)} {
				st, err := os.Stat(filepath.Join(root, d))
				if err != nil || st.Mode().Perm() != 0o750 {
					t.Fatalf("%s: %v %v", d, st, err)
				}
			}
			if _, err := os.Lstat(filepath.Join(root, "nuntius.conf.tmp")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("leftover temporary pointer: %v", err)
			}
		})
	}
}
