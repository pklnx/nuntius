package dovecotset

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/publictls"
)

// server is a public certificate file: the key, then the chain.
func (p *pair) server(t *testing.T, chain ...*pair) []byte {
	t.Helper()
	out := append(keyPEM(t, p.key), certPEM(p.cert)...)
	for _, c := range chain {
		out = append(out, certPEM(c.cert)...)
	}
	return out
}

// Counter-proof rows: a digest or a rendering that counts a missing server.pem
// would reload every edge at the upgrade; one that ignores the file would never
// load a renewal.
func TestServerIsOptional(t *testing.T) {
	p := newPKI(t)
	ca := issue(t, "public CA", nil, now.Add(time.Hour))
	one, two := issue(t, "mail.example.test", ca, now.Add(time.Hour)), issue(t, "mail.example.test", ca, now.Add(-time.Hour))
	ptr := Pointer{Role: Edge, Set: 1, APIKey: key, Marker: marker}
	digests := map[string]bool{}
	m := p.edge(t)
	v := openTest(t, volumeDir(t), Edge)
	for i, server := range [][]byte{nil, one.server(t, ca), two.server(t, ca), nil} {
		m.ServerPEM = server
		// An expired one is accepted: its dates are not this check's.
		if err := m.Validate(p.trust()); err != nil {
			t.Fatalf("material %d refused: %v", i, err)
		}
		d, err := Digest(m, ptr)
		if err != nil {
			t.Fatal(err)
		}
		if seen := digests[d]; seen != (i == 3) {
			t.Fatalf("digest of material %d seen before: %t", i, seen)
		}
		digests[d] = true
		if i == 3 {
			break // a volume takes three sets
		}
		seq := uint64(i + 1)
		if err := v.WriteSet(seq, m, p.trust()); err != nil {
			t.Fatal(err)
		}
		got, err := v.ReadSet(seq)
		if err != nil || !bytes.Equal(got.ServerPEM, server) || !bytes.Equal(got.ClientPEM, m.ClientPEM) || !bytes.Equal(got.TrustPEM, m.TrustPEM) {
			t.Fatalf("set %d reads back differently: %v", seq, err)
		}
		// The pointer follows the set, whatever the caller read before.
		ptr.Set = seq
		if err := v.WritePointer(ptr); err != nil {
			t.Fatal(err)
		}
		raw, err := v.ReadPointer()
		if err != nil {
			t.Fatal(err)
		}
		text, err := raw.Render()
		if err != nil {
			t.Fatal(err)
		}
		file := "/var/lib/nuntius/edge-dovecot/sets/" + string('0'+byte(seq)) + "/server.pem\n"
		if n := strings.Count(string(text), file); n != 2*min(len(server), 1) || strings.Contains(string(text), "ssl_server_cert_file = "+file+"ssl_server_key_file = "+file) != (len(server) != 0) {
			t.Fatalf("set %d with a server.pem of %d bytes:\n%s", seq, len(server), text)
		}
		if len(server) != 0 {
			half := strings.Replace(string(text), "ssl_server_key_file = "+file, "", 1)
			if _, err := ParsePointer(Edge, []byte(half)); !errors.Is(err, ErrInvalid) {
				t.Fatal("a pointer with a certificate and no key is accepted")
			}
		}
		ptr = raw
	}
}

// The digest and nuntius.conf of a set without a public certificate are those of
// the release before server.pem, byte for byte: the upgrade reloads no Dovecot.
func TestServerAbsentKeepsDigest(t *testing.T) {
	m, err := newPKI(t).edge(t).canonical()
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	conf := func(set, key, marker string) string {
		dir := "/var/lib/nuntius/edge-dovecot/sets/" + set + "/"
		return "# Written by nuntius agent. Closed template; never edit.\n" +
			"ssl_client_cert_file = " + dir + "client.pem\nssl_client_key_file = " + dir + "client.pem\nssl_client_ca_file = " + dir + "trust.pem\n" +
			"doveadm_api_key = " + key + "\nlogin_greeting = Nuntius ready " + marker + " %{env:NUNTIUS_START}\n"
	}
	for _, f := range []string{"nuntius-dovecot-set-v1", "edge", "client.pem", string(m.ClientPEM), "trust.pem", string(m.TrustPEM), conf("0", strings.Repeat("0", 64), strings.Repeat("0", 32))} {
		_ = binary.Write(h, binary.BigEndian, uint64(len(f)))
		h.Write([]byte(f))
	}
	ptr := Pointer{Role: Edge, Set: 1, APIKey: key, Marker: marker}
	if d, err := Digest(m, ptr); err != nil || d != hex.EncodeToString(h.Sum(nil)) {
		t.Fatalf("the digest changed: %s, %v", d, err)
	}
	if raw, err := ptr.Render(); err != nil || string(raw) != conf("1", key, marker) {
		t.Fatalf("nuntius.conf changed: %v\n%s", err, raw)
	}
}

// A key and a chain that do not belong together never reach a volume.
func TestServerRefused(t *testing.T) {
	p := newPKI(t)
	ca := issue(t, "public CA", nil, now.Add(time.Hour))
	leaf, other := issue(t, "mail.example.test", ca, now.Add(time.Hour)), issue(t, "mail.example.test", ca, now.Add(time.Hour))
	good := leaf.server(t, ca)
	big := *leaf.cert
	big.Raw = make([]byte, publictls.MaxCombined)
	if _, err := rand.Read(big.Raw); err != nil {
		t.Fatal(err)
	}
	ec, err := x509.MarshalECPrivateKey(leaf.key)
	if err != nil {
		t.Fatal(err)
	}
	for name, server := range map[string][]byte{
		"mixed":            append(keyPEM(t, other.key), certPEM(leaf.cert)...),
		"key only":         keyPEM(t, leaf.key),
		"chain only":       certPEM(leaf.cert),
		"chain first":      append(certPEM(leaf.cert), keyPEM(t, leaf.key)...),
		"CA first":         append(append(keyPEM(t, leaf.key), certPEM(ca.cert)...), certPEM(leaf.cert)...),
		"CA as leaf":       ca.server(t),
		"two keys":         append(keyPEM(t, leaf.key), good...),
		"six certificates": leaf.server(t, ca, ca, ca, ca, ca),
		"malformed block":  append(bytes.Clone(good), malformed...),
		"text":             append([]byte("x\n"), good...),
		"SEC 1 key":        append(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ec}), certPEM(leaf.cert)...),
		"garbage":          append(bytes.Clone(good), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})...),
		"too big":          append(keyPEM(t, leaf.key), certPEM(&big)...),
	} {
		m := p.edge(t)
		m.ServerPEM = server
		if err := m.Validate(p.trust()); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	m := p.edge(t)
	m.ServerPEM = leaf.server(t, ca, ca, ca, ca)
	if err := m.Validate(p.trust()); err != nil {
		t.Errorf("fixture: a key and five certificates are refused: %v", err)
	}
	s := storeMaterial(t)
	s.ServerPEM = good
	if err := s.Validate(Trust{Now: now}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a store set with a public certificate is accepted: %v", err)
	}
}

// Modes, and a set whose server.pem is unsafe is refused like any other file.
func TestServerFileMode(t *testing.T) {
	p := newPKI(t)
	ca := issue(t, "public CA", nil, now.Add(time.Hour))
	m := p.edge(t)
	m.ServerPEM = issue(t, "mail.example.test", ca, now.Add(time.Hour)).server(t, ca)
	dir := volumeDir(t)
	v := openTest(t, dir, Edge)
	if err := v.WriteSet(1, m, p.trust()); err != nil {
		t.Fatal(err)
	}
	if got := tree(t, dir); !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "server.pem") }) {
		t.Fatalf("no server.pem: %v", got)
	}
	path := filepath.Join(dir, "sets", "1", "server.pem")
	st, err := os.Stat(path)
	if err != nil || st.Mode() != 0o440 {
		t.Fatalf("mode %v (%v), want 0440", st.Mode(), err)
	}
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ReadSet(1); err == nil {
		t.Fatal("a server.pem that everyone can read is accepted")
	}
	if err := v.WritePointer(Pointer{Role: Edge, Set: 1, APIKey: key, Marker: marker}); err == nil {
		t.Fatal("the pointer names a set with an unsafe server.pem")
	}
}
