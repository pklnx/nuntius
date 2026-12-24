package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/pklnx/nuntius/internal/config"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
)

// tls import --bundle-stdin takes the bundle from a pipe. Whatever it refuses
// says why, changes nothing and quotes no key: newCLIDB's cleanup looks for the
// key's lines in every output.
func TestTLSImportStdin(t *testing.T) {
	c := newCLIDB(t)
	ctx := t.Context()
	kek := filepath.Join(t.TempDir(), "kek")
	t.Setenv(config.EnvKEKFile, kek)
	if _, err := secrets.Bootstrap(ctx, c.st, secrets.Config{KEKFile: kek}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.conn.Exec(ctx, `INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(101,'cli-edge','{edge}',now())`); err != nil {
		t.Fatal(err)
	}
	// bundle returns a new key and its chain, both as PEM.
	bundle := func(now time.Time, names ...string) (key, chain string) {
		b := string(publictlsfixture.BundleAt(t, publictlsfixture.Key(t), names, 0, now))
		i := strings.Index(b, "-----BEGIN CERTIFICATE")
		for line := range strings.Lines(b[:i]) {
			if !strings.HasPrefix(line, "-----") {
				c.addSecret(strings.TrimSpace(line))
			}
		}
		return b[:i], b[i:]
	}
	const name = "mail.example.org"
	key, chain := bundle(time.Now(), name)
	state := func() string {
		var s string
		if err := c.conn.QueryRow(ctx, `SELECT concat((SELECT p::text FROM public_tls_profile p),
			' certificates ',(SELECT count(*) FROM public_tls_certificate),
			' secrets ',(SELECT count(*) FROM control_secrets))`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	imp := []string{"tls", "import", "--bundle-stdin"}
	refuse := func(what string, code int, part, stdin string, tty terminal, args ...string) {
		t.Helper()
		before := state()
		got, stdout, _, msg := c.run(t, stdin, tty, args...)
		if got != code || stdout != "" || !strings.Contains(msg, part) {
			t.Errorf("%s: exit %d, stdout %q, error %q, want exit %d and %q", what, got, stdout, msg, code, part)
		}
		if after := state(); after != before {
			t.Errorf("%s changed the state:\n%s\n%s", what, before, after)
		}
	}

	refuse("no profile", exitFailed, "run tls configure first", key+chain, nil, imp...)
	c.ok(t, "", "", "tls", "configure", "--mode", "imported", "--dns-name", name, "--edge", "101")
	// The first import, then a renewal with a new key; the order does not matter.
	imported := func(what string, version, certificates int, notAfter time.Time, warning, stdin string) {
		t.Helper()
		code, stdout, stderr, msg := c.run(t, stdin, nil, imp...)
		want := fmt.Sprintf("imported: names %s, expires %s, certificates %d, certificate_version %d\n", name, notAfter.UTC().Format(time.RFC3339), certificates, version)
		if code != exitOK || stdout != want || (warning == "") != (stderr == "") || !strings.Contains(stderr, warning) || strings.Count(stderr, "\n") > 1 {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, error %q, want %q and the warning %q", what, code, stdout, stderr, msg, want, warning)
		}
	}
	imported("the first import", 1, 2, expires(t, chain), "", key+chain)
	first := state()
	key, chain = bundle(time.Now(), name)
	imported("a renewal", 2, 2, expires(t, chain), "", chain+key)
	if state() == first {
		t.Fatal("the second import changed nothing")
	}
	if _, out, _, _ := c.run(t, "", nil, "tls", "status"); !strings.Contains(out, "\ncertificate_version 2\n") {
		t.Errorf("status after two imports:\n%s", out)
	}

	// Accepted, but often a mistake. The chain of the fixture ends in its root, so
	// the first certificate alone is what certbot calls cert.pem.
	const end = "-----END CERTIFICATE-----\n"
	leaf := chain[:strings.Index(chain, end)+len(end)]
	imported("the same bundle again", 3, 2, expires(t, chain), "warning: this certificate was active already: nothing is new\n", chain+key)
	imported("only the leaf", 4, 1, expires(t, chain), "warning: intermediate certificate missing: ", leaf+key)
	// The same certificate with its chain is not "nothing new"; its files have no
	// final newline, so that cat joins two boundary lines.
	imported("the leaf with its chain, no final newline", 5, 2, expires(t, chain), "", strings.TrimSpace(chain)+strings.TrimSpace(key))
	oldKey, oldChain := bundle(time.Now().Add(-30*24*time.Hour), name)
	imported("an older certificate", 6, 2, expires(t, oldChain), "warning: this certificate expires before the one it replaces\n", oldChain+oldKey)

	refuse("neither flag", exitUsage, "exactly one of", key+chain, nil, "tls", "import")
	refuse("both flags", exitUsage, "exactly one of", key+chain, nil, append(imp, "--bundle-file", "/x")...)
	refuse("a terminal", exitUsage, "not a terminal", key+chain, &fakeTerminal{tty: true}, imp...)
	refuse("too large", exitUsage, "larger than 64 KiB", key+chain+strings.Repeat("\n", publictls.MaxBundle), nil, imp...)
	otherKey, otherChain := bundle(time.Now(), "other.example.org")
	expiredKey, expiredChain := bundle(time.Now().Add(-200*24*time.Hour), name)
	for _, r := range []struct{ what, part, stdin string }{
		{"empty", "the bundle is empty", ""},
		{"only the key", "no certificate", key},
		{"only the chain", "no private key", chain},
		{"ends in the key", "cut off or damaged", chain + key[:len(key)/2]},
		{"ends in the chain", "cut off or damaged", key + chain[:len(chain)-40]},
		{"a cut key before the chain", "cut off or damaged", key[:len(key)/2] + "\n" + chain},
		{"text", "text outside", "Bag Attributes\n" + key + chain},
		{"another key", "does not belong", otherKey + chain},
		{"another name", "names are not exactly", otherKey + otherChain},
		{"expired", "expired", expiredKey + expiredChain},
		{"an encrypted key", "key is encrypted", chain + encrypted("ENCRYPTED PRIVATE KEY", nil)},
		{"an encrypted key, old form", "key is encrypted", chain + encrypted("EC PRIVATE KEY", map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00"})},
		{"a cut key glued to the chain", "cut off or damaged", key[:len(key)/2] + strings.TrimSpace(chain)},
		{"a self-signed certificate", "refused", selfSigned(t, name)},
	} {
		refuse(r.what, exitFailed, r.part, r.stdin, nil, imp...)
	}
}

// expires is the end of the first certificate of chain.
func expires(t *testing.T, chain string) time.Time {
	t.Helper()
	b, _ := pem.Decode([]byte(chain))
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c.NotAfter
}

// encrypted is a PEM block that says it is encrypted; nothing looks inside.
func encrypted(kind string, headers map[string]string) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Headers: headers, Bytes: []byte("synthetic")}))
}

// selfSigned is a key and a server certificate that it signed itself. Such a one
// is refused, so a single certificate always lacks its issuer.
func selfSigned(t *testing.T, name string) string {
	t.Helper()
	key := publictlsfixture.Key(t)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
}

func TestReadTLSBundleStdin(t *testing.T) {
	read := func(r io.Reader) ([]byte, error) {
		return readTLSBundleStdin(options{stdin: r, terminal: noTTY()})
	}
	if b, err := read(bytes.NewReader(make([]byte, publictls.MaxBundle))); err != nil || len(b) != publictls.MaxBundle {
		t.Errorf("exactly 64 KiB: %d bytes, %v", len(b), err)
	}
	// A failed read is an error, not the end of the bundle.
	broken := io.MultiReader(strings.NewReader("synthetic"), iotest.ErrReader(os.ErrClosed))
	if b, err := read(broken); b != nil || !errors.Is(err, os.ErrClosed) || strings.Contains(err.Error(), "synthetic") {
		t.Errorf("a broken pipe: %q, %v", b, err)
	}
}
