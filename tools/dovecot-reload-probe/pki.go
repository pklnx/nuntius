package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
)

// publicName is the synthetic client-facing server name of the edge.
const publicName = "mail.example.test"

func writeFile(dir, name string, b []byte) error {
	return os.WriteFile(filepath.Join(dir, name), b, 0o640) //nolint:gosec // group-readable for the Dovecot and gate users (gid 61143)
}

func keyPEM(k *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// writePKI writes the synthetic public test CA, server leaves A and B for
// imaps/pop3s (case M3a), and for case M3e a garbled but readable
// certificate and a key that matches no leaf.
func writePKI(dir string) error {
	if dir == "" {
		return errors.New("-dir is required")
	}
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Nuntius reload probe public test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	if err = writeFile(dir, "public-ca.pem", certPEM(ca)); err != nil {
		return err
	}
	for i, name := range []string{"public-a", "public-b", "mismatch"} {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		kp, err := keyPEM(k)
		if err != nil {
			return err
		}
		if name == "mismatch" {
			if err = writeFile(dir, "mismatch.key", kp); err != nil {
				return err
			}
			continue
		}
		t := &x509.Certificate{SerialNumber: big.NewInt(int64(10 + i)), Subject: pkix.Name{CommonName: publicName},
			DNSNames: []string{publicName}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, t, ca, k.Public(), caKey)
		if err != nil {
			return err
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		if err = writeFile(dir, name+".pem", certPEM(c)); err != nil {
			return err
		}
		if err = writeFile(dir, name+".key", kp); err != nil {
			return err
		}
	}
	// Readable PEM armour around bytes that are no certificate.
	garbled := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(strings.Repeat("garbled synthetic material ", 16))})
	if err = writeFile(dir, "garbled.pem", garbled); err != nil {
		return err
	}
	return writeGatePKI(dir)
}

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// waitGateStatus waits until the gate's status socket shows the store-client
// list with -number and the digest of the list in -bundle (case M3b: the
// fixture waits until the gate has loaded the new list).
func waitGateStatus(ctx context.Context, s settings) error {
	if s.bundle == "" {
		return waitGateApplied(ctx, s)
	}
	b, err := gatebundle.Read(s.bundle)
	if err != nil {
		return fmt.Errorf("read bundle: %w", err)
	}
	raw := b.Lists[pki.AnchorStoreClient]
	if raw == nil {
		return errors.New("bundle has no store-client list")
	}
	h := sha256.Sum256(raw)
	want := hex.EncodeToString(h[:])
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	start := time.Now()
	var last string
	for {
		st, err := readGateStatus(ctx, s.address)
		if err == nil {
			for _, t := range st.Trust {
				if t.Anchor == string(pki.AnchorStoreClient) {
					last = fmt.Sprintf("number=%s list=%s ready=%v", t.Number, t.ListSHA256, st.Ready)
					if st.Ready && t.Number == fmt.Sprint(s.number) && t.ListSHA256 == want {
						fmt.Printf("GATE list number=%s sha256=%s after %.3fs\n", t.Number, want, time.Since(start).Seconds())
						return nil
					}
				}
			}
		} else {
			last = err.Error()
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("gate status never showed list %d %s (last: %s)", s.number, want, last)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// waitGateApplied waits until a gate without a bundle (the edge gate) is
// ready at generation -number.
func waitGateApplied(ctx context.Context, s settings) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var last string
	for {
		st, err := readGateStatus(ctx, s.address)
		if err == nil {
			last = fmt.Sprintf("ready=%v applied=%v refusal=%s", st.Ready, st.AppliedGeneration, st.RefusalCode)
			if st.Ready && st.AppliedGeneration != nil && s.number >= 0 && *st.AppliedGeneration == uint64(s.number) {
				fmt.Printf("GATE %s applied generation %d\n", st.Role, s.number)
				return nil
			}
		} else {
			last = err.Error()
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("gate never applied generation %d (last: %s)", s.number, last)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func readGateStatus(ctx context.Context, path string) (gate.Status, error) {
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local/status", nil)
	if err != nil {
		return gate.Status{}, err
	}
	r, err := c.Do(req)
	if err != nil {
		return gate.Status{}, err
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, gate.MaxStatusBytes+1))
	if err != nil || len(raw) > gate.MaxStatusBytes || r.StatusCode != http.StatusOK {
		return gate.Status{}, errors.New("status response refused")
	}
	var st gate.Status
	if json.Unmarshal(raw, &st) != nil || st.Schema != 1 {
		return st, errors.New("status schema refused")
	}
	return st, nil
}

// leafCheck dials a store gate's IMAP ingress with a client leaf. "refused"
// passes only if no IMAP greeting arrives; "accepted" only if one does.
func leafCheck(ctx context.Context, s settings) error {
	pair, err := tls.LoadX509KeyPair(s.cert, s.key)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	raw, err := os.ReadFile(s.ca)
	if err != nil || !roots.AppendCertsFromPEM(raw) {
		return errors.New("no server anchors")
	}
	d := dialer{tlsConfig: &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: roots, ServerName: s.serverName, MinVersion: tls.VersionTLS12}}
	c, _, err := d.dial(ctx, s.address, true)
	got := "accepted"
	if err != nil {
		got = "refused (handshake: " + err.Error() + ")"
	} else {
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		line, err := readBounded(bufio.NewReader(c), maxLine)
		if err != nil || !strings.HasPrefix(string(line), "* OK") {
			got = fmt.Sprintf("refused (no greeting: %q %v)", strings.TrimSpace(string(line)), err)
		}
	}
	fmt.Println("LEAF", filepath.Base(s.cert), got)
	if strings.HasPrefix(got, s.expect) {
		return nil
	}
	return fmt.Errorf("leaf %s: want %s, got %s", filepath.Base(s.cert), s.expect, got)
}

// writeGatePKI writes the synthetic mesh PKI of the fixture, in the form
// of tools/gate-probe's: anchors, the store gates' leaf for
// s1.store.nuntius.internal, three edge-Dovecot client leaves and three
// store gate bundles whose store-client lists revoke none (1), leaf 1 (2)
// and leaves 1 and 2 (3). The leaves and the service anchor are readable
// by group 61143 (Dovecot); bundles and keys of the gates stay 0600.
func writeGatePKI(dir string) error {
	now := time.Now()
	anchors := map[pki.AnchorName]*pki.Anchor{}
	for _, name := range pki.Anchors {
		a, err := pki.NewAnchor(name, bytes.Repeat([]byte{7}, 16), now)
		if err != nil {
			return err
		}
		anchors[name] = a
	}
	profile, err := pki.GateLeaf("store", "s1", 1)
	if err != nil {
		return err
	}
	server, serverKey, err := issueLeaf(anchors[pki.AnchorService], profile, now)
	if err != nil {
		return err
	}
	var leaves []*x509.Certificate
	for i := 1; i <= 3; i++ {
		l, err := pki.ClientLeaf(pki.PurposeEdgeDovecot, int64(100+i))
		if err != nil {
			return err
		}
		c, k, err := issueLeaf(anchors[pki.AnchorStoreClient], l, now)
		if err != nil {
			return err
		}
		kp, err := keyPEM(k)
		if err != nil {
			return err
		}
		if err = writeFile(dir, fmt.Sprintf("leaf%d.pem", i), certPEM(c)); err != nil {
			return err
		}
		if err = writeFile(dir, fmt.Sprintf("leaf%d.key", i), kp); err != nil {
			return err
		}
		leaves = append(leaves, c)
	}
	service, store := anchors[pki.AnchorService], anchors[pki.AnchorStoreClient]
	if err = writeFile(dir, "service-ca.pem", certPEM(service.Cert)); err != nil {
		return err
	}
	for n := 1; n <= 3; n++ {
		var rev []pki.Revoked
		for _, c := range leaves[:n-1] {
			rev = append(rev, pki.Revoked{Serial: c.SerialNumber, NotAfter: c.NotAfter, RevokedAt: now, Reason: pki.ReasonCessationOfOperation})
		}
		list, err := pki.CreateCRL(store, int64(n), rev, now)
		if err != nil {
			return err
		}
		svc, err := pki.CreateCRL(service, int64(n), nil, now)
		if err != nil {
			return err
		}
		sub := filepath.Join(dir, fmt.Sprint(n))
		if err = os.Mkdir(sub, 0700); err != nil {
			return err
		}
		b := &gatebundle.Bundle{Chain: []*x509.Certificate{server, service.Cert}, Key: serverKey,
			Anchors: map[pki.AnchorName]*x509.Certificate{pki.AnchorService: service.Cert, pki.AnchorStoreClient: store.Cert},
			Lists:   map[pki.AnchorName][]byte{pki.AnchorService: svc, pki.AnchorStoreClient: list}}
		if _, err = gatebundle.Write(sub, b); err != nil {
			return err
		}
	}
	return nil
}

func issueLeaf(a *pki.Anchor, l pki.Leaf, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	c, err := pki.Issue(a, l, k.Public(), now)
	return c, k, err
}
