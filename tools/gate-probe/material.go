package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
)

func put(path string, b []byte) error { return os.WriteFile(path, b, 0600) }
func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
func crlPEM(b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: b}) }
func issue(a *pki.Anchor, l pki.Leaf, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, nil, e
	}
	c, e := pki.Issue(a, l, k.Public(), now)
	return c, k, e
}
func saveIdentity(dir, name string, c *x509.Certificate, k *ecdsa.PrivateKey) error {
	der, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		return e
	}
	if e = put(filepath.Join(dir, name+".pem"), certPEM(c)); e != nil {
		return e
	}
	return put(filepath.Join(dir, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}
func initialize(s settings) error {
	if a, e := netip.ParseAddr(s.address); e != nil || !a.Is4() {
		return fmt.Errorf("fixture store address must be an IPv4 literal")
	}
	if e := os.MkdirAll(s.state, 0700); e != nil {
		return e
	}
	now := time.Now()
	anchors := map[pki.AnchorName]*pki.Anchor{}
	for _, name := range pki.Anchors {
		a, e := pki.NewAnchor(name, bytes.Repeat([]byte{7}, 16), now)
		if e != nil {
			return e
		}
		anchors[name] = a
	}
	profile, e := pki.GateLeaf("store", "s1", 1)
	if e != nil {
		return e
	}
	server, key, e := issue(anchors[pki.AnchorService], profile, now)
	if e != nil {
		return e
	}
	clients := map[string]*x509.Certificate{}
	for i, item := range []struct {
		name string
		p    pki.Purpose
	}{{"good", pki.PurposeEdgeDovecot}, {"other", pki.PurposeEdgeDovecot}, {"revoked", pki.PurposeEdgeDovecot}, {"wrong-purpose", pki.PurposeNuntiusEdge}, {"agent", pki.PurposeAgent}, {"service", pki.PurposeEdge}, {"groupware", pki.PurposeNuntiusEdge}} {
		l, e := pki.ClientLeaf(item.p, int64(i+2))
		if e != nil {
			return e
		}
		an, _ := item.p.Anchor()
		if item.name == "wrong-purpose" {
			an = pki.AnchorStoreClient
			l.Purpose = pki.PurposeEdgeDovecot
		}
		c, k, e := issue(anchors[an], l, now)
		if e != nil {
			return e
		}
		clients[item.name] = c
		if e = saveIdentity(s.state, item.name, c, k); e != nil {
			return e
		}
	}
	service := anchors[pki.AnchorService]
	store := anchors[pki.AnchorStoreClient]
	if e = put(filepath.Join(s.state, "service-ca.pem"), certPEM(service.Cert)); e != nil {
		return e
	}
	revoked := func(c *x509.Certificate) pki.Revoked {
		return pki.Revoked{Serial: c.SerialNumber, NotAfter: c.NotAfter, RevokedAt: now, Reason: pki.ReasonCessationOfOperation}
	}
	for _, n := range []int{1, 2, 4, 5} {
		dir := filepath.Join(s.state, strconv.Itoa(n))
		if e = os.Mkdir(dir, 0700); e != nil {
			return e
		}
		stamp := now
		rev := []pki.Revoked{revoked(clients["revoked"])}
		if n == 2 {
			rev = append(rev, revoked(clients["good"]))
		}
		if n == 4 {
			stamp = now.Add(-8 * 24 * time.Hour)
		}
		a, e := pki.CreateCRL(store, int64(n), rev, stamp)
		if e != nil {
			return e
		}
		b, e := pki.CreateCRL(service, int64(n), nil, now)
		if e != nil {
			return e
		}
		bundle := &gatebundle.Bundle{Chain: []*x509.Certificate{server, service.Cert}, Key: key, Anchors: map[pki.AnchorName]*x509.Certificate{pki.AnchorService: service.Cert, pki.AnchorStoreClient: store.Cert}, Lists: map[pki.AnchorName][]byte{pki.AnchorService: b, pki.AnchorStoreClient: a}}
		if _, e = gatebundle.Write(dir, bundle); e != nil {
			return e
		}
	}
	for _, variant := range []string{"A", "B", "C", "D"} {
		data := certPEM(service.Cert)
		if variant != "D" {
			stamp := now
			var rev []pki.Revoked
			if variant == "B" {
				rev = []pki.Revoked{revoked(server)}
			}
			if variant == "C" {
				stamp = now.Add(-8 * 24 * time.Hour)
			}
			crl, e := pki.CreateCRL(service, 7, rev, stamp)
			if e != nil {
				return e
			}
			data = append(data, crlPEM(crl)...)
		}
		if e = put(filepath.Join(s.state, "ca-"+variant+".pem"), data); e != nil {
			return e
		}
	}
	// The edge material contains routes only, never a bundle or private key.
	var routes []map[string]any
	for i, p := range []int{7143, 7110, 7024} {
		routes = append(routes, map[string]any{"port": 20000 + i, "remote": fmt.Sprintf("%s:%d", s.address, p), "store": "s1.store.nuntius.internal"})
	}
	routes = append(routes, map[string]any{"port": 20004, "remote": fmt.Sprintf("%s.90:7143", s.address[:strings.LastIndex(s.address, ".")]), "store": "load.store.nuntius.internal"})
	raw, e := json.Marshal(map[string]any{"version": 1, "listeners": routes})
	if e != nil {
		return e
	}
	return put(filepath.Join(s.state, "egress.json"), raw)
}
func publish(s settings) error {
	var raw []byte
	var e error
	if s.phase == "3" {
		raw = []byte("invalid synthetic gate bundle")
	} else {
		raw, e = os.ReadFile(filepath.Join(s.state, s.phase, "bundle.pem"))
		if e != nil {
			return e
		}
	}
	if e = atomicFile(s.store, "bundle.pem", raw, 0400); e != nil {
		return e
	}
	if e = atomicFile(s.store, "generation", []byte(s.phase+"\n"), 0444); e != nil {
		return e
	}
	if s.phase == "1" {
		raw, e = os.ReadFile(filepath.Join(s.state, "egress.json"))
		if e != nil {
			return e
		}
		if e = atomicFile(s.edge, "egress.json", raw, 0444); e != nil {
			return e
		}
		return atomicFile(s.edge, "generation", []byte("1\n"), 0444)
	}
	return nil
}
func atomicFile(dir, name string, b []byte, mode os.FileMode) error {
	root, e := os.OpenRoot(dir)
	if e != nil {
		return e
	}
	defer root.Close()
	tmp := name + ".tmp"
	if e = root.WriteFile(tmp, b, mode); e != nil {
		return e
	}
	return root.Rename(tmp, name)
}
