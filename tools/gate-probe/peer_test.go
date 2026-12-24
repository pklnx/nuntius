package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

// TestPeer: with a gate that checks its clients, the probe passes for edge
// Dovecot's certificate and for the refusal of every other one. With a gate that
// serves everybody, refuses everybody, has no service behind it or has another
// name it fails, and so it does without the certificate it is asked for.
func TestPeer(t *testing.T) {
	s := matrixFixture(t)
	bundle, err := gatebundle.Read(filepath.Join(s.state, "1"))
	if err != nil {
		t.Fatal(err)
	}
	list, err := pki.VerifyCRL(bundle.Lists[pki.AnchorStoreClient], bundle.Anchors[pki.AnchorStoreClient], nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The fixture's identities in the form of the agent's file; the server's
	// own gate certificate is a store gate's.
	type key struct {
		Kind        string `json:"kind"`
		Current     []byte `json:"current"`
		Certificate []byte `json:"certificate"`
	}
	type trust struct {
		Name   string `json:"name"`
		Anchor []byte `json:"anchor"`
	}
	var keys []key
	for kind, name := range map[string]string{"edge-dovecot": "good", "agent": "agent"} {
		pair, err := tls.LoadX509KeyPair(filepath.Join(s.state, name+".pem"), filepath.Join(s.state, name+".key"))
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key{kind, der, pair.Certificate[0]})
	}
	der, err := x509.MarshalPKCS8PrivateKey(bundle.Key)
	if err != nil {
		t.Fatal(err)
	}
	keys = append(keys, key{"store-gate", der, bundle.Leaf().Raw})
	raw, err := json.Marshal(map[string]any{"keys": keys, "trust": []trust{{string(pki.AnchorService), bundle.Anchors[pki.AnchorService].Raw}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.state, "identity.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, kind, server, gate string
		wantOK                   bool
	}{
		{"edge served", "edge-dovecot", "s1.store.nuntius.internal", "verify", true},
		{"edge served, target down", "edge-dovecot", "s1.store.nuntius.internal", "close", false},
		{"no certificate refused", "none", "s1.store.nuntius.internal", "verify", true},
		{"agent refused", "agent", "s1.store.nuntius.internal", "verify", true},
		{"gate refused", "store-gate", "s1.store.nuntius.internal", "verify", true},
		{"edge not served", "edge-dovecot", "s1.store.nuntius.internal", "refuse", false},
		{"no certificate served", "none", "s1.store.nuntius.internal", "accept", false},
		{"agent served", "agent", "s1.store.nuntius.internal", "accept", false},
		{"gate served", "store-gate", "s1.store.nuntius.internal", "accept", false},
		{"no certificate served, target down", "none", "s1.store.nuntius.internal", "accept and close", false},
		{"agent served, target down", "agent", "s1.store.nuntius.internal", "accept and close", false},
		{"gate served, target down", "store-gate", "s1.store.nuntius.internal", "accept and close", false},
		{"other gate", "agent", "s2.store.nuntius.internal", "verify", false},
		{"unknown kind", "edge", "s1.store.nuntius.internal", "verify", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
			defer cancel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				cfg := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert,
					Certificates: []tls.Certificate{{Certificate: [][]byte{bundle.Chain[0].Raw, bundle.Chain[1].Raw}, PrivateKey: bundle.Key}}}
				cfg.VerifyConnection = func(cs tls.ConnectionState) error {
					switch tc.gate {
					case "accept", "accept and close":
						return nil
					case "refuse":
						return os.ErrPermission
					}
					_, err := pki.VerifyClient(cs.PeerCertificates, bundle.Anchors[pki.AnchorStoreClient], []pki.Purpose{pki.PurposeEdgeDovecot}, list, time.Now())
					return err
				}
				server := tls.Server(c, cfg)
				defer server.Close()
				if server.HandshakeContext(ctx) == nil && tc.gate != "close" && tc.gate != "accept and close" {
					_, _ = io.WriteString(server, "* OK ready\r\n")
				}
			}()
			s.address, s.phase, s.server = ln.Addr().String(), tc.kind, tc.server
			if err := peer(ctx, s); (err == nil) != tc.wantOK {
				t.Errorf("want success=%t: %v", tc.wantOK, err)
			}
			_ = ln.Close()
			<-done
		})
	}
}
