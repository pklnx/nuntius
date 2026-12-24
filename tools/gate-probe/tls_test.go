package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

func matrixFixture(t *testing.T) settings {
	t.Helper()
	s := settings{state: t.TempDir(), address: "127.0.8.40", network: "mesh"}
	if err := initialize(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMatrixIdentities(t *testing.T) {
	s := matrixFixture(t)
	for _, name := range matrixIdentities {
		if _, err := tlsConfig(s, name, storeTLS); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(s.state, "service.pem"), filepath.Join(s.state, "service.key"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := gatebundle.Read(filepath.Join(s.state, "1"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(bundle.Anchors[pki.AnchorService])
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	if leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "nuntius:edge:7" {
		t.Fatalf("wrong service leaf: %+v", leaf)
	}
}

func TestMatrixPreflightsAllIdentities(t *testing.T) {
	s := matrixFixture(t)
	// Even a network with no applicable TLS endpoint must validate every fixture.
	s.matrix = filepath.Join(s.state, "matrix.json")
	if err := os.WriteFile(s.matrix, []byte(`[{"Network":"elsewhere","Protocol":"tcp","Address":"127.0.0.1:7110"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, identity := range matrixIdentities[1:] {
		t.Run(identity, func(t *testing.T) {
			path := filepath.Join(s.state, identity+".key")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, []byte("invalid synthetic key"), 0600); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Error(err)
				}
			}()
			err = tlsMatrix(t.Context(), s)
			var phase *probeError
			if !errors.As(err, &phase) || phase.phase != "config" {
				t.Fatalf("bad fixture passed preflight: %v", err)
			}
		})
	}
}

func TestMatrixRejectsPreHandshakeClose(t *testing.T) {
	s := matrixFixture(t)
	ln, err := net.Listen("tcp", "127.117.0.4:7110")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	s.matrix = filepath.Join(s.state, "matrix.json")
	if err = os.WriteFile(s.matrix, []byte(fmt.Sprintf(`[{"Network":"mesh","Protocol":"tcp","Address":%q}]`, ln.Addr().String())), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	if err = tlsMatrix(ctx, s); err == nil {
		t.Fatal("matrix accepted listener refusing every handshake")
	}
	_ = ln.Close()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("listener did not stop")
	}
}

func TestTLSIdentityOutcomes(t *testing.T) {
	s := matrixFixture(t)
	bundle, err := gatebundle.Read(filepath.Join(s.state, "1"))
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{bundle.Chain[0].Raw, bundle.Chain[1].Raw}, PrivateKey: bundle.Key}
	list, err := pki.VerifyCRL(bundle.Lists[pki.AnchorStoreClient], bundle.Anchors[pki.AnchorStoreClient], nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, identity, behavior string
		pop, lmtp, wantOK        bool
	}{
		{"pop-good", "good", "pop", true, false, true},
		{"pop-no-backend", "good", "close", true, false, false},
		{"imap-good", "good", "imap", false, false, true},
		{"lmtp-good", "good", "lmtp", false, true, true},
		{"pop-no-handshake", "good", "raw-close", true, false, false},
		{"negative-raw-close", "service", "raw-close", false, false, false},
		{"negative-unexpected-accept", "service", "accept", false, false, false},
		{"pop-imap-greeting", "good", "imap", true, false, false},
		{"pop-alert", "good", "reject", true, false, false},
		{"none-alert", "none", "verify", false, false, true},
		{"service-alert", "service", "verify", false, false, true},
		{"agent-alert", "agent", "verify", false, false, true},
		{"groupware-alert", "groupware", "verify", false, false, true},
		{"purpose-alert", "wrong-purpose", "verify", false, false, true},
		{"revoked-alert", "revoked", "verify", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
			defer cancel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(testwait.Limit(t)))
				if tc.behavior == "raw-close" {
					return
				}
				cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}
				cfg.VerifyConnection = func(cs tls.ConnectionState) error {
					if tc.behavior == "reject" {
						return errors.New("synthetic refusal")
					}
					if tc.behavior == "accept" {
						return nil
					}
					_, err := pki.VerifyClient(cs.PeerCertificates, bundle.Anchors[pki.AnchorStoreClient], []pki.Purpose{pki.PurposeEdgeDovecot}, list, time.Now())
					return err
				}
				server := tls.Server(raw, cfg)
				defer server.Close()
				if server.HandshakeContext(ctx) != nil {
					return
				}
				switch tc.behavior {
				case "imap":
					_, _ = io.WriteString(server, "* OK ready\r\n")
				case "pop":
					_, _ = io.WriteString(server, "+OK ready\r\n")
				case "lmtp":
					_, _ = io.WriteString(server, "220 ready\r\n")
				}
			}()
			err = tlsIdentity(ctx, s, ln.Addr().String(), tc.identity, false, tc.pop, tc.lmtp)
			if (err == nil) != tc.wantOK {
				t.Errorf("want success=%t: %v", tc.wantOK, err)
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("TLS peer did not stop")
			}
		})
	}
}

func TestTLSLocalFailuresAreNotRefusals(t *testing.T) {
	s := matrixFixture(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := ln.Addr().String()
	_ = ln.Close()
	for _, phase := range []string{"tcp", "config"} {
		if phase == "config" {
			if err := os.Remove(filepath.Join(s.state, "service.key")); err != nil {
				t.Fatal(err)
			}
		}
		_, err := connectTLS(t.Context(), s, address, "service", storeTLS)
		var got *probeError
		if !errors.As(err, &got) || got.phase != phase || remoteIdentityRefusal(err) {
			t.Fatalf("%s misclassified: %v", phase, err)
		}
	}
	// Expired deadlines, even during a read/handshake, cannot be remote refusal.
	for _, phase := range []string{"config", "tcp", "handshake", "read"} {
		for _, err := range []error{context.DeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, errors.New("local certificate error")} {
			if remoteIdentityRefusal(&probeError{phase, err}) {
				t.Fatalf("%s accepted %v", phase, err)
			}
		}
	}
	// The revoked-connection command must apply the same distinction.
	if err := checkTLS(t.Context(), settings{state: s.state, address: address, phase: "refuse"}); err == nil || !strings.Contains(err.Error(), "not remotely refused") {
		t.Fatalf("check accepted transport/config failure: %v", err)
	}
}

// Exercise the actual control name/anchor on both endpoint contracts. A join
// peer must not request a certificate, even optionally; an authenticated peer
// must receive the empty certificate response and reject it remotely.
func TestControlAndJoinCertificateRequests(t *testing.T) {
	now := time.Now()
	ca, err := pki.NewAnchor(pki.AnchorService, bytes.Repeat([]byte{9}, 16), now)
	if err != nil {
		t.Fatal(err)
	}
	leaf, key, err := issue(ca, pki.ControlGateLeaf(), now)
	if err != nil {
		t.Fatal(err)
	}
	list, err := pki.CreateCRL(ca, 1, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	s := settings{control: t.TempDir()}
	_, err = gatebundle.Write(s.control, &gatebundle.Bundle{
		Chain: []*x509.Certificate{leaf, ca.Cert}, Key: key,
		Anchors: map[pki.AnchorName]*x509.Certificate{pki.AnchorService: ca.Cert},
		Lists:   map[pki.AnchorName][]byte{pki.AnchorService: list},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		auth   tls.ClientAuthType
		target tlsTarget
		wantOK bool
	}{
		{"control-missing-certificate", tls.RequireAnyClientCert, controlTLS, true},
		{"join-no-request", tls.NoClientCert, joinTLS, true},
		{"join-optional-request", tls.RequestClientCert, joinTLS, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
			defer cancel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			done := make(chan error, 1)
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					done <- err
					return
				}
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(testwait.Limit(t)))
				peer := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
					ClientAuth: tc.auth, Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw, ca.Cert.Raw}, PrivateKey: key}}})
				defer peer.Close()
				done <- peer.HandshakeContext(ctx)
			}()
			if tc.target == controlTLS {
				if err := tlsIdentity(ctx, s, ln.Addr().String(), "none", true, false, false); err != nil {
					t.Errorf("control must receive remote certificate-required alert: %v", err)
				}
			} else {
				c, err := connectTLS(ctx, s, ln.Addr().String(), "none", joinTLS)
				if c != nil {
					_ = c.Close()
				}
				if (err == nil) != tc.wantOK {
					t.Errorf("want success=%t: %v", tc.wantOK, err)
				}
				if err != nil {
					var phase *probeError
					if !errors.As(err, &phase) || phase.phase != "handshake" || remoteIdentityRefusal(err) {
						t.Errorf("join must fail locally during CertificateRequest: %v", err)
					}
				}
			}
			select {
			case err := <-done:
				if tc.auth == tls.NoClientCert && err != nil {
					t.Errorf("join server: %v", err)
				}
				if tc.auth == tls.RequireAnyClientCert && err == nil {
					t.Error("control accepted missing certificate")
				}
			case <-ctx.Done():
				t.Fatal("TLS peer did not finish")
			}
		})
	}
}
