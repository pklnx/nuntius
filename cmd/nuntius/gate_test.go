package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

type gateCommandLog struct {
	mu     sync.Mutex
	b      bytes.Buffer
	signal testwait.Signal
}

func (l *gateCommandLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	n, e := l.b.Write(p)
	l.mu.Unlock()
	l.signal.Notify()
	return n, e
}
func (l *gateCommandLog) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }
func (l *gateCommandLog) wait(t *testing.T, s string) {
	t.Helper()
	testwait.Until(t, &l.signal, s, func() bool { return strings.Contains(l.String(), s) })
}

type commandMaterial struct {
	bundle  *gatebundle.Bundle
	client  tls.Certificate
	ca      *pki.Anchor
	needles []string
}

func commandPKI(t *testing.T) commandMaterial {
	t.Helper()
	now := time.Now()
	anchors := map[pki.AnchorName]*x509.Certificate{}
	lists := map[pki.AnchorName][]byte{}
	var service, ca *pki.Anchor
	for _, name := range []pki.AnchorName{pki.AnchorService, pki.AnchorStoreClient} {
		a, e := pki.NewAnchor(name, bytes.Repeat([]byte{1}, 16), now)
		if e != nil {
			t.Fatal(e)
		}
		anchors[name] = a.Cert
		lists[name], e = pki.CreateCRL(a, 1, nil, now)
		if e != nil {
			t.Fatal(e)
		}
		if name == pki.AnchorService {
			service = a
		} else {
			ca = a
		}
	}
	issue := func(a *pki.Anchor, l pki.Leaf) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		c, e := pki.Issue(a, l, k.Public(), now)
		if e != nil {
			t.Fatal(e)
		}
		return c, k
	}
	gl, e := pki.GateLeaf("store", "s1", 1)
	if e != nil {
		t.Fatal(e)
	}
	server, key := issue(service, gl)
	cl, e := pki.ClientLeaf(pki.PurposeEdgeDovecot, 2)
	if e != nil {
		t.Fatal(e)
	}
	client, ck := issue(ca, cl)
	out := commandMaterial{bundle: &gatebundle.Bundle{Chain: []*x509.Certificate{server, service.Cert}, Key: key, Anchors: anchors, Lists: lists}, client: tls.Certificate{Certificate: [][]byte{client.Raw}, PrivateKey: ck, Leaf: client}, ca: ca, needles: []string{"PRIVATE KEY", "-----BEGIN", "refused-bundle-secret-fixture"}}
	for _, k := range []*ecdsa.PrivateKey{key, ck} {
		der, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		out.needles = append(out.needles, base64.StdEncoding.EncodeToString(der))
	}
	for _, c := range []*x509.Certificate{server, client, service.Cert, ca.Cert} {
		out.needles = append(out.needles, base64.StdEncoding.EncodeToString(c.Raw))
	}
	for _, der := range lists {
		out.needles = append(out.needles, base64.StdEncoding.EncodeToString(der))
	}
	return out
}

func runGateCommand(t *testing.T, dir string) *gateCommandLog {
	t.Helper()
	target, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = target.Close() })
	go func() {
		for {
			c, e := target.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	log := new(gateCommandLog)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	cmd := newRootCmd(options{gateOptions: gate.Options{HealthAddr: "127.0.0.1:0", Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, target.Addr().String())
	}}})
	cmd.SetOut(log)
	cmd.SetErr(log)
	statusDir := t.TempDir()
	if e := os.Chmod(statusDir, 0700); e != nil {
		t.Fatal(e)
	}
	cmd.SetArgs([]string{"gate", "--status-dir", statusDir, "--role", "store", "--mesh", "127.117.0.1", "--private", "127.117.0.2", "--target", "127.0.0.1", "--control", "127.117.0.3", "--mesh-net", "127.0.0.0/8", "--dir", dir})
	go func() { done <- cmd.ExecuteContext(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(testwait.Limit(t)):
			t.Error("gate command did not stop")
		}
	})
	return log
}

func gateTLS(t *testing.T, m commandMaterial) *tls.Conn {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(m.bundle.Anchors[pki.AnchorService])
	d := net.Dialer{Timeout: testwait.Limit(t)}
	c, e := tls.DialWithDialer(&d, "tcp", "127.117.0.1:7143", &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "s1.store.nuntius.internal", Certificates: []tls.Certificate{m.client}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = c.Close() })
	if e := c.SetDeadline(time.Now().Add(testwait.Limit(t))); e != nil {
		t.Fatal(e)
	}
	return c
}
func gateEcho(t *testing.T, c *tls.Conn) {
	t.Helper()
	const msg = "gate-command-roundtrip"
	if _, e := io.WriteString(c, msg); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, len(msg))
	if _, e := io.ReadFull(c, b); e != nil {
		t.Fatal(e)
	}
	if string(b) != msg {
		t.Fatal("echo differs")
	}
}
func scanGateLog(raw string, needles []string) error {
	for _, n := range needles {
		if strings.Contains(raw, n) {
			return fmt.Errorf("log contains protected material")
		}
	}
	return nil
}

func TestGateCommandRealLoaderRevokes(t *testing.T) {
	m := commandPKI(t)
	dir := t.TempDir()
	if _, e := gatebundle.Write(dir, m.bundle); e != nil {
		t.Fatal(e)
	}
	log := runGateCommand(t, dir)
	log.wait(t, "applied generation 1")
	c := gateTLS(t, m)
	gateEcho(t, c)
	leaf := m.client.Leaf
	der, e := pki.CreateCRL(m.ca, 2, []pki.Revoked{{Serial: leaf.SerialNumber, NotAfter: leaf.NotAfter, RevokedAt: time.Now(), Reason: pki.ReasonCessationOfOperation}}, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	m.bundle.Lists[pki.AnchorStoreClient] = der
	if _, e := gatebundle.Write(dir, m.bundle); e != nil {
		t.Fatal(e)
	}
	log.wait(t, "applied generation 2")
	var b [1]byte
	if _, e = c.Read(b[:]); e == nil {
		t.Fatal("revoked connection stayed open")
	} else if ne := new(net.Error); errors.As(e, ne) && (*ne).Timeout() {
		t.Fatal("revoked connection was not closed")
	}
	if e := scanGateLog(log.String(), m.needles); e != nil {
		t.Fatal(e)
	}
}

func TestGateCommandRealLoaderRefusalsHideMaterial(t *testing.T) {
	for _, kind := range []string{"corrupt", "wrong-key", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			m := commandPKI(t)
			dir := t.TempDir()
			if _, e := gatebundle.Write(dir, m.bundle); e != nil {
				t.Fatal(e)
			}
			log := runGateCommand(t, dir)
			log.wait(t, "applied generation 1")
			c := gateTLS(t, m)
			gateEcho(t, c)
			raw, e := os.ReadFile(filepath.Join(dir, "bundle.pem"))
			if e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "corrupt":
				raw = []byte("refused-bundle-secret-fixture")
			case "wrong-key":
				k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				der, e := x509.MarshalPKCS8PrivateKey(k)
				if e != nil {
					t.Fatal(e)
				}
				m.needles = append(m.needles, base64.StdEncoding.EncodeToString(der))
				var out []byte
				for len(raw) > 0 {
					b, rest := pem.Decode(raw)
					if b == nil {
						t.Fatal("fixture PEM")
					}
					if b.Type == "PRIVATE KEY" {
						b.Bytes = der
					}
					out = append(out, pem.EncodeToMemory(b)...)
					raw = rest
				}
				raw = out
			}
			if e := os.Remove(filepath.Join(dir, "bundle.pem")); e != nil {
				t.Fatal(e)
			}
			if kind == "symlink" {
				secret := filepath.Join(dir, "private-fixture")
				if e := os.WriteFile(secret, raw, 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(secret, filepath.Join(dir, "bundle.pem")); e != nil {
					t.Fatal(e)
				}
			} else if e := os.WriteFile(filepath.Join(dir, "bundle.pem"), raw, 0400); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(dir, "generation.tmp"), []byte("2\n"), 0444); e != nil {
				t.Fatal(e)
			}
			if e := os.Rename(filepath.Join(dir, "generation.tmp"), filepath.Join(dir, "generation")); e != nil {
				t.Fatal(e)
			}
			log.wait(t, "generation 2 refused")
			gateEcho(t, c)
			if e := scanGateLog(log.String(), m.needles); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestGateCommandFlags(t *testing.T) {
	for _, args := range [][]string{{"--role", "edge", "--private", "0.0.0.0", "--dir", "/tmp"}, {"--unknown"}, {"--role", "store"}, {"--role", "edge", "--max-conns", "no"}, {"unexpected"}} {
		cmd := newRootCmd(options{})
		cmd.SetArgs(append([]string{"gate"}, args...))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		e := cmd.Execute()
		code, msg := exitStatus(e)
		if code != 64 || !strings.Contains(msg, "gate") {
			t.Fatalf("flags %v: exit=%d message=%q error=%v", args, code, msg, e)
		}
	}
}
func TestGateCommandHelp(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"--role", "store", "--help"}} {
		var out bytes.Buffer
		cmd := newRootCmd(options{})
		cmd.SetArgs(append([]string{"gate"}, args...))
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		e := cmd.Execute()
		code, msg := exitStatus(e)
		if code != 0 || msg != "" {
			t.Fatalf("help %v: exit=%d message=%q error=%v", args, code, msg, e)
		}
		if !strings.Contains(out.String(), "gate --role") || !strings.Contains(out.String(), "--mesh-net") {
			t.Fatalf("help %v lacks gate usage/flags: %q", args, out.String())
		}
	}
}
