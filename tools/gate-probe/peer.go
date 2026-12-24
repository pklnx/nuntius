package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/pklnx/nuntius/internal/pki"
)

// enrolled is what the peer check reads of an enrolled agent's identity.json
// (internal/agent, identityState): its real keys and certificates.
type enrolled struct {
	Keys []struct {
		Kind                 string
		Current, Certificate []byte
	}
	Trust []struct {
		Name   string
		Anchor []byte
	}
}

// peerConfig is a client with the enrolled server's certificate of one kind
// ("none": without one) that trusts the service anchor the server holds.
func peerConfig(s settings) (*tls.Config, error) {
	raw, e := os.ReadFile(filepath.Join(s.state, "identity.json"))
	if e != nil {
		return nil, e
	}
	var id enrolled
	if e = json.Unmarshal(raw, &id); e != nil {
		return nil, fmt.Errorf("identity.json: %w", e)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: s.server, RootCAs: x509.NewCertPool()}
	for _, t := range id.Trust {
		if t.Name != string(pki.AnchorService) {
			continue
		}
		c, e := x509.ParseCertificate(t.Anchor)
		if e != nil {
			return nil, e
		}
		cfg.RootCAs.AddCert(c)
	}
	if s.phase == "none" {
		return cfg, nil
	}
	for _, k := range id.Keys {
		if k.Kind != s.phase || len(k.Certificate) == 0 {
			continue
		}
		key, e := x509.ParsePKCS8PrivateKey(k.Current)
		if e != nil {
			return nil, e
		}
		// Sent whatever anchors the gate asks for, so the gate decides.
		c := &tls.Certificate{Certificate: [][]byte{k.Certificate}, PrivateKey: key}
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return c, nil }
		return cfg, nil
	}
	return nil, fmt.Errorf("identity.json holds no certificate %q", s.phase)
}

// peer connects to a store gate as an enrolled server, with the certificate
// s.phase from its own volume. Only edge Dovecot's may be served; every other
// one, and none, must get the gate's TLS alert. The gate's own certificate is
// checked in both cases, so an address where something else answers fails.
func peer(ctx context.Context, s settings) error {
	cfg, e := peerConfig(s)
	if e != nil {
		return &probeError{"config", e}
	}
	c, e := dialTLS(ctx, s.address, cfg)
	var line string
	if e == nil {
		defer c.Close()
		if line, e = bufio.NewReader(c).ReadString('\n'); e != nil {
			e = &probeError{"read", e}
		}
	}
	outcome := fmt.Sprint(e)
	if s.phase == "edge-dovecot" {
		// A target that is down closes after the handshake, without an alert.
		if c == nil || e != nil && !errors.Is(e, io.EOF) {
			return fmt.Errorf("%s: %s is not served: %q %s", s.address, s.phase, line, outcome)
		}
	} else if line != "" || !remoteIdentityRefusal(e) {
		return fmt.Errorf("%s: %s is not refused by the gate: %q %s", s.address, s.phase, line, outcome)
	}
	fmt.Printf("peer %s %s greeting=%q outcome=%s\n", s.address, s.phase, strings.TrimSpace(line), outcome)
	return nil
}
