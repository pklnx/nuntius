package main

import (
	"bufio"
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
	"time"

	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
)

// Join must reject even an optional CertificateRequest. Authenticated control
// probes instead send no certificate and require the peer's rejection alert.
type tlsTarget uint8

const (
	storeTLS tlsTarget = iota
	controlTLS
	joinTLS
)

func tlsConfig(s settings, identity string, target tlsTarget) (*tls.Config, error) {
	roots := x509.NewCertPool()
	name := "s1.store.nuntius.internal"
	if target != storeTLS {
		b, e := gatebundle.Read(s.control)
		if e != nil {
			return nil, e
		}
		roots.AddCert(b.Anchors[pki.AnchorService])
		name = pki.ControlGateName
	} else {
		b, e := os.ReadFile(filepath.Join(s.state, "service-ca.pem"))
		if e != nil {
			return nil, e
		}
		if !roots.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("invalid service anchor")
		}
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: name}
	if target == joinTLS {
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return nil, fmt.Errorf("unexpected client certificate request on join")
		}
	}
	if identity != "none" {
		c, e := tls.LoadX509KeyPair(filepath.Join(s.state, identity+".pem"), filepath.Join(s.state, identity+".key"))
		if e != nil {
			return nil, e
		}
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &c, nil }
	}
	return cfg, nil
}

// probeError keeps local setup, transport and TLS failures distinguishable.
type probeError struct {
	phase string
	err   error
}

func (e *probeError) Error() string { return e.phase + ": " + e.err.Error() }
func (e *probeError) Unwrap() error { return e.err }

func connectTLS(ctx context.Context, s settings, address, identity string, target tlsTarget) (*tls.Conn, error) {
	cfg, e := tlsConfig(s, identity, target)
	if e != nil {
		return nil, &probeError{"config", e}
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	c, e := d.DialContext(ctx, "tcp", address)
	if e != nil {
		return nil, &probeError{"tcp", e}
	}
	tc := tls.Client(c, cfg)
	deadline := time.Now().Add(10 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	_ = tc.SetDeadline(deadline)
	if e = tc.HandshakeContext(ctx); e != nil {
		_ = tc.Close()
		return nil, &probeError{"handshake", e}
	}
	return tc, nil
}

var matrixIdentities = []string{"none", "agent", "service", "groupware", "wrong-purpose", "revoked", "good"}

// A peer must send a TLS authentication alert. EOF, resets, local certificate
// validation errors and deadlines are not evidence of identity rejection.
func remoteIdentityRefusal(err error) bool {
	var phase *probeError
	if !errors.As(err, &phase) || (phase.phase != "handshake" && phase.phase != "read") {
		return false
	}
	var remote *net.OpError
	if !errors.As(phase.err, &remote) || remote.Op != "remote error" {
		return false
	}
	return true
}

func tlsIdentity(ctx context.Context, s settings, address, identity string, control, pop, lmtp bool) error {
	target := storeTLS
	if control {
		target = controlTLS
	}
	c, e := connectTLS(ctx, s, address, identity, target)
	var line string
	var version uint16
	if e == nil {
		version = c.ConnectionState().Version
		line, e = bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		if e != nil {
			e = &probeError{"read", e}
		}
	}
	positive := identity == "good" && !control
	if positive {
		if version != tls.VersionTLS13 {
			return fmt.Errorf("%s %s lacks TLS1.3 handshake: %w", address, identity, e)
		}
		if pop {
			// The POP backend is intentionally absent. A successful TLS handshake
			// followed by EOF is distinct from an authentication alert or timeout.
			if line != "" || !errors.Is(e, io.EOF) {
				return fmt.Errorf("%s POP lacks backend close: %q %w", address, line, e)
			}
		} else {
			prefix := "* OK"
			if lmtp {
				prefix = "220"
			}
			if e != nil || !strings.HasPrefix(line, prefix) {
				return fmt.Errorf("%s %s lacks greeting: %q %w", address, identity, line, e)
			}
		}
	} else if line != "" || !remoteIdentityRefusal(e) {
		return fmt.Errorf("%s %s lacks remote identity refusal: %q %w", address, identity, line, e)
	}
	fmt.Printf("tls %s identity=%s positive=%t version=%x greeting=%q outcome=%v\n", address, identity, positive, version, strings.TrimSpace(line), e)
	return nil
}
func tlsMatrix(ctx context.Context, s settings) error {
	// The caller invokes one entire matrix per network, including both families.
	raw, e := os.ReadFile(s.matrix)
	if e != nil {
		return e
	}
	rows, e := parseMatrix(raw)
	if e != nil {
		return e
	}
	// Preflight every fixture before making any connection. Bad local material
	// must never be reported as a refused identity, even in a negative row.
	for _, identity := range matrixIdentities {
		if _, e := tlsConfig(s, identity, storeTLS); e != nil {
			return &probeError{"config", fmt.Errorf("identity %s: %w", identity, e)}
		}
	}
	for _, r := range rows {
		if r.Network != s.network || r.Protocol != "tcp" {
			continue
		}
		_, port, _ := net.SplitHostPort(r.Address)
		control := port == "7400" || port == "7401"
		join := port == "7401"
		imap := port == "7143" || port == "20000"
		lmtp := port == "7024" || port == "20002"
		pop := port == "7110" || port == "20001"
		if !control && !imap && !lmtp && !pop {
			continue
		}
		if join {
			c, e := connectTLS(ctx, s, r.Address, "none", joinTLS)
			if e != nil {
				return fmt.Errorf("join %s: %w", r.Address, e)
			}
			if c.ConnectionState().Version != tls.VersionTLS13 {
				return fmt.Errorf("join TLS version")
			}
			_ = c.Close()
			fmt.Println("join", r.Address, "TLS1.3 verified control name/service anchor without client certificate")
			continue
		}
		for _, identity := range matrixIdentities {
			if e := tlsIdentity(ctx, s, r.Address, identity, control, pop, lmtp); e != nil {
				return e
			}
		}
	}
	return nil
}
func hold(ctx context.Context, s settings) error {
	c, e := connectTLS(ctx, s, s.address, "good", storeTLS)
	if e != nil {
		return e
	}
	defer c.Close()
	r := bufio.NewReader(c)
	line, e := r.ReadString('\n')
	if e != nil || !strings.HasPrefix(line, "* OK") {
		return fmt.Errorf("hold greeting: %q %w", line, e)
	}
	stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stopClose()
	fmt.Println("READY open authenticated gate session")
	_ = c.SetReadDeadline(time.Now().Add(time.Minute))
	var b [1]byte
	n, e := c.Read(b[:])
	if n != 0 || e == nil {
		return fmt.Errorf("revoked session returned application bytes")
	}
	if ne := new(net.Error); errors.As(e, ne) && (*ne).Timeout() {
		return fmt.Errorf("revoked session stayed open")
	}
	fmt.Println("CLOSED revoked session")
	return nil
}
func imapCommand(c net.Conn, r *bufio.Reader, tag, command string) (string, error) {
	if _, e := fmt.Fprintf(c, "%s %s\r\n", tag, command); e != nil {
		return "", e
	}
	var last string
	for {
		line, e := r.ReadString('\n')
		if e != nil {
			return last, e
		}
		last = strings.TrimSpace(line)
		if strings.HasPrefix(line, tag+" ") {
			return last, nil
		}
	}
}
func smtpReply(r *bufio.Reader) (string, error) {
	for {
		line, e := r.ReadString('\n')
		if e != nil {
			return "", e
		}
		if len(line) >= 4 && line[3] == ' ' {
			return strings.TrimSpace(line), nil
		}
	}
}
func protocol(ctx context.Context, s settings) error {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, e := d.DialContext(ctx, "tcp", s.address)
	if e != nil {
		return e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(c)
	if s.phase == "imap" {
		if _, e = r.ReadString('\n'); e != nil {
			return e
		}
		line, e := imapCommand(c, r, "a", "LOGIN probe@example.org compose-test")
		if e != nil {
			return e
		}
		fmt.Println(line)
		_, _ = io.WriteString(c, "b LOGOUT\r\n")
		return nil
	}
	if _, e = smtpReply(r); e != nil {
		return e
	}
	for _, cmd := range []string{"LHLO probe.example.org", "MAIL FROM:<sender@example.org>", "RCPT TO:<probe@example.org>"} {
		if _, e = fmt.Fprintf(c, "%s\r\n", cmd); e != nil {
			return e
		}
		line, e := smtpReply(r)
		if e != nil {
			return e
		}
		fmt.Println(line)
	}
	_, _ = io.WriteString(c, "QUIT\r\n")
	return nil
}

func checkTLS(ctx context.Context, s settings) error {
	identity := "good"
	if s.phase == "alive" {
		identity = "other"
	}
	c, e := connectTLS(ctx, s, s.address, identity, storeTLS)
	var line string
	if e == nil {
		defer c.Close()
		line, e = bufio.NewReader(c).ReadString('\n')
		if e != nil {
			e = &probeError{"read", e}
		}
	}
	if s.phase == "refuse" {
		if !remoteIdentityRefusal(e) || line != "" {
			return fmt.Errorf("revoked identity not remotely refused: %q %w", line, e)
		}
	} else if e != nil || !strings.HasPrefix(line, "* OK") {
		return fmt.Errorf("valid held material not served: %q %w", line, e)
	}
	fmt.Printf("check %s identity=%s passed\n", s.phase, identity)
	return nil
}
