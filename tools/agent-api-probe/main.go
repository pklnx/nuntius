// Command agent-api-probe checks the actual Compose control API. It is fixture
// tooling only and is never installed in a product image.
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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/proxyproto"
)

type wireClient struct {
	c        net.Conn
	peer     []*x509.Certificate
	r        *bufio.Reader
	response *join.Response
	// redial opens a new connection for each request: control ends one of the join
	// side with its first answer.
	redial func(context.Context) (*wireClient, error)
}

func (c *wireClient) request(ctx context.Context, method, path string, body []byte, headers http.Header) (int, http.Header, []byte, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0, nil, nil, errors.New("probe requires deadline")
	}
	if c.redial != nil {
		n, err := c.redial(ctx)
		if err != nil {
			return 0, nil, nil, err
		}
		_ = c.c.Close()
		c.c, c.peer, c.r = n.c, n.peer, n.r
	}
	if err := c.c.SetDeadline(minTime(deadline, time.Now().Add(20*time.Second))); err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+pki.ControlGateName+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header = headers.Clone()
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if err = req.Write(c.c); err != nil {
		return 0, nil, nil, err
	}
	res, err := http.ReadResponse(c.r, req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, agentprotocol.MaxRoleResponse+1))
	if err != nil || len(b) > agentprotocol.MaxRoleResponse {
		return 0, nil, nil, errors.New("bounded response read failed")
	}
	return res.StatusCode, res.Header, b, nil
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func (c *wireClient) PeerCertificates() []*x509.Certificate {
	return c.peer
}
func (c *wireClient) FetchLists(ctx context.Context) ([]byte, error) {
	code, _, b, err := c.request(ctx, "GET", "/join/v1/lists", nil, nil)
	if err != nil || code != 200 {
		return nil, errors.New("bootstrap lists failed")
	}
	return b, nil
}
func (c *wireClient) Redeem(ctx context.Context, token string, csr []byte) (*join.Response, error) {
	body, err := json.Marshal(agentprotocol.RedeemRequest{Version: 1, Token: token, CSR: base64.StdEncoding.EncodeToString(csr)})
	if err != nil {
		return nil, err
	}
	code, _, b, err := c.request(ctx, "POST", "/join/v1/redeem", body, nil)
	clear(body)
	if err != nil || code != 200 {
		return nil, errors.New("bootstrap redemption failed")
	}
	var r agentprotocol.RedeemResponse
	if err = agentprotocol.Decode(b, &r); err != nil || r.Version != 1 || r.ServerID <= 0 {
		return nil, errors.New("invalid redemption response")
	}
	decode := func(s string) ([]byte, error) { return base64.StdEncoding.Strict().DecodeString(s) }
	out := &join.Response{ServerID: r.ServerID}
	for _, v := range []struct {
		s   string
		dst *[]byte
	}{{r.AgentCert, &out.AgentCert}, {r.AgentAnchor, &out.AgentAnchor}, {r.AgentCRL, &out.AgentCRL}, {r.ServiceAnchor, &out.ServiceAnchor}, {r.ServiceCRL, &out.ServiceCRL}} {
		*v.dst, err = decode(v.s)
		if err != nil {
			return nil, errors.New("invalid public redemption material")
		}
	}
	c.response = out
	return out, nil
}

func connect(ctx context.Context, address string, config *tls.Config) (*wireClient, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second}, Config: config}
	c, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, errors.New("fixture TLS connection failed")
	}
	tc, ok := c.(*tls.Conn)
	if !ok {
		_ = c.Close()
		return nil, errors.New("fixture TLS connection missing")
	}
	return &wireClient{c: tc, peer: tc.ConnectionState().PeerCertificates, r: bufio.NewReader(tc)}, nil
}

func run(ctx context.Context, gate, backend string) error {
	raw, err := os.ReadFile("/anchor.pem")
	if err != nil {
		return err
	}
	block, rest := pem.Decode(raw)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("one public anchor required")
	}
	anchor, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	tokenRaw, err := io.ReadAll(io.LimitReader(os.Stdin, 513))
	if err != nil || len(tokenRaw) > 512 {
		return errors.New("bounded fixture token required")
	}
	token, err := join.ParseToken(strings.TrimSpace(string(tokenRaw)))
	clear(tokenRaw)
	if err != nil || join.Pin(anchor) != token.Pin {
		return errors.New("fixture token anchor mismatch")
	}
	roots := x509.NewCertPool()
	roots.AddCert(anchor)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: pki.ControlGateName,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return nil, errors.New("bootstrap requested a certificate")
		}}
	dial := func(ctx context.Context) (*wireClient, error) {
		return connect(ctx, net.JoinHostPort(gate, "7401"), cfg)
	}
	bootstrap, err := dial(ctx)
	if err != nil {
		return err
	}
	bootstrap.redial = dial
	defer func() { _ = bootstrap.c.Close() }()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return err
	}
	joined, err := join.Join(ctx, bootstrap, token, csr, &key.PublicKey, time.Now())
	if err != nil {
		return errors.New("verified bootstrap join failed")
	}
	agentAnchor, err := x509.ParseCertificate(bootstrap.response.AgentAnchor)
	if err != nil {
		return err
	}
	crl, err := pki.VerifyCRL(bootstrap.response.AgentCRL, agentAnchor, nil, time.Now())
	if err != nil {
		return err
	}
	id, err := pki.VerifyClient([]*x509.Certificate{joined.AgentCert}, agentAnchor, []pki.Purpose{pki.PurposeAgent}, crl, time.Now())
	if err != nil || id.ServerID != bootstrap.response.ServerID {
		return errors.New("agent certificate identity mismatch")
	}
	// The same already-consumed token must not produce a second successful join.
	replay, err := json.Marshal(agentprotocol.RedeemRequest{Version: 1, Token: token.String(), CSR: base64.StdEncoding.EncodeToString(csr)})
	if err != nil {
		return err
	}
	code, _, _, err := bootstrap.request(ctx, "POST", "/join/v1/redeem", replay, nil)
	clear(replay)
	if err != nil || code != 403 {
		return errors.New("one-use token refusal was not HTTP403")
	}
	code, _, _, err = bootstrap.request(ctx, "GET", "/agent/v1/manifest", nil, nil)
	if err != nil || code != 404 {
		return errors.New("bootstrap exposed agent route")
	}
	agentCfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: pki.ControlGateName,
		Certificates: []tls.Certificate{{Certificate: [][]byte{joined.AgentCert.Raw}, PrivateKey: key}}}
	var agent *wireClient
	if backend == "" {
		agent, err = connect(ctx, net.JoinHostPort(gate, "7400"), agentCfg)
	} else {
		agent, err = trustedBackend(ctx, backend, joined.AgentCert.Raw)
	}
	if err != nil {
		return err
	}
	defer func() { _ = agent.c.Close() }()
	headers := http.Header{agentprotocol.ReleaseHeader: []string{"dev"}, agentprotocol.SchemaHeader: []string{"1"}}
	var manifest agentprotocol.Manifest
	for {
		code, _, body, e := agent.request(ctx, "GET", "/agent/v1/manifest", nil, headers)
		if e != nil {
			return e
		}
		if code == 503 {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		if code != 200 || agentprotocol.Decode(body, &manifest) != nil || manifest.ServerID != id.ServerID || manifest.Generation <= 0 {
			return fmt.Errorf("manifest identity/readiness failed: HTTP%d", code)
		}
		break
	}
	if len(manifest.Bundles) != 1 || manifest.Bundles[0].Kind != "agent" {
		return errors.New("the server without a bundle of its own got another one than agent")
	}
	desc := manifest.Bundles[0]
	path := "/agent/v1/bundles/agent?generation=" + strconv.FormatInt(manifest.Generation, 10)
	code, h, body, err := agent.request(ctx, "GET", path, nil, headers)
	sum := sha256.Sum256(body)
	if err != nil || code != 200 || len(body) != desc.Bytes || hex.EncodeToString(sum[:]) != desc.SHA256 || h.Get("ETag") != `"`+desc.SHA256+`"` {
		return errors.New("manifest bundle digest mismatch")
	}
	conditional := headers.Clone()
	conditional.Set("If-None-Match", h.Get("ETag"))
	code, _, body, err = agent.request(ctx, "GET", path, nil, conditional)
	if err != nil || code != 304 || len(body) != 0 {
		return errors.New("conditional bundle failed")
	}
	for _, check := range []struct {
		path string
		code int
	}{
		{"/agent/v1/bundles/store?generation=" + strconv.FormatInt(manifest.Generation, 10), 403},
		{"/agent/v1/bundles/filter?generation=" + strconv.FormatInt(manifest.Generation, 10), 403},
		{"/join/v1/lists", 404},
	} {
		code, _, _, err = agent.request(ctx, "GET", check.path, nil, headers)
		if err != nil || code != check.code {
			return fmt.Errorf("route separation failed: HTTP%d want%d", code, check.code)
		}
	}
	bad := headers.Clone()
	bad.Set(agentprotocol.ReleaseHeader, "unsupported")
	code, _, _, err = agent.request(ctx, "GET", "/agent/v1/manifest", nil, bad)
	if err != nil || code != 426 {
		return errors.New("unsupported release accepted")
	}
	fmt.Printf("agent API gate=%s bootstrap=verified one_use=true server=%d generation=%d backend=%s bundle_digest=true conditional=304 role_denial=403 route_separation=404 compatibility=426\n", gate, id.ServerID, manifest.Generation, backend)
	return nil
}

// This mode runs only in the actual control gate's network namespace, using
// the freshly verified public leaf. It proves both API address families, since
// the fixed gate target forwards ordinary traffic over IPv4.
func trustedBackend(ctx context.Context, address string, leaf []byte) (*wireClient, error) {
	target, err := netip.ParseAddrPort(address)
	if err != nil || target.Port() != 8081 {
		return nil, errors.New("invalid fixture backend")
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (*wireClient, error) { _ = c.Close(); return nil, e }
	deadline, ok := ctx.Deadline()
	if !ok {
		return fail(errors.New("backend requires deadline"))
	}
	if err = c.SetDeadline(deadline); err != nil {
		return fail(err)
	}
	source, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil {
		return fail(err)
	}
	header, err := proxyproto.Encode(proxyproto.Header{Source: source, Destination: target, LeafDER: leaf})
	if err != nil {
		return fail(err)
	}
	if _, err = c.Write(header); err != nil {
		return fail(err)
	}
	return &wireClient{c: c, r: bufio.NewReader(c)}, nil
}

func direct(ctx context.Context, address string) error {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return errors.New("direct-peer fixture could not reach listener")
	}
	defer func() { _ = c.Close() }()
	if err = c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	_, _ = io.WriteString(c, "GET /join/v1/lists HTTP/1.1\r\nHost: control.nuntius.internal\r\nConnection: close\r\n\r\n")
	var b [1]byte
	n, err := c.Read(b[:])
	if n != 0 || err == nil {
		return errors.New("untrusted direct peer received HTTP")
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return errors.New("direct-peer refusal timed out")
	}
	fmt.Printf("agent API direct=%s untrusted_peer=closed\n", address)
	return nil
}

func main() {
	mode := flag.String("mode", "check", "anchor, check, direct")
	backend := flag.String("backend", "", "optional trusted-source API host:8081")
	address := flag.String("address", "", "literal gate IP or direct host:port")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var err error
	switch *mode {
	case "anchor":
		var b *gatebundle.Bundle
		b, err = gatebundle.Read("/control")
		if err == nil && b.Anchors[pki.AnchorService] == nil {
			err = errors.New("service anchor missing")
		}
		if err == nil {
			err = pem.Encode(os.Stdout, &pem.Block{Type: "CERTIFICATE", Bytes: b.Anchors[pki.AnchorService].Raw})
		}
	case "check":
		err = run(ctx, *address, *backend)
	case "direct":
		err = direct(ctx, *address)
	default:
		err = errors.New("unknown fixture mode")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL agent-api-probe:", err)
		os.Exit(1)
	}
}
