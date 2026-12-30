package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
)

var errTransport = errors.New("agent control request refused")

// errForbidden: control knows this server and refuses the request itself.
var errForbidden = fmt.Errorf("%w: forbidden", errTransport)

// errCertificateLimit: control issues this server no more certificates of a kind now.
var errCertificateLimit = fmt.Errorf("%w: certificate limit", errTransport)
var errChanged = errors.New("agent generation changed")

// errUnchanged: control confirmed the ETag of a conditional request.
var errUnchanged = errors.New("agent answer unchanged")

type transport struct {
	cfg  Config
	id   *identity
	now  func() time.Time
	dial func(context.Context, string, string) (net.Conn, error)
}

func (t *transport) tlsConfig(bootstrap bool, pin [32]byte, list *pki.CRL) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: pki.ControlGateName, InsecureSkipVerify: true} // #nosec G402 -- exact PKI profile/pin/list checked below, never system roots.
	if bootstrap {
		c.VerifyConnection = func(s tls.ConnectionState) error {
			leaf, _, e := join.CheckServer(s.PeerCertificates, pin, t.now())
			if e != nil {
				return errTransport
			}
			if list != nil && join.CheckLeaf(leaf, list) != nil {
				return errTransport
			}
			return nil
		}
	} else {
		tr, ok := t.id.trust("service")
		if !ok {
			return nil, errTransport
		}
		a, l, e := parseTrust(tr, t.now())
		if e != nil {
			return nil, errTransport
		}
		k := t.id.key("agent")
		if k == nil {
			return nil, errTransport
		}
		key, e := parseKey(k.Current)
		if e != nil {
			return nil, e
		}
		c.Certificates = []tls.Certificate{{Certificate: [][]byte{k.Certificate}, PrivateKey: key}}
		c.VerifyConnection = func(s tls.ConnectionState) error {
			if pki.VerifyServer(s.PeerCertificates, a, pki.ControlGateName, l, t.now()) != nil {
				return errTransport
			}
			return nil
		}
	}
	return c, nil
}
func (t *transport) connect(ctx context.Context, bootstrap bool, pin [32]byte, list *pki.CRL) (*tls.Conn, error) {
	// Every path, including the credential-free recovery recheck, has a local
	// dial+TLS deadline even when Run supplies a lifetime context.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cfg, e := t.tlsConfig(bootstrap, pin, list)
	if e != nil {
		return nil, e
	}
	port := uint16(7400)
	if bootstrap {
		port = 7401
	}
	dial := t.dial
	if dial == nil {
		d := &net.Dialer{Timeout: 3 * time.Second}
		dial = d.DialContext
	}
	for _, role := range t.cfg.Roles {
		ip, ok := t.cfg.Gates[role]
		if !ok {
			continue
		}
		conn, e := dial(ctx, "tcp", netip.AddrPortFrom(ip, port).String())
		if e != nil {
			continue
		}
		c := tls.Client(conn, cfg)
		if e = c.HandshakeContext(ctx); e != nil {
			_ = c.Close()
			return nil, errTransport
		}
		return c, nil
	}
	return nil, errTransport
}
func (t *transport) request(ctx context.Context, bootstrap bool, pin [32]byte, list *pki.CRL, method, path string, body []byte, etag string) (*http.Response, func(), error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxConnsPerHost: 1, MaxResponseHeaderBytes: 4096, ResponseHeaderTimeout: 5 * time.Second,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return t.connect(ctx, bootstrap, pin, list) }}
	closeAll := func() { cancel(); tr.CloseIdleConnections() }
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return errTransport }}
	req, e := http.NewRequestWithContext(ctx, method, "https://"+pki.ControlGateName+path, bytes.NewReader(body))
	if e != nil {
		closeAll()
		return nil, func() {}, errTransport
	}
	req.Header.Set(agentprotocol.ReleaseHeader, t.cfg.Release)
	req.Header.Set(agentprotocol.SchemaHeader, "1")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, e := client.Do(req)
	if e != nil {
		closeAll()
		return nil, func() {}, errTransport
	}
	cleanup := func() { _ = resp.Body.Close(); closeAll() }
	if resp.StatusCode == http.StatusConflict {
		cleanup()
		return nil, func() {}, errChanged
	}
	if etag != "" && resp.StatusCode == http.StatusNotModified {
		cleanup()
		return nil, func() {}, errUnchanged
	}
	if resp.StatusCode == http.StatusForbidden {
		cleanup()
		return nil, func() {}, errForbidden
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		cleanup()
		return nil, func() {}, errCertificateLimit
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" || resp.ContentLength < 0 {
		cleanup()
		return nil, func() {}, errTransport
	}
	return resp, cleanup, nil
}
func (t *transport) small(ctx context.Context, bootstrap bool, pin [32]byte, list *pki.CRL, method, path string, body []byte, limit int) ([]byte, error) {
	r, done, e := t.request(ctx, bootstrap, pin, list, method, path, body, "")
	if e != nil {
		return nil, e
	}
	defer done()
	defer func() { _ = r.Body.Close() }()
	return readBody(r, limit)
}

// readBody reads one answer of exactly the announced length, at most limit.
func readBody(r *http.Response, limit int) ([]byte, error) {
	if r.ContentLength > int64(limit) {
		return nil, errTransport
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if e != nil || len(b) > limit || int64(len(b)) != r.ContentLength {
		return nil, errTransport
	}
	return b, nil
}

// maxTokenFile is the most the token file and the command's input may hold.
const maxTokenFile = 512

func readToken(path string) (join.Token, error) {
	if !validPath(path) {
		return join.Token{}, ErrNotReady
	}
	d, e := privatefile.Open(filepath.Dir(path))
	if e != nil {
		return join.Token{}, ErrRecovery
	}
	defer func() { _ = d.Close() }()
	b, e := d.Read(filepath.Base(path), maxTokenFile, 0600)
	if errors.Is(e, fs.ErrNotExist) {
		return join.Token{}, ErrNotReady
	}
	if e != nil {
		return join.Token{}, ErrRecovery
	}
	token, e := join.ParseToken(strings.TrimSpace(string(b)))
	if e != nil {
		return join.Token{}, ErrRecovery
	}
	return token, nil
}

type bootstrapConn struct {
	t        *transport
	peer     []*x509.Certificate
	token    join.Token
	list     *pki.CRL
	response agentprotocol.RedeemResponse
}

func (b *bootstrapConn) PeerCertificates() []*x509.Certificate { return b.peer }
func (b *bootstrapConn) FetchLists(ctx context.Context) ([]byte, error) {
	raw, e := b.t.small(ctx, true, b.token.Pin, nil, "GET", "/join/v1/lists", nil, agentprotocol.MaxSmallResponse)
	if e != nil {
		return nil, e
	}
	_, a, e := join.CheckServer(b.peer, b.token.Pin, b.t.now())
	if e != nil {
		return nil, errTransport
	}
	lists, e := join.VerifyFetchedLists(join.ParseLists(raw), map[pki.AnchorName]*x509.Certificate{pki.AnchorService: a}, nil, b.t.now())
	if e != nil || len(lists) != 1 || lists[pki.AnchorService] == nil {
		return nil, errTransport
	}
	b.list = lists[pki.AnchorService]
	return raw, nil
}
func (b *bootstrapConn) Redeem(ctx context.Context, token string, csr []byte) (*join.Response, error) {
	// Mark ambiguity durably before even constructing the token-bearing request.
	b.t.id.state.JoinSent = true
	if b.t.id.save() != nil {
		return nil, ErrRecovery
	}
	raw, e := json.Marshal(agentprotocol.RedeemRequest{Version: 1, Token: token, CSR: base64.StdEncoding.EncodeToString(csr)})
	if e != nil {
		return nil, ErrJoinUnknown
	}
	wire, e := b.t.small(ctx, true, b.token.Pin, b.list, "POST", "/join/v1/redeem", raw, agentprotocol.MaxSmallResponse)
	if e != nil {
		return nil, ErrJoinUnknown
	}
	if desiredstate.DecodeJSON(wire, &b.response) != nil || b.response.Version != 1 || !deploymentID(b.response.DeploymentID) || b.response.ServerID <= 0 {
		return nil, ErrJoinUnknown
	}
	cert, e := decodeDER(b.response.AgentCert, 4096)
	if e != nil {
		return nil, ErrJoinUnknown
	}
	anchor, e := decodeDER(b.response.ServiceAnchor, 4096)
	if e != nil {
		return nil, ErrJoinUnknown
	}
	crl, e := decodeDER(b.response.ServiceCRL, 32768)
	if e != nil {
		return nil, ErrJoinUnknown
	}
	return &join.Response{ServerID: b.response.ServerID, AgentCert: cert, ServiceAnchor: anchor, ServiceCRL: crl}, nil
}
func decodeDER(s string, max int) ([]byte, error) {
	if len(s) > base64.StdEncoding.EncodedLen(max) {
		return nil, ErrPublication
	}
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) == 0 || len(b) > max || base64.StdEncoding.EncodeToString(b) != s {
		return nil, ErrPublication
	}
	return b, nil
}
func (t *transport) bootstrap(ctx context.Context) error {
	if t.id.state.ServerID > 0 {
		return nil
	}
	if t.id.state.JoinSent {
		return ErrJoinUnknown
	}
	token, e := readToken(t.cfg.TokenFile)
	if e != nil {
		return e
	}
	// No join was sent: a new token, also one of another control, replaces the
	// stored pin.
	t.id.state.Pin = hex.EncodeToString(token.Pin[:])
	key, e := t.id.prepareKey("agent")
	if e != nil {
		return e
	}
	private, e := parseKey(key.Pending)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, e := t.connect(ctx, true, token.Pin, nil)
	if e != nil {
		return e
	}
	peer := conn.ConnectionState().PeerCertificates
	_ = conn.Close()
	bc := &bootstrapConn{t: t, peer: peer, token: token}
	joined, e := join.Join(ctx, bc, token, key.CSR, &private.PublicKey, t.now())
	if e != nil {
		if t.id.state.JoinSent {
			return ErrJoinUnknown
		}
		return errTransport
	}
	r := bc.response
	aDER, e := decodeDER(r.AgentAnchor, 4096)
	if e != nil {
		return ErrJoinUnknown
	}
	lDER, e := decodeDER(r.AgentCRL, 32768)
	if e != nil {
		return ErrJoinUnknown
	}
	agentTrust := heldTrust{"agent", aDER, lDER}
	a, l, e := parseTrust(agentTrust, t.now())
	if e != nil {
		return ErrJoinUnknown
	}
	who, e := pki.VerifyClient([]*x509.Certificate{joined.AgentCert}, a, []pki.Purpose{pki.PurposeAgent}, l, t.now())
	if e != nil || who.ServerID != r.ServerID || !anchorIdentity(a, r.DeploymentID, "agent") || !anchorIdentity(joined.ServiceAnchor, r.DeploymentID, "service") {
		return ErrJoinUnknown
	}
	t.id.state.DeploymentID = r.DeploymentID
	t.id.state.ServerID = r.ServerID
	key.Current, key.Certificate, key.Pending, key.CSR = key.Pending, joined.AgentCert.Raw, nil, nil
	t.id.state.Trust = []heldTrust{agentTrust, {"service", joined.ServiceAnchor.Raw, joined.ServiceCRL.Raw}}
	if t.id.save() != nil {
		return ErrRecovery
	}
	return nil
}
func anchorIdentity(a *x509.Certificate, dep, name string) bool {
	return a.IsCA && a.CheckSignatureFrom(a) == nil && len(a.Subject.Organization) == 1 && a.Subject.Organization[0] == dep && a.Subject.CommonName == "Nuntius "+name+" anchor"
}
func (t *transport) recoverLists(ctx context.Context, j *Journal) error {
	held := map[pki.AnchorName]*x509.Certificate{}
	lists := map[pki.AnchorName]*pki.CRL{}
	names := []string{}
	for _, v := range t.id.state.Trust {
		a, l, e := parseTrust(v, time.Time{})
		if e != nil {
			return e
		}
		held[pki.AnchorName(v.Name)] = a
		lists[pki.AnchorName(v.Name)] = l
		names = append(names, v.Name)
	}
	a := held[pki.AnchorService]
	if a == nil {
		return ErrRecovery
	}
	pin := join.Pin(a)
	raw, e := t.small(ctx, true, pin, nil, "GET", "/join/v1/lists?anchors="+strings.Join(names, ","), nil, agentprotocol.MaxSmallResponse)
	if e != nil {
		return e
	}
	fetched, e := join.VerifyFetchedLists(join.ParseLists(raw), held, lists, t.now())
	if listRollback(e) {
		return j.rejectRollback()
	}
	if e != nil || len(fetched) != len(held) {
		return ErrPublication
	}
	// Reconnect without any credential and check the served leaf against the new list.
	conn, e := t.connect(ctx, true, pin, fetched[pki.AnchorService])
	if e != nil {
		return e
	}
	_ = conn.Close()
	next := make([]heldTrust, 0, len(names))
	for _, n := range names {
		l := fetched[pki.AnchorName(n)]
		if l == nil {
			return ErrPublication
		}
		next = append(next, heldTrust{n, held[pki.AnchorName(n)].Raw, l.Raw})
	}
	receipts, e := trustReceipts(next)
	if e != nil {
		return e
	}
	if j.trustRegressed(receipts) {
		return j.rejectRollback()
	}
	s := j.State()
	s.Trust = receipts
	if j.Update(s) != nil {
		return ErrRecovery
	}
	t.id.state.Trust = next
	return t.id.save()
}
func (t *transport) fetch(ctx context.Context, desc agentprotocol.Bundle, g int64, stage *privatefile.Dir) error {
	name, ok := stageName(desc.Kind)
	if !ok {
		return ErrPublication
	}
	r, done, e := t.request(ctx, false, [32]byte{}, nil, "GET", "/agent/v1/bundles/"+desc.Kind+"?generation="+strconv.FormatInt(g, 10), nil, "")
	if e != nil {
		return e
	}
	defer done()
	defer func() { _ = r.Body.Close() }()
	if r.ContentLength != int64(desc.Bytes) {
		return ErrPublication
	}
	h := sha256.New()
	if stage.WriteFrom(name, io.TeeReader(r.Body, h), desc.Bytes, 0600) != nil {
		return ErrPublication
	}
	if hex.EncodeToString(h.Sum(nil)) != desc.SHA256 {
		return ErrPublication
	}
	return nil
}
