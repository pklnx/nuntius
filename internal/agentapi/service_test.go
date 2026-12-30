package agentapi

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/proxyproto"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

type fixture struct {
	st               *store.Store
	sql              *pgx.Conn
	s                *Service
	p                *desiredstate.Publisher
	keys             *secrets.Keyring
	cfg              secrets.Config
	clock            atomic.Int64
	leaf             *x509.Certificate
	sid              int64
	agent, bootstrap net.Addr
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	u := storetest.NewUnmigrated(t)
	st, err := store.Open(ctx, u, store.WithMaxConnections(4))
	must(t, err)
	t.Cleanup(st.Close)
	_, err = st.Migrate(ctx)
	must(t, err)
	conn, err := pgx.Connect(ctx, u)
	must(t, err)
	t.Cleanup(func() { _ = conn.Close(ctx) })
	f := &fixture{st: st, sql: conn}
	f.clock.Store(time.Now().UTC().Truncate(time.Second).Unix())
	now := f.now()
	f.cfg = secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: f.now}
	keys, err := secrets.Bootstrap(ctx, st, f.cfg)
	must(t, err)
	f.keys = keys.Keyring
	must(t, pki.Reissue(ctx, st, f.keys, now))
	f.sid, f.leaf = f.joined(t, "edge-one", []string{"edge", "store"})
	must(t, st.ConfigureServer(ctx, "edge-one", store.DesiredConfig{EdgeIPv4: netip.MustParseAddr("10.2.0.20"), StoreIPv4: netip.MustParseAddr("10.8.0.30"), Mesh: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")}, EdgePrivate: []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")}}))
	f.p = &desiredstate.Publisher{Store: st, Keyring: f.keys, Now: f.now, Mesh: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")}, EdgePrivate: []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")}}
	_, err = f.p.Publish(ctx, now)
	must(t, err)
	f.s, err = New(st, f.keys, "dev")
	must(t, err)
	f.s.Now = f.now
	f.agent = f.serve(t, true, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	f.bootstrap = f.serve(t, false, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	return f
}
func (f *fixture) now() time.Time { return time.Unix(f.clock.Load(), 0).UTC() }
func (f *fixture) joined(t *testing.T, name string, roles []string) (int64, *x509.Certificate) {
	t.Helper()
	token, err := join.AddServer(context.Background(), f.st, f.keys.Anchor(pki.AnchorService).Cert, name, roles, join.DefaultTTL, f.now())
	must(t, err)
	csr, _ := pkitest.CSR(t)
	res, err := join.Redeem(context.Background(), f.st, f.keys, token, csr, f.now())
	must(t, err)
	leaf, err := x509.ParseCertificate(res.AgentCert)
	must(t, err)
	return res.ServerID, leaf
}
func (f *fixture) serve(t *testing.T, agent bool, peers []netip.Addr) net.Addr {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.s.Serve(ctx, ln, peers, agent) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			must(t, err)
		case <-time.After(testwait.Limit(t)):
			t.Error("server did not stop")
		}
	})
	return ln.Addr()
}

type client struct {
	c net.Conn
	r *bufio.Reader
	t *testing.T
}

func (f *fixture) dial(t *testing.T, agent bool, leaf *x509.Certificate) *client {
	t.Helper()
	addr := f.bootstrap
	if agent {
		addr = f.agent
	}
	c, err := net.DialTimeout("tcp", addr.String(), testwait.Limit(t))
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	must(t, c.SetDeadline(time.Now().Add(testwait.Limit(t))))
	if agent && leaf != nil {
		h, err := proxyproto.Encode(proxyproto.Header{Source: netip.MustParseAddrPort("203.0.113.1:1234"), Destination: netip.MustParseAddrPort("192.0.2.1:7400"), LeafDER: leaf.Raw})
		must(t, err)
		_, err = c.Write(h)
		must(t, err)
	}
	return &client{c, bufio.NewReader(c), t}
}
func (c *client) request(method, path, body, extra string) (*http.Response, []byte) {
	c.t.Helper()
	must(c.t, c.c.SetDeadline(time.Now().Add(testwait.Limit(c.t))))
	headers := "Nuntius-Agent-Release: dev\r\nNuntius-Agent-Schema: 1\r\n" + extra
	if body != "" {
		headers += "Content-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n"
	}
	_, err := fmt.Fprintf(c.c, "%s %s HTTP/1.1\r\nHost: control.nuntius.internal\r\n%s\r\n%s", method, path, headers, body)
	must(c.t, err)
	r, err := http.ReadResponse(c.r, nil)
	must(c.t, err)
	b, err := io.ReadAll(r.Body)
	must(c.t, err)
	must(c.t, r.Body.Close())
	return r, b
}
func status(t *testing.T, r *http.Response, want int, b []byte) {
	t.Helper()
	if r.StatusCode != want {
		t.Fatalf("status=%d want=%d body=%s", r.StatusCode, want, b)
	}
}
func (f *fixture) counts(t *testing.T) [3]int64 {
	t.Helper()
	var a [3]int64
	must(t, f.sql.QueryRow(context.Background(), `SELECT data_revision,generation,(SELECT count(*) FROM audit_log) FROM desired_state_head WHERE id`).Scan(&a[0], &a[1], &a[2]))
	return a
}
func TestManifestPinnedGenerationAndCurrentAuthorization(t *testing.T) {
	f := newFixture(t)
	c := f.dial(t, true, f.leaf)
	r, b := c.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 200, b)
	var m agentprotocol.Manifest
	must(t, desiredstate.DecodeJSON(b, &m))
	if m.ServerID != f.sid || len(m.Bundles) != 5 || m.Generation != 1 {
		t.Fatalf("manifest %+v", m)
	}
	for _, d := range m.Bundles {
		r, b = c.request("GET", "/agent/v1/bundles/"+d.Kind+"?generation=1", "", "")
		status(t, r, 200, b)
		sum := sha256.Sum256(b)
		if len(b) != d.Bytes || hex.EncodeToString(sum[:]) != d.SHA256 {
			t.Fatal("manifest did not pin complete role bytes")
		}
	}
	r, b = c.request("GET", "/agent/v1/bundles/agent?generation=1", "", "")
	status(t, r, 200, b)
	tag := r.Header.Get("ETag")
	r, b = c.request("GET", "/agent/v1/bundles/agent?generation=1", "", "If-None-Match: "+tag+"\r\n")
	status(t, r, 304, b)
	must(t, f.st.SetServerRoles(context.Background(), "edge-one", []string{"store"}))
	r, b = c.request("GET", "/agent/v1/bundles/edge?generation=1", "", "")
	status(t, r, 403, b)
	r, b = c.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 503, b)
	must(t, f.st.SetServerRoles(context.Background(), "edge-one", []string{"edge", "store"}))
	_, err := f.p.Publish(context.Background(), f.now())
	must(t, err)
	r, b = c.request("GET", "/agent/v1/bundles/agent?generation=1", "", "")
	status(t, r, 409, b)
	_, err = pki.RevokeServer(context.Background(), f.st, f.keys, "edge-one", f.now())
	must(t, err)
	r, b = c.request("GET", "/agent/v1/bundles/agent?generation=2", "", "If-None-Match: "+tag+"\r\n")
	status(t, r, 403, b)
}

// A store server that was taken over gets nothing of an edge or of another store
// (pklnx/nuntius#7): no certificate that opens a store gate, no edge publication,
// and no request can name another server.
func TestStoreServerGetsNothingOfOthers(t *testing.T) {
	f := newFixture(t)
	_, leaf := f.joined(t, "store-two", []string{"store"})
	must(t, f.st.ConfigureServer(context.Background(), "store-two", store.DesiredConfig{StoreIPv4: netip.MustParseAddr("10.8.0.31"), Mesh: f.p.Mesh}))
	_, err := f.p.Publish(context.Background(), f.now())
	must(t, err)
	c := f.dial(t, true, leaf)
	csr, _ := pkitest.CSR(t)
	before := f.counts(t)
	for _, role := range []string{"edge-dovecot", "nuntius-edge"} {
		raw, err := json.Marshal(agentprotocol.CertificateRequest{Version: 1, Purpose: role, Role: role, CSR: base64.StdEncoding.EncodeToString(csr)})
		must(t, err)
		r, b := c.request("POST", "/agent/v1/certificates", string(raw), "")
		status(t, r, 403, b)
	}
	if f.counts(t) != before {
		t.Fatal("a refused certificate changed something")
	}
	for path, want := range map[string]int{
		"store?generation=2":          200,
		"edge?generation=2":           403,
		"edge-dovecot?generation=2":   403,
		"store?generation=2&server=1": 400,
		"store/1?generation=2":        404,
	} {
		r, b := c.request("GET", "/agent/v1/bundles/"+path, "", "")
		status(t, r, want, b)
	}
	r, b := c.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 200, b)
	var m agentprotocol.Manifest
	must(t, desiredstate.DecodeJSON(b, &m))
	if len(m.Bundles) != 2 || m.Bundles[0].Kind != "agent" || m.Bundles[1].Kind != "store" {
		t.Fatalf("manifest names %+v, want agent and store", m.Bundles)
	}
	g := int64(2)
	for _, x := range []struct {
		kind, component string
		want            int
	}{{"edge", "edge", 403}, {"store", "store-gate", 200}} {
		sum := m.Bundles[1].SHA256
		raw, err := json.Marshal(agentprotocol.StatusRequest{Version: 1, Generation: 2, RoleDigest: agentprotocol.RoleDigest{Kind: x.kind, SHA256: sum}, Components: []agentprotocol.Component{{Name: x.component, Written: 2, Applied: &g, Counter: 1, SHA256: sum, Healthy: true}}, Healthy: true})
		must(t, err)
		r, b := c.request("POST", "/agent/v1/status", string(raw), "")
		status(t, r, x.want, b)
	}
}

func TestBootstrapRouteSeparationAndRedemption(t *testing.T) {
	f := newFixture(t)
	// The join side answers one request for each connection.
	ask := func(method, path, body string) (*http.Response, []byte) {
		t.Helper()
		return f.dial(t, false, nil).request(method, path, body, "")
	}
	r, b := ask("GET", "/join/v1/lists", "")
	status(t, r, 200, b)
	lists := join.ParseLists(b)
	if len(lists) != 1 || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("bootstrap lists scope/cache")
	}
	for _, path := range []string{"/agent/v1/manifest", "/join/v1/lists/", "/join/v1/redeem?token=do-not-log"} {
		r, b = ask("GET", path, "")
		status(t, r, 404, b)
	}
	for _, query := range []string{"anchors=service,service", "anchors=unknown", "extra=x", "anchors=service&anchors=agent"} {
		r, b = ask("GET", "/join/v1/lists?"+query, "")
		status(t, r, 400, b)
	}
	token, err := join.AddServer(context.Background(), f.st, f.keys.Anchor(pki.AnchorService).Cert, "new-agent", []string{"store"}, join.DefaultTTL, f.now())
	must(t, err)
	csr, key := pkitest.CSR(t)
	req, _ := json.Marshal(agentprotocol.RedeemRequest{Version: 1, Token: token.String(), CSR: base64.StdEncoding.EncodeToString(csr)})
	r, b = ask("POST", "/join/v1/redeem", string(req))
	status(t, r, 200, b)
	var out agentprotocol.RedeemResponse
	must(t, desiredstate.DecodeJSON(b, &out))
	der, err := base64.StdEncoding.DecodeString(out.AgentCert)
	must(t, err)
	leaf, err := x509.ParseCertificate(der)
	must(t, err)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	must(t, err)
	if string(leaf.RawSubjectPublicKeyInfo) != string(spki) || out.ServerID == 0 || out.DeploymentID != hex.EncodeToString(f.keys.DeploymentID()) || out.AgentCRL == "" || out.AgentAnchor == "" {
		t.Fatal("join identity/public-key/trust binding")
	}
	before := f.counts(t)
	r, b = ask("POST", "/join/v1/redeem", string(req))
	status(t, r, 403, b)
	if f.counts(t) != before {
		t.Fatal("replay changed source")
	}
	// Public list recovery remains reachable with expired signed lists; the
	// client decides freshness after fetching and never sends credentials here.
	f.clock.Add(int64((8 * 24 * time.Hour) / time.Second))
	r, b = ask("GET", "/join/v1/lists", "")
	status(t, r, 200, b)
	a := f.dial(t, true, f.leaf)
	r, b = a.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 403, b)
	f.clock.Store(f.leaf.NotAfter.Add(time.Second).Unix())
	must(t, pki.Reissue(context.Background(), f.st, f.keys, f.now()))
	r, b = a.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 403, b)
}

func TestCertificateIdempotenceRenewalAndStatusObservation(t *testing.T) {
	f := newFixture(t)
	c := f.dial(t, true, f.leaf)
	csr, key := pkitest.CSR(t)
	request := agentprotocol.CertificateRequest{Version: 1, Purpose: "gate", Role: "store", CSR: base64.StdEncoding.EncodeToString(csr)}
	raw, _ := json.Marshal(request)
	before := f.counts(t)
	r, b := c.request("POST", "/agent/v1/certificates", string(raw), "")
	status(t, r, 200, b)
	var issued agentprotocol.CertificateResponse
	must(t, desiredstate.DecodeJSON(b, &issued))
	der, err := base64.StdEncoding.DecodeString(issued.LeafDER)
	must(t, err)
	cert, err := x509.ParseCertificate(der)
	must(t, err)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	must(t, err)
	if string(cert.RawSubjectPublicKeyInfo) != string(spki) || len(cert.DNSNames) != 1 || cert.DNSNames[0] != "edge-one.store.nuntius.internal" {
		t.Fatal("CSR supplied identity or wrong key")
	}
	after := f.counts(t)
	if after[0] != before[0]+1 || after[2] != before[2]+1 {
		t.Fatal("issuance was not audited/dirty")
	}
	r, b = c.request("POST", "/agent/v1/certificates", string(raw), "")
	status(t, r, 200, b)
	var retry agentprotocol.CertificateResponse
	must(t, desiredstate.DecodeJSON(b, &retry))
	if retry != issued || f.counts(t) != after {
		t.Fatal("same SPKI retry reissued or dirtied source")
	}
	request.Purpose = "control-gate"
	rawBad, _ := json.Marshal(request)
	r, b = c.request("POST", "/agent/v1/certificates", string(rawBad), "")
	status(t, r, 403, b)
	_, err = f.p.Publish(context.Background(), f.now())
	must(t, err)
	r, b = c.request("GET", "/agent/v1/bundles/store?generation=2", "", "")
	status(t, r, 200, b)
	sum := sha256.Sum256(b)
	g := int64(2)
	report := agentprotocol.StatusRequest{Version: 1, Generation: 2, RoleDigest: agentprotocol.RoleDigest{Kind: "store", SHA256: hex.EncodeToString(sum[:])}, Components: []agentprotocol.Component{{Name: "store-gate", Written: 2, Applied: &g, Counter: 1, SHA256: hex.EncodeToString(sum[:]), Healthy: true}}, Healthy: true, ErrorCode: ""}
	reportRaw, _ := json.Marshal(report)
	before = f.counts(t)
	for range 2 {
		r, b = c.request("POST", "/agent/v1/status", string(reportRaw), "")
		status(t, r, 200, b)
	}
	if f.counts(t) != before {
		t.Fatal("status changed source/audit/G")
	}
	var rows, components int
	var placement string
	must(t, f.sql.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM agent_status),(SELECT count(*) FROM agent_component_status),(SELECT state FROM stores WHERE server_id=$1)`, f.sid).Scan(&rows, &components, &placement))
	if rows != 1 || components != 1 || placement != store.StoreJoining {
		t.Fatal("heartbeat accumulated or activated store")
	}
	report.RoleDigest.SHA256 = strings.Repeat("0", 64)
	bad, _ := json.Marshal(report)
	r, b = c.request("POST", "/agent/v1/status", string(bad), "")
	status(t, r, 409, b)
	report.RoleDigest.SHA256 = hex.EncodeToString(sum[:])
	report.Generation = 1
	report.Components[0].Written = 1
	*report.Components[0].Applied = 1
	bad, _ = json.Marshal(report)
	r, b = c.request("POST", "/agent/v1/status", string(bad), "")
	status(t, r, 409, b)
	// Renewal uses a refreshed current list, while authenticating the still-valid
	// original agent leaf. Equality at day ten is due, not one day later.
	f.clock.Store(cert.NotBefore.Add(pki.RenewAfter).Unix())
	must(t, pki.Reissue(context.Background(), f.st, f.keys, f.now()))
	r, b = c.request("POST", "/agent/v1/certificates", string(raw), "")
	status(t, r, 200, b)
	must(t, desiredstate.DecodeJSON(b, &retry))
	if retry.LeafDER == issued.LeafDER {
		t.Fatal("day-ten renewal reused old certificate")
	}
}

func TestTCPBoundaryWrongPurposeAndStrictHTTP(t *testing.T) {
	f := newFixture(t)
	// Actual peer, not PROXY Source or X-Forwarded-For, is the trust boundary.
	untrusted := f.serve(t, true, []netip.Addr{netip.MustParseAddr("127.0.0.2")})
	conn, err := net.DialTimeout("tcp", untrusted.String(), testwait.Limit(t))
	must(t, err)
	defer conn.Close()
	must(t, conn.SetDeadline(time.Now().Add(testwait.Limit(t))))
	h, err := proxyproto.Encode(proxyproto.Header{Source: netip.MustParseAddrPort("127.0.0.2:1234"), Destination: netip.MustParseAddrPort("127.0.0.1:8081"), LeafDER: f.leaf.Raw})
	must(t, err)
	_, _ = conn.Write(append(h, []byte("GET /agent/v1/manifest HTTP/1.1\r\nHost: control.nuntius.internal\r\nNuntius-Agent-Release: dev\r\nNuntius-Agent-Schema: 1\r\nX-Forwarded-For: 127.0.0.2\r\n\r\n")...))
	var one [1]byte
	if _, err = conn.Read(one[:]); err == nil {
		t.Fatal("untrusted actual peer reached HTTP")
	}
	c := f.dial(t, true, nil)
	_, err = fmt.Fprint(c.c, "GET /agent/v1/manifest HTTP/1.1\r\nHost: control.nuntius.internal\r\n\r\n")
	must(t, err)
	if _, err = c.c.Read(one[:]); err == nil {
		t.Fatal("headerless fallback")
	}
	_, key := pkitest.CSR(t)
	wrong, err := pki.IssueForServer(context.Background(), f.st, f.keys, "edge-one", pki.PurposeEdgeDovecot, "", &key.PublicKey, f.now())
	must(t, err)
	other := pkitest.NewKeys(t, f.now())
	profile, e := pki.ClientLeaf(pki.PurposeAgent, f.sid)
	must(t, e)
	foreign, e := pki.Issue(other.Anchor(pki.AnchorAgent), profile, &key.PublicKey, f.now())
	must(t, e)
	foreignClient := f.dial(t, true, foreign)
	foreignResponse, foreignBody := foreignClient.request("GET", "/agent/v1/manifest", "", "")
	status(t, foreignResponse, 403, foreignBody)
	c = f.dial(t, true, wrong)
	r, b := c.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 403, b)
	sv, err := f.st.CreateServer(context.Background(), "unjoined", []string{"edge"})
	must(t, err)
	leaf, err := pki.IssueForServer(context.Background(), f.st, f.keys, sv.Name, pki.PurposeAgent, "", &key.PublicKey, f.now())
	must(t, err)
	c = f.dial(t, true, leaf)
	r, b = c.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 403, b)
	c = f.dial(t, true, f.leaf)
	r, b = c.request("GET", "/agent/v1/manifest", "", "Nuntius-Agent-Release: 0.1.0\r\n")
	status(t, r, 426, b)
	r, b = c.request("GET", "/agent/v1/bundles/agent?generation=01", "", "")
	status(t, r, 400, b)
	r, b = c.request("POST", "/agent/v1/status", `{"version":1,"generation":1,"role_digest":null,"components":[],"healthy":true,"error_code":""}`, "")
	status(t, r, 400, b)
	r, b = c.request("POST", "/agent/v1/status", `{"sensitive-user-text":"must-not-echo"}`, "")
	status(t, r, 400, b)
	if strings.Contains(string(b), "must-not-echo") {
		t.Fatal("error exposed body")
	}
	r, b = c.request("GET", "/join/v1/lists", "", "")
	status(t, r, 404, b)
	r, b = c.request("GET", "/agent/v1/bundles/?generation=1", "", "")
	status(t, r, 404, b)
	// The exact raw header cap includes keepalive; net/http's own extra read
	// allowance cannot turn a >4KiB second request into an accepted request.
	_, err = fmt.Fprintf(c.c, "GET /agent/v1/manifest HTTP/1.1\r\nHost: control.nuntius.internal\r\nX-Padding: %s\r\n\r\n", strings.Repeat("a", 4096))
	must(t, err)
	if _, err = http.ReadResponse(c.r, nil); err == nil {
		t.Fatal("oversize keepalive header accepted")
	}
}

func TestStatusReauthorizesAfterProjectionAndKeepsSourceClean(t *testing.T) {
	f := newFixture(t)
	c := f.dial(t, true, f.leaf)
	r, b := c.request("GET", "/agent/v1/bundles/edge?generation=1", "", "")
	status(t, r, 200, b)
	sum := sha256.Sum256(b)
	g := int64(1)
	report := agentprotocol.StatusRequest{Version: 1, Generation: 1, RoleDigest: agentprotocol.RoleDigest{Kind: "edge", SHA256: hex.EncodeToString(sum[:])}, Components: []agentprotocol.Component{{Name: "edge", Written: 1, Applied: &g, Counter: 1, SHA256: hex.EncodeToString(sum[:]), Healthy: true}}, Healthy: true, ErrorCode: ""}
	raw, _ := json.Marshal(report)
	// A real source mutation completes after the first authorized selection. It
	// cannot deadlock behind a leaked row lock or pool connection from that read.
	f.s.afterSelect = func() { must(t, f.st.SetServerRoles(context.Background(), "edge-one", []string{"store"})) }
	r, b = c.request("POST", "/agent/v1/status", string(raw), "")
	status(t, r, 403, b)
	var n int
	must(t, f.sql.QueryRow(context.Background(), `SELECT count(*) FROM agent_status`).Scan(&n))
	if n != 0 {
		t.Fatal("lost role committed status")
	}
}

// The reports of the role filter go with the role, those of the other roles stay, and
// a late report of the agent does not bring them back, also when the role is back.
func TestReportsOfTheFilterGoWithTheRole(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	must(t, f.st.SetServerRoles(ctx, "edge-one", []string{"edge", "store", "filter"}))
	f.publish(t)
	c := f.dial(t, true, f.leaf)
	report := func(kind, component string, want int) string {
		t.Helper()
		var g int64
		must(t, f.sql.QueryRow(ctx, "SELECT generation FROM desired_state_head").Scan(&g))
		r, b := c.request("GET", fmt.Sprintf("/agent/v1/bundles/%s?generation=%d", kind, g), "", "")
		status(t, r, 200, b)
		sum := sha256.Sum256(b)
		digest := hex.EncodeToString(sum[:])
		raw, err := json.Marshal(agentprotocol.StatusRequest{Version: 1, Generation: g, RoleDigest: agentprotocol.RoleDigest{Kind: kind, SHA256: digest}, Components: []agentprotocol.Component{{Name: component, Written: g, Applied: &g, Counter: 1, SHA256: digest, Healthy: true}}, Healthy: true})
		must(t, err)
		r, b = c.request("POST", "/agent/v1/status", string(raw), "")
		status(t, r, want, b)
		return string(raw)
	}
	rows := func(want string) {
		t.Helper()
		var got string
		must(t, f.sql.QueryRow(ctx, "SELECT coalesce(string_agg(s.role || '/' || c.component, ' ' ORDER BY s.role), '') FROM agent_status s LEFT JOIN agent_component_status c USING (server_id, role)").Scan(&got))
		if got != want {
			t.Errorf("control has the reports %q, want %q", got, want)
		}
	}
	report("edge", "edge", 200)
	late := report("filter", "filter-gate", 200)
	rows("edge/edge filter/filter-gate")
	// The role goes while a report is under way.
	f.s.afterSelect = func() {
		f.s.afterSelect = nil
		_, _, err := pki.RemoveFilterRole(ctx, f.st, f.keys, "edge-one", f.now())
		must(t, err)
	}
	r, b := c.request("POST", "/agent/v1/status", late, "")
	status(t, r, 403, b)
	rows("edge/edge")
	f.publish(t)
	r, b = c.request("POST", "/agent/v1/status", late, "")
	status(t, r, 403, b)
	_, _, err := f.st.AddFilterRole(ctx, "edge-one")
	must(t, err)
	f.publish(t)
	r, b = c.request("POST", "/agent/v1/status", late, "")
	status(t, r, 409, b)
	rows("edge/edge")
}

func TestAdmissionRefusesWithoutQueueAndReleasesOnFailure(t *testing.T) {
	f := newFixture(t)
	c := f.dial(t, true, f.leaf)
	boot := f.dial(t, false, nil)
	for range 2 {
		if !take(f.s.large) {
			t.Fatal("large lane capacity")
		}
	}
	r, b := c.request("GET", "/agent/v1/bundles/agent?generation=1", "", "")
	status(t, r, 503, b)
	if !strings.Contains(string(b), "busy") {
		t.Fatal("large overflow was not busy")
	}
	r, b = boot.request("GET", "/join/v1/lists", "", "")
	status(t, r, 200, b)
	for range 2 {
		drop(f.s.large)
	}
	if !f.s.claim(f.sid) {
		t.Fatal("first server claim")
	}
	r, b = c.request("GET", "/agent/v1/bundles/agent?generation=1", "", "")
	status(t, r, 503, b)
	f.s.release(f.sid)
	if len(f.s.large) != 0 {
		t.Fatal("failed per-server admission leaked global lane")
	}
	for range 4 {
		if !take(f.s.small) {
			t.Fatal("small lane capacity")
		}
	}
	r, b = c.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 503, b)
	for range 4 {
		drop(f.s.small)
	}
	for range 4 {
		if !take(f.s.db) {
			t.Fatal("DB lane capacity")
		}
	}
	r, b = c.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 503, b)
	for range 4 {
		drop(f.s.db)
	}
	if !take(f.s.joins) {
		t.Fatal("join lane capacity")
	}
	r, b = f.dial(t, false, nil).request("POST", "/join/v1/redeem", f.redeemBody(t), "")
	status(t, r, 503, b)
	drop(f.s.joins)
	f.publish(t) // the token changed the source
	r, b = c.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 200, b)
	if cap(f.s.agentSlots) != 32 || cap(f.s.bootstrapSlots) != 8 || len(f.s.large) != 0 || len(f.s.small) != 0 || len(f.s.db) != 0 || len(f.s.joins) != 0 || len(f.s.lists) != 0 {
		t.Fatal("admission capacity or lifetime differs")
	}
}

func TestPublicationReadDoesNotNestPoolConnectionsOrHoldRowsWhileRendering(t *testing.T) {
	f := newFixture(t)
	ready := make(chan struct{}, 3)
	release := make(chan struct{})
	done := make(chan error, 3)
	for range 3 {
		go func() {
			done <- f.st.AgentTransaction(context.Background(), func(context.Context, *store.AgentTx) error { ready <- struct{}{}; <-release; return nil })
		}()
	}
	for range 3 {
		select {
		case <-ready:
		case <-time.After(testwait.Limit(t)):
			t.Fatal("pool holder did not enter")
		}
	}
	defer func() {
		close(release)
		for range 3 {
			select {
			case err := <-done:
				must(t, err)
			case <-time.After(testwait.Limit(t)):
				t.Error("pool holder did not exit")
			}
		}
	}()
	f.s.afterSelect = func() {
		ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
		defer cancel()
		// Only the fourth pool slot can perform this callback. A leaked read
		// transaction or nested Current call would prevent it from entering.
		must(t, f.st.AgentTransaction(ctx, func(ctx context.Context, tx *store.AgentTx) error {
			_, err := tx.PKI.LockServerID(ctx, f.sid)
			return err
		}))
	}
	r, b := f.dial(t, true, f.leaf).request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 200, b)
}

func TestAuthorizationWaitsForCurrentServerRow(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	tx, err := f.sql.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SELECT id FROM servers WHERE id=$1 FOR UPDATE`, f.sid)
	must(t, err)
	c := f.dial(t, true, f.leaf)
	// The production short lock timeout is an explicit refusal; this does not
	// infer ownership from an arbitrary delay or a negative timing assertion.
	r, b := c.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 503, b)
	must(t, tx.Commit(ctx))
	r, b = c.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 200, b)
}
