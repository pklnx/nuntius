package agentapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
)

// purposes are what a server with the roles edge, store and filter asks for, with
// the anchor whose list names them.
var purposes = []struct{ purpose, role, anchor string }{
	{"agent", "agent", "agent"}, {"gate", "store", "service"}, {"edge-dovecot", "edge-dovecot", "store-client"},
	{"edge", "edge-gate", "service"}, {"gate", "filter", "service"}, {"filter", "filter", "service"},
}

func certificateBody(t *testing.T, purpose, role string) string {
	t.Helper()
	csr, _ := pkitest.CSR(t)
	raw, err := json.Marshal(agentprotocol.CertificateRequest{Version: 1, Purpose: purpose, Role: role, CSR: base64.StdEncoding.EncodeToString(csr)})
	must(t, err)
	return string(raw)
}

// certificate posts body as the holder of leaf and returns the new leaf, or nil
// for a refusal at the limit.
func (f *fixture) certificate(t *testing.T, leaf *x509.Certificate, body string) *x509.Certificate {
	t.Helper()
	r, b := f.dial(t, true, leaf).request("POST", "/agent/v1/certificates", body, "")
	if r.StatusCode == http.StatusTooManyRequests && strings.Contains(string(b), "certificate_limit") {
		return nil
	}
	status(t, r, 200, b)
	var out agentprotocol.CertificateResponse
	must(t, desiredstate.DecodeJSON(b, &out))
	der, err := base64.StdEncoding.DecodeString(out.LeafDER)
	must(t, err)
	cert, err := x509.ParseCertificate(der)
	must(t, err)
	return cert
}

// fill asks with new keys until control refuses, and returns the certificates.
func (f *fixture) fill(t *testing.T, leaf *x509.Certificate, purpose, role string) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for range 3 * pki.MaxServerCertificates {
		c := f.certificate(t, leaf, certificateBody(t, purpose, role))
		if c == nil {
			return out
		}
		out = append(out, c)
	}
	t.Fatalf("%d certificates for %s and no end", len(out), purpose)
	return nil
}

func (f *fixture) publish(t *testing.T) {
	t.Helper()
	_, err := f.p.Publish(context.Background(), f.now())
	must(t, err)
}

// The most that one server can collect within the lifetime of a certificate is
// MaxServerCertificates for each purpose and gate: neither gate of the server uses
// up the other's. Its removal can then be published.
func TestCertificatesOfOneServerAreBounded(t *testing.T) {
	f := newFixture(t)
	must(t, f.st.SetServerRoles(context.Background(), "edge-one", []string{"edge", "store", "filter"}))
	f.publish(t)
	entries := map[string]int{}
	for _, p := range purposes {
		entries[p.anchor] += pki.MaxServerCertificates
	}
	leaf := f.leaf
	step := pki.RenewAfter - pki.LeafBackdate
	for period := range 4 {
		if period > 0 {
			f.clock.Add(int64(step / time.Second))
			f.publish(t) // the lists live for seven days
		}
		for _, p := range purposes {
			want := pki.MaxNewCertificates
			if period == 0 && p.purpose == "agent" {
				want-- // the join's
			}
			got := f.fill(t, leaf, p.purpose, p.role)
			if len(got) != want {
				t.Fatalf("period %d: %d new certificates for %s, want %d", period, len(got), p.purpose, want)
			}
			if p.purpose == "agent" {
				leaf = got[0]
			}
		}
	}
	_, err := pki.RevokeServer(context.Background(), f.st, f.keys, "edge-one", f.now())
	must(t, err)
	f.publish(t)
	lists, err := f.st.ListCRLs(context.Background())
	must(t, err)
	for _, l := range lists {
		rl, err := x509.ParseRevocationList(l.DER)
		must(t, err)
		if n := len(rl.RevokedCertificateEntries); n != entries[l.Anchor] {
			t.Errorf("the removal put %d entries on the list of %s, want %d", n, l.Anchor, entries[l.Anchor])
		}
	}
}

// Only the right role gets the certificates of the way to the filter, and the name
// of the role must fit the purpose.
func TestCertificatesOfTheWayToTheFilter(t *testing.T) {
	f := newFixture(t) // edge and store
	ask := func(purpose, role string, want int) {
		t.Helper()
		r, b := f.dial(t, true, f.leaf).request("POST", "/agent/v1/certificates", certificateBody(t, purpose, role), "")
		status(t, r, want, b)
	}
	ask("edge", "edge-gate", 200)
	ask("gate", "filter", 403)
	ask("filter", "filter", 403)
	must(t, f.st.SetServerRoles(context.Background(), "edge-one", []string{"store", "filter"}))
	ask("edge", "edge-gate", 403)
	ask("gate", "filter", 200)
	ask("filter", "filter", 200)
	for _, no := range [][2]string{{"edge", "edge"}, {"gate", "edge"}, {"gate", "edge-gate"}, {"filter", "edge"}, {"filter", "store"}} {
		ask(no[0], no[1], 403)
	}
}

// At the limit nothing that an honest server needs is lost: a repeated request
// gets its certificate, the other purposes and the publication go on, the
// operator is told once, and a rejoin works at once.
func TestCertificateLimitKeepsRecovery(t *testing.T) {
	f := newFixture(t)
	var log bytes.Buffer
	f.s.Log = slog.New(slog.NewTextHandler(&log, nil))
	body := certificateBody(t, "gate", "store")
	first := f.certificate(t, f.leaf, body)
	f.fill(t, f.leaf, "gate", "store")
	before := f.counts(t)
	if c := f.certificate(t, f.leaf, certificateBody(t, "gate", "store")); c != nil {
		t.Fatal("a certificate beyond the limit")
	}
	if again := f.certificate(t, f.leaf, body); again == nil || !again.Equal(first) {
		t.Fatal("a repeated request did not get its certificate")
	}
	if f.counts(t) != before {
		t.Fatal("a refused or repeated request changed something")
	}
	if n := strings.Count(log.String(), "asks for more certificates"); n != 1 || !strings.Contains(log.String(), "server=edge-one purpose=gate role=store") {
		t.Fatalf("%d warnings: %s", n, log.String())
	}
	if f.certificate(t, f.leaf, certificateBody(t, "edge-dovecot", "edge-dovecot")) == nil {
		t.Fatal("another purpose was refused")
	}
	f.publish(t)
	r, b := f.dial(t, true, f.leaf).request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 200, b)
	_, leaf := f.rejoin(t)
	if n := len(f.fill(t, leaf, "gate", "store")); n != pki.MaxNewCertificates {
		t.Fatalf("%d certificates after the rejoin, want %d", n, pki.MaxNewCertificates)
	}
}

// A server that already has more certificates than the limit works on, and its
// renewal succeeds long before its certificate ends.
func TestCertificatesBeyondLimitFromBefore(t *testing.T) {
	f := newFixture(t)
	pkitest.Fill(t, f.st, f.keys, "edge-one", 5*pki.MaxServerCertificates, f.now())
	f.publish(t)
	if f.certificate(t, f.leaf, certificateBody(t, "agent", "agent")) != nil {
		t.Fatal("one more certificate")
	}
	f.clock.Store(f.leaf.NotBefore.Add(pki.RenewAfter).Unix())
	f.publish(t)
	if f.certificate(t, f.leaf, certificateBody(t, "agent", "agent")) == nil {
		t.Fatal("no renewal when it is due")
	}
}

// A rejoin that would make the lists too large to publish is refused as a whole:
// the token stays unused, the server's certificate works on, and control says why.
func TestRejoinThatCannotBePublishedIsRefused(t *testing.T) {
	f := newFixture(t)
	var log bytes.Buffer
	f.s.Log = slog.New(slog.NewTextHandler(&log, nil))
	token, err := join.NewRejoinToken(context.Background(), f.st, f.keys.Anchor(pki.AnchorService).Cert, "edge-one", join.DefaultTTL, f.now())
	must(t, err)
	pkitest.Fill(t, f.st, f.keys, "edge-one", 700, f.now())
	f.publish(t)
	before := f.counts(t)
	csr, _ := pkitest.CSR(t)
	req, err := json.Marshal(agentprotocol.RedeemRequest{Version: 1, Token: token.String(), CSR: base64.StdEncoding.EncodeToString(csr)})
	must(t, err)
	r, b := f.dial(t, false, nil).request("POST", "/join/v1/redeem", string(req), "")
	status(t, r, 403, b)
	if f.counts(t) != before || !strings.Contains(log.String(), "a server cannot join again") {
		t.Fatalf("a refused rejoin changed something or gave no reason: %s", log.String())
	}
	r, b = f.dial(t, true, f.leaf).request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 200, b)
}
