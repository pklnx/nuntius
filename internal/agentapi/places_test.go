package agentapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/gatehttp"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/store"
)

func (f *fixture) redeemBody(t *testing.T) string {
	t.Helper()
	token, err := join.NewRejoinToken(context.Background(), f.st, f.keys.Anchor(pki.AnchorService).Cert, "edge-one", join.DefaultTTL, f.now())
	must(t, err)
	csr, _ := pkitest.CSR(t)
	raw, err := json.Marshal(agentprotocol.RedeemRequest{Version: 1, Token: token.String(), CSR: base64.StdEncoding.EncodeToString(csr)})
	must(t, err)
	return string(raw)
}

// probe calls look whenever the handler reads the request or writes the answer.
type probe struct {
	io.Reader
	*httptest.ResponseRecorder
	look func()
}

func (p *probe) Read(b []byte) (int, error)  { p.look(); return p.Reader.Read(b) }
func (p *probe) Write(b []byte) (int, error) { p.look(); return p.ResponseRecorder.Write(b) }

// The callers of the join side need no certificate. While one of them is slow to
// send its request or to take the answer, it holds no place.
func TestJoinSideHoldsNoPlaceWhileItsPeerIsSlow(t *testing.T) {
	f := newFixture(t)
	calls := 0
	look := func() {
		calls++
		if len(f.s.joins) != 0 || len(f.s.lists) != 0 || len(f.s.small) != 0 || len(f.s.db) != 0 {
			t.Error("a place is held while the peer is waited for")
		}
	}
	p := &probe{Reader: strings.NewReader(f.redeemBody(t)), ResponseRecorder: httptest.NewRecorder(), look: look}
	r := httptest.NewRequest("POST", "/join/v1/redeem", p)
	r.ContentLength = int64(p.Reader.(*strings.Reader).Len())
	r.Header.Set("Content-Type", "application/json")
	f.s.redeem(p, r)
	if p.Code != 200 || calls < 2 {
		t.Fatalf("redeem: %d after %d looks: %s", p.Code, calls, p.Body)
	}
	calls = 0
	p = &probe{ResponseRecorder: httptest.NewRecorder(), look: look}
	f.s.readLists(p, httptest.NewRequest("GET", "/join/v1/lists", nil))
	if p.Code != 200 || calls == 0 {
		t.Fatalf("lists: %d after %d looks: %s", p.Code, calls, p.Body)
	}
}

// Neither side can use up the places of the other.
func TestJoinSideHasItsOwnPlaces(t *testing.T) {
	f := newFixture(t)
	for range cap(f.s.small) {
		take(f.s.small)
	}
	r, b := f.dial(t, false, nil).request("GET", "/join/v1/lists", "", "")
	status(t, r, 200, b)
	for range cap(f.s.small) {
		drop(f.s.small)
	}
	for range cap(f.s.lists) {
		take(f.s.lists)
	}
	r, b = f.dial(t, false, nil).request("GET", "/join/v1/lists", "", "")
	status(t, r, 503, b)
	r, b = f.dial(t, true, f.leaf).request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 200, b)
	if cap(f.s.lists)+cap(f.s.joins) >= cap(f.s.db) {
		t.Fatal("the join side can take every database place")
	}
}

// A connection of the join side ends with its first answer.
func TestJoinSideKeepsNoConnection(t *testing.T) {
	f := newFixture(t)
	c := f.dial(t, false, nil)
	r, b := c.request("GET", "/join/v1/lists", "", "")
	status(t, r, 200, b)
	if !r.Close {
		t.Fatal("the answer keeps the connection")
	}
	if _, err := c.r.ReadByte(); err != io.EOF {
		t.Fatalf("the connection goes on: %v", err)
	}
}

// A server that is slow to send its request holds no place, neither its own nor
// one that all servers share.
func TestAgentRequestHoldsNoPlaceWhileItIsRead(t *testing.T) {
	f := newFixture(t)
	for path, h := range map[string]struct {
		body   string
		handle http.HandlerFunc
	}{
		"/agent/v1/certificates": {certificateBody(t, "agent", "agent"), f.s.certificate},
		"/agent/v1/status":       {"{}", f.s.status},
		"/agent/v1/tls-status":   {"{}", f.s.publicTLSStatus},
		"/agent/v1/mail-status":  {"{}", f.s.mailStatus},
	} {
		calls := 0
		p := &probe{Reader: strings.NewReader(h.body), ResponseRecorder: httptest.NewRecorder()}
		p.look = func() {
			if p.Reader.(*strings.Reader).Len() == 0 {
				return // read to its end; what follows is the answer
			}
			calls++
			if len(f.s.small) != 0 || len(f.s.large) != 0 || len(f.s.db) != 0 || len(f.s.rendering) != 0 {
				t.Errorf("%s: a place is held while the request is read", path)
			}
		}
		r := httptest.NewRequest("POST", path, p)
		r.ContentLength = int64(len(h.body))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(gatehttp.WithPeer(r.Context(), f.leaf))
		h.handle(p, r)
		if calls == 0 {
			t.Errorf("%s: the body was not read", path)
		}
	}
}

// One server has one place at a time, on every route. The others go on.
func TestOneServerHoldsOnePlace(t *testing.T) {
	f := newFixture(t)
	other, leaf := f.joined(t, "edge-two", []string{"edge"})
	must(t, f.st.ConfigureServer(context.Background(), "edge-two", store.DesiredConfig{EdgeIPv4: netip.MustParseAddr("10.2.0.21"), Mesh: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")}, EdgePrivate: []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")}}))
	f.publish(t)
	if other == f.sid || !f.s.claim(f.sid) {
		t.Fatal("no first place")
	}
	body := certificateBody(t, "agent", "agent")
	r, b := f.dial(t, true, f.leaf).request("POST", "/agent/v1/certificates", body, "")
	status(t, r, 503, b)
	for _, path := range []string{"/agent/v1/manifest", "/agent/v1/tls"} {
		r, b := f.dial(t, true, f.leaf).request("GET", path, "", "")
		status(t, r, 503, b)
		r, b = f.dial(t, true, leaf).request("GET", path, "", "")
		status(t, r, 200, b)
	}
	mail := mailStatusBody(t, agentprotocol.MailStatusRequest{FilterOpen: true})
	r, b = f.dial(t, true, f.leaf).request("POST", mailStatusPath, mail, "")
	status(t, r, 503, b)
	r, b = f.dial(t, true, leaf).request("POST", mailStatusPath, mail, "")
	status(t, r, 200, b)
	if len(f.s.small) != 0 || len(f.s.large) != 0 {
		t.Fatal("a refused request kept a place")
	}
	f.s.release(f.sid)
	r, b = f.dial(t, true, f.leaf).request("POST", "/agent/v1/certificates", body, "")
	status(t, r, 200, b)
}

// A join that finds every database place taken gives the join place back.
func TestRedeemWithoutDatabasePlace(t *testing.T) {
	f := newFixture(t)
	body := f.redeemBody(t)
	for range cap(f.s.db) {
		take(f.s.db)
	}
	r, b := f.dial(t, false, nil).request("POST", "/join/v1/redeem", body, "")
	status(t, r, 503, b)
	for range cap(f.s.db) {
		drop(f.s.db)
	}
	r, b = f.dial(t, false, nil).request("POST", "/join/v1/redeem", body, "")
	status(t, r, 200, b)
}
