package agentapi

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

// rejoin gives edge-one new keys over the join route and returns the token and
// the new agent certificate (pklnx/nuntius#12).
func (f *fixture) rejoin(t *testing.T) (string, *x509.Certificate) {
	t.Helper()
	token, err := join.NewRejoinToken(context.Background(), f.st, f.keys.Anchor(pki.AnchorService).Cert, "edge-one", join.DefaultTTL, f.now())
	must(t, err)
	csr, _ := pkitest.CSR(t)
	req, err := json.Marshal(agentprotocol.RedeemRequest{Version: 1, Token: token.String(), CSR: base64.StdEncoding.EncodeToString(csr)})
	must(t, err)
	r, b := f.dial(t, false, nil).request("POST", "/join/v1/redeem", string(req), "")
	status(t, r, 200, b)
	var out agentprotocol.RedeemResponse
	must(t, desiredstate.DecodeJSON(b, &out))
	if out.ServerID != f.sid {
		t.Fatalf("server %d, want %d", out.ServerID, f.sid)
	}
	der, err := base64.StdEncoding.DecodeString(out.AgentCert)
	must(t, err)
	leaf, err := x509.ParseCertificate(der)
	must(t, err)
	return token.String(), leaf
}

// inRejoin runs fn while a rejoin of edge-one has revoked its certificates and
// not committed yet, with the locks and the revocation of the redeem.
func (f *fixture) inRejoin(t *testing.T, fn func()) {
	t.Helper()
	must(t, f.st.PKIWrite(context.Background(), "server.join", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		if _, err := tx.LockServerID(ctx, f.sid); err != nil {
			return "", nil, err
		}
		if err := tx.LockCRL(ctx); err != nil {
			return "", nil, err
		}
		if _, err := pki.RevokeInTx(ctx, tx, f.keys, f.sid, pki.ReasonSuperseded, f.now()); err != nil {
			return "", nil, err
		}
		fn()
		return "edge-one", nil, nil
	}))
}

type answer struct {
	r *http.Response
	b []byte
}

// A read of the old agent that waits for the server row while the rejoin
// commits is refused: its first look at the lists was before the commit, only
// the second one sees the revocation.
func TestReadDuringRejoinIsRefused(t *testing.T) {
	for name, path := range map[string]string{"public TLS": "/agent/v1/tls", "bundle": "/agent/v1/bundles/store?generation=1"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			c := f.dial(t, true, f.leaf)
			r, b := c.request("GET", path, "", "")
			status(t, r, 200, b)
			done, early := make(chan answer, 1), make(chan error, 1)
			f.inRejoin(t, func() {
				go func() {
					r, b := c.request("GET", path, "", "")
					done <- answer{r, b}
					early <- nil
				}()
				storetest.WaitFor(t, f.sql, early, "the read", storetest.LockWaitQuery)
			})
			select {
			case a := <-done:
				status(t, a.r, 403, a.b)
			case <-time.After(testwait.Limit(t)):
				t.Fatal("no answer")
			}
		})
	}
}

// Whichever comes first, the renewal or the rejoin, only the certificate of the
// rejoin works afterwards.
func TestRenewalAndRejoin(t *testing.T) {
	csr, _ := pkitest.CSR(t)
	raw, err := json.Marshal(agentprotocol.CertificateRequest{Version: 1, Purpose: "agent", Role: "agent", CSR: base64.StdEncoding.EncodeToString(csr)})
	must(t, err)
	manifest := func(f *fixture, leaf *x509.Certificate, want int) {
		t.Helper()
		r, b := f.dial(t, true, leaf).request("GET", "/agent/v1/manifest", "", "")
		status(t, r, want, b)
	}
	t.Run("renewal first", func(t *testing.T) {
		f := newFixture(t)
		r, b := f.dial(t, true, f.leaf).request("POST", "/agent/v1/certificates", string(raw), "")
		status(t, r, 200, b)
		var out agentprotocol.CertificateResponse
		must(t, desiredstate.DecodeJSON(b, &out))
		der, err := base64.StdEncoding.DecodeString(out.LeafDER)
		must(t, err)
		renewed, err := x509.ParseCertificate(der)
		must(t, err)
		_, err = f.p.Publish(context.Background(), f.now())
		must(t, err)
		manifest(f, renewed, 200)
		_, fresh := f.rejoin(t)
		_, err = f.p.Publish(context.Background(), f.now())
		must(t, err)
		manifest(f, f.leaf, 403)
		manifest(f, renewed, 403)
		manifest(f, fresh, 200)
	})
	t.Run("rejoin first", func(t *testing.T) {
		f := newFixture(t)
		var before, after int64
		must(t, f.sql.QueryRow(context.Background(), `SELECT count(*) FROM certificates`).Scan(&before))
		c := f.dial(t, true, f.leaf)
		done, early := make(chan answer, 1), make(chan error, 1)
		f.inRejoin(t, func() {
			go func() {
				r, b := c.request("POST", "/agent/v1/certificates", string(raw), "")
				done <- answer{r, b}
				early <- nil
			}()
			storetest.WaitFor(t, f.sql, early, "the renewal", storetest.AdvisoryWaitQuery, store.LockClassDesiredState)
		})
		select {
		case a := <-done:
			status(t, a.r, 403, a.b)
		case <-time.After(testwait.Limit(t)):
			t.Fatal("no answer")
		}
		must(t, f.sql.QueryRow(context.Background(), `SELECT count(*) FROM certificates`).Scan(&after))
		if after != before {
			t.Error("the waiting renewal issued a certificate")
		}
	})
}

// The new agent counts from 1 again. Control accepts its reports: an active
// store stays active, and a joining one can still become active. The reports of
// another server stay.
func TestReportsAfterRejoin(t *testing.T) {
	for _, active := range []bool{true, false} {
		t.Run(map[bool]string{true: "active", false: "joining"}[active], func(t *testing.T) {
			a := newActivation(t)
			a.counter = 40
			rep, cause := a.healthy(), activated
			if !active {
				rep = a.report("store", "store-gate")
				cause = "component_missing"
			}
			a.expect(rep, cause)
			a.exec(`WITH s AS (INSERT INTO servers(name,roles,joined_at) VALUES ('other','{edge}',now()) RETURNING id),
				r AS (INSERT INTO agent_status SELECT id,'agent',now(),1,1,true,'',decode(repeat('00',32),'hex') FROM s RETURNING server_id)
				INSERT INTO agent_component_status SELECT server_id,'agent','agent',1,1,1,decode(repeat('00',32),'hex'),true FROM r`)
			token, fresh := a.rejoin(t)
			var own, other int
			must(t, a.sql.QueryRow(context.Background(), `SELECT count(*) FILTER (WHERE r.server_id = $1), count(*) FILTER (WHERE r.server_id <> $1)
				FROM (SELECT server_id FROM agent_status UNION ALL SELECT server_id FROM agent_component_status) r`, a.sid).Scan(&own, &other))
			if own != 0 || other != 2 {
				t.Errorf("reports after the rejoin: %d of this server, %d of the other, want 0 and 2", own, other)
			}
			lines := a.log.take(t)
			if len(lines) != 1 || lines[0]["level"] != "WARN" || lines[0]["server"] != "edge-one" || lines[0]["serial"] != fresh.SerialNumber.Text(16) || lines[0]["revoked_certificates"] != float64(1) {
				t.Errorf("control's log about the rejoin: %v", lines)
			}
			if raw, _ := json.Marshal(lines); strings.Contains(string(raw), token[len(join.TokenPrefix):]) {
				t.Error("the token is in control's log")
			}
			a.leaf = fresh
			a.publish()
			a.counter = 0
			if active {
				a.wantState(store.StoreActive)
				a.expect(a.healthy(), noAttempt)
				a.wantState(store.StoreActive)
			} else {
				a.expect(a.healthy(), activated)
			}
		})
	}
}
