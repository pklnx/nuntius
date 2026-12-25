package agentapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
)

const tlsPath, tlsStatusPath = "/agent/v1/tls", "/agent/v1/tls-status"

var tlsNames = []string{"mail.example.org"}

func (f *fixture) configureTLS(t *testing.T, names []string, edges, drop []int64) {
	t.Helper()
	slices.Sort(edges)
	must(t, secrets.ConfigureTLS(context.Background(), f.st, f.cfg, secrets.TLSConfiguration{Mode: "imported", Names: names, Edges: edges, DropEdges: drop}))
}
func (f *fixture) importTLS(t *testing.T) {
	t.Helper()
	must(t, secrets.ImportTLS(context.Background(), f.st, f.cfg, publictlsfixture.BundleAt(t, publictlsfixture.Key(t), tlsNames, 0, f.now())))
}

var tlsTables = []string{"control_secrets", "public_tls_certificate", "public_tls_profile", "public_tls_edge"}

// backupTLS and restoreTLS stand for a restore of an older database.
func (f *fixture) backupTLS(t *testing.T) {
	t.Helper()
	for _, name := range tlsTables {
		_, err := f.sql.Exec(context.Background(), `CREATE TABLE backup_`+name+` AS TABLE `+name)
		must(t, err)
	}
}
func (f *fixture) restoreTLS(t *testing.T) {
	t.Helper()
	sql := `SET session_replication_role=replica;`
	for _, name := range tlsTables {
		sql += `DELETE FROM ` + name + `; INSERT INTO ` + name + ` SELECT * FROM backup_` + name + `;`
	}
	_, err := f.sql.Exec(context.Background(), sql+`RESET session_replication_role`)
	must(t, err)
}

// publicTLS asks as an edge does and returns the answer and its ETag.
func (c *client) publicTLS() (publictls.Envelope, []byte, string) {
	c.t.Helper()
	r, b := c.request("GET", tlsPath, "", "")
	status(c.t, r, 200, b)
	e, err := publictls.Decode(b)
	must(c.t, err)
	return e, b, r.Header.Get("ETag")
}

// The four answers and the drop. Only an assigned edge gets the names and the
// key.
func TestPublicTLSAnswers(t *testing.T) {
	f := newFixture(t)
	second, leaf := f.joined(t, "edge-two", []string{"edge"})
	one, two := f.dial(t, true, f.leaf), f.dial(t, true, leaf)
	counts := f.counts(t)
	want := func(c *client, id int64, state string, sequence int64, full bool) publictls.Envelope {
		t.Helper()
		e, b, _ := c.publicTLS()
		if e.State != state || e.Sequence != sequence || e.ServerID != id {
			t.Fatalf("server %d got state %q T %d, want %q T %d for server %d", e.ServerID, e.State, e.Sequence, state, sequence, id)
		}
		if got := bytes.Contains(b, []byte("PRIVATE KEY")); got != full || (len(e.Names) > 0) != (full || state == publictls.StateNone && sequence > 0) {
			t.Fatalf("server %d state %q: key=%t names=%v", id, state, got, e.Names)
		}
		return e
	}
	want(one, f.sid, publictls.StateNone, 0, false)
	want(two, second, publictls.StateNone, 0, false)
	if f.counts(t) != counts {
		t.Fatal("a read changed the core state or the audit log")
	}
	f.configureTLS(t, tlsNames, []int64{f.sid}, nil)
	want(one, f.sid, publictls.StateNone, 1, false)
	want(two, second, publictls.StateNotAssigned, 1, false)
	// Valid for one more day.
	must(t, secrets.ImportTLS(context.Background(), f.st, f.cfg, publictlsfixture.BundleAt(t, publictlsfixture.Key(t), tlsNames, 0, f.now().Add(-89*24*time.Hour))))
	want(one, f.sid, publictls.StateCertificate, 2, true)
	want(two, second, publictls.StateNotAssigned, 2, false)
	// Control goes on delivering when the certificate has expired and when the
	// names have changed.
	f.clock.Add(int64((25 * time.Hour).Seconds()))
	f.configureTLS(t, []string{"new.example.org"}, []int64{f.sid}, nil)
	if e := want(one, f.sid, publictls.StateCertificate, 3, true); !slices.Equal(e.Active.Names, tlsNames) || e.Active.NotAfter > f.now().Format(time.RFC3339) {
		t.Fatal("not the expired certificate with its own names")
	}
	f.configureTLS(t, tlsNames, []int64{second}, []int64{f.sid})
	if e := want(one, f.sid, publictls.StateDropped, 4, false); e.DroppedSequence != 4 {
		t.Fatalf("the drop has T %d, want the T it was given with", e.DroppedSequence)
	}
	want(two, second, publictls.StateCertificate, 4, true)
}

// The ETag is T and the content ID. A conditional request passes the same
// authorization as any other.
func TestPublicTLSConditionalRequest(t *testing.T) {
	f := newFixture(t)
	f.configureTLS(t, tlsNames, []int64{f.sid}, nil)
	f.importTLS(t)
	c := f.dial(t, true, f.leaf)
	e, _, tag := c.publicTLS()
	if tag != `"2-`+e.ContentID+`"` {
		t.Fatalf("ETag %s, want T 2 and content ID %s", tag, e.ContentID)
	}
	conditional := "If-None-Match: " + tag + "\r\n"
	r, b := c.request("GET", tlsPath, "", conditional)
	status(t, r, 304, b)
	if len(b) != 0 || r.Header.Get("ETag") != tag || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("304 with a body, another ETag or without no-store")
	}
	f.importTLS(t)
	r, b = c.request("GET", tlsPath, "", conditional)
	status(t, r, 200, b)
	_, _, tag = c.publicTLS()
	must(t, f.st.SetServerRoles(context.Background(), "edge-one", []string{"store"}))
	r, b = c.request("GET", tlsPath, "", "If-None-Match: "+tag+"\r\n")
	status(t, r, 403, b)
}

func TestPublicTLSRoutesAuthorization(t *testing.T) {
	f := newFixture(t)
	_, storeLeaf := f.joined(t, "store-one", []string{"store"})
	f.configureTLS(t, tlsNames, []int64{f.sid}, nil)
	f.importTLS(t)
	report := `{"version":1,"tls_sequence":0,"content_id":null,"state":"unknown","conflict":"","challenge":"none","challenge_epoch":null,"challenge_id":null,"postfix_version":null,"dovecot_version":null}`
	refused := func(name string, c *client) {
		t.Helper()
		for _, call := range [][3]string{{"GET", tlsPath, ""}, {"POST", tlsStatusPath, report}} {
			r, b := c.request(call[0], call[1], call[2], "")
			if r.StatusCode != http.StatusForbidden || bytes.Contains(b, []byte("PRIVATE KEY")) {
				t.Errorf("%s: %s %s gave %d, want 403", name, call[0], call[1], r.StatusCode)
			}
		}
	}
	refused("a store", f.dial(t, true, storeLeaf))
	c := f.dial(t, true, f.leaf)
	for _, call := range [][3]string{{"POST", tlsPath, report}, {"GET", tlsPath + "?server_id=1", ""}, {"GET", tlsStatusPath, ""}, {"POST", tlsStatusPath + "?x=1", report}} {
		r, b := c.request(call[0], call[1], call[2], "")
		status(t, r, 404, b)
	}
	r, b := f.dial(t, false, nil).request("GET", tlsPath, "", "")
	status(t, r, 404, b)
	_, err := pki.RevokeServer(context.Background(), f.st, f.keys, "edge-one", f.now())
	must(t, err)
	refused("a removed edge", c)
	var n int
	must(t, f.sql.QueryRow(context.Background(), `SELECT count(*) FROM public_tls_status`).Scan(&n))
	if n != 0 {
		t.Fatal("a refused report was stored")
	}
}

// State that does not verify is no answer: the edge then goes on with what it
// has. Above all it is never "none" or "dropped".
func TestPublicTLSUnreadableStateIsNoAnswer(t *testing.T) {
	f := newFixture(t)
	f.configureTLS(t, tlsNames, []int64{f.sid}, nil)
	f.importTLS(t)
	c := f.dial(t, true, f.leaf)
	run := func(sql string) {
		t.Helper()
		// Past the triggers that keep these rows immutable.
		_, err := f.sql.Exec(context.Background(), `SET session_replication_role=replica; `+sql+`; RESET session_replication_role`)
		must(t, err)
	}
	flip := `UPDATE control_secrets SET sealed=set_byte(sealed,20,get_byte(sealed,20)#1) WHERE name='tls/edge'`
	// Each damage is alone: the one before it is repaired first.
	for _, step := range []struct{ damage, repair string }{
		{flip, flip},
		{`UPDATE public_tls_certificate SET chain_pem=chain_pem||'\x00'`, `UPDATE public_tls_certificate SET chain_pem=substring(chain_pem FOR octet_length(chain_pem)-1)`},
		// A challenge key that does not open, because it is sealed as a mail key.
		{`INSERT INTO control_secrets(name,version,public,kek_id,sealed) SELECT 'acme/challenge',version,public,kek_id,sealed FROM control_secrets WHERE name='tls/edge';
		  INSERT INTO acme_order(revision,epoch,status,leaf_version,challenge_version,csr,csr_sha256,deadline,attempts,challenges) VALUES(1,1,'pending',1,1,'\x01',decode(repeat('00',32),'hex'),now(),1,
		   json_build_array(json_build_object('dns_name','mail.example.org','certificate_der_b64','AA==','sha256',encode(sha256('\x00'),'hex'))))`,
			`DELETE FROM acme_order; DELETE FROM control_secrets WHERE name='acme/challenge'`},
		{`DROP TABLE public_tls_edge CASCADE`, ``},
	} {
		c.publicTLS()
		run(step.damage)
		r, b := c.request("GET", tlsPath, "", "")
		status(t, r, 503, b)
		if r.Header.Get("ETag") != "" || !strings.Contains(string(b), "not_ready") {
			t.Fatalf("an answer that failed carries an ETag or another code: %s", b)
		}
		run(step.repair)
	}
	if len(f.s.small) != 0 || len(f.s.db) != 0 || len(f.s.rendering) != 0 {
		t.Fatal("a failed answer kept its lane")
	}
}

// N1: `server remove` of one edge changes the content for the others, so they
// must never see their T again with another content ID.
func TestServerRemoveNeverRepeatsT(t *testing.T) {
	f := newFixture(t)
	second, _ := f.joined(t, "edge-two", []string{"edge"})
	f.configureTLS(t, tlsNames, []int64{f.sid, second}, nil)
	f.importTLS(t)
	c := f.dial(t, true, f.leaf)
	seen := map[int64]string{}
	look := func() int64 {
		t.Helper()
		e, _, _ := c.publicTLS()
		if id, ok := seen[e.Sequence]; ok && id != e.ContentID {
			t.Fatalf("T %d seen with two content IDs: the edge would report control_rollback for good", e.Sequence)
		}
		if e.State != publictls.StateCertificate {
			t.Fatalf("the edge that stays got %q", e.State)
		}
		seen[e.Sequence] = e.ContentID
		return e.Sequence
	}
	before := look()
	_, err := pki.RevokeServer(context.Background(), f.st, f.keys, "edge-two", f.now())
	must(t, err)
	if after := look(); after != before+1 {
		t.Fatalf("T %d -> %d after server remove", before, after)
	}
	f.importTLS(t)
	look()
}

// N2: a restored older database does not know an edge that was assigned after
// the backup. T passes what that edge last saw, so T alone does not protect it.
// It must be told "not_assigned", which takes nothing away, until an operator
// drops it by name.
func TestRestoredDatabaseDoesNotDropEdge(t *testing.T) {
	f := newFixture(t)
	second, leaf := f.joined(t, "edge-two", []string{"edge"})
	two := f.dial(t, true, leaf)
	f.configureTLS(t, tlsNames, []int64{f.sid}, nil)
	f.importTLS(t)
	f.backupTLS(t)
	f.configureTLS(t, tlsNames, []int64{f.sid, second}, nil)
	f.importTLS(t)
	last, _, _ := two.publicTLS()
	if last.State != publictls.StateCertificate {
		t.Fatalf("the second edge got %q before the restore", last.State)
	}
	f.restoreTLS(t)
	check := func() int64 {
		t.Helper()
		e, b, _ := two.publicTLS()
		if e.State != publictls.StateNotAssigned || bytes.Contains(b, []byte("PRIVATE KEY")) {
			t.Fatalf("T %d after the restore: the edge got %q, want not_assigned", e.Sequence, e.State)
		}
		return e.Sequence
	}
	if got := check(); got >= last.Sequence {
		t.Fatalf("fixture: T %d after the restore is not behind %d", got, last.Sequence)
	}
	for check() <= last.Sequence {
		f.importTLS(t)
	}
	// An operator's configuration without the edge does not drop it either.
	f.configureTLS(t, tlsNames, []int64{f.sid}, nil)
	check()
	f.configureTLS(t, tlsNames, []int64{f.sid}, []int64{second})
	if e, _, _ := two.publicTLS(); e.State != publictls.StateDropped {
		t.Fatalf("the edge dropped by name got %q", e.State)
	}
}

// After a restore T can repeat. The same leaf with its corrected chain must then
// still be another content, or the edge would keep the incomplete one.
func TestCorrectedChainIsNewContent(t *testing.T) {
	f := newFixture(t)
	c := f.dial(t, true, f.leaf)
	f.configureTLS(t, tlsNames, []int64{f.sid}, nil)
	f.backupTLS(t)
	full := publictlsfixture.BundleAt(t, publictlsfixture.Key(t), tlsNames, 0, f.now())
	// Key and leaf, without the issuer.
	short := full[:bytes.LastIndex(full, []byte("-----BEGIN CERTIFICATE-----"))]
	must(t, secrets.ImportTLS(context.Background(), f.st, f.cfg, short))
	before, _, tag := c.publicTLS()
	f.restoreTLS(t)
	must(t, secrets.ImportTLS(context.Background(), f.st, f.cfg, full))
	r, b := c.request("GET", tlsPath, "", "If-None-Match: "+tag+"\r\n")
	status(t, r, 200, b)
	after, err := publictls.Decode(b)
	must(t, err)
	if after.Sequence != before.Sequence || after.Active.Fingerprint != before.Active.Fingerprint || len(after.Active.Chain) <= len(before.Active.Chain) {
		t.Fatal("fixture: not the same T and leaf with a longer chain")
	}
	if after.ContentID == before.ContentID {
		t.Fatal("one T and one content ID for two chains")
	}
}

// One answer at a time for each edge; another edge does not wait for it.
func TestPublicTLSLanePerServer(t *testing.T) {
	f := newFixture(t)
	second, leaf := f.joined(t, "edge-two", []string{"edge"})
	f.configureTLS(t, tlsNames, []int64{f.sid, second}, nil)
	one, two := f.dial(t, true, f.leaf), f.dial(t, true, leaf)
	if !f.s.claim(f.sid) {
		t.Fatal("first server claim")
	}
	r, b := one.request("GET", tlsPath, "", "")
	status(t, r, 503, b)
	if !strings.Contains(string(b), "busy") {
		t.Fatalf("not busy: %s", b)
	}
	two.publicTLS()
	f.s.release(f.sid)
	var free atomic.Bool
	f.s.afterSelect = func() { free.Store(f.s.claim(f.sid)) }
	one.publicTLS()
	if free.Load() {
		t.Fatal("the edge's lane was free while its answer was made")
	}
}

// An edge removed after its request was authorized gets no key any more.
func TestPublicTLSRemovedAfterAuthorization(t *testing.T) {
	f := newFixture(t)
	second, leaf := f.joined(t, "edge-two", []string{"edge"})
	f.configureTLS(t, tlsNames, []int64{f.sid, second}, nil)
	f.importTLS(t)
	f.s.afterSelect = func() {
		_, err := pki.RevokeServer(context.Background(), f.st, f.keys, "edge-two", f.now())
		must(t, err)
	}
	r, b := f.dial(t, true, leaf).request("GET", tlsPath, "", "")
	status(t, r, 403, b)
}

// Neither does the old certificate of an edge that joined again in that moment:
// the edge is still assigned, so only the certificate tells the two apart. A
// conditional request is refused too.
func TestPublicTLSRejoinAfterAuthorization(t *testing.T) {
	f := newFixture(t)
	f.configureTLS(t, tlsNames, []int64{f.sid}, nil)
	f.importTLS(t)
	old := f.dial(t, true, f.leaf)
	e, b, tag := old.publicTLS()
	if e.State != publictls.StateCertificate || !bytes.Contains(b, []byte("PRIVATE KEY")) {
		t.Fatalf("fixture: the edge got %q", e.State)
	}
	leaf := f.leaf
	for _, extra := range []string{"", "If-None-Match: " + tag + "\r\n"} {
		c, next := f.dial(t, true, leaf), (*x509.Certificate)(nil)
		f.s.afterSelect = func() { _, next = f.rejoin(t) }
		r, b := c.request("GET", tlsPath, "", extra)
		status(t, r, 403, b)
		if bytes.Contains(b, []byte("PRIVATE KEY")) || r.Header.Get("ETag") != "" {
			t.Fatal("the revoked certificate got a key or a tag")
		}
		f.s.afterSelect = nil
		leaf = next
	}
	if e, _, got := f.dial(t, true, leaf).publicTLS(); e.State != publictls.StateCertificate || got != tag {
		t.Fatalf("the new certificate got %q, tag %s, want %s", e.State, got, tag)
	}
}

// An edge's report is stored as it is, for any edge, and shown. It changes
// neither T nor the core state, and impossible reports are refused.
func TestPublicTLSStatusStored(t *testing.T) {
	f := newFixture(t)
	_, leaf := f.joined(t, "edge-two", []string{"edge"})
	f.configureTLS(t, tlsNames, []int64{f.sid}, nil)
	counts := f.counts(t)
	id, version, epoch := strings.Repeat("a", 64), int64(4), int64(2)
	send := func(c *client, r agentprotocol.TLSStatusRequest, want int) {
		t.Helper()
		b, err := json.Marshal(r)
		must(t, err)
		res, body := c.request("POST", tlsStatusPath, string(b), "")
		status(t, res, want, body)
	}
	one, two := f.dial(t, true, f.leaf), f.dial(t, true, leaf)
	send(one, agentprotocol.TLSStatusRequest{Version: 1, TLSSequence: 9, ContentID: &id, State: "certificate", Challenge: "ready", ChallengeEpoch: &epoch, ChallengeID: &id, PostfixVersion: &version, DovecotVersion: &version}, 200)
	kept := agentprotocol.TLSStatusRequest{Version: 1, TLSSequence: 1, ContentID: &id, State: "not_assigned", Conflict: agentprotocol.TLSCertificateKept, Challenge: "none", PostfixVersion: &version}
	send(two, kept, 200)
	bad := kept
	bad.Conflict = agentprotocol.TLSRollback
	send(two, bad, 400)
	r, b := two.request("POST", tlsStatusPath, `{"version":1}`, "")
	status(t, r, 400, b)
	out, err := secrets.TLSStatus(context.Background(), f.st, f.cfg)
	must(t, err)
	for _, want := range []string{
		"assigned observed_T 9 state certificate conflict none challenge ready postfix_version 4 dovecot_version 4",
		"not_assigned observed_T 1 state not_assigned conflict certificate_kept challenge none postfix_version 4 dovecot_version none",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("status does not show %q:\n%s", want, out)
		}
	}
	// A later report replaces the row, also with a lower T.
	send(one, agentprotocol.TLSStatusRequest{Version: 1, State: "unknown", Challenge: "none"}, 200)
	var n, sequence int64
	must(t, f.sql.QueryRow(context.Background(), `SELECT count(*),min(tls_sequence) FILTER (WHERE server_id=$1) FROM public_tls_status`, f.sid).Scan(&n, &sequence))
	if n != 2 || sequence != 0 {
		t.Fatalf("%d rows, T %d", n, sequence)
	}
	if f.counts(t) != counts {
		t.Fatal("a report changed the core state or the audit log")
	}
	if e, _, _ := one.publicTLS(); e.Sequence != 1 {
		t.Fatalf("a report changed T to %d", e.Sequence)
	}
}
