package agentapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/quarantine"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testwait"
)

const (
	claimPath  = "/agent/v1/refused/claim"
	reportPath = "/agent/v1/refused/report"
	claimBody  = `{"version":1}`
)

// refusedWorld is control with a refused mail for alice and bob, and two edges and a
// filter that joined.
type refusedWorld struct {
	*fixture
	t             *testing.T
	two, filter   *x509.Certificate
	text          []byte
	mail          int64
	alice, bob    int64
	storeOnly     *x509.Certificate
	logged        *bytes.Buffer
	keeperOfMails *quarantine.Keeper
}

func newRefusedWorld(t *testing.T) *refusedWorld {
	t.Helper()
	ctx := context.Background()
	w := &refusedWorld{fixture: newFixture(t), t: t, logged: &bytes.Buffer{}}
	log := slog.New(slog.NewTextHandler(w.logged, nil))
	w.s.Log = log
	_, w.two = w.joined(t, "edge-two", []string{"edge"})
	_, w.storeOnly = w.joined(t, "store-one", []string{"store"})
	var filterID int64
	filterID, w.filter = w.joined(t, "filter-one", []string{"filter"})
	_, err := w.st.CreateGroup(ctx, "acme")
	must(t, err)
	_, err = w.st.CreateDomain(ctx, "example.org", "acme")
	must(t, err)
	st, err := w.st.CreateStore(ctx, store.NewStore{Server: "edge-one", GateName: "s1.store.nuntius.internal", GateIPv4: netip.MustParseAddr("192.0.2.10"), EgressPort: 2000})
	must(t, err)
	must(t, w.st.SetStoreState(ctx, "s1.store.nuntius.internal", store.StoreActive))
	for name, id := range map[string]*int64{"alice": &w.alice, "bob": &w.bob} {
		must(t, w.sql.QueryRow(ctx, "INSERT INTO mailboxes (domain_id, local_part, password_hash, quota_bytes, store_id) SELECT id, $1, '{SSHA}cGxhY2Vob2xkZXI=', 0, $2 FROM domains RETURNING id", name, st.ID).Scan(id))
	}
	w.keeperOfMails = &quarantine.Keeper{Store: w.st, Key: w.keys.Quarantine(), Limits: quarantine.Limits, Log: log, Now: w.now, Cleaner: quarantine.NewCleaner(w.st, log)}
	w.text = make([]byte, 2*agentprotocol.RefusedPiece+100)
	_, _ = rand.Read(w.text)
	w.mail = w.keep(filterID, w.text)
	return w
}

func (w *refusedWorld) keep(server int64, text []byte) (id int64) {
	w.t.Helper()
	_, err := w.keeperOfMails.Keep(context.Background(), quarantine.Mail{ServerID: server, Reason: "spam", Size: int64(len(text)), Details: quarantine.Details{From: "sender@example.com", To: []string{"alice@example.org"}}}, bytes.NewReader(text))
	must(w.t, err)
	must(w.t, w.sql.QueryRow(context.Background(), "SELECT max(id) FROM refused_mails").Scan(&id))
	return id
}

func (w *refusedWorld) order(again bool, to ...string) {
	w.t.Helper()
	o, err := w.st.OrderRelease(context.Background(), store.ReleaseOrder{Mail: w.mail, To: to, Again: again, Find: func(dir *store.Recipients, a string) (int64, int64) {
		_, _, mailbox, alias := edgereplica.FindRecipient(dir, a)
		return mailbox, alias
	}}, w.now())
	must(w.t, err)
	if o.New != len(to) {
		w.t.Fatalf("%d releases, want %d", o.New, len(to))
	}
}

// ask asks again while control is busy: a place is free only a moment after its answer.
func (w *refusedWorld) ask(leaf *x509.Certificate, method, path, body string) (*http.Response, []byte) {
	w.t.Helper()
	for until := time.Now().Add(testwait.Limit(w.t)); ; time.Sleep(time.Millisecond) {
		r, b := w.dial(w.t, true, leaf).request(method, path, body, "")
		if r.StatusCode != 503 || !strings.Contains(string(b), `"busy"`) || time.Now().After(until) {
			return r, b
		}
	}
}

func (w *refusedWorld) claim(leaf *x509.Certificate) *agentprotocol.RefusedTry {
	w.t.Helper()
	r, b := w.ask(leaf, "POST", claimPath, claimBody)
	status(w.t, r, 200, b)
	var resp agentprotocol.RefusedClaimResponse
	must(w.t, desiredstate.DecodeJSON(b, &resp))
	if resp.Try != nil {
		must(w.t, agentprotocol.ValidateRefusedTry(*resp.Try))
	}
	return resp.Try
}

// A sender that is no plain address does not go to the edge. The mail does.
func TestOddSenderStaysAtControl(t *testing.T) {
	w := newRefusedWorld(t)
	for _, from := range []string{"the sender@example.com", "sender@example.com\r\nA: 1", "<sender@example.com>", ""} {
		w.clock.Add(1)
		_, err := w.keeperOfMails.Keep(context.Background(), quarantine.Mail{ServerID: w.sid, Reason: "spam", Size: 1, Details: quarantine.Details{From: from}}, strings.NewReader("a"))
		must(t, err)
		must(t, w.sql.QueryRow(context.Background(), "SELECT max(id) FROM refused_mails").Scan(&w.mail))
		w.order(false, "alice@example.org")
		if try := w.claim(w.leaf); try == nil || try.Mail != w.mail || try.Sender != "" {
			t.Errorf("sender %q: %+v", from, try)
		}
	}
}

func piecePath(claim string, n int) string {
	return fmt.Sprintf("/agent/v1/refused/piece?claim=%s&n=%d", claim, n)
}

func (w *refusedWorld) piece(leaf *x509.Certificate, claim string, n int) (int, []byte) {
	w.t.Helper()
	r, b := w.ask(leaf, "GET", piecePath(claim, n), "")
	return r.StatusCode, b
}

func reportBody(t *testing.T, claim string, results ...agentprotocol.RefusedResult) string {
	t.Helper()
	b, err := json.Marshal(agentprotocol.RefusedReportRequest{Version: 1, Claim: claim, Results: results})
	must(t, err)
	return string(b)
}

func (w *refusedWorld) report(leaf *x509.Certificate, claim string, results ...agentprotocol.RefusedResult) {
	w.t.Helper()
	r, b := w.ask(leaf, "POST", reportPath, reportBody(w.t, claim, results...))
	status(w.t, r, 200, b)
}

func (w *refusedWorld) state(want ...string) {
	w.t.Helper()
	list, err := w.st.Releases(context.Background(), w.mail, w.now())
	must(w.t, err)
	var got []string
	for _, r := range list {
		got = append(got, strings.TrimSpace(r.State+" "+r.Cause))
	}
	if !slices.Equal(got, want) {
		w.t.Fatalf("states %q, want %q", got, want)
	}
}

// An edge gets the mail that was ordered, whole, and what it reports is kept.
func TestRefusedMailForAnEdge(t *testing.T) {
	w := newRefusedWorld(t)
	before := w.counts(t)
	if try := w.claim(w.leaf); try != nil {
		t.Fatalf("a mail that nobody ordered: %+v", try)
	}
	w.order(false, "alice@example.org", "bob@example.org")
	try := w.claim(w.leaf)
	want := []agentprotocol.RefusedMailbox{{ID: w.alice, Address: "alice@example.org"}, {ID: w.bob, Address: "bob@example.org"}}
	if try == nil || try.Mail != w.mail || try.Sender != "sender@example.com" || try.Size != int64(len(w.text)) || try.Pieces() != 3 || !slices.Equal(try.Mailboxes, want) {
		t.Fatalf("%+v", try)
	}
	var got []byte
	for n := range try.Pieces() {
		code, b := w.piece(w.leaf, try.Claim, n)
		if code != 200 {
			t.Fatalf("piece %d: %d %s", n, code, b)
		}
		got = append(got, b...)
	}
	if !bytes.Equal(got, w.text) {
		t.Fatal("the pieces are not the mail")
	}
	w.report(w.leaf, try.Claim, agentprotocol.RefusedResult{Mailbox: w.alice, Result: "stored"}, agentprotocol.RefusedResult{Mailbox: w.bob, Result: "failed", Cause: "full"})
	w.state("done", "waiting full")
	if after := w.counts(t); after[0] != before[0] || after[1] != before[1] || after[2] != before[2]+1 {
		t.Errorf("revision, generation, audit rows %v, before %v: want only the row of the order", after, before)
	}
}

// Who gets something: only an edge, only its own try, only while it lasts. The answer is
// always the same, so it tells nothing about other mails.
func TestRefusedMailIsForItsEdgeOnly(t *testing.T) {
	w := newRefusedWorld(t)
	w.order(false, "alice@example.org")
	for name, leaf := range map[string]*x509.Certificate{"a filter": w.filter, "a store": w.storeOnly} {
		for path, body := range map[string]string{claimPath: claimBody, reportPath: reportBody(t, strings.Repeat("0", 32), agentprotocol.RefusedResult{Mailbox: w.alice, Result: "stored"})} {
			if r, b := w.dial(t, true, leaf).request("POST", path, body, ""); r.StatusCode != 403 {
				t.Errorf("%s, %s: %d %s", name, path, r.StatusCode, b)
			}
		}
	}
	try := w.claim(w.leaf)
	if other := w.claim(w.two); other != nil {
		t.Fatalf("a second edge got the same mail: %+v", other)
	}
	forbidden := func(what string, leaf *x509.Certificate, claim string, n int) {
		t.Helper()
		if code, b := w.piece(leaf, claim, n); code != 403 || string(b) != "{\"error\":\"forbidden\"}\n" {
			t.Errorf("%s: %d %.60s", what, code, b)
		}
	}
	forbidden("another edge", w.two, try.Claim, 0)
	forbidden("a filter", w.filter, try.Claim, 0)
	forbidden("a store", w.storeOnly, try.Claim, 0)
	forbidden("a try that is none", w.leaf, strings.Repeat("0", 32), 0)
	forbidden("a piece after the last", w.leaf, try.Claim, 3)
	if code, b := w.piece(w.leaf, try.Claim, 1); code != 200 {
		t.Fatalf("its own edge: %d %s", code, b)
	}
	w.clock.Add(int64(store.ReleaseLease / time.Second))
	forbidden("after its time", w.leaf, try.Claim, 1)
	w.report(w.two, strings.Repeat("0", 32), agentprotocol.RefusedResult{Mailbox: w.alice, Result: "stored"})
	w.state("waiting")

	for name, path := range map[string]string{
		"no number": "/agent/v1/refused/piece?claim=" + try.Claim, "a number above 25": piecePath(try.Claim, 25), "below 0": piecePath(try.Claim, -1),
		"capitals": piecePath(strings.Repeat("A", 32), 0), "too short": piecePath("00", 0), "two numbers": piecePath(try.Claim, 0) + "&n=1", "one more": piecePath(try.Claim, 0) + "&x=1",
	} {
		if r, b := w.dial(t, true, w.leaf).request("GET", path, "", ""); r.StatusCode != 400 {
			t.Errorf("%s: %d %s", name, r.StatusCode, b)
		}
	}
	good := agentprotocol.RefusedResult{Mailbox: w.alice, Result: "stored"}
	for name, body := range map[string]string{
		"no results":       reportBody(t, try.Claim),
		"a mailbox twice":  reportBody(t, try.Claim, good, good),
		"another result":   reportBody(t, try.Claim, agentprotocol.RefusedResult{Mailbox: w.alice, Result: "lost"}),
		"failed, no cause": reportBody(t, try.Claim, agentprotocol.RefusedResult{Mailbox: w.alice, Result: "failed"}),
		"a cause of ours":  reportBody(t, try.Claim, agentprotocol.RefusedResult{Mailbox: w.alice, Result: "failed", Cause: "off"}),
		"stored, a cause":  reportBody(t, try.Claim, agentprotocol.RefusedResult{Mailbox: w.alice, Result: "stored", Cause: "full"}),
		"no such claim":    reportBody(t, "x", good),
	} {
		if r, b := w.dial(t, true, w.leaf).request("POST", reportPath, body, ""); r.StatusCode != 400 {
			t.Errorf("%s: %d %s", name, r.StatusCode, b)
		}
	}
}

// A piece that was changed in the database, one that is gone, and data that cannot be
// opened end the release. The next mail goes on.
func TestDamagedRefusedMailIsNotDelivered(t *testing.T) {
	for name, sql := range map[string]string{
		"changed":         "UPDATE refused_mail_pieces SET sealed = set_byte(sealed, 100, get_byte(sealed, 100) # 1) WHERE n = 1 AND mail_id = $1",
		"swapped":         "UPDATE refused_mail_pieces SET n = 9 - n WHERE n > 0 AND mail_id = $1",
		"a piece is gone": "DELETE FROM refused_mail_pieces WHERE n = 1 AND mail_id = $1",
		"other data":      "UPDATE refused_mails SET received_at = received_at + interval '1 second' WHERE id = $1",
	} {
		w := newRefusedWorld(t)
		w.order(false, "alice@example.org")
		_, err := w.sql.Exec(context.Background(), sql, w.mail)
		must(t, err)
		first := w.mail
		w.clock.Add(1)
		w.mail = w.keep(w.sid, []byte("the next mail"))
		w.order(false, "bob@example.org")
		try := w.claim(w.leaf)
		if try != nil && try.Mail == first {
			if code, _ := w.piece(w.leaf, try.Claim, 1); code != 403 {
				t.Errorf("%s: piece 1 got %d", name, code)
			}
			w.report(w.leaf, try.Claim, agentprotocol.RefusedResult{Mailbox: w.alice, Result: "failed", Cause: "edge"})
			try = w.claim(w.leaf)
		}
		if try == nil || try.Mail != w.mail {
			t.Errorf("%s: the next mail did not come: %+v", name, try)
		}
		w.mail = first
		w.state("failed copy")
		if !strings.Contains(w.logged.String(), "its copy is damaged") {
			t.Errorf("%s: log %s", name, w.logged)
		}
	}
}

// Pieces have a place of their own: a slow edge takes none that another server needs.
func TestPiecesOfRefusedMailHaveTheirPlace(t *testing.T) {
	w := newRefusedWorld(t)
	w.order(false, "alice@example.org")
	try := w.claim(w.leaf)
	w.s.pieces <- struct{}{}
	if r, b := w.dial(t, true, w.leaf).request("GET", piecePath(try.Claim, 0), "", ""); r.StatusCode != 503 || !strings.Contains(string(b), "busy") {
		t.Errorf("a second reader: %d %s", r.StatusCode, b)
	}
	if n := len(w.s.small) + len(w.s.large) + len(w.s.db); n != 0 {
		t.Errorf("%d places of others are taken", n)
	}
	if w.claim(w.two) != nil {
		t.Error("nothing else is to be delivered")
	}
	<-w.s.pieces
	if code, b := w.piece(w.leaf, try.Claim, 0); code != 200 {
		t.Errorf("after it: %d %s", code, b)
	}
}
