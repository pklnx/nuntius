package store_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// releaseFixture is a refused mail with a copy, and the edges srv2 and srv4 that ask for
// what is to be delivered. Its clock is now.
type releaseFixture struct {
	*refusedFixture
	mail int64
	n    byte
}

func newReleaseFixture(t *testing.T) *releaseFixture {
	t.Helper()
	r := &releaseFixture{refusedFixture: newRefusedFixture(t)}
	r.mail = r.kept()
	return r
}

func (r *releaseFixture) kept() int64 {
	r.t.Helper()
	id := r.wants(100, store.CopyWriting)
	must(r.t, r.st.WriteRefusedMail(context.Background(), id, pieces(3, 128, io.EOF)))
	return id
}

func find(dir *store.Recipients, address string) (int64, int64) {
	_, _, mailbox, alias := edgereplica.FindRecipient(dir, address)
	return mailbox, alias
}

func (r *releaseFixture) order(again bool, to ...string) (store.ReleaseOrdered, error) {
	return r.st.OrderRelease(context.Background(), store.ReleaseOrder{Mail: r.mail, To: to, Find: find, Again: again}, r.now)
}

// orders wants an order that begins n releases.
func (r *releaseFixture) orders(n int, again bool, to ...string) store.ReleaseOrdered {
	r.t.Helper()
	o, err := r.order(again, to...)
	if err != nil || o.New != n {
		r.t.Fatalf("%v: %+v (%v), want %d new", to, o, err, n)
	}
	return o
}

func (r *releaseFixture) agent(fn func(context.Context, *store.AgentTx) error) error {
	return r.st.AgentTransaction(context.Background(), fn)
}

// claim is what control does when an edge asks: the name of the try and its mailboxes.
func (r *releaseFixture) claim(server int64) (claim [16]byte, to []string) {
	r.t.Helper()
	r.n++
	claim[0] = r.n
	must(r.t, r.agent(func(ctx context.Context, tx *store.AgentTx) error {
		_, err := tx.ExpireReleases(ctx, r.now)
		return err
	}))
	must(r.t, r.agent(func(ctx context.Context, tx *store.AgentTx) error {
		_, boxes, _, err := tx.ClaimRelease(ctx, server, claim, r.now)
		for _, b := range boxes {
			to = append(to, b.Address)
		}
		return err
	}))
	return claim, to
}

// takes wants the try to have these mailboxes.
func (r *releaseFixture) takes(server int64, want ...string) [16]byte {
	r.t.Helper()
	claim, to := r.claim(server)
	if !slices.Equal(to, want) {
		r.t.Fatalf("server %d got %v, want %v", server, to, want)
	}
	return claim
}

func (r *releaseFixture) piece(server int64, claim [16]byte, n int) error {
	return r.agent(func(ctx context.Context, tx *store.AgentTx) error {
		_, sealed, err := tx.ReleasePiece(ctx, server, claim, n, func(store.RefusedMail) int { return 2 }, r.now)
		if err == nil && len(sealed) != 128 {
			r.t.Errorf("piece %d has %d bytes", n, len(sealed))
		}
		return err
	})
}

func (r *releaseFixture) report(claim [16]byte, results ...store.ReleaseResult) {
	r.t.Helper()
	must(r.t, r.agent(func(ctx context.Context, tx *store.AgentTx) error {
		return tx.ReportRelease(ctx, claim, results, r.now)
	}))
}

func (r *releaseFixture) done(box int64) store.ReleaseResult {
	return store.ReleaseResult{MailboxID: box, State: store.ReleaseDone}
}
func (r *releaseFixture) full(box int64) store.ReleaseResult {
	return store.ReleaseResult{MailboxID: box, State: store.ReleaseFailed, Cause: store.ReleaseFull}
}
func (r *releaseFixture) silent(box int64) store.ReleaseResult {
	return store.ReleaseResult{MailboxID: box, State: store.ReleaseUnclear}
}

// states wants "address state cause" for each mailbox.
func (r *releaseFixture) states(want ...string) {
	r.t.Helper()
	list, err := r.st.Releases(context.Background(), r.mail, r.now)
	must(r.t, err)
	got := []string{}
	for _, v := range list {
		got = append(got, strings.TrimSpace(v.Address+" "+v.State+" "+v.Cause))
	}
	if !slices.Equal(got, want) {
		r.t.Fatalf("states %q, want %q", got, want)
	}
}

const (
	aliceBox = "alice@example.org"
	bobBox   = "bob@example.com"
	erinBox  = "erin@example.org"
)

// Each spelling of a recipient finds its mailbox here, and nothing else.
func TestReleaseFindsTheMailboxes(t *testing.T) {
	r := newReleaseFixture(t)
	ctx := context.Background()
	address := func(s string) store.Address {
		local, domain, _ := strings.Cut(s, "@")
		return store.Address{LocalPart: local, Domain: domain}
	}
	_, err := r.st.CreateAlias(ctx, address("off@example.org"), []store.Address{address(erinBox)})
	must(t, err)
	exec(t, r.conn, "UPDATE aliases SET active = false WHERE local_part = 'off'")
	_, err = r.st.CreateAlias(ctx, address("both@example.com"), []store.Address{address(bobBox)})
	must(t, err)
	exec(t, r.conn, "INSERT INTO alias_external_targets (alias_id, address) SELECT id, 'x@elsewhere.test' FROM aliases WHERE local_part = 'both'")
	exec(t, r.conn, "UPDATE mailboxes SET state = 'disabled' WHERE id = $1", r.f.dave)
	for to, want := range map[string]string{
		aliceBox:                    aliceBox,
		"Alice@Example.ORG":         aliceBox,
		"alice+bills@example.org":   aliceBox,
		"alice@example.info":        aliceBox, // an alias domain
		"sales@example.org":         aliceBox + " " + erinBox,
		"SALES+x@example.info":      aliceBox + " " + erinBox,
		"nobody@example.org":        aliceBox, // the catch-all
		"off@example.org":           aliceBox, // an inactive alias falls through to it
		"both@example.com":          bobBox + " outside x@elsewhere.test",
		"dave@example.org":          "", // disabled, and no catch-all takes its mail
		"nobody@example.com":        "",
		"alice@elsewhere.test":      "",
		"":                          "",
		"not an address":            "",
		"alice@example.org\r\nRCPT": "",
	} {
		o, err := r.order(false, to)
		must(t, err)
		var got []string
		for _, m := range o.Mailboxes {
			got = append(got, m.Address)
		}
		if len(o.Outside) > 0 {
			got = append(got, "outside "+strings.Join(o.Outside, " "))
		}
		if s := strings.Join(got, " "); s != want || (o.New > 0) != (want != "") {
			t.Errorf("%q: %q with %d new, want %q", to, s, o.New, want)
		}
		exec(t, r.conn, "DELETE FROM refused_mail_releases")
	}
	// Several recipients that lead to one mailbox are one delivery.
	r.orders(2, false, aliceBox, "sales@example.org", "solo@example.org")
}

// The audit row is part of the order: who gets the mail, and without the row nothing.
func TestReleaseIsInTheAuditLog(t *testing.T) {
	r := newReleaseFixture(t)
	ctx := context.Background()
	rows := func() (n int) {
		must(t, r.conn.QueryRow(ctx, "SELECT count(*) FROM audit_log WHERE action = 'quarantine.release'").Scan(&n))
		return n
	}
	r.orders(2, false, "sales@example.org")
	list, err := r.st.ListAudit(ctx, 1)
	must(t, err)
	if e := list[0]; e.Action != "quarantine.release" || e.Object != fmt.Sprint(r.mail) || fmt.Sprint(e.Details) != "map[again:false mailboxes:[alice@example.org erin@example.org] virus:false]" {
		t.Errorf("audit row %+v", e)
	}
	r.orders(0, false, "sales@example.org")
	r.orders(0, true, "sales@example.org") // open: no second one
	r.orders(0, false, "nobody@example.com")
	if n := rows(); n != 1 {
		t.Errorf("%d audit rows, want 1: nothing else was ordered", n)
	}
	exec(t, r.conn, "DELETE FROM refused_mail_releases")
	exec(t, r.conn, "ALTER TABLE audit_log ADD CONSTRAINT broken CHECK (action <> 'quarantine.release') NOT VALID")
	if _, err := r.order(false, aliceBox); err == nil {
		t.Error("an order without its audit row")
	}
	r.states()
}

// Two mailboxes, one of them full: the other one gets the mail once, whatever is ordered.
func TestReleaseRepeatsOnlyWhereTheMailIsMissing(t *testing.T) {
	r := newReleaseFixture(t)
	r.orders(2, false, "sales@example.org")
	r.report(r.takes(r.f.srv2, aliceBox, erinBox), r.done(r.f.alice), r.full(r.f.erin))
	r.states(aliceBox+" done", erinBox+" waiting full")
	r.takes(r.f.srv2) // not due
	r.orders(0, false, "sales@example.org")
	r.orders(1, true, "sales@example.org") // alice again; erin's is still open
	r.report(r.takes(r.f.srv2, aliceBox), r.done(r.f.alice))
	for _, d := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour} {
		r.now = r.now.Add(d - time.Second)
		r.takes(r.f.srv2)
		r.now = r.now.Add(time.Second)
		r.report(r.takes(r.f.srv2, erinBox), r.full(r.f.erin))
	}
	r.states(aliceBox+" done", erinBox+" failed full")
	r.now = r.now.Add(24 * time.Hour)
	r.takes(r.f.srv2)
	r.orders(1, false, "sales@example.org")
	r.report(r.takes(r.f.srv2, erinBox), r.done(r.f.erin))
	r.states(aliceBox+" done", erinBox+" done")
	r.orders(0, false, "sales@example.org")
	r.orders(2, true, "sales@example.org")
}

// Two edges ask at once: one gets the mail, and a late report of the other changes
// nothing, except that the mail arrived.
func TestReleaseBelongsToOneEdge(t *testing.T) {
	r := newReleaseFixture(t)
	r.orders(1, false, aliceBox)
	ends := make(chan []string, 2)
	begin := make(chan struct{})
	for i, server := range []int64{r.f.srv2, r.f.srv4} {
		go func() {
			<-begin
			var got []string
			err := r.agent(func(ctx context.Context, tx *store.AgentTx) error {
				_, to, _, err := tx.ClaimRelease(ctx, server, [16]byte{200 + byte(i)}, r.now)
				for _, b := range to {
					got = append(got, b.Address)
				}
				return err
			})
			if err != nil {
				t.Error(err)
			}
			ends <- got
		}()
	}
	close(begin)
	if n := len(<-ends) + len(<-ends); n != 1 {
		t.Fatalf("%d edges got the mail", n)
	}
	exec(t, r.conn, "DELETE FROM refused_mail_releases")

	r.orders(1, false, aliceBox)
	one := r.takes(r.f.srv2, aliceBox)
	must(t, r.piece(r.f.srv2, one, 0))
	for name, err := range map[string]error{
		"another edge":        r.piece(r.f.srv4, one, 0),
		"a try of nobody":     r.piece(r.f.srv2, [16]byte{99}, 0),
		"a piece after all":   r.piece(r.f.srv2, one, 3),
		"no name of a try":    r.piece(r.f.srv2, [16]byte{}, 0),
		"the edge, too early": r.piece(r.f.srv4, [16]byte{99}, 0),
	} {
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	r.now = r.now.Add(store.ReleaseLease)
	if err := r.piece(r.f.srv2, one, 1); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a piece after the lease: %v", err)
	}
	r.states(aliceBox + " waiting")
	r.takes(r.f.srv4) // the try is over, and the next one comes a minute later
	r.states(aliceBox + " waiting edge")
	r.now = r.now.Add(time.Minute)
	two := r.takes(r.f.srv4, aliceBox)
	r.report(one, r.full(r.f.alice))
	r.report(one, r.silent(r.f.alice))
	r.states(aliceBox + " sending edge")
	must(t, r.piece(r.f.srv4, two, 0))
	r.report(one, r.done(r.f.alice))
	r.states(aliceBox + " done")
	if err := r.piece(r.f.srv4, two, 1); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a piece of a mail that arrived: %v", err)
	}
	r.report(two, r.full(r.f.alice))
	r.states(aliceBox + " done")
	r.now = r.now.Add(24 * time.Hour)
	r.takes(r.f.srv4)
}

// Condition 3: without an answer the mail goes out once more, and then nobody says that it
// did not arrive.
func TestReleaseWithoutAnAnswer(t *testing.T) {
	for name, lost := range map[string]func(r *releaseFixture, claim [16]byte){
		"the store is silent": func(r *releaseFixture, claim [16]byte) { r.report(claim, r.silent(r.f.alice)) },
		"the agent is gone":   func(r *releaseFixture, claim [16]byte) { r.now = r.now.Add(store.ReleaseLease) },
	} {
		r := newReleaseFixture(t)
		r.orders(1, false, aliceBox)
		try := func() [16]byte {
			c := r.takes(r.f.srv2, aliceBox)
			for n := range 3 {
				must(t, r.piece(r.f.srv2, c, n))
			}
			return c
		}
		first := try()
		lost(r, first)
		r.takes(r.f.srv2)
		r.states(aliceBox + " waiting")
		r.now = r.now.Add(time.Minute)
		second := try()
		lost(r, second)
		r.takes(r.f.srv2)
		r.states(aliceBox + " unclear")
		r.now = r.now.Add(24 * time.Hour)
		r.takes(r.f.srv2)
		r.orders(0, false, aliceBox)
		r.report(second, r.done(r.f.alice)) // the store answered at last
		r.states(aliceBox + " done")
		r.orders(1, true, aliceBox)
		r.report(second, r.done(r.f.alice))
		r.states(aliceBox + " waiting") // a new order knows nothing of it
		if name == "the store is silent" {
			// A clear failure after a try without an answer is not "it did not arrive".
			r.report(r.takes(r.f.srv2, aliceBox), r.silent(r.f.alice))
			for range 4 {
				r.now = r.now.Add(time.Hour)
				r.report(r.takes(r.f.srv2, aliceBox), r.full(r.f.alice))
			}
			r.states(aliceBox + " unclear full")
		}
	}
}

// A mailbox that is switched off after the order gets nothing.
func TestReleaseChecksTheMailboxAgain(t *testing.T) {
	for name, off := range map[string]string{
		"the mailbox": "UPDATE mailboxes SET state = 'disabled' WHERE local_part = 'erin'",
		"its domain":  "UPDATE domains SET active = false WHERE name = 'example.org'",
	} {
		r := newReleaseFixture(t)
		r.orders(3, false, "sales@example.org", bobBox)
		exec(t, r.conn, off)
		if name == "the mailbox" {
			r.takes(r.f.srv2, aliceBox, bobBox)
			r.states(aliceBox+" sending", bobBox+" sending", erinBox+" failed off")
		} else {
			r.takes(r.f.srv2, bobBox)
			r.states(aliceBox+" failed off", bobBox+" sending", erinBox+" failed off")
		}
	}
}

func TestReleaseLimits(t *testing.T) {
	r := newReleaseFixture(t)
	exec(t, r.conn, `INSERT INTO mailboxes (domain_id, local_part, password_hash, quota_bytes, store_id)
		SELECT $1, 'm' || n, $2, 0, $3 FROM generate_series(1, 101) n`, r.f.com, testHash, r.f.active)
	exec(t, r.conn, "SET session_replication_role = replica")
	exec(t, r.conn, "INSERT INTO aliases (domain_id, local_part) VALUES ($1, 'all')", r.f.com)
	exec(t, r.conn, "INSERT INTO alias_targets (alias_id, mailbox_id) SELECT a.id, m.id FROM aliases a, mailboxes m WHERE a.local_part = 'all' AND m.local_part ~ '^m[0-9]+$'")
	exec(t, r.conn, "SET session_replication_role = origin")
	if _, err := r.order(false, "all@example.com"); !errors.Is(err, store.ErrRefused) || !strings.Contains(err.Error(), "101 mailboxes, more than the 100") {
		t.Errorf("101 mailboxes: %v", err)
	}
	r.states()
	exec(t, r.conn, "DELETE FROM alias_targets t USING mailboxes m WHERE m.id = t.mailbox_id AND m.local_part = 'm101'")
	// 900 others are open.
	exec(t, r.conn, `INSERT INTO refused_mails (uid, kek_id, received_at, size, server_id, reason, copy, details)
		SELECT decode(lpad(to_hex(n), 32, 'f'), 'hex'), kek_id, received_at, size, server_id, reason, copy, details FROM refused_mails, generate_series(1, 9) n WHERE id = $1`, r.mail)
	exec(t, r.conn, `INSERT INTO refused_mail_releases (mail_id, mailbox_id, ordered_at, due_at)
		SELECT q.id, m.id, now(), now() FROM refused_mails q, mailboxes m WHERE q.id <> $1 AND m.local_part ~ '^m[0-9]+$' AND m.local_part <> 'm101'`, r.mail)
	if _, err := r.order(false, "all@example.com", bobBox); !errors.Is(err, store.ErrRefused) {
		t.Errorf("101 mailboxes of two recipients: %v", err)
	}
	r.orders(100, false, "all@example.com") // 1000 are open
	r.mail = r.kept()
	if _, err := r.order(false, aliceBox); !errors.Is(err, store.ErrRefused) || !strings.Contains(err.Error(), "1000 deliveries") {
		t.Errorf("1001 open ones: %v", err)
	}
	r.states()
	exec(t, r.conn, "DELETE FROM refused_mail_releases WHERE (mail_id, mailbox_id) = (SELECT mail_id, mailbox_id FROM refused_mail_releases LIMIT 1)")
	r.orders(1, false, aliceBox)
}

// Two orders at once cannot pass the limit together: the second waits for the first.
func TestReleaseOrdersTakeTurns(t *testing.T) {
	r := newReleaseFixture(t)
	resume, first := pauseWrite(t, func(ctx context.Context) error {
		_, err := r.st.OrderRelease(ctx, store.ReleaseOrder{Mail: r.mail, To: []string{aliceBox}, Find: find}, r.now)
		return err
	})
	var o store.ReleaseOrdered
	second := make(chan error, 1)
	go func() {
		var err error
		o, err = r.order(false, aliceBox)
		second <- err
	}()
	storetest.WaitFor(t, r.conn, second, "the second order waits", storetest.AdvisoryWaitQuery, int64(store.LockClassRelease))
	resume()
	must(t, result(t, "the first", first))
	must(t, result(t, "the second", second))
	if o.New != 0 || len(o.Mailboxes) != 1 {
		t.Errorf("the second order: %+v", o)
	}
}

// A piece that an edge asks for while its try ends does not leave control.
func TestPieceWaitsForAReport(t *testing.T) {
	r := newReleaseFixture(t)
	r.orders(1, false, aliceBox)
	claim := r.takes(r.f.srv2, aliceBox)
	reported, resume, first, second := make(chan struct{}), make(chan struct{}), make(chan error, 1), make(chan error, 1)
	end := sync.OnceFunc(func() { close(resume) })
	t.Cleanup(end)
	go func() {
		first <- r.agent(func(ctx context.Context, tx *store.AgentTx) error {
			err := tx.ReportRelease(ctx, claim, []store.ReleaseResult{r.full(r.f.alice)}, r.now)
			close(reported)
			<-resume
			return err
		})
	}()
	<-reported
	go func() { second <- r.piece(r.f.srv2, claim, 0) }()
	storetest.WaitFor(t, r.conn, second, "the piece waits", storetest.LockWaitQuery)
	end()
	must(t, result(t, "the report", first))
	if err := result(t, "the piece", second); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a piece of a try that is over: %v", err)
	}
}

// The mailbox is switched off after a try without an answer: it may have the mail.
func TestReleaseToAMailboxThatIsClosedLater(t *testing.T) {
	for want, report := range map[string]func(*releaseFixture) store.ReleaseResult{
		"unclear off": func(r *releaseFixture) store.ReleaseResult { return r.silent(r.f.alice) },
		"failed off":  func(r *releaseFixture) store.ReleaseResult { return r.full(r.f.alice) },
	} {
		r := newReleaseFixture(t)
		r.orders(1, false, aliceBox)
		r.report(r.takes(r.f.srv2, aliceBox), report(r))
		exec(t, r.conn, "UPDATE mailboxes SET state = 'disabled' WHERE id = $1", r.f.alice)
		r.now = r.now.Add(time.Minute)
		r.takes(r.f.srv2)
		r.states(aliceBox + " " + want)
	}
}

// The copy turns out damaged after the mail went out, or may have: nobody says that it did
// not arrive.
func TestReleaseOfAMailThatIsDamagedLater(t *testing.T) {
	for name, c := range map[string]struct {
		before func(r *releaseFixture)
		want   string
	}{
		"after a try without an answer": {func(r *releaseFixture) {
			r.report(r.takes(r.f.srv2, aliceBox), r.silent(r.f.alice))
			r.now = r.now.Add(time.Minute)
			r.takes(r.f.srv2, aliceBox)
		}, "unclear copy"},
		"after the last piece":  {func(r *releaseFixture) { must(r.t, r.piece(r.f.srv2, r.takes(r.f.srv2, aliceBox), 2)) }, "unclear copy"},
		"after the first piece": {func(r *releaseFixture) { must(r.t, r.piece(r.f.srv2, r.takes(r.f.srv2, aliceBox), 0)) }, "failed copy"},
	} {
		r := newReleaseFixture(t)
		r.orders(1, false, aliceBox)
		c.before(r)
		must(t, r.agent(func(ctx context.Context, tx *store.AgentTx) error { return tx.FailReleases(ctx, r.mail, r.now) }))
		t.Log(name)
		r.states(aliceBox + " " + c.want)
	}
}

// The mail goes, and its releases with it. A copy that cannot be read ends them.
func TestReleaseOfAMailWithoutACopy(t *testing.T) {
	r := newReleaseFixture(t)
	ctx := context.Background()
	r.orders(2, false, "sales@example.org")
	must(t, r.agent(func(ctx context.Context, tx *store.AgentTx) error { return tx.FailReleases(ctx, r.mail, r.now) }))
	r.states(aliceBox+" failed copy", erinBox+" failed copy")
	r.orders(2, false, "sales@example.org")
	c := r.takes(r.f.srv2, aliceBox, erinBox)
	must(t, r.st.DeleteRefusedMailsByID(ctx, []int64{r.mail}))
	r.states()
	if err := r.piece(r.f.srv2, c, 0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a piece of a deleted mail: %v", err)
	}
	r.report(c, r.done(r.f.alice))
	r.takes(r.f.srv2)
	if _, err := r.order(false, aliceBox); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an order for a deleted mail: %v", err)
	}
}

func TestFiltersWithoutQuarantine(t *testing.T) {
	r := newReleaseFixture(t)
	ctx := context.Background()
	wants := func(what string, want ...string) {
		t.Helper()
		got, err := r.st.FiltersWithoutQuarantine(ctx, r.now)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v (%v), want %v", what, got, err, want)
		}
	}
	cert := func(server int64, purpose string, serial int, days int) {
		exec(t, r.conn, `INSERT INTO certificates (serial, anchor, server_id, purpose, spki_sha256, not_before, not_after, der)
			VALUES (decode(lpad(to_hex($1::int), 4, '0'), 'hex'), $2, $3, $4, decode(repeat('00', 32), 'hex'), $5::timestamptz - interval '30 days', $5::timestamptz + make_interval(days => $6), '\x00')`,
			serial, map[string]string{"agent": "agent", "filter": "service"}[purpose], server, purpose, r.now, days)
	}
	exec(t, r.conn, "UPDATE servers SET roles = array_append(roles, 'filter') WHERE id IN ($1, $2)", r.f.srv2, r.f.srv4)
	wants("nobody joined")
	cert(r.f.srv1, "agent", 1, 10)
	cert(r.f.srv2, "agent", 2, 10)
	cert(r.f.srv4, "agent", 3, 10)
	wants("no certificate", "srv2", "srv4")
	cert(r.f.srv2, "filter", 4, 1)
	cert(r.f.srv4, "filter", 5, 10)
	wants("both have one")
	r.now = r.now.Add(24 * time.Hour)
	wants("one has ended", "srv2")
	exec(t, r.conn, "UPDATE certificates SET revoked_at = now(), revocation_reason = 0 WHERE server_id = $1", r.f.srv4)
	wants("and one is revoked", "srv2", "srv4")
	exec(t, r.conn, "UPDATE servers SET removed_at = now() WHERE id = $1", r.f.srv4)
	wants("and its server removed", "srv2")
}

// Every constraint of 00015 refuses with its name, and the nearest allowed row passes.
func TestReleaseConstraints(t *testing.T) {
	r := newReleaseFixture(t)
	claimed := map[string]string{"state": "'sending'", "claim": "decode(repeat('00', 16), 'hex')", "server_id": fmt.Sprint(r.f.srv2), "lease_until": "now()"}
	insert := func(changes ...map[string]string) string {
		row := map[string]string{"mail_id": fmt.Sprint(r.mail), "mailbox_id": fmt.Sprint(r.f.alice), "ordered_at": "now()", "due_at": "now()"}
		for _, c := range changes {
			maps.Copy(row, c)
		}
		names := slices.Sorted(maps.Keys(row))
		values := make([]string, 0, len(names))
		for _, n := range names {
			values = append(values, row[n])
		}
		return fmt.Sprintf("INSERT INTO refused_mail_releases (%s) VALUES (%s)", strings.Join(names, ", "), strings.Join(values, ", "))
	}
	set := func(kv ...string) map[string]string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	const check = "23514"
	bad := func(name, constraint string, changes ...map[string]string) ruleCase {
		return ruleCase{name, []string{insert(changes...)}, false, check, constraint}
	}
	good := func(name string, changes ...map[string]string) ruleCase {
		return ruleCase{name, []string{insert(changes...)}, false, "", ""}
	}
	ended := set("ended_at", "now()")
	cases := []ruleCase{
		good("waiting"),
		good("sending", claimed),
		good("sending with the last piece", claimed, set("last_piece", "true")),
		good("done", set("state", "'done'"), ended),
		good("unclear", set("state", "'unclear'"), ended),
		good("two without an answer", set("unknown", "2")),
		{"a mailbox twice", []string{insert(), insert()}, false, "23505", "refused_mail_releases_pkey"},
		{"no such mail", []string{insert(set("mail_id", "999"))}, false, "23503", "refused_mail_releases_mail_id_fkey"},
		{"no such mailbox", []string{insert(set("mailbox_id", "999"))}, false, "23503", "refused_mail_releases_mailbox_id_fkey"},
		{"no such server", []string{insert(claimed, set("server_id", "999"))}, false, "23503", "refused_mail_releases_server_id_fkey"},
		bad("another state", "refused_mail_releases_state_check", set("state", "'lost'")),
		bad("tries below 0", "refused_mail_releases_tries_range", set("tries", "-1")),
		bad("unknown below 0", "refused_mail_releases_unknown_range", set("unknown", "-1")),
		bad("unknown 3", "refused_mail_releases_unknown_range", set("unknown", "3")),
		bad("a short name of a try", "refused_mail_releases_claim_length", claimed, set("claim", "decode(repeat('00', 15), 'hex')")),
		bad("sending without a try", "refused_mail_releases_claimed", claimed, set("claim", "NULL")),
		bad("sending without a server", "refused_mail_releases_claimed", claimed, set("server_id", "NULL")),
		bad("sending without an end", "refused_mail_releases_claimed", claimed, set("lease_until", "NULL")),
		bad("waiting with a try", "refused_mail_releases_claimed", claimed, set("state", "'waiting'")),
		bad("waiting with the last piece", "refused_mail_releases_claimed", set("last_piece", "true")),
		bad("done without a time", "refused_mail_releases_ended", set("state", "'done'")),
		bad("waiting with an end", "refused_mail_releases_ended", ended),
		bad("failed without a cause", "refused_mail_releases_failed", set("state", "'failed'"), ended),
		bad("another cause", "refused_mail_releases_error_check", set("error", "'other'")),
	}
	for _, cause := range []string{"full", "store", "refused", "edge", "off", "copy"} {
		cases = append(cases, good("failed: "+cause, set("state", "'failed'", "error", "'"+cause+"'"), ended))
	}
	runRuleCases(t, r.conn, cases)
}

// No server gets a release from the desired state, so an order and a delivery neither wait
// for its lock nor make a new generation.
func TestReleaseAndTheGeneration(t *testing.T) {
	r := newReleaseFixture(t)
	before := desiredWriterCounts(t, r.testDB)
	free := holdLock(t, r.testDB, store.LockClassDesiredState, "0")
	r.orders(1, false, aliceBox)
	c := r.takes(r.f.srv2, aliceBox)
	must(t, r.piece(r.f.srv2, c, 2))
	r.report(c, r.done(r.f.alice))
	free()
	if got := desiredWriterCounts(t, r.testDB); got != [2]int64{before[0], before[1] + 1} {
		t.Errorf("revision and audit rows: %v, before %v", got, before)
	}
}

// Down after use, and up again.
func TestReleasesDownAndUp(t *testing.T) {
	r := newReleaseFixture(t)
	ctx := context.Background()
	r.orders(1, false, aliceBox)
	must(t, r.st.MigrateDownTo(ctx, 14))
	if _, err := r.st.RefusedMail(ctx, r.mail); err != nil {
		t.Errorf("the mail after down: %v", err)
	}
	_, err := r.st.Migrate(ctx)
	must(t, err)
	r.states()
	r.orders(1, false, aliceBox)
}
