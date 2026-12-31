package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/quarantine"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testwait"
)

// releaseCLI has the mailboxes alice and bob of example.org, and an alias that leads to
// alice and outside.
type releaseCLI struct {
	*quarantineCLI
	edge int64
	box  map[string]int64
}

func newReleaseCLI(t *testing.T) *releaseCLI {
	t.Helper()
	r := &releaseCLI{quarantineCLI: newQuarantineCLI(t), box: map[string]int64{}}
	r.exec(t, "INSERT INTO customer_groups (name) VALUES ('acme')")
	r.exec(t, "INSERT INTO domains (group_id, name) SELECT id, 'example.org' FROM customer_groups")
	ctx := context.Background()
	sv, err := r.st.CreateServer(ctx, "edge-one", []string{"edge", "store"})
	if err != nil {
		t.Fatal(err)
	}
	r.edge = sv.ID
	st, err := r.st.CreateStore(ctx, store.NewStore{Server: "edge-one", GateName: "s1.store.nuntius.internal", GateIPv4: netip.MustParseAddr("192.0.2.10"), EgressPort: 2000})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.st.SetStoreState(ctx, st.GateName, store.StoreActive); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "bob"} {
		m, err := r.st.CreateMailbox(ctx, store.NewMailbox{Address: store.Address{LocalPart: name, Domain: "example.org"}, PasswordHash: "{SSHA}cGxhY2Vob2xkZXI=", StoreID: st.ID, IMAP: true})
		if err != nil {
			t.Fatal(err)
		}
		r.box[name] = m.ID
	}
	if _, err := r.st.CreateAlias(ctx, store.Address{LocalPart: "team", Domain: "example.org"}, []store.Address{{LocalPart: "alice", Domain: "example.org"}}); err != nil {
		t.Fatal(err)
	}
	r.exec(t, "INSERT INTO alias_external_targets (alias_id, address) SELECT id, 'x@elsewhere.test' FROM aliases")
	return r
}

func (r *releaseCLI) to(addresses ...string) func(*quarantine.Mail) {
	return func(m *quarantine.Mail) { m.Details.To = addresses }
}

// release runs the command. With results an edge delivers meanwhile and reports them;
// without, the command waits only a moment.
func (r *releaseCLI) release(results []store.ReleaseResult, args ...string) (code int, out, msg string) {
	r.t.Helper()
	if results == nil {
		return r.meanwhile(nil, args...)
	}
	return r.meanwhile(func() error { return r.deliver(results) }, args...)
}

// meanwhile runs the command and do beside it, which must end the wait of the command.
// Without do the command waits only a moment.
func (r *releaseCLI) meanwhile(do func() error, args ...string) (code int, out, msg string) {
	r.t.Helper()
	wait := time.Millisecond
	reported := make(chan error, 1)
	if do != nil {
		wait = testwait.Limit(r.t)
		go func() { reported <- do() }()
	}
	var b bytes.Buffer
	root := newRootCmd(options{releaseWait: wait})
	root.SetArgs(append([]string{"quarantine", "release"}, args...))
	root.SetOut(&b)
	root.SetErr(io.Discard)
	begin := time.Now()
	code, msg = exitStatus(root.ExecuteContext(context.Background()))
	if do != nil {
		if err := <-reported; err != nil {
			r.t.Fatal(err)
		}
		if time.Since(begin) >= wait {
			r.t.Fatal("the command waited although nothing was open any more")
		}
	}
	return code, b.String(), msg
}

// deliver is what an edge does as soon as there is something.
func (r *releaseCLI) deliver(results []store.ReleaseResult) error {
	claim := [16]byte{1, byte(len(results))}
	if err := r.takes(claim); err != nil {
		return err
	}
	return r.st.AgentTransaction(context.Background(), func(ctx context.Context, tx *store.AgentTx) error {
		return tx.ReportRelease(ctx, claim, results, time.Now())
	})
}

// takes waits for an order and gives it to the edge.
func (r *releaseCLI) takes(claim [16]byte) error {
	for until := time.Now().Add(testwait.Limit(r.t)); ; time.Sleep(5 * time.Millisecond) {
		got := 0
		err := r.st.AgentTransaction(context.Background(), func(ctx context.Context, tx *store.AgentTx) error {
			_, to, _, err := tx.ClaimRelease(ctx, r.edge, claim, time.Now().Add(2*time.Hour)) // also what waits for its next try
			got = len(to)
			return err
		})
		if err != nil {
			return err
		}
		if got > 0 {
			return nil
		}
		if time.Now().After(until) {
			return fmt.Errorf("nothing was ordered")
		}
	}
}

// says wants the exit code and exactly this output and message.
func (r *releaseCLI) says(code int, out, msg string, results []store.ReleaseResult, args ...string) {
	r.t.Helper()
	c, o, m := r.release(results, args...)
	if c != code || o != out || m != msg {
		r.t.Fatalf("release %v: exit %d, message %q\n%s\nwant exit %d, message %q\n%s", args, c, m, o, code, msg, out)
	}
}

func (r *releaseCLI) result(name, state, cause string) store.ReleaseResult {
	return store.ReleaseResult{MailboxID: r.box[name], State: state, Cause: cause}
}

func TestQuarantineRelease(t *testing.T) {
	r := newReleaseCLI(t)
	const outside = "not sent to an address outside this installation: x@elsewhere.test\n"
	id := r.keep("spam", refusedBody, r.to("Team@example.org", "bob+x@example.org"))
	mail, today := fmt.Sprint(id), time.Now().UTC().Format(time.DateOnly)
	later := fmt.Sprintf("mail %d is not delivered yet. It goes on by itself; look with: ./nuntius quarantine show %d\n", id, id)
	r.says(0, outside+later, "", nil, mail)
	if s := r.out("show", mail); !strings.Contains(s, "\nReleased to:\n  alice@example.org: waits for an edge server since "+today) {
		t.Errorf("show:\n%s", s)
	}
	// From here on each order is new, so the edge begins after the command.
	r.exec(t, "DELETE FROM refused_mail_releases")
	r.says(0, outside+fmt.Sprintf("mail %d has arrived: alice@example.org\nmail %d did not reach bob@example.org yet: the mailbox is full\n", id, id)+later, "",
		[]store.ReleaseResult{r.result("alice", store.ReleaseDone, ""), r.result("bob", store.ReleaseFailed, store.ReleaseFull)}, mail)
	if s := r.out("show", mail); !strings.Contains(s, "  alice@example.org: arrived at "+today) || !strings.Contains(s, "  bob@example.org: did not arrive yet: the mailbox is full; next try at "+today) {
		t.Errorf("show:\n%s", s)
	}
	r.exec(t, "UPDATE refused_mail_releases SET state = 'failed', ended_at = now() WHERE mailbox_id = $1", r.box["bob"])
	r.says(0, outside+fmt.Sprintf("mail %d has arrived: bob@example.org\n", id), "", []store.ReleaseResult{r.result("alice", store.ReleaseDone, ""), r.result("bob", store.ReleaseDone, "")}, mail)
	r.says(1, outside, fmt.Sprintf("mail %d was released on %s. To deliver it once more, add --again", id, today), nil, mail)
	r.says(0, outside+fmt.Sprintf("mail %d has arrived: alice@example.org\nmail %d may have arrived: bob@example.org. No answer came\n", id, id)+later, "",
		[]store.ReleaseResult{r.result("alice", store.ReleaseDone, ""), r.result("bob", store.ReleaseUnclear, "")}, mail, "--again")
	r.exec(t, "UPDATE refused_mail_releases SET due_at = now() - interval '1 hour'")
	if s := r.out("show", mail); !strings.Contains(s, "  bob@example.org: may have arrived, no answer came; the next try waits for an edge server\n") {
		t.Errorf("show:\n%s", s)
	}
	r.exec(t, "UPDATE refused_mail_releases SET state = 'unclear', ended_at = now() WHERE mailbox_id = $1", r.box["bob"])
	r.says(1, outside, fmt.Sprintf("mail %d was released on %s and may have arrived: bob@example.org. Look into the mailbox first. To deliver it once more, add --again", id, today), nil, mail)
	if s := r.out("show", mail); !strings.Contains(s, "  bob@example.org: may have arrived, no answer came (last try "+today) {
		t.Errorf("show:\n%s", s)
	}
	for cause, text := range map[string]string{store.ReleaseFull: "the mailbox is full", store.ReleaseStore: "its store cannot be reached", store.ReleaseRefused: "its store refused the mail",
		store.ReleaseEdge: "the edge server could not finish", store.ReleaseOff: "the mailbox is switched off", store.ReleaseCopy: "the copy is damaged"} {
		r.exec(t, "UPDATE refused_mail_releases SET state = 'failed', error = $1, ended_at = now()", cause)
		if s := r.out("show", mail); strings.Count(s, "did not arrive: "+text+" (last try "+today) != 2 {
			t.Errorf("%s:\n%s", cause, s)
		}
	}
}

// When every try is over, the command says so and that it can be repeated.
func TestQuarantineReleaseFails(t *testing.T) {
	r := newReleaseCLI(t)
	mail := fmt.Sprint(r.keep("spam", refusedBody, r.to("bob@example.org")))
	r.exec(t, "ALTER TABLE refused_mail_releases ALTER tries SET DEFAULT 4") // so the next try is the last one
	r.says(1, "mail 1 did not reach bob@example.org: its store cannot be reached\n", "mail 1 was not delivered to everybody. To try again, repeat the command",
		[]store.ReleaseResult{r.result("bob", store.ReleaseFailed, store.ReleaseStore)}, mail)
	r.says(0, "mail 1 has arrived: bob@example.org\n", "", []store.ReleaseResult{r.result("bob", store.ReleaseDone, "")}, mail)
}

// What the command refuses, with nothing ordered.
func TestQuarantineReleaseRefuses(t *testing.T) {
	r := newReleaseCLI(t)
	to := r.to("bob@example.org")
	virus, noCopy := r.keep("virus", refusedBody, to), r.keep("spam", "", func(m *quarantine.Mail) { to(m); m.Size = quarantine.Limits.Copy + 1 })
	damaged, nobody := r.keep("spam", refusedBody, to), r.keep("spam", refusedBody, r.to("gone@example.org", "x@elsewhere.test"))
	changed := r.keep("virus", refusedBody, to)
	r.exec(t, "UPDATE refused_mail_pieces SET sealed = set_byte(sealed, 20, get_byte(sealed, 20) # 1) WHERE mail_id = $1", damaged)
	r.exec(t, "UPDATE refused_mails SET reason = 'spam' WHERE id = $1", changed)
	const damage = "damaged or changed in the database"
	for id, msg := range map[int64]string{
		virus:   "this mail contains a virus. If you are sure, repeat with --with-virus",
		noCopy:  fmt.Sprintf("there is no copy of mail %d, so it cannot be released", noCopy),
		damaged: fmt.Sprintf("mail %d cannot be released: %s", damaged, damage),
		changed: fmt.Sprintf("mail %d cannot be released: %s", changed, damage),
		nobody:  "none of the recipients has a mailbox here now. Nothing was released",
		99:      "no refused mail 99",
	} {
		r.says(1, "", msg, nil, fmt.Sprint(id))
	}
	r.says(exitUsage, "", `invalid number "x": want the number of a refused mail from quarantine list`, nil, "x")
	good := fmt.Sprint(r.keep("rule", refusedBody, to))
	r.exec(t, "ALTER TABLE audit_log ADD CONSTRAINT no_more CHECK (false) NOT VALID")
	if code, _, msg := r.release(nil, good); code != 1 || !strings.Contains(msg, "no_more") {
		t.Errorf("without its audit row: exit %d, %s", code, msg)
	}
	r.exec(t, "ALTER TABLE audit_log DROP CONSTRAINT no_more")
	if n := r.count("SELECT count(*) FROM refused_mail_releases"); n != 0 {
		t.Errorf("%d releases were ordered", n)
	}
	if n := r.count("SELECT count(*) FROM audit_log WHERE action = 'quarantine.release'"); n != 0 {
		t.Errorf("%d audit rows", n)
	}
	r.says(0, fmt.Sprintf("mail %d has arrived: bob@example.org\n", virus), "", []store.ReleaseResult{r.result("bob", store.ReleaseDone, "")}, "--with-virus", fmt.Sprint(virus))
	if n := r.count(`SELECT count(*) FROM audit_log WHERE action = 'quarantine.release' AND object = '1' AND details = '{"again": false, "virus": true, "mailboxes": ["bob@example.org"]}'`); n != 1 {
		t.Errorf("%d audit rows of the mail with a virus", n)
	}
}

// The mail is deleted while the command waits: it says so and fails.
func TestQuarantineReleaseOfAMailThatIsDeletedMeanwhile(t *testing.T) {
	r := newReleaseCLI(t)
	id := r.keep("spam", refusedBody, r.to("alice@example.org", "bob@example.org"))
	code, out, msg := r.meanwhile(func() error {
		if err := r.takes([16]byte{1}); err != nil {
			return err
		}
		return r.st.DeleteRefusedMailsByID(context.Background(), []int64{id})
	}, fmt.Sprint(id))
	want := fmt.Sprintf("mail %d was deleted while it was being released. Whoever does not have it by now does not get it", id)
	if code != 1 || out != "" || msg != want {
		t.Errorf("exit %d, message %q\n%s\nwant exit 1, message %q", code, msg, out, want)
	}
}

// What the operator must know: recipients that nobody knows, and a copy that goes soon.
func TestQuarantineReleaseHints(t *testing.T) {
	r := newReleaseCLI(t)
	r.now = r.now.Add(-29*24*time.Hour - time.Hour)
	id := r.keep("spam", refusedBody, func(m *quarantine.Mail) {
		m.Details.To, m.Details.Recipients = []string{"bob@example.org", "bob@example.org"}, 34
	})
	r.says(0, fmt.Sprintf("the mail had 34 recipients, only the first 2 are known. The others get nothing\n"+
		"the copy of mail %d is deleted within a day. Whoever does not have the mail by then does not get it\n"+
		"mail %d has arrived: bob@example.org\n", id, id), "", []store.ReleaseResult{r.result("bob", store.ReleaseDone, "")}, fmt.Sprint(id))
}

// The list says that a filter cannot hand over copies.
func TestQuarantineListNamesFiltersWithoutCopies(t *testing.T) {
	r := newReleaseCLI(t)
	const line = "No copies come from the filter of filter-one now: it has no certificate for control. Look at the log of nuntius-agent there.\n"
	if s := r.out("list"); strings.Contains(s, "No copies") {
		t.Errorf("without a filter:\n%s", s)
	}
	r.exec(t, "UPDATE servers SET roles = '{edge,filter}' WHERE name = 'filter-one'")
	r.exec(t, `INSERT INTO certificates (serial, anchor, server_id, purpose, spki_sha256, not_before, not_after, der)
		SELECT '\x01', 'agent', id, 'agent', decode(repeat('00', 32), 'hex'), now() - interval '1 day', now() + interval '1 day', '\x00' FROM servers WHERE name = 'filter-one'`)
	if s := r.out("list"); !strings.HasSuffix(s, line) {
		t.Errorf("without a certificate:\n%s", s)
	}
}
