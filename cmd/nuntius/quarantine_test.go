package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/pklnx/nuntius/internal/config"
	"github.com/pklnx/nuntius/internal/quarantine"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

// quarantineCLI is a database with refused mails. Nothing outside tests stores
// one yet: the way in is part 2 of pklnx/nuntius#164.
type quarantineCLI struct {
	*cliDB
	t      *testing.T
	keeper *quarantine.Keeper
	server int64
	now    time.Time
}

func newQuarantineCLI(t *testing.T) *quarantineCLI {
	t.Helper()
	ctx := context.Background()
	c := newCLIDB(t)
	kek := filepath.Join(t.TempDir(), "kek")
	t.Setenv(config.EnvKEKFile, kek)
	res, err := secrets.Bootstrap(ctx, c.st, secrets.Config{KEKFile: kek})
	if err != nil {
		t.Fatal(err)
	}
	sv, err := c.st.CreateServer(ctx, "filter-one", []string{"edge"})
	if err != nil {
		t.Fatal(err)
	}
	q := &quarantineCLI{cliDB: c, t: t, server: sv.ID, now: time.Now().UTC().Truncate(time.Second)}
	q.keeper = &quarantine.Keeper{Store: c.st, Key: res.Keyring.Quarantine(), Limits: quarantine.Limits, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return q.now }}
	return q
}

const refusedBody = "Received: from evil\r\nSubject: =?utf-8?q?x?=\r\n\r\nthe text of the mail\r\n"

// keep stores a refused mail and returns its number.
func (q *quarantineCLI) keep(reason, body string, change func(*quarantine.Mail)) int64 {
	q.t.Helper()
	m := quarantine.Mail{ServerID: q.server, Reason: reason, Size: int64(len(body)), Details: quarantine.Details{
		From: "sender@example.com", To: []string{"alice@example.org"}, Subject: "Your invoice", Client: netip.MustParseAddr("192.0.2.1"), Finding: "Test.Virus"}}
	if change != nil {
		change(&m)
	}
	if _, err := q.keeper.Keep(context.Background(), m, strings.NewReader(body)); err != nil {
		q.t.Fatal(err)
	}
	var id int64
	if err := q.st.WalkRefusedMails(context.Background(), func(m store.RefusedMail) bool { id = m.ID; return false }); err != nil {
		q.t.Fatal(err)
	}
	return id
}

// out runs args, wants exit 0 and returns stdout.
func (q *quarantineCLI) out(args ...string) string {
	q.t.Helper()
	code, out, _, msg := q.run(q.t, "", nil, append([]string{"quarantine"}, args...)...)
	if code != 0 {
		q.t.Fatalf("%v: exit %d, %s", args, code, msg)
	}
	return out
}

func (q *quarantineCLI) count(sql string) (n int) {
	q.t.Helper()
	if err := q.conn.QueryRow(context.Background(), sql).Scan(&n); err != nil {
		q.t.Fatal(err)
	}
	return n
}

func TestQuarantineList(t *testing.T) {
	q := newQuarantineCLI(t)
	const usedNone = "\nUsed: 0 B of 2.0 GiB, 0 of 50000 mails. Refused mail is kept for 30 days.\n"
	q.ok(t, "NUMBER  RECEIVED  SIZE  REASON  COPY  FROM  TO  SUBJECT\n"+usedNone, "", "quarantine", "list")

	at := banTime(q.now)
	q.keep("virus", refusedBody, nil)
	q.keep("spam", "x", func(m *quarantine.Mail) {
		m.Size = quarantine.Limits.Copy + 1
		m.Details = quarantine.Details{To: []string{"Bob@example.org", "carol@example.org"}, Recipients: 25, Subject: "a\r\n3  \x1b[2J\u202eforged " + strings.Repeat("s", 80)}
	})
	header := "NUMBER  RECEIVED              SIZE      REASON  COPY             FROM                TO                   SUBJECT\n"
	first := "1       " + at + "  69 B      virus   kept             sender@example.com  alice@example.org    Your invoice\n"
	second := "2       " + at + "  25.0 MiB  spam    none: too large  <>                  Bob@example.org +24  a\uFFFD\uFFFD3  \uFFFD[2J\uFFFDforged " + strings.Repeat("s", 41) + "…\n"
	foot := "\nUsed: 69 B of 2.0 GiB, 2 of 50000 mails. Refused mail is kept for 30 days.\nWithout a copy: 1 too large, 0 because the store was full, 0 failed.\n"
	q.ok(t, header+second+first+foot, "", "quarantine", "list")

	numbers := func(args ...string) string {
		t.Helper()
		return strings.Join(regexp.MustCompile(`(?m)^\d+`).FindAllString(q.out(append([]string{"list"}, args...)...), -1), " ")
	}
	for want, args := range map[string][]string{
		"1": {"--reason", "virus"}, "2": {"--limit", "1"}, "": {"--to", "dave"},
		"2 ": {"--to", "CAROL@"}, "1 ": {"--from", "Sender"}, " ": {"--from", "sender", "--to", "carol"},
	} {
		if got := numbers(args...); got != strings.TrimSpace(want) {
			t.Errorf("%v: %q, want %q", args, got, want)
		}
	}
	// After a restore without the pieces: they take no room.
	q.exec(t, "DELETE FROM refused_mail_pieces")
	if out := q.out("list"); !strings.Contains(out, "virus   missing") || !strings.Contains(out, "Used: 0 B of") {
		t.Errorf("without the pieces:\n%s", out)
	}
	q.fail(t, exitUsage, `invalid reason "ham"`, "", "quarantine", "list", "--reason", "ham")
	q.fail(t, exitUsage, "invalid limit 0", "", "quarantine", "list", "--limit", "0")
	q.fail(t, exitUsage, "invalid limit 10001", "", "quarantine", "list", "--limit", "10001")
}

// A copy with a virus went early for another mail: the list and the look say why, and the
// data stay.
func TestQuarantineOfACopyThatMadeRoom(t *testing.T) {
	q := newQuarantineCLI(t)
	q.keeper.Limits.Total = int64(len(refusedBody))
	virus := fmt.Sprint(q.keep("virus", refusedBody, nil))
	q.keep("spam", refusedBody, nil)
	out := q.out("list")
	for _, want := range []string{"spam    kept", "virus   none: store full  sender@example.com  alice@example.org", "Without a copy: 0 too large, 1 because the store was full, 0 failed."} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q:\n%s", want, out)
		}
	}
	out = q.out("show", virus)
	for _, want := range []string{"\nCopy:     none: store full. Copies with a virus are the first to go when other mail needs the room\n", "\nFrom:     sender@example.com\n", "\nSubject:  Your invoice\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q:\n%s", want, out)
		}
	}
	// A mail without a virus found no room: nothing of its own went.
	if out := q.out("show", fmt.Sprint(q.keep("spam", refusedBody, nil))); !strings.Contains(out, "\nCopy:     none: store full\n") {
		t.Errorf("a mail without a virus:\n%s", out)
	}
	q.fail(t, exitFailed, "there is no copy of mail "+virus, "", "quarantine", "release", virus, "--with-virus")
}

func TestQuarantineFootOfAFullList(t *testing.T) {
	q := newQuarantineCLI(t)
	q.keep("virus", refusedBody, nil)
	foot, err := quarantineFoot(context.Background(), q.st, store.RefusedLimits{Total: 100, Mails: 1})
	if err != nil || !strings.Contains(foot, "Used: 69 B of 100 B, 1 of 1 mails.") || !strings.Contains(foot, "The list is full") {
		t.Errorf("%q (%v)", foot, err)
	}
}

// Condition 7 of the plan review: a mail that does not open is a line of the
// list, and it can be deleted. Deleting needs no key at all.
func TestQuarantineWithMailsThatDoNotOpen(t *testing.T) {
	q := newQuarantineCLI(t)
	changed, other, good := q.keep("virus", refusedBody, nil), q.keep("virus", refusedBody, nil), q.keep("virus", refusedBody, nil)
	q.exec(t, "UPDATE refused_mails SET reason = 'spam' WHERE id = $1", changed)
	q.exec(t, "UPDATE refused_mails SET kek_id = decode(repeat('ab', 16), 'hex') WHERE id = $1", other)
	out := q.out("list")
	for _, want := range []string{"cannot be read: damaged or changed in the database", "cannot be read: made with another key", "sender@example.com"} {
		if strings.Count(out, want) != 1 {
			t.Errorf("no line with %q:\n%s", want, out)
		}
	}
	if out := q.out("list", "--from", "sender"); !strings.Contains(out, "\n2 mails cannot be read, so they were not compared") || strings.Contains(out, "damaged") {
		t.Errorf("with --from:\n%s", out)
	}
	// A changed reason does not take the question about the virus away.
	for _, verb := range []string{"show", "export"} {
		q.fail(t, exitFailed, "damaged or changed in the database", "", "quarantine", verb, fmt.Sprint(changed))
		q.fail(t, exitFailed, "made with another key", "", "quarantine", verb, fmt.Sprint(other))
	}
	if err := os.Remove(os.Getenv(config.EnvKEKFile)); err != nil {
		t.Fatal(err)
	}
	q.fail(t, exitFailed, "KEK missing", "", "quarantine", "list")
	q.ok(t, fmt.Sprintf("refused mail %d, %d deleted\n", changed, other), "", "quarantine", "delete", fmt.Sprint(changed), fmt.Sprint(other))
	q.fail(t, exitFailed, fmt.Sprintf("no refused mail %d", other), "", "quarantine", "delete", fmt.Sprint(good), fmt.Sprint(other))
	if n := q.count("SELECT count(*) FROM refused_mails"); n != 1 {
		t.Errorf("%d mails left, want 1", n)
	}
}

func TestQuarantineShow(t *testing.T) {
	q := newQuarantineCLI(t)
	id := q.keep("virus", refusedBody, func(m *quarantine.Mail) {
		m.Details.Recipients = 7
		m.Details.Subject = "x\nReason:   none"
	})
	want := "Number:   1\nReceived: " + banTime(q.now) + "\nSize:     69 B\nReason:   virus: Test.Virus\nCopy:     kept\nFilter:   filter-one\nClient:   192.0.2.1\n" +
		"From:     sender@example.com\nTo:       alice@example.org (the first 1 of 7)\nSubject:  x\uFFFDReason:   none\n" +
		"\nHeader lines of the mail:\n  Received: from evil\n  Subject: =?utf-8?q?x?=\n"
	q.ok(t, want, "", "quarantine", "show", fmt.Sprint(id))
	big := q.keep("spam", "", func(m *quarantine.Mail) { m.Size = quarantine.Limits.Copy + 1 })
	if out := q.out("show", fmt.Sprint(big)); !strings.Contains(out, "Copy:     none: too large\n") || strings.Contains(out, "Header") {
		t.Errorf("without a copy:\n%s", out)
	}
	// The data are shown, and the command says that the copy is damaged.
	q.exec(t, "UPDATE refused_mail_pieces SET sealed = set_byte(sealed, 20, get_byte(sealed, 20) # 1)")
	code, out, _, msg := q.run(t, "", nil, "quarantine", "show", fmt.Sprint(id))
	if code != exitFailed || !strings.Contains(out, "sender@example.com") || !strings.Contains(msg, "damaged") {
		t.Errorf("damaged: exit %d, %s\n%s", code, msg, out)
	}
	q.fail(t, exitFailed, "no refused mail 99", "", "quarantine", "show", "99")
	q.fail(t, exitUsage, `invalid number "x"`, "", "quarantine", "show", "x")
}

// Every text that comes from outside is made safe for the terminal, in both
// commands.
func TestQuarantineOutputCannotSteerTheTerminal(t *testing.T) {
	q := newQuarantineCLI(t)
	hostile := func(field string) string { return field + "\x1b[2J\r\n\u202e\u009b1m" }
	id := q.keep("virus", hostile("X-Header:")+"\r\n\r\n", func(m *quarantine.Mail) {
		m.Details = quarantine.Details{From: hostile("from"), To: []string{hostile("to"), hostile("second")}, Subject: hostile("subject"), Finding: hostile("finding")}
	})
	const safe = "\uFFFD[2J\uFFFD\uFFFD\uFFFD\uFFFD1m"
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"list"}, []string{"from" + safe, "to" + safe + " +1", "subject" + safe}},
		{[]string{"show", fmt.Sprint(id)}, []string{"from" + safe, "to" + safe + ", second" + safe, "subject" + safe, "virus: finding" + safe, "X-Header:\uFFFD[2J\n"}},
	} {
		out := q.out(c.args...)
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v: no %q in\n%q", c.args, w, out)
			}
		}
		if i := strings.IndexFunc(out, func(r rune) bool { return r != '\n' && !unicode.IsPrint(r) }); i >= 0 {
			t.Errorf("%v: a character that steers the terminal: %q", c.args, out[i:])
		}
	}
}

func TestQuarantineExport(t *testing.T) {
	q := newQuarantineCLI(t)
	body := refusedBody + strings.Repeat("0123456789abcdef", 2*quarantine.PieceSize/16)
	virus, spam := q.keep("virus", body, nil), q.keep("spam", body, nil)
	q.ok(t, body, "", "quarantine", "export", fmt.Sprint(spam))
	q.fail(t, exitFailed, "add --with-virus", "", "quarantine", "export", fmt.Sprint(virus))
	q.ok(t, body, "", "quarantine", "export", "--with-virus", fmt.Sprint(virus))
	big := q.keep("spam", "", func(m *quarantine.Mail) { m.Size = quarantine.Limits.Copy + 1 })
	q.fail(t, exitFailed, "there is no copy of this mail", "", "quarantine", "export", fmt.Sprint(big))
	// Damage in the last piece: not one byte comes out.
	q.exec(t, "UPDATE refused_mail_pieces SET sealed = set_byte(sealed, 20, get_byte(sealed, 20) # 1) WHERE n = 2")
	q.fail(t, exitFailed, "damaged", "", "quarantine", "export", fmt.Sprint(spam))

	// A real terminal.
	tty, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tty.Close() }()
	root := newRootCmd(options{})
	root.SetArgs([]string{"quarantine", "export", fmt.Sprint(spam)})
	root.SetOut(tty)
	if code, msg := exitStatus(root.ExecuteContext(context.Background())); code != exitUsage || !strings.Contains(msg, "stdout is a terminal") {
		t.Errorf("to a terminal: exit %d, %s", code, msg)
	}
}

// stalledReader takes the first bytes and then stands still until go on.
type stalledReader struct {
	started, goOn chan struct{}
	got           bytes.Buffer
}

func (s *stalledReader) Write(p []byte) (int, error) {
	if s.got.Len() == 0 {
		close(s.started)
		<-s.goOn
	}
	return s.got.Write(p)
}

// Condition 2 of the plan review: an export whose reader stands still holds no
// transaction, so VACUUM goes on.
func TestStalledExportHoldsNoTransaction(t *testing.T) {
	q := newQuarantineCLI(t)
	q.exec(t, "ALTER TABLE refused_mail_pieces SET (autovacuum_enabled = false, toast.autovacuum_enabled = false)")
	body := strings.Repeat("0123456789abcdef", 3*quarantine.PieceSize/16)
	first, second := q.keep("spam", body, nil), q.keep("spam", body, nil)
	export := func(id int64, meanwhile func()) (string, error) {
		t.Helper()
		w := &stalledReader{started: make(chan struct{}), goOn: make(chan struct{})}
		root := newRootCmd(options{})
		root.SetArgs([]string{"quarantine", "export", fmt.Sprint(id)})
		root.SetOut(w)
		root.SetErr(io.Discard)
		done := make(chan error, 1)
		go func() { done <- root.ExecuteContext(context.Background()) }()
		limit := time.After(testwait.Limit(t))
		select {
		case <-w.started:
		case err := <-done:
			t.Fatalf("no output: %v", err)
		case <-limit:
			t.Fatal("no output")
		}
		// A session with an open transaction is never `idle`. An idle one can still show a
		// start for a moment: PostgreSQL lets it read the changes of other databases' tables.
		if n := q.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend' AND state <> 'idle' AND (xact_start IS NOT NULL OR backend_xmin IS NOT NULL)`); n != 0 {
			t.Errorf("%d open transactions while the reader stands still", n)
		}
		meanwhile()
		close(w.goOn)
		select {
		case err := <-done:
			return w.got.String(), err
		case <-limit:
			t.Fatal("the export did not end")
			return "", nil
		}
	}
	got, err := export(first, func() {
		q.out("delete", fmt.Sprint(second))
		storetest.VacuumUntilFree(t, q.st.VacuumRefusedMails, func() int64 {
			use, err := q.st.RefusedMailUse(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			return use.Dead
		})
	})
	if err != nil || got != body {
		t.Errorf("%d bytes (%v), want %d", len(got), err, len(body))
	}
	// Deleted under its hands: an error, no short file that looks good.
	if _, err := export(first, func() { q.out("delete", fmt.Sprint(first)) }); err == nil || !strings.Contains(err.Error(), "not complete") {
		t.Errorf("deleted meanwhile: %v", err)
	}
}

// Every look is in the audit log, without anything that names a person. If it
// cannot be saved, there is no output.
func TestQuarantineIsAudited(t *testing.T) {
	q := newQuarantineCLI(t)
	id := fmt.Sprint(q.keep("spam", refusedBody, nil))
	looks := [][]string{{"list", "--from", "sender"}, {"show", "+" + id}, {"export", "000" + id}}
	for _, a := range looks {
		q.out(a...)
	}
	q.out("retention", "20")
	q.out("delete", id)
	entries, err := q.st.ListAudit(context.Background(), 5)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, fmt.Sprintf("%s %s %q %v", e.Actor, e.Action, e.Object, e.Details))
	}
	want := `cli quarantine.delete "1" map[ids:[1]]; cli quarantine.retention "20" map[before:30 due:0]; cli quarantine.export "1" map[]; cli quarantine.show "1" map[]; cli quarantine.list "" map[shown:1]`
	if s := strings.Join(got, "; "); s != want {
		t.Errorf("audit: %s\nwant   %s", s, want)
	}

	id = fmt.Sprint(q.keep("spam", refusedBody, nil))
	looks[1][1], looks[2][1] = id, id
	q.exec(t, "ALTER TABLE audit_log ADD CONSTRAINT no_more CHECK (false) NOT VALID")
	for _, a := range looks {
		q.fail(t, exitFailed, "no_more", "", append([]string{"quarantine"}, a...)...)
	}
}

func TestQuarantineDelete(t *testing.T) {
	q := newQuarantineCLI(t)
	today := q.now
	q.now = today.Add(-72 * time.Hour)
	q.keep("virus", refusedBody, nil)
	q.keep("spam", refusedBody, nil)
	q.now = today
	q.keep("virus", refusedBody, nil)
	day := today.Add(-48 * time.Hour).Format(time.DateOnly)
	left := func(want int) {
		t.Helper()
		if n := q.count("SELECT count(*) FROM refused_mails"); n != want {
			t.Errorf("%d mails left, want %d", n, want)
		}
	}
	// The space of a copy is free again when the command ends, not an hour later.
	freed := func(want int) {
		t.Helper()
		if n := q.count("SELECT pg_stat_get_vacuum_count('refused_mail_pieces'::regclass)"); n != want {
			t.Errorf("VACUUM ran %d times, want %d", n, want)
		}
	}
	q.ok(t, "refused mails that fit: 2; nothing is deleted without --yes\n", "", "quarantine", "delete", "--reason", "virus")
	q.ok(t, "refused mails that fit: 0; nothing is deleted\n", "", "quarantine", "delete", "--reason", "rule", "--yes")
	left(3)
	freed(0)
	q.ok(t, "refused mails deleted: 1\n", "", "quarantine", "delete", "--reason", "virus", "--before", day, "--yes")
	left(2)
	q.ok(t, "refused mails deleted: 1\n", "", "quarantine", "delete", "--before", day, "--yes")
	left(1)
	freed(2)
	if n := q.count("SELECT count(*) FROM audit_log WHERE action = 'quarantine.delete' AND object = 'several' AND details->>'before' = '" + day + "'"); n != 2 {
		t.Errorf("%d audit rows, want 2", n)
	}
	for part, args := range map[string][]string{
		"give either numbers":  {},
		"give either numbers ": {"1", "--reason", "virus"},
		`invalid number "0"`:   {"0"},
		`invalid date "today"`: {"--before", "today"},
		`invalid reason "x"`:   {"--reason", "x"},
	} {
		q.fail(t, exitUsage, strings.TrimSpace(part), "", append([]string{"quarantine", "delete"}, args...)...)
	}
	q.ok(t, "refused mail 3 deleted\n", "", "quarantine", "delete", "3")
	left(0)
	freed(3)
}

func TestQuarantineRetention(t *testing.T) {
	q := newQuarantineCLI(t)
	q.now = q.now.Add(-10 * 24 * time.Hour)
	q.keep("virus", refusedBody, nil)
	q.ok(t, "refused mail is kept for 30 days\n", "", "quarantine", "retention")
	q.ok(t, "refused mail is kept for 90 days from now on\n", "", "quarantine", "retention", "90")
	q.fail(t, exitFailed, "with 9 days, 1 refused mails are deleted within an hour: add --yes", "", "quarantine", "retention", "9")
	q.ok(t, "refused mail is kept for 90 days\n", "", "quarantine", "retention")
	q.ok(t, "refused mail is kept for 9 days from now on; 1 older ones are deleted within an hour\n", "", "quarantine", "retention", "9", "--yes")
	for _, d := range []string{"0", "91", "-1", "x"} {
		q.fail(t, exitUsage, "want 1 to 90", "", "quarantine", "retention", "--", d)
	}
}

// The days hold while serve runs on, not only at its start.
func TestServeCleansUpAgain(t *testing.T) {
	q := newQuarantineCLI(t)
	_, stop, _ := startServeWith(t, options{cleanInterval: 20 * time.Millisecond})
	storetest.WaitFor(t, q.conn, nil, "the clean-up at the start", "SELECT pg_stat_get_vacuum_count('refused_mails'::regclass) > 0")
	// It gets old only now: a clean-up during the upload would give it up.
	q.exec(t, "UPDATE refused_mails SET received_at = received_at - interval '31 days' WHERE id = $1", q.keep("virus", refusedBody, nil))
	// The audit row comes last. A stop between both could leave it out.
	storetest.WaitFor(t, q.conn, nil, "the mail that is due goes", "SELECT NOT EXISTS (SELECT 1 FROM refused_mails) AND EXISTS (SELECT 1 FROM audit_log WHERE action = 'quarantine.delete' AND actor = 'clean-up')")
	if err := stop(); err != nil {
		t.Error(err)
	}
}

// Condition 7 of the plan review: the days also hold while the secrets are
// locked. And serve gives up what an earlier one left.
func TestServeCleansUpWithoutTheKey(t *testing.T) {
	q := newQuarantineCLI(t)
	today := q.now
	q.now = today.Add(-31 * 24 * time.Hour)
	q.keep("virus", refusedBody, nil)
	q.now = today
	unfinished := q.keep("virus", refusedBody, nil)
	q.exec(t, "UPDATE refused_mails SET copy = 'writing' WHERE id = $1", unfinished)
	if err := os.Remove(os.Getenv(config.EnvKEKFile)); err != nil {
		t.Fatal(err)
	}
	addr, stop, log := startServeLog(t)
	if code, _ := getHealthz(t, addr); code != 503 {
		t.Errorf("healthz: %d, want 503\n%s", code, log)
	}
	if n := q.count("SELECT count(*) FROM refused_mails WHERE copy = 'writing'"); n != 0 {
		t.Error("an unfinished copy is still being written after the start")
	}
	storetest.WaitFor(t, q.conn, nil, "the mail that is due goes", "SELECT count(*) = 1 FROM refused_mails")
	if err := stop(); err != nil {
		t.Error(err)
	}
	if n := q.count(fmt.Sprintf("SELECT count(*) FROM refused_mails WHERE id = %d AND copy = 'failed'", unfinished)); n != 1 {
		t.Error("the unfinished copy is not marked as failed")
	}
}

// The intake that serve starts wakes the clean-up. It refuses to start without one;
// here it gets as far as the address, which is not private.
func TestServeGivesTheIntakeTheCleaner(t *testing.T) {
	newQuarantineCLI(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	url := os.Getenv(config.EnvDatabaseURL)
	log := slog.New(slog.DiscardHandler)
	cleaner, stop, err := startCleaner(ctx, url, time.Hour, log)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	st, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	res, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: os.Getenv(config.EnvKEKFile)})
	if err != nil {
		t.Fatal(err)
	}
	here := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	if _, err := startIntake(ctx, cancel, url, res.Keyring, cleaner, here, here, log); err == nil || !strings.Contains(err.Error(), "private IP") {
		t.Errorf("%v", err)
	}
}
