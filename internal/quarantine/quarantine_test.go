package quarantine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	t       *testing.T
	url     string
	st      *store.Store
	conn    *pgx.Conn
	keeper  *Keeper
	reader  Reader
	cleaner *Cleaner
	log     *bytes.Buffer
	now     time.Time
	server  int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{t: t, url: storetest.NewUnmigrated(t), log: &bytes.Buffer{}, now: time.Date(2027, 1, 4, 8, 12, 0, 123456789, time.UTC)}
	var err error
	f.st, err = store.Open(ctx, f.url)
	must(t, err)
	t.Cleanup(f.st.Close)
	_, err = f.st.Migrate(ctx)
	must(t, err)
	f.conn = f.connect()
	res, err := secrets.Bootstrap(ctx, f.st, secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek")})
	must(t, err)
	sv, err := f.st.CreateServer(ctx, "filter-one", []string{"edge"})
	must(t, err)
	f.server = sv.ID
	log := slog.New(slog.NewTextHandler(f.log, nil))
	now := func() time.Time { return f.now }
	f.cleaner = NewCleaner(f.st, log)
	f.cleaner.Now = now
	f.keeper = &Keeper{Store: f.st, Key: res.Keyring.Quarantine(), Limits: Limits, Log: log, Now: now, Cleaner: f.cleaner}
	f.reader = Reader{Store: f.st, Key: f.keeper.Key}
	return f
}

func (f *fixture) connect() *pgx.Conn {
	f.t.Helper()
	c, err := pgx.Connect(context.Background(), f.url)
	must(f.t, err)
	f.t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.conn.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f *fixture) mail(size int64) Mail {
	return Mail{ServerID: f.server, Reason: "virus", Size: size, Details: Details{From: "a@example.org", To: []string{"b@example.net"}, Subject: "Hello", Client: netip.MustParseAddr("192.0.2.1"), Finding: "Test.Virus"}}
}

// keep stores body and wants the state; it returns the row.
func (f *fixture) keep(m Mail, body []byte, state string) store.RefusedMail {
	f.t.Helper()
	got, err := f.keeper.Keep(context.Background(), m, bytes.NewReader(body))
	if err != nil || got != state {
		f.t.Fatalf("a mail of %d bytes: %q (%v), want %q", m.Size, got, err, state)
	}
	return f.newest()
}

func (f *fixture) list() (out []store.RefusedMail) {
	f.t.Helper()
	must(f.t, f.st.WalkRefusedMails(context.Background(), func(m store.RefusedMail) bool { out = append(out, m); return true }))
	return out
}

func (f *fixture) newest() store.RefusedMail {
	f.t.Helper()
	l := f.list()
	if len(l) == 0 {
		f.t.Fatal("no refused mail")
	}
	return l[0]
}

// export is what the command does: check everything, then write.
func (f *fixture) export(id int64) error {
	f.t.Helper()
	m, err := f.st.RefusedMail(context.Background(), id)
	must(f.t, err)
	if err := f.reader.Check(context.Background(), m); err != nil {
		return err
	}
	return f.reader.Write(context.Background(), m, io.Discard)
}

func random(size int) []byte {
	b := make([]byte, size)
	_, _ = rand.Read(b)
	return b
}

func TestMailComesBack(t *testing.T) {
	f := newFixture(t)
	for _, size := range []int{0, 1, PieceSize - 1, PieceSize, PieceSize + 1, int(Limits.Copy)} {
		body := random(size)
		m := f.keep(f.mail(int64(size)), body, store.CopyKept)
		if want := max(1, (size+PieceSize-1)/PieceSize); m.Pieces != int64(want) || m.Size != int64(size) || Missing(m) {
			t.Errorf("%d bytes: %d pieces, size %d", size, m.Pieces, m.Size)
		}
		must(t, f.reader.Check(context.Background(), m))
		var out bytes.Buffer
		must(t, f.reader.Write(context.Background(), m, &out))
		if !bytes.Equal(out.Bytes(), body) {
			t.Errorf("%d bytes: another mail came back, %d bytes", size, out.Len())
		}
		if d, err := Open(f.keeper.Key, m); err != nil || d.Subject != "Hello" || d.Recipients != 1 || d.Client.String() != "192.0.2.1" {
			t.Errorf("details: %+v, %v", d, err)
		}
	}
	// One byte more: only the data, and nothing of the body is read.
	body := bytes.NewReader(random(10))
	state, err := f.keeper.Keep(context.Background(), f.mail(Limits.Copy+1), body)
	if m := f.newest(); err != nil || state != store.CopyTooLarge || m.Pieces != 0 || m.Size != Limits.Copy+1 || body.Len() != 10 {
		t.Errorf("above the limit: %s (%v), %+v, %d bytes left", state, err, m, body.Len())
	}
}

// A mail that ends early, or goes on after its size, leaves no copy.
func TestBrokenUpload(t *testing.T) {
	f := newFixture(t)
	for name, body := range map[string]io.Reader{
		"ends early":            bytes.NewReader(random(PieceSize + 5)),
		"ends after a piece":    bytes.NewReader(random(PieceSize)),
		"one byte more":         bytes.NewReader(random(PieceSize + 11)),
		"the connection breaks": io.MultiReader(bytes.NewReader(random(PieceSize)), errReader{}),
	} {
		state, err := f.keeper.Keep(context.Background(), f.mail(PieceSize+10), body)
		if m := f.newest(); err == nil || errors.Is(err, io.EOF) || state != store.CopyFailed || m.Copy != store.CopyFailed || m.Pieces != 0 {
			t.Errorf("%s: %s (%v), the row says %s with %d pieces", name, state, err, m.Copy, m.Pieces)
		}
	}
}

type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("broken") }

// A piece that opens but has another size than its place in the mail is not taken.
func TestPieceOfAnotherSize(t *testing.T) {
	f := newFixture(t)
	kek := f.keeper.Key.KEKID()
	m := store.RefusedMail{UID: [16]byte{1}, KEKID: kek[:], Size: 2*PieceSize + 100}
	for _, c := range []struct {
		n, size int
		want    error
	}{
		{0, PieceSize, nil}, {0, PieceSize - 1, ErrDamaged}, {1, PieceSize + 1, ErrDamaged}, {1, 100, ErrDamaged},
		{2, 100, nil}, {2, 99, ErrDamaged}, {2, 101, ErrDamaged}, {2, 0, ErrDamaged},
	} {
		sealed := f.keeper.Key.SealPiece(nil, m.UID, c.n, c.n == LastPiece(m), random(c.size))
		if p, err := OpenPiece(f.keeper.Key, m, c.n, sealed); !errors.Is(err, c.want) || err == nil && len(p) != c.size {
			t.Errorf("piece %d of %d bytes: %d bytes, %v, want %v", c.n, c.size, len(p), err, c.want)
		}
	}
}

// Whoever changes the stored mail in the database gets no part of it exported.
func TestChangedMail(t *testing.T) {
	f := newFixture(t)
	const pieces = 3
	body := random(pieces * PieceSize)
	keep := func() int64 { return f.keep(f.mail(int64(len(body))), body, store.CopyKept).ID }
	other := keep()
	flip := "set_byte(sealed, 100, get_byte(sealed, 100) # 1)"
	for name, c := range map[string]struct {
		stmts []string
		want  error
	}{
		"nothing":               {nil, nil},
		"one byte":              {[]string{"UPDATE refused_mail_pieces SET sealed = " + flip + " WHERE mail_id = $1 AND n = 1"}, ErrDamaged},
		"the last piece":        {[]string{"UPDATE refused_mail_pieces SET sealed = " + flip + " WHERE mail_id = $1 AND n = 2"}, ErrDamaged},
		"two pieces swapped":    {[]string{"UPDATE refused_mail_pieces SET n = n + 10 WHERE mail_id = $1 AND n < 2", "UPDATE refused_mail_pieces SET n = 11 - n WHERE mail_id = $1 AND n >= 10"}, ErrDamaged},
		"a piece of another":    {[]string{"UPDATE refused_mail_pieces p SET sealed = o.sealed FROM refused_mail_pieces o WHERE p.mail_id = $1 AND o.mail_id = $2 AND p.n = 1 AND o.n = 1"}, ErrDamaged},
		"all pieces of another": {[]string{"UPDATE refused_mail_pieces p SET sealed = o.sealed FROM refused_mail_pieces o WHERE p.mail_id = $1 AND o.mail_id = $2 AND p.n = o.n"}, ErrDamaged},
		"without the last":      {[]string{"DELETE FROM refused_mail_pieces WHERE mail_id = $1 AND n = 2"}, ErrDamaged},
		"without the last, and a shorter size": {[]string{"DELETE FROM refused_mail_pieces WHERE mail_id = $1 AND n = 2",
			fmt.Sprintf("UPDATE refused_mails SET size = %d WHERE id = $1", 2*PieceSize)}, ErrDamaged},
		"without the first": {[]string{"DELETE FROM refused_mail_pieces WHERE mail_id = $1 AND n = 0"}, ErrDamaged},
		"one more":          {[]string{"INSERT INTO refused_mail_pieces SELECT mail_id, 3, sealed FROM refused_mail_pieces WHERE mail_id = $1 AND n = 2"}, ErrDamaged},
		"one more, and a longer size": {[]string{"INSERT INTO refused_mail_pieces SELECT mail_id, 3, sealed FROM refused_mail_pieces WHERE mail_id = $1 AND n = 2",
			fmt.Sprintf("UPDATE refused_mails SET size = %d WHERE id = $1", 4*PieceSize)}, ErrDamaged},
		"a size one byte less": {[]string{"UPDATE refused_mails SET size = size - 1 WHERE id = $1"}, ErrDamaged},
		"another key":          {[]string{"UPDATE refused_mails SET kek_id = decode(repeat('ab', 16), 'hex') WHERE id = $1"}, ErrOtherKey},
		"no pieces":            {[]string{"DELETE FROM refused_mail_pieces WHERE mail_id = $1"}, ErrNoCopy},
	} {
		id := keep()
		for _, s := range c.stmts {
			args := []any{id}
			if strings.Contains(s, "$2") {
				args = append(args, other)
			}
			f.exec(s, args...)
		}
		if err := f.export(id); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		f.exec("DELETE FROM refused_mails WHERE id = $1", id)
	}
	// A clear column: the data do not open any more.
	id := keep()
	for name, set := range map[string]string{
		"received_at": "received_at + interval '1 microsecond'", "size": "size + 1", "reason": "'spam'",
		"server_id": "(SELECT max(id) FROM servers)", "uid": "decode(repeat('01', 16), 'hex')",
	} {
		if name == "server_id" {
			f.exec("INSERT INTO servers (name, roles) VALUES ('other', '{edge}')")
		}
		f.exec("CREATE TEMP TABLE before AS SELECT * FROM refused_mails WHERE id = $1", id)
		f.exec("UPDATE refused_mails SET "+name+" = "+set+" WHERE id = $1", id)
		m, err := f.st.RefusedMail(context.Background(), id)
		must(t, err)
		if _, err := Open(f.keeper.Key, m); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s changed: %v, want %v", name, err, ErrDamaged)
		}
		f.exec("UPDATE refused_mails m SET " + name + " = b." + name + " FROM before b WHERE m.id = b.id")
		f.exec("DROP TABLE before")
		m, err = f.st.RefusedMail(context.Background(), id)
		must(t, err)
		if _, err := Open(f.keeper.Key, m); err != nil {
			t.Fatalf("%s put back: %v", name, err)
		}
	}
}

// What a backup of the database holds: nothing of the mail and nothing that
// names a person, neither as text nor as hex.
func TestNothingIsInClear(t *testing.T) {
	f := newFixture(t)
	marker := func(what string) string { return "marker-" + what + "-" + rand.Text() }
	from, to, subject, finding, text := marker("from"), marker("to"), marker("subject"), marker("finding"), marker("text")
	body := []byte("Subject: " + subject + "\r\n\r\n" + text + strings.Repeat(" ", 3000) + text)
	m := f.mail(int64(len(body)))
	m.Details = Details{From: from + "@example.org", To: []string{to + "@example.org"}, Subject: subject, Client: netip.MustParseAddr("192.0.2.77"), Finding: finding}
	f.keep(m, body, store.CopyKept)
	f.keep(f.mail(Limits.Copy+1), nil, store.CopyTooLarge)
	var tables []string
	rows, err := f.conn.Query(context.Background(), "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public'")
	must(t, err)
	tables, err = pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	if !slices.Contains(tables, "refused_mail_pieces") {
		t.Fatalf("tables: %v", tables)
	}
	for _, table := range tables {
		rows, err := f.conn.Query(context.Background(), "SELECT r::text FROM "+pgx.Identifier{table}.Sanitize()+" r")
		must(t, err)
		all, err := pgx.CollectRows(rows, pgx.RowTo[string])
		must(t, err)
		dump := strings.Join(all, "\n")
		for _, s := range []string{from, to, subject, finding, text, "192.0.2.77"} {
			if strings.Contains(dump, s) || strings.Contains(dump, hex.EncodeToString([]byte(s))) {
				t.Errorf("%s holds %q", table, s)
			}
		}
	}
}

func TestDetailsAreCut(t *testing.T) {
	many := make([]string, 10_000)
	for i := range many {
		many[i] = fmt.Sprintf("%d@example.org", i)
	}
	for name, c := range map[string]struct {
		in    Details
		check func(Details) bool
	}{
		"many recipients": {Details{To: many}, func(d Details) bool { return len(d.To) == 20 && d.To[19] == "19@example.org" && d.Recipients == 10_000 }},
		"a known number":  {Details{To: many[:20], Recipients: 50}, func(d Details) bool { return len(d.To) == 20 && d.Recipients == 50 }},
		"a long subject":  {Details{Subject: strings.Repeat("ü", 501)}, func(d Details) bool { return d.Subject == strings.Repeat("ü", 500) }},
		"just fits":       {Details{Subject: strings.Repeat("ü", 500)}, func(d Details) bool { return d.Subject == strings.Repeat("ü", 500) }},
		"a wrong byte": {Details{Subject: "Gr\xfc\xdfe"}, func(d Details) bool {
			return strings.HasPrefix(d.Subject, "Gr\uFFFD") && strings.HasSuffix(d.Subject, "e")
		}},
		"everything long, and six bytes for each character": {Details{
			From: strings.Repeat("<", 9999), To: slices.Repeat([]string{strings.Repeat("\x01", 9999)}, 30), Subject: strings.Repeat("\x01", 9999),
			Finding: strings.Repeat("&", 9999), Client: netip.MustParseAddr("2001:db8:1111:2222:3333:4444:5555:6666%" + strings.Repeat("z", 9999)),
		}, func(d Details) bool {
			return d.Recipients == 30 && len(d.Subject) == 500 && d.Client.Zone() == "" && len(d.Finding) == 200
		}},
	} {
		raw, err := c.in.encode()
		must(t, err)
		var d Details
		must(t, json.Unmarshal(raw, &d))
		if len(raw) > maxDetails || !c.check(d) {
			t.Errorf("%s: %d bytes, %d recipients, subject of %d", name, len(raw), len(d.To), len(d.Subject))
		}
	}
}

// Above the limit of the mails nothing is stored, and the log says so once a
// minute.
func TestFullListIsLoggedOnceAMinute(t *testing.T) {
	f := newFixture(t)
	f.keeper.Limits.Mails = 1
	f.keep(f.mail(3), []byte("abc"), store.CopyKept)
	refuse := func(lines int) {
		t.Helper()
		if _, err := f.keeper.Keep(context.Background(), f.mail(3), strings.NewReader("abc")); !errors.Is(err, store.ErrRefusedMailsFull) {
			t.Errorf("%v, want full", err)
		}
		if n := strings.Count(f.log.String(), "the list of refused mails is full"); n != lines || len(f.list()) != 1 {
			t.Errorf("%d lines in the log, want %d; %d mails", n, lines, len(f.list()))
		}
	}
	refuse(1)
	f.now = f.now.Add(time.Minute - time.Second)
	refuse(1)
	f.now = f.now.Add(time.Second)
	refuse(2)
}

func TestCleanerDeletesWhatIsDue(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	const day = 24 * time.Hour
	f.keep(f.mail(3), []byte("abc"), store.CopyKept)
	arrived := f.now
	f.now = arrived.Add(day)
	young := f.keep(f.mail(3), []byte("abc"), store.CopyKept)
	once := func(now time.Time, want int) {
		t.Helper()
		f.now = now
		must(t, f.cleaner.Once(ctx))
		if n := len(f.list()); n != want {
			t.Errorf("%d mails left %v after the first, want %d", n, now.Sub(arrived), want)
		}
	}
	once(arrived.Add(30*day-time.Second), 2)
	once(arrived.Add(30*day+time.Second), 1)
	// A new setting holds for old mail.
	_, err := f.st.SetRefusedMailDays(ctx, 60, false, f.now)
	must(t, err)
	once(arrived.Add(31*day+time.Second), 1)
	_, err = f.st.SetRefusedMailDays(ctx, 30, true, f.now)
	must(t, err)
	if l := f.list(); len(l) != 1 || l[0].ID != young.ID {
		t.Fatalf("left: %+v", l)
	}
	once(f.now, 0)
	entries, err := f.st.ListAudit(ctx, 10)
	must(t, err)
	n := 0
	for _, e := range entries {
		if e.Action == "quarantine.delete" {
			n++
			if e.Object != "due" || e.Details["mails"] != float64(1) {
				t.Errorf("audit: %+v", e)
			}
		}
	}
	if n != 2 {
		t.Errorf("%d audit rows, want one for each run that deleted something", n)
	}
}

// The clean-up is woken before the space that is not free again yet is used up. Otherwise
// new copies would have to wait for the next hour.
func TestCleanerWakesBeforeTheLimit(t *testing.T) {
	if Limits.Dead < wakeAt+Limits.Copy {
		t.Errorf("the clean-up wakes at %d MiB, and new copies end at %d", wakeAt>>20, Limits.Dead>>20)
	}
}

// Condition 3 of the plan review: while a backup reads, VACUUM frees nothing.
// The next run does it, also without anything new to delete.
func TestCleanerFreesTheSpaceAfterABackup(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.exec("ALTER TABLE refused_mail_pieces SET (autovacuum_enabled = false, toast.autovacuum_enabled = false)")
	body := random(4 * PieceSize)
	f.keep(f.mail(int64(len(body))), body, store.CopyKept)
	f.now = f.now.Add(31 * 24 * time.Hour)
	backup, err := f.connect().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	must(t, err)
	var n int
	must(t, backup.QueryRow(ctx, "SELECT count(*) FROM refused_mails").Scan(&n))
	dead := func() int64 {
		use, err := f.st.RefusedMailUse(ctx)
		must(t, err)
		return use.Dead
	}
	must(t, f.cleaner.Once(ctx))
	if d := dead(); n != 1 || len(f.list()) != 0 || d < int64(len(body)) {
		t.Fatalf("during the backup: %d mails left, %d bytes not free", len(f.list()), d)
	}
	must(t, backup.Rollback(ctx))
	storetest.VacuumUntilFree(t, f.cleaner.Once, dead)
}

// cleaned is true when the clean-up has ended more than n times: each one ends
// with VACUUM, whatever it could free.
const cleaned = "SELECT pg_stat_get_vacuum_count('refused_mails'::regclass) > $1"

// run runs the clean-up with ticks until the test ends, and waits for the one at
// the start.
func (f *fixture) run(ticks <-chan time.Time) {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.cleaner.Run(ctx, ticks); close(done) }()
	f.t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(testwait.Limit(f.t)):
			f.t.Error("the clean-up did not end")
		}
	})
	storetest.WaitFor(f.t, f.conn, nil, "the clean-up at the start", cleaned, 0)
}

// Every tick cleans up, not only the start: the days hold while serve runs on.
func TestCleanerRunsWithEveryTick(t *testing.T) {
	f := newFixture(t)
	later := f.now.Add(31 * 24 * time.Hour)
	f.cleaner.Now = func() time.Time { return later }
	ticks := make(chan time.Time)
	f.run(ticks)
	for range 2 {
		f.keep(f.mail(3), []byte("abc"), store.CopyKept)
		select {
		case ticks <- later:
		case <-time.After(testwait.Limit(t)):
			t.Fatal("the clean-up takes no tick")
		}
		storetest.WaitFor(t, f.conn, nil, "the mail that is due goes", "SELECT count(*) = 0 FROM refused_mails")
	}
	// The guide and the commands say "within an hour".
	if Interval > time.Hour {
		t.Errorf("the clean-up runs every %v", Interval)
	}
}

// Broken uploads wake the clean-up long before its hour.
func TestBrokenUploadsWakeTheCleaner(t *testing.T) {
	f := newFixture(t)
	f.exec("ALTER TABLE refused_mail_pieces SET (autovacuum_enabled = false, toast.autovacuum_enabled = false)")
	f.cleaner.wakeAt, f.cleaner.pause = 3*PieceSize, time.Millisecond
	breakOne := func() {
		t.Helper()
		if state, err := f.keeper.Keep(context.Background(), f.mail(3*PieceSize), bytes.NewReader(random(2*PieceSize))); err == nil {
			t.Fatalf("a broken upload is %s", state)
		}
	}
	breakOne()
	if len(f.cleaner.wake) != 0 {
		t.Fatal("woken below the threshold")
	}
	woken := func(by string) {
		t.Helper()
		if len(f.cleaner.wake) != 1 {
			t.Fatalf("not woken above the threshold by %s", by)
		}
		<-f.cleaner.wake
	}
	breakOne()
	woken("a broken upload")
	f.keep(f.mail(3), []byte("abc"), store.CopyKept)
	woken("the next mail")
	// The sender went away. The mail before it wakes as well, so wait for that.
	ctx, cancel := context.WithCancel(context.Background())
	_, err := f.keeper.Keep(ctx, f.mail(3), readFunc(func([]byte) (int, error) {
		woken("the reservation")
		cancel()
		return 0, context.Canceled
	}))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("a sender that went away: %v", err)
	}
	woken("an upload whose sender went away")

	f.run(nil)
	breakOne()
	breakOne()
	storetest.WaitFor(t, f.conn, nil, "the clean-up after more broken uploads", cleaned, 1)
}

func TestHeaderLines(t *testing.T) {
	long := strings.Repeat("X-A: b\r\n", maxHeader/8+1)
	for name, c := range map[string]struct {
		in   string
		want []string
		more bool
	}{
		"a mail":                    {"From: a\r\nSubject: b\r\n c\r\n\r\nX-Text: secret\r\n", []string{"From: a", "Subject: b", " c"}, false},
		"with LF":                   {"From: a\n\nX-Text: secret\n", []string{"From: a"}, false},
		"with lone CR":              {"From: a\r\rX-Text: secret", []string{"From: a"}, false},
		"no empty line":             {"From: a\r\nsecret text\r\nX: y\r\n", []string{"From: a"}, false},
		"a line of spaces":          {"From: a\r\n  \r\nX-Text: secret\r\n", []string{"From: a"}, false},
		"text with a colon":         {"Dear all: secret\r\n", nil, false},
		"only text":                 {"secret", nil, false},
		"only a header, no newline": {"From: a", []string{"From: a"}, false},
		"starts with a fold":        {" secret\r\n", nil, false},
		"empty":                     {"", nil, false},
		"steers the terminal":       {"Subject: \x1b[2Ja\tb\r\n\r\n", []string{"Subject: \uFFFD[2Ja b"}, false},
		"more than fits":            {long, slices.Repeat([]string{"X-A: b"}, maxHeader/8), true},
	} {
		lines, more := headerLines([]byte(c.in))
		if !slices.Equal(lines, c.want) || more != c.more {
			t.Errorf("%s: %.200q %v, want %.200q %v", name, lines, more, c.want, c.more)
		}
	}
}

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"Grüße, 世界 🎉":         "Grüße, 世界 🎉",
		"a\tb\u00a0c":         "a b c",
		"a\r\nb\x1b[31m":      "a\uFFFD\uFFFDb\uFFFD[31m",
		"x\u202egnp.exe":      "x\uFFFDgnp.exe",
		"\u2066a\u2069\u200b": "\uFFFDa\uFFFD\uFFFD",
		"a\u2028b\u0085c":     "a\uFFFDb\uFFFDc",
		"\xff\x9b":            "\uFFFD\uFFFD",
	} {
		if got := Printable(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
