package store_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// refusedFixture is a database with servers, and refused mails whose sealed
// parts are only bytes: what they mean is tested in internal/quarantine.
type refusedFixture struct {
	*testDB
	t   *testing.T
	f   fixture
	n   byte
	now time.Time
	lim store.RefusedLimits
}

func newRefusedFixture(t *testing.T) *refusedFixture {
	t.Helper()
	d := newTestDB(t)
	return &refusedFixture{testDB: d, t: t, f: seed(t, d), now: time.Date(2027, 1, 4, 8, 12, 0, 0, time.UTC), lim: store.RefusedLimits{Copy: 100, Total: 1000, Mails: 1000}}
}

func (r *refusedFixture) mail(size int64) store.RefusedMail {
	r.n++
	return store.RefusedMail{UID: [16]byte{r.n}, KEKID: make([]byte, 16), ReceivedAt: r.now, Size: size, ServerID: r.f.srv2, Reason: "virus", Details: make([]byte, 28)}
}

func (r *refusedFixture) reserve(ctx context.Context, size int64) (int64, string, error) {
	id, state, _, err := r.st.ReserveRefusedMail(ctx, r.mail(size), r.lim)
	return id, state, err
}

// wants reserves the place for a mail of this size and wants the state.
func (r *refusedFixture) wants(size int64, state string) int64 {
	r.t.Helper()
	id, got, err := r.reserve(context.Background(), size)
	if err != nil || got != state {
		r.t.Fatalf("a mail of %d: %q (%v), want %q", size, got, err, state)
	}
	return id
}

// pieces gives n pieces of this size and then the error.
func pieces(n, size int, end error) func() ([]byte, error) {
	b := make([]byte, size)
	return func() ([]byte, error) {
		if n == 0 {
			return nil, end
		}
		n--
		return b, nil
	}
}

func (r *refusedFixture) state(id int64) (state string, pieces int64) {
	r.t.Helper()
	m, err := r.st.RefusedMail(context.Background(), id)
	must(r.t, err)
	return m.Copy, m.Pieces
}

func TestRefusedMailLimits(t *testing.T) {
	r := newRefusedFixture(t)
	ctx := context.Background()
	r.wants(100, store.CopyWriting)
	r.wants(101, store.CopyTooLarge) // counts nothing
	for range 8 {
		must(t, r.st.WriteRefusedMail(ctx, r.wants(100, store.CopyWriting), pieces(1, 128, io.EOF)))
	}
	r.wants(99, store.CopyWriting)
	r.wants(2, store.CopyFull)
	last := r.wants(1, store.CopyWriting) // exactly full
	r.wants(1, store.CopyFull)
	// A failed one makes room again. 128 bytes are not in the TOAST table, so no
	// dead space counts here.
	broken := errors.New("broken")
	if err := r.st.WriteRefusedMail(ctx, last, pieces(1, 128, broken)); !errors.Is(err, broken) {
		t.Fatal(err)
	}
	if state, n := r.state(last); state != store.CopyFailed || n != 0 {
		t.Errorf("after a broken upload: %s with %d pieces", state, n)
	}
	r.wants(1, store.CopyWriting)

	use, err := r.st.RefusedMailUse(ctx)
	must(t, err)
	r.lim.Mails = use.Mails + 1
	r.wants(0, store.CopyWriting)
	if _, _, err := r.reserve(ctx, 0); !errors.Is(err, store.ErrRefusedMailsFull) {
		t.Errorf("one more than the limit of the mails: %v", err)
	}
	if after, err := r.st.RefusedMailUse(ctx); err != nil || after.Mails != use.Mails+1 {
		t.Errorf("%d mails (%v), want %d", after.Mails, err, use.Mails+1)
	}
}

// Two reservations at once cannot pass the limit together: the second one waits
// until the first one is stored.
func TestRefusedMailReservationsTakeTurns(t *testing.T) {
	r := newRefusedFixture(t)
	r.lim = store.RefusedLimits{Copy: 100, Total: 100, Mails: 10}
	resume, first := pauseWrite(t, func(ctx context.Context) error { _, _, err := r.reserve(ctx, 100); return err })
	var state string
	m, second := r.mail(100), make(chan error, 1)
	go func() {
		_, s, _, err := r.st.ReserveRefusedMail(context.Background(), m, r.lim)
		state = s
		second <- err
	}()
	storetest.WaitFor(t, r.conn, second, "the second reservation waits", storetest.AdvisoryWaitQuery, int64(store.LockClassRefusedMail))
	resume()
	must(t, result(t, "the first", first))
	must(t, result(t, "the second", second))
	if state != store.CopyFull {
		t.Errorf("the second mail is %q, want %q", state, store.CopyFull)
	}
}

// Condition 6 of the plan review: the clean-up gave the upload up, so its place
// may be taken, and the copy does not come back.
func TestRefusedMailGivenUpDuringUpload(t *testing.T) {
	r := newRefusedFixture(t)
	ctx := context.Background()
	id := r.wants(100, store.CopyWriting)
	next := pieces(3, 128, io.EOF)
	err := r.st.WriteRefusedMail(ctx, id, func() ([]byte, error) {
		b, err := next()
		if errors.Is(err, io.EOF) {
			n, failErr := r.st.FailUnfinishedRefusedMails(ctx, r.now.Add(5*time.Minute+time.Second), 5*time.Minute)
			must(t, failErr)
			if n != 1 {
				t.Errorf("%d uploads given up, want 1", n)
			}
		}
		return b, err
	})
	if !errors.Is(err, store.ErrRefusedMailGivenUp) {
		t.Errorf("the end of the upload: %v", err)
	}
	if state, n := r.state(id); state != store.CopyFailed || n != 0 {
		t.Errorf("%s with %d pieces, want failed with none", state, n)
	}
}

// Without a working context the place still becomes free.
func TestRefusedMailOfAnEndedContext(t *testing.T) {
	r := newRefusedFixture(t)
	one := open(t, r.url, store.WithMaxConnections(1))
	id := r.wants(100, store.CopyWriting)
	ctx, cancel := context.WithCancel(context.Background())
	next := pieces(2, 128, io.EOF)
	err := one.WriteRefusedMail(ctx, id, func() ([]byte, error) { cancel(); return next() })
	if !errors.Is(err, context.Canceled) {
		t.Errorf("%v, want canceled", err)
	}
	if state, n := r.state(id); state != store.CopyFailed || n != 0 {
		t.Errorf("%s with %d pieces, want failed with none", state, n)
	}
}

// The uploads that this process does not know end at the start, and later those
// that are too old. A time in the future is wrong as well.
func TestUnfinishedRefusedMails(t *testing.T) {
	r := newRefusedFixture(t)
	ctx := context.Background()
	at := func(d time.Duration) int64 {
		now := r.now
		r.now = now.Add(d)
		defer func() { r.now = now }()
		return r.wants(1, store.CopyWriting)
	}
	const age = 5 * time.Minute
	old, young, edge, future := at(-age-time.Second), at(-time.Second), at(-age), at(age+time.Second)
	kept := r.wants(1, store.CopyWriting)
	must(t, r.st.WriteRefusedMail(ctx, kept, pieces(1, 29, io.EOF)))
	_, err := r.st.FailUnfinishedRefusedMails(ctx, r.now, age)
	must(t, err)
	check := func(want map[int64]string) {
		t.Helper()
		for id, w := range want {
			if got, _ := r.state(id); got != w {
				t.Errorf("mail %d is %s, want %s", id, got, w)
			}
		}
	}
	check(map[int64]string{old: store.CopyFailed, young: store.CopyWriting, edge: store.CopyWriting, future: store.CopyFailed, kept: store.CopyKept})
	_, err = r.st.FailUnfinishedRefusedMails(ctx, r.now, 0)
	must(t, err)
	check(map[int64]string{young: store.CopyFailed, edge: store.CopyFailed, kept: store.CopyKept})
}

// dead is the space that is not free again yet.
func (r *refusedFixture) dead() int64 {
	r.t.Helper()
	use, err := r.st.RefusedMailUse(context.Background())
	must(r.t, err)
	return use.Dead
}

// A backup can leave the pieces out. What is not there takes no room, so new
// copies are kept after a restore.
func TestLostCopiesTakeNoRoom(t *testing.T) {
	r := newRefusedFixture(t)
	ctx := context.Background()
	r.lim = store.RefusedLimits{Copy: 100, Total: 200, Mails: 10}
	for range 2 {
		must(t, r.st.WriteRefusedMail(ctx, r.wants(100, store.CopyWriting), pieces(1, 128, io.EOF)))
	}
	r.wants(1, store.CopyFull)
	exec(t, r.conn, "DELETE FROM refused_mail_pieces WHERE mail_id = (SELECT min(id) FROM refused_mails)")
	if use, err := r.st.RefusedMailUse(ctx); err != nil || use.Bytes != 100 || use.Mails != 3 {
		t.Errorf("%+v (%v), want 100 bytes of 3 mails", use, err)
	}
	r.wants(100, store.CopyWriting) // counts from now on, without a piece yet
	r.wants(1, store.CopyFull)
}

// tableSize is the size of the table of the pieces with everything.
func (r *refusedFixture) tableSize() (n int64) {
	r.t.Helper()
	must(r.t, r.conn.QueryRow(context.Background(), "SELECT pg_total_relation_size('refused_mail_pieces')").Scan(&n))
	return n
}

// Condition 1 of the plan review, small: broken uploads count until a VACUUM, so
// they do not fill the disk. The size of a real installation was measured once
// (pull request).
func TestBrokenUploadsDoNotFillTheDisk(t *testing.T) {
	r := newRefusedFixture(t)
	ctx := context.Background()
	exec(t, r.conn, "ALTER TABLE refused_mail_pieces SET (autovacuum_enabled = false, toast.autovacuum_enabled = false)")
	const piece = 1 << 20
	r.lim = store.RefusedLimits{Copy: 2 * piece, Total: 16 * piece, Mails: 1000}
	broken := errors.New("broken")
	full := 0
	for range 40 { // 80 MiB
		id, state, err := r.reserve(ctx, 2*piece)
		must(t, err)
		if state == store.CopyFull {
			full++
			continue
		}
		if err := r.st.WriteRefusedMail(ctx, id, pieces(2, piece, broken)); !errors.Is(err, broken) {
			t.Fatal(err)
		}
	}
	if size, limit := r.tableSize(), r.lim.Total*13/10; size > limit || full == 0 {
		t.Errorf("the table has %d MiB after broken uploads, want at most %d; %d were refused", size>>20, limit>>20, full)
	}
	storetest.VacuumUntilFree(t, r.st.VacuumRefusedMails, r.dead)
	r.wants(2*piece, store.CopyWriting)
}

// Deleting counts the same way: a new copy has to wait for the VACUUM.
func TestDeletedCopiesCountUntilVacuum(t *testing.T) {
	r := newRefusedFixture(t)
	ctx := context.Background()
	exec(t, r.conn, "ALTER TABLE refused_mail_pieces SET (autovacuum_enabled = false, toast.autovacuum_enabled = false)")
	const piece = 1 << 20
	// One piece more than 8 copies: VACUUM can leave a small rest.
	r.lim = store.RefusedLimits{Copy: 2 * piece, Total: 17 * piece, Mails: 1000}
	fill := func() (ids []int64) {
		t.Helper()
		for range 8 {
			ids = append(ids, r.wants(2*piece, store.CopyWriting))
			must(t, r.st.WriteRefusedMail(ctx, ids[len(ids)-1], pieces(2, piece, io.EOF)))
		}
		r.wants(2*piece, store.CopyFull)
		return ids
	}
	ids := fill()
	first := r.tableSize()
	must(t, r.st.DeleteRefusedMailsByID(ctx, ids[:4]))
	if d := r.dead(); d < 8*piece {
		t.Errorf("%d bytes count at once after a delete by number, want at least %d", d, 8*piece)
	}
	_, err := r.st.DeleteRefusedMails(ctx, store.RefusedFilter{Before: r.now.Add(time.Second)})
	must(t, err)
	r.wants(2*piece, store.CopyFull)
	storetest.VacuumUntilFree(t, r.st.VacuumRefusedMails, r.dead)
	fill()
	if size := r.tableSize(); size > first*13/10 {
		t.Errorf("filled again: %d MiB, the first time %d", size>>20, first>>20)
	}
}

func TestDeleteRefusedMails(t *testing.T) {
	r := newRefusedFixture(t)
	ctx := context.Background()
	add := func(reason string, age time.Duration) int64 {
		m := r.mail(200)
		m.Reason, m.ReceivedAt = reason, r.now.Add(-age)
		id, _, _, err := r.st.ReserveRefusedMail(ctx, m, r.lim)
		must(t, err)
		return id
	}
	left := func() string {
		var ids []string
		must(t, r.st.WalkRefusedMails(ctx, func(m store.RefusedMail) bool { ids = append(ids, fmt.Sprint(m.ID)); return true }))
		return strings.Join(ids, " ")
	}
	a, b, c, d := add("virus", 3*time.Hour), add("spam", 2*time.Hour), add("virus", time.Hour), add("spam", 0)
	writing := r.wants(1, store.CopyWriting)
	f := store.RefusedFilter{Before: r.now.Add(-time.Hour), Reason: "virus"}
	n, err := r.st.CountRefusedMails(ctx, f)
	must(t, err)
	deleted, err := r.st.DeleteRefusedMails(ctx, f)
	must(t, err)
	if want := fmt.Sprint(writing, d, c, b); n != 1 || deleted != 1 || left() != want {
		t.Errorf("counted %d, deleted %d; left %s, want %s", n, deleted, left(), want)
	}
	// All or none, by number.
	if err := r.st.DeleteRefusedMailsByID(ctx, []int64{b, a}); !errors.Is(err, store.ErrNotFound) || err.Error() != fmt.Sprintf("no refused mail %d", a) {
		t.Errorf("one that is gone: %v", err)
	}
	if err := r.st.DeleteRefusedMailsByID(ctx, []int64{writing}); !errors.Is(err, store.ErrRefused) {
		t.Errorf("one that is being stored: %v", err)
	}
	must(t, r.st.DeleteRefusedMailsByID(ctx, []int64{c, b, c}))
	if want := fmt.Sprint(writing, d); left() != want {
		t.Errorf("left %s, want %s", left(), want)
	}
	// More than one transaction takes, and never one that is being stored.
	exec(t, r.conn, `INSERT INTO refused_mails (uid, kek_id, received_at, size, server_id, reason, copy, details)
		SELECT decode(md5(n::text), 'hex'), decode(repeat('00', 16), 'hex'), $1, 1, $2, 'rule', 'failed', decode(repeat('00', 28), 'hex') FROM generate_series(1, 120) n`, r.now, r.f.srv2)
	if deleted, err = r.st.DeleteRefusedMails(ctx, store.RefusedFilter{Before: r.now.Add(time.Second)}); err != nil || deleted != 121 || left() != fmt.Sprint(writing) {
		t.Errorf("deleted %d (%v), left %s; want 121 and %d", deleted, err, left(), writing)
	}
}

// Condition 8 of the plan review: no server gets anything of this, so there is
// no new generation, and nothing waits for the lock of the desired state.
func TestRefusedMailsAndTheGeneration(t *testing.T) {
	r := newRefusedFixture(t)
	ctx := context.Background()
	id := r.wants(200, store.CopyTooLarge)
	before := desiredWriterCounts(t, r.testDB)
	release := holdLock(t, r.testDB, store.LockClassDesiredState, "0")
	st := open(t, r.url, store.WithLockTimeout(shortTimeout))
	must(t, st.LogRefusedMails(ctx, "quarantine.show", fmt.Sprint(id), nil))
	_, err := st.SetRefusedMailDays(ctx, 20, false, r.now)
	must(t, err)
	must(t, st.DeleteRefusedMailsByID(ctx, []int64{id}))
	release()
	if got := desiredWriterCounts(t, r.testDB); got != [2]int64{before[0], before[1] + 3} {
		t.Errorf("revision and audit rows: %v, before %v", got, before)
	}
}

func TestRefusedMailDays(t *testing.T) {
	r := newRefusedFixture(t)
	ctx := context.Background()
	r.wants(200, store.CopyTooLarge)
	const day = 24 * time.Hour
	for _, c := range []struct {
		days int
		yes  bool
		now  time.Time
		due  int64
		left int
	}{
		{10, false, r.now.Add(10 * day), 0, 10},
		{9, false, r.now.Add(9*day + time.Second), 1, 10},
		{9, true, r.now.Add(9*day + time.Second), 1, 9},
		{90, false, r.now.Add(9*day + time.Second), 0, 90},
	} {
		due, err := r.st.SetRefusedMailDays(ctx, c.days, c.yes, c.now)
		must(t, err)
		if left, err := r.st.RefusedMailDays(ctx); err != nil || due != c.due || left != c.left {
			t.Errorf("%+v: %d due, %d days (%v)", c, due, left, err)
		}
	}
	// The last two would be 30 and 1 when cut to 32 bits.
	for _, days := range []int{-1, 0, 91, 1<<32 + 30, -1<<32 + 1} {
		if due, err := r.st.SetRefusedMailDays(ctx, days, true, r.now); due != 0 || !errors.Is(err, store.ErrRefused) {
			t.Errorf("%d days: %d due, %v", days, due, err)
		}
	}
	if left, err := r.st.RefusedMailDays(ctx); err != nil || left != 90 {
		t.Errorf("%d days (%v) after refused ones, want 90", left, err)
	}
}

// Condition 7 of the plan review, small: the list goes through the rows one by
// one. Together they have 40 MiB here.
func TestWalkRefusedMailsHoldsOneRow(t *testing.T) {
	r := newRefusedFixture(t)
	exec(t, r.conn, `INSERT INTO refused_mails (uid, kek_id, received_at, size, server_id, reason, copy, details)
		SELECT decode(md5(n::text), 'hex'), decode(repeat('00', 16), 'hex'), $1, 1, $2, 'rule', 'failed', decode(repeat('00', 8220), 'hex') FROM generate_series(1, 5000) n`, r.now, r.f.srv2)
	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc) //nolint:gosec // far below 2^63
	}
	before, most, n := heap(), int64(0), 0
	must(t, r.st.WalkRefusedMails(context.Background(), func(store.RefusedMail) bool {
		if n++; n%500 == 0 {
			most = max(most, heap()-before)
		}
		return true
	}))
	if n != 5000 || most > 8<<20 {
		t.Errorf("%d mails, up to %d MiB in memory; want 5000 and at most 8", n, most>>20)
	}
}

// Every constraint of 00013 refuses with its name, and the nearest allowed row
// passes.
func TestRefusedMailConstraints(t *testing.T) {
	r := newRefusedFixture(t)
	type row struct{ uid, kek, size, server, reason, copy, details string }
	bytes := func(n int) string { return fmt.Sprintf("decode(repeat('00', %d), 'hex')", n) }
	mail := func(change func(*row)) string {
		m := row{bytes(16), bytes(16), "0", fmt.Sprint(r.f.srv2), "virus", "kept", bytes(28)}
		change(&m)
		return fmt.Sprintf("INSERT INTO refused_mails (uid, kek_id, received_at, size, server_id, reason, copy, details) VALUES (%s, %s, now(), %s, %s, '%s', '%s', %s)", m.uid, m.kek, m.size, m.server, m.reason, m.copy, m.details)
	}
	same := func(*row) {}
	piece := func(n, size int) string {
		return fmt.Sprintf("INSERT INTO refused_mail_pieces (mail_id, n, sealed) SELECT max(id), %d, %s FROM refused_mails", n, bytes(size))
	}
	const check = "23514"
	cases := []ruleCase{
		{"a mail", []string{mail(same)}, false, "", ""},
		{"the same uid twice", []string{mail(same), mail(same)}, false, "23505", "refused_mails_uid_key"},
		{"no such server", []string{mail(func(m *row) { m.server = "999" })}, false, "23503", "refused_mails_server_id_fkey"},
		{"a server that goes", []string{mail(same), fmt.Sprintf("DELETE FROM servers WHERE id = %d", r.f.srv2)}, false, "23001", "refused_mails_server_id_fkey"},
		{"pieces", []string{mail(same), piece(0, 28), piece(1, 1<<20+28)}, false, "", ""},
		{"the same piece twice", []string{mail(same), piece(0, 28), piece(0, 28)}, false, "23505", "refused_mail_pieces_pkey"},
		{"piece -1", []string{mail(same), piece(-1, 28)}, false, check, "refused_mail_pieces_n_range"},
		{"a piece too short", []string{mail(same), piece(0, 27)}, false, check, "refused_mail_pieces_sealed_length"},
		{"a piece too long", []string{mail(same), piece(0, 1<<20+29)}, false, check, "refused_mail_pieces_sealed_length"},
		{"a piece of no mail", []string{"INSERT INTO refused_mail_pieces (mail_id, n, sealed) VALUES (999, 0, " + bytes(28) + ")"}, false, "23503", "refused_mail_pieces_mail_id_fkey"},
		{"1 day", one("UPDATE mail_settings SET refused_mail_days = 1"), false, "", ""},
		{"0 days", one("UPDATE mail_settings SET refused_mail_days = 0"), false, check, "mail_settings_refused_mail_days_range"},
		{"90 days", one("UPDATE mail_settings SET refused_mail_days = 90"), false, "", ""},
		{"91 days", one("UPDATE mail_settings SET refused_mail_days = 91"), false, check, "mail_settings_refused_mail_days_range"},
	}
	for _, c := range []struct {
		constraint string
		values     map[string]bool
		set        func(*row, string)
	}{
		{"refused_mails_uid_length", map[string]bool{bytes(15): false, bytes(17): false}, func(m *row, v string) { m.uid = v }},
		{"refused_mails_kek_id_length", map[string]bool{bytes(15): false, bytes(17): false}, func(m *row, v string) { m.kek = v }},
		{"refused_mails_size_range", map[string]bool{"-1": false, "100000000000": true}, func(m *row, v string) { m.size = v }},
		{"refused_mails_reason_check", map[string]bool{"spam": true, "rule": true, "other": false}, func(m *row, v string) { m.reason = v }},
		{"refused_mails_copy_check", map[string]bool{"writing": true, "too_large": true, "full": true, "failed": true, "gone": false}, func(m *row, v string) { m.copy = v }},
		{"refused_mails_details_length", map[string]bool{bytes(27): false, bytes(8220): true, bytes(8221): false}, func(m *row, v string) { m.details = v }},
	} {
		for v, ok := range c.values {
			rc := ruleCase{name: c.constraint + " " + v, stmts: []string{mail(func(m *row) { c.set(m, v) })}}
			if !ok {
				rc.code, rc.constraint = check, c.constraint
			}
			cases = append(cases, rc)
		}
	}
	runRuleCases(t, r.conn, cases)
}

// Down after use, and up again: the mails and the setting are gone.
func TestRefusedMailsDownAndUp(t *testing.T) {
	r := newRefusedFixture(t)
	ctx := context.Background()
	must(t, r.st.WriteRefusedMail(ctx, r.wants(100, store.CopyWriting), pieces(1, 128, io.EOF)))
	_, err := r.st.SetRefusedMailDays(ctx, 60, false, r.now)
	must(t, err)
	must(t, r.st.MigrateDownTo(ctx, 11))
	_, err = r.st.Migrate(ctx)
	must(t, err)
	use, err := r.st.RefusedMailUse(ctx)
	must(t, err)
	if days, err := r.st.RefusedMailDays(ctx); err != nil || days != 30 || use.Mails != 0 {
		t.Errorf("%d days, %d mails (%v) after down and up", days, use.Mails, err)
	}
	r.wants(100, store.CopyWriting)
}

// The commit of a place for a copy does not wait for the disk: whoever comes next
// waits for it (pklnx/nuntius#187). Where no copy follows it is the last commit, so it waits.
func TestReservationDoesNotWaitForTheDisk(t *testing.T) {
	r := newRefusedFixture(t)
	exec := func(sql string) {
		_, err := r.conn.Exec(context.Background(), sql)
		must(t, err)
	}
	exec("CREATE TABLE commits (copy text, wait text)")
	exec("CREATE FUNCTION note() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO commits VALUES (NEW.copy, current_setting('synchronous_commit')); RETURN NEW; END $$")
	exec("CREATE TRIGGER note AFTER INSERT OR UPDATE ON refused_mails FOR EACH ROW EXECUTE FUNCTION note()")
	id := r.wants(100, store.CopyWriting)
	must(t, r.st.WriteRefusedMail(context.Background(), id, pieces(1, 100, io.EOF)))
	r.wants(101, store.CopyTooLarge)
	for state, want := range map[string]string{store.CopyWriting: "off", store.CopyKept: "on", store.CopyTooLarge: "on"} {
		var got string
		must(t, r.conn.QueryRow(context.Background(), "SELECT wait FROM commits WHERE copy = $1", state).Scan(&got))
		if got != want {
			t.Errorf("%s: synchronous_commit is %q, want %q", state, got, want)
		}
	}
}
