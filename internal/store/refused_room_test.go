package store_test

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// has stores a copy with this reason that arrived so long ago.
func (r *refusedFixture) has(reason string, size int64, age time.Duration) int64 {
	r.t.Helper()
	m := r.mail(size)
	m.Reason, m.ReceivedAt = reason, r.now.Add(-age)
	id, state, _, err := r.st.ReserveRefusedMail(context.Background(), m, r.lim)
	if err != nil || state != store.CopyWriting {
		r.t.Fatalf("%s: %q (%v)", reason, state, err)
	}
	must(r.t, r.st.WriteRefusedMail(context.Background(), id, pieces(1, 128, io.EOF)))
	return id
}

// asks reserves the place for a mail with this reason and wants the state.
func (r *refusedFixture) asks(reason string, size int64, want string) {
	r.t.Helper()
	m := r.mail(size)
	m.Reason = reason
	if _, state, _, err := r.st.ReserveRefusedMail(context.Background(), m, r.lim); err != nil || state != want {
		r.t.Fatalf("a mail of %d, %s: %q (%v), want %q", size, reason, state, err, want)
	}
}

// copies wants exactly these copies with their pieces, and that the others have none.
func (r *refusedFixture) copies(want ...int64) {
	r.t.Helper()
	var got []int64
	must(r.t, r.st.WalkRefusedMails(context.Background(), func(m store.RefusedMail) bool {
		if m.Copy == store.CopyKept {
			got = append(got, m.ID)
		}
		if (m.Copy == store.CopyKept) != (m.Pieces > 0) {
			r.t.Errorf("mail %d is %s with %d pieces", m.ID, m.Copy, m.Pieces)
		}
		return true
	}))
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		r.t.Fatalf("the copies of %v are there, want %v", got, want)
	}
}

// released says that somebody ordered the release of a mail, and what became of it.
func (r *refusedFixture) released(mail int64, state string) {
	r.t.Helper()
	exec(r.t, r.conn, `INSERT INTO refused_mail_releases (mail_id, mailbox_id, state, ordered_at, due_at, ended_at, error, server_id, claim, lease_until)
		SELECT $1, $2, $3, now(), now(), CASE WHEN $3 IN ('done', 'failed', 'unclear') THEN now() END, CASE WHEN $3 = 'failed' THEN 'full' END,
			s.id, CASE WHEN $3 = 'sending' THEN decode(repeat('ab', 16), 'hex') END, CASE WHEN $3 = 'sending' THEN now() + interval '10 minutes' END
		FROM (SELECT CASE WHEN $3 = 'sending' THEN $4::bigint END AS id) s`, mail, r.f.alice, state, r.f.srv2)
}

// The oldest copies with a virus go for a mail without one: only as many as it needs, and
// the data stay. A mail with a virus pushes out nothing.
func TestCopiesWithAVirusMakeRoom(t *testing.T) {
	r := newRefusedFixture(t)
	r.lim = store.RefusedLimits{Copy: 200, Total: 400, Dead: 1000, Mails: 100}
	young := r.has("virus", 100, time.Hour)
	old := r.has("virus", 50, 3*time.Hour)
	next := r.has("virus", 50, 2*time.Hour)
	spam, rule := r.has("spam", 100, 5*time.Hour), r.has("rule", 100, 4*time.Hour)
	r.asks("virus", 1, store.CopyFull)
	r.copies(young, old, next, spam, rule)

	r.asks("spam", 10, store.CopyWriting)
	r.copies(young, next, spam, rule)
	if state, _ := r.state(old); state != store.CopyFull {
		t.Errorf("the copy that went is %q", state)
	}
	r.asks("rule", 40, store.CopyWriting) // the rest of that room
	r.copies(young, next, spam, rule)
	r.asks("spam", 51, store.CopyWriting) // two for one
	r.copies(spam, rule)
	r.asks("spam", 99, store.CopyWriting)
	r.asks("spam", 1, store.CopyFull) // none left
	r.asks("virus", 1, store.CopyFull)
	r.copies(spam, rule)

	entries, err := r.st.ListAudit(context.Background(), 100)
	must(t, err)
	var copies []any
	for _, e := range entries {
		if e.Action == "quarantine.delete" && e.Object == "room" {
			copies = append(copies, e.Details["copies"])
		}
	}
	if !slices.Equal(copies, []any{2.0, 1.0}) {
		t.Errorf("the audit log has %v", copies)
	}
}

// With some room left, only what is missing goes. What went counts as space that is not
// free again yet, so that the clean-up wakes for it.
func TestOnlyTheMissingRoomIsMade(t *testing.T) {
	r := newRefusedFixture(t)
	r.lim = store.RefusedLimits{Copy: 300, Total: 400, Dead: 1000, Mails: 100}
	r.has("virus", 50, 3*time.Hour)
	next, spam := r.has("virus", 50, 2*time.Hour), r.has("spam", 250, time.Hour)
	m := r.mail(60) // 50 are free, 10 are missing
	m.Reason = "spam"
	_, state, use, err := r.st.ReserveRefusedMail(context.Background(), m, r.lim)
	if err != nil || state != store.CopyWriting || use.Dead != 50 {
		t.Errorf("%q with %d bytes not free yet (%v), want 50", state, use.Dead, err)
	}
	r.copies(next, spam)
}

// A copy that is not there, as after a restore without the copies, and one that is still
// being stored are no room.
func TestCopiesThatAreNotThereMakeNoRoom(t *testing.T) {
	for _, state := range []string{store.CopyKept, store.CopyWriting} {
		r := newRefusedFixture(t)
		r.lim = store.RefusedLimits{Copy: 200, Total: 200, Dead: 1000, Mails: 100}
		virus, pieces := r.has("virus", 100, time.Hour), int64(1)
		if state == store.CopyKept {
			exec(t, r.conn, "DELETE FROM refused_mail_pieces WHERE mail_id = $1", virus)
			r.has("spam", 100, time.Hour)
			pieces = 0
		} else {
			exec(t, r.conn, "UPDATE refused_mails SET copy = 'writing' WHERE id = $1", virus)
		}
		r.has("spam", 100, time.Hour)
		r.asks("spam", 100, store.CopyFull)
		if got, n := r.state(virus); got != state || n != pieces {
			t.Errorf("%s with %d pieces became %s with %d", state, pieces, got, n)
		}
	}
}

// If all of them together are too few, none goes.
func TestTooFewCopiesWithAVirusStay(t *testing.T) {
	r := newRefusedFixture(t)
	r.lim = store.RefusedLimits{Copy: 200, Total: 200, Dead: 1000, Mails: 100}
	virus, spam := r.has("virus", 50, time.Hour), r.has("spam", 150, time.Hour)
	r.asks("spam", 51, store.CopyFull)
	r.copies(virus, spam)
	r.asks("spam", 50, store.CopyWriting)
	r.copies(spam)
}

// A mail that was ordered for release keeps its copy, whatever became of the order.
func TestReleasedCopiesDoNotMakeRoom(t *testing.T) {
	for _, state := range []string{store.ReleaseWaiting, store.ReleaseSending, store.ReleaseDone, store.ReleaseFailed, store.ReleaseUnclear} {
		r := newRefusedFixture(t)
		r.lim = store.RefusedLimits{Copy: 200, Total: 200, Dead: 1000, Mails: 100}
		released, other := r.has("virus", 100, 2*time.Hour), r.has("virus", 100, time.Hour)
		r.released(released, state)
		r.asks("spam", 101, store.CopyFull)
		r.copies(released, other)
		r.asks("spam", 100, store.CopyWriting)
		r.copies(released)
	}
}

// Two mails at once: the second one waits, and does not count the room that the first one
// has made for itself.
func TestTwoMailsDoNotShareTheRoom(t *testing.T) {
	r := newRefusedFixture(t)
	r.lim = store.RefusedLimits{Copy: 100, Total: 200, Dead: 1000, Mails: 100}
	r.has("virus", 100, time.Hour)
	spam := r.has("spam", 100, time.Hour)
	ask := func(ctx context.Context, m store.RefusedMail, state *string) error {
		m.Reason = "spam"
		_, s, _, err := r.st.ReserveRefusedMail(ctx, m, r.lim)
		*state = s
		return err
	}
	var one, two string
	m, second := r.mail(100), make(chan error, 1)
	first := r.mail(100)
	resume, done := pauseWrite(t, func(ctx context.Context) error { return ask(ctx, first, &one) })
	go func() { second <- ask(context.Background(), m, &two) }()
	storetest.WaitFor(t, r.conn, second, "the second mail waits", storetest.AdvisoryWaitQuery, int64(store.LockClassRefusedMail))
	resume()
	must(t, result(t, "the first", done))
	must(t, result(t, "the second", second))
	if one != store.CopyWriting || two != store.CopyFull {
		t.Errorf("the first %q, the second %q", one, two)
	}
	r.copies(spam)
}

// The space stays on the disk until a VACUUM. Mail without a virus need not wait for it, up
// to a limit, and above it no copy goes for nothing.
func TestRoomBeforeTheVacuum(t *testing.T) {
	r := newRefusedFixture(t)
	exec(t, r.conn, "ALTER TABLE refused_mail_pieces SET (autovacuum_enabled = false, toast.autovacuum_enabled = false)")
	const piece = 1 << 20
	// A piece on the disk has a little more than its size.
	r.lim = store.RefusedLimits{Copy: 2 * piece, Total: 8 * piece, Dead: 5 * piece, Mails: 100}
	add := func(reason string) int64 {
		t.Helper()
		m := r.mail(2 * piece)
		m.Reason = reason
		id, state, _, err := r.st.ReserveRefusedMail(context.Background(), m, r.lim)
		if err != nil || state != store.CopyWriting {
			t.Fatalf("%s: %q (%v)", reason, state, err)
		}
		must(t, r.st.WriteRefusedMail(context.Background(), id, pieces(2, piece, io.EOF)))
		return id
	}
	virus := []int64{add("virus"), add("virus"), add("virus"), add("virus")}
	one, two := add("spam"), add("spam")
	r.copies(virus[2], virus[3], one, two)
	r.asks("spam", 2*piece, store.CopyFull)
	r.copies(virus[2], virus[3], one, two)
	must(t, r.st.DeleteRefusedMailsByID(context.Background(), []int64{one}))
	r.asks("virus", 1, store.CopyFull) // it gets nothing of the space on top
	if size, limit := r.tableSize(), (r.lim.Total+r.lim.Dead)*13/10; size > limit {
		t.Errorf("the table has %d MiB, want at most %d", size>>20, limit>>20)
	}
	storetest.VacuumUntilFree(t, r.st.VacuumRefusedMails, r.dead)
	three := add("rule")
	four := add("spam")
	r.copies(virus[3], two, three, four)
}

// An order and a mail that needs room, at the same moment.
func TestRoomAndReleaseAtOnce(t *testing.T) {
	ctx := context.Background()
	fixture := func() (*releaseFixture, func(context.Context) error, func() (string, error)) {
		r := newReleaseFixture(t) // its mail has a virus and 100 bytes
		r.lim = store.RefusedLimits{Copy: 100, Total: 100, Dead: 1000, Mails: 100}
		order := func(ctx context.Context) error {
			_, err := r.st.OrderRelease(ctx, store.ReleaseOrder{Mail: r.mail, To: []string{aliceBox}, Find: find}, r.now)
			return err
		}
		m := r.refusedFixture.mail(100)
		m.Reason = "spam"
		return r, order, func() (string, error) {
			_, state, _, err := r.st.ReserveRefusedMail(ctx, m, r.lim)
			return state, err
		}
	}

	// The order holds the mail: nobody waits, and the copy stays.
	r, order, room := fixture()
	resume, done := pauseWrite(t, order)
	if state, err := room(); err != nil || state != store.CopyFull {
		t.Errorf("beside an order: %q (%v)", state, err)
	}
	resume()
	must(t, result(t, "the order", done))
	r.states(aliceBox + " waiting")
	r.copies(r.mail)

	// The order ends after the look for old copies and before they are locked. A lock of the
	// table that waits for the order holds the second step up, but not the first.
	r, order, room = fixture()
	resume, done = pauseWrite(t, order)
	table, asked := make(chan error, 1), make(chan error, 1)
	x, err := pgx.Connect(ctx, r.url)
	must(t, err)
	defer func() { _ = x.Close(ctx) }()
	go func() {
		_, err := x.Exec(ctx, "DO $$ BEGIN LOCK TABLE refused_mails IN EXCLUSIVE MODE; END $$") // free again at once
		table <- err
	}()
	const waiting = "SELECT count(*) >= $1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'"
	storetest.WaitFor(t, r.conn, table, "the lock of the table waits", waiting, 1)
	var state string
	go func() {
		var err error
		state, err = room()
		asked <- err
	}()
	storetest.WaitFor(t, r.conn, asked, "the new mail waits", waiting, 2)
	resume()
	must(t, result(t, "the order", done))
	must(t, result(t, "the lock", table))
	must(t, result(t, "the new mail", asked))
	if state != store.CopyFull {
		t.Errorf("after an order: %q", state)
	}
	r.copies(r.mail)

	// The copy goes first: the order says that there is none.
	r, order, _ = fixture()
	m := r.refusedFixture.mail(100)
	m.Reason = "spam"
	resume, done = pauseWrite(t, func(ctx context.Context) error {
		_, _, _, err := r.st.ReserveRefusedMail(ctx, m, r.lim)
		return err
	})
	ordered := make(chan error, 1)
	go func() { ordered <- order(ctx) }()
	storetest.WaitFor(t, r.conn, ordered, "the order waits", storetest.LockWaitQuery)
	resume()
	must(t, result(t, "the new mail", done))
	if err := result(t, "the order", ordered); !errors.Is(err, store.ErrRefused) {
		t.Errorf("an order for a copy that is gone: %v", err)
	}
	r.states()
}
