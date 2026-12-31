package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store/db"
)

// The states of the copy of a refused mail.
const (
	CopyWriting  = "writing"
	CopyKept     = "kept"
	CopyTooLarge = "too_large"
	// CopyFull: there was no room, or the copy had a virus and made room for another one.
	CopyFull   = "full"
	CopyFailed = "failed"
)

// RefusedReasons are the kinds of reason for a refusal.
var RefusedReasons = []string{"virus", "spam", "rule"}

// RefusedMail is a mail that the filter refused. Sender, recipients and subject
// are in Details, sealed.
type RefusedMail struct {
	ID         int64
	UID        [16]byte
	KEKID      []byte
	ReceivedAt time.Time
	Size       int64
	ServerID   int64
	Server     string
	Reason     string
	Copy       string
	Details    []byte
	// Pieces is how many pieces of the copy there are.
	Pieces int64
}

// RefusedLimits are the limits of what is kept: the bytes of one copy, the bytes
// of all copies, and the mails. A copy with a virus needs its place in Total together with
// the space that is not free again yet (RefusedUse.Dead). For the others that space can
// come on top, up to Dead: so they need not wait for the space that old copies with a virus
// leave.
type RefusedLimits struct{ Copy, Total, Dead, Mails int64 }

// RefusedUse is what counts towards the limits. Dead is the space of deleted
// copies and broken uploads until the next VACUUM.
type RefusedUse struct{ Mails, Bytes, Dead int64 }

// ErrRefusedMailsFull says that there is no place for one more refused mail,
// not even for the data about it.
var ErrRefusedMailsFull = errors.New("the list of refused mails is full")

// ErrRefusedMailGivenUp says that the clean-up gave an upload up, or that the
// mail is gone, before all of the copy was there.
var ErrRefusedMailGivenUp = errors.New("the copy was given up before it was complete")

// ReserveRefusedMail stores the data about a refused mail and takes the place
// for its copy. The state says what follows: with CopyWriting a call of
// WriteRefusedMail; with CopyTooLarge and CopyFull nothing. If there is no room for a mail
// without a virus, the oldest copies with a virus go, as many as it needs, and only that
// has an audit row.
func (s *Store) ReserveRefusedMail(ctx context.Context, m RefusedMail, lim RefusedLimits) (id int64, state string, use RefusedUse, err error) {
	tx, err := s.pool.BeginTx(ctx, readCommitted)
	if err != nil {
		return 0, "", use, err
	}
	defer func() { _ = tx.Rollback(ctx) }() // a no-op after the commit
	q := db.New(tx)
	if err := q.SetLockTimeout(ctx, pgDuration(s.lockTimeout)); err != nil {
		return 0, "", use, mapError(err)
	}
	if err := q.AdvisoryXactLock(ctx, db.AdvisoryXactLockParams{Class: LockClassRefusedMail, Key: 0}); err != nil {
		return 0, "", use, mapError(err)
	}
	if use, err = refusedUse(ctx, q); err != nil {
		return 0, "", use, err
	}
	state = CopyWriting
	switch {
	case use.Mails >= lim.Mails:
		return 0, "", use, ErrRefusedMailsFull
	case m.Size > lim.Copy:
		state = CopyTooLarge
	case m.Reason == "virus" && use.Bytes+use.Dead+m.Size > lim.Total, use.Bytes+use.Dead+m.Size > lim.Total+lim.Dead:
		state = CopyFull
	case use.Bytes+m.Size > lim.Total:
		freed, err := s.dropVirusCopies(ctx, q, use.Bytes+m.Size-lim.Total)
		if err != nil {
			return 0, "", use, mapError(err)
		}
		if freed == 0 {
			state = CopyFull
		}
		use.Bytes, use.Dead = use.Bytes-freed, use.Dead+freed
	}
	if state == CopyWriting {
		// This commit does not wait for the disk, where up to three uploads write
		// 25 MiB each: everyone after this one would wait for it at the lock above, and
		// an agent of the same server at its row. A crash can lose only a copy that
		// is not complete: the commit of the last piece waits, for this one too.
		if err := q.CommitWithoutWaiting(ctx); err != nil {
			return 0, "", use, mapError(err)
		}
	}
	id, err = q.InsertRefusedMail(ctx, db.InsertRefusedMailParams{Uid: m.UID[:], KekID: m.KEKID, ReceivedAt: tstz(m.ReceivedAt), Size: m.Size, ServerID: m.ServerID, Reason: m.Reason, Copy: state, Details: m.Details})
	if err != nil {
		return 0, "", use, mapError(err)
	}
	if h, ok := ctx.Value(beforeCommitKey{}).(func()); ok {
		h()
	}
	return id, state, use, mapError(tx.Commit(ctx))
}

// dropVirusCopies deletes the oldest copies with a virus that together have at least need
// bytes, and says how many bytes that were. If there are not enough it deletes none. The
// data about the mails stay. Its caller holds LockClassRefusedMail, so the place of the new
// copy counts before anybody else looks for room.
func (s *Store) dropVirusCopies(ctx context.Context, q *db.Queries, need int64) (freed int64, err error) {
	ids, err := q.OldestVirusCopies(ctx, need)
	if err != nil {
		return 0, err
	}
	if ids, err = q.LockCopies(ctx, ids); err != nil {
		return 0, err
	}
	copies, err := q.CopiesWithoutRelease(ctx, ids)
	if err != nil {
		return 0, err
	}
	ids = ids[:0]
	for _, c := range copies {
		ids = append(ids, c.ID)
		freed += c.Size
	}
	if freed < need {
		return 0, nil
	}
	if err := q.DropCopies(ctx, ids); err != nil {
		return 0, err
	}
	details, err := json.Marshal(map[string]any{"copies": len(ids)})
	if err != nil {
		return 0, err
	}
	if err := q.InsertAudit(ctx, db.InsertAuditParams{Actor: s.actor, Action: "quarantine.delete", Object: "room", Details: details}); err != nil {
		return 0, err
	}
	return freed, q.FlushStatistics(ctx)
}

func refusedUse(ctx context.Context, q *db.Queries) (RefusedUse, error) {
	u, err := q.RefusedMailUse(ctx)
	return RefusedUse{Mails: u.Mails, Bytes: u.Bytes, Dead: u.Dead}, err
}

// RefusedMailUse is what counts towards the limits now.
func (s *Store) RefusedMailUse(ctx context.Context) (RefusedUse, error) {
	return refusedUse(ctx, db.New(s.pool))
}

// WriteRefusedMail stores the pieces of the copy that ReserveRefusedMail made
// room for, in one transaction: next gives them one after another, sealed, and
// io.EOF at the end. It may use its buffer again. If anything fails, no piece
// stays and the copy is CopyFailed.
func (s *Store) WriteRefusedMail(ctx context.Context, id int64, next func() ([]byte, error)) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return errors.Join(err, s.failRefusedMail(ctx, db.New(s.pool), id))
	}
	defer conn.Release()
	if err = writePieces(ctx, conn.Conn(), id, next); err == nil {
		return nil
	}
	// On the same connection if it still works: its dead rows count at once.
	q := db.New(conn)
	if conn.Conn().IsClosed() {
		conn.Release()
		q = db.New(s.pool)
	}
	return errors.Join(err, s.failRefusedMail(ctx, q, id))
}

func writePieces(ctx context.Context, conn *pgx.Conn, id int64, next func() ([]byte, error)) error {
	tx, err := conn.BeginTx(ctx, readCommitted)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // a no-op after the commit
	q := db.New(tx)
	for n := int32(0); ; n++ {
		sealed, err := next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if err := q.InsertRefusedMailPiece(ctx, db.InsertRefusedMailPieceParams{MailID: id, N: n, Sealed: sealed}); err != nil {
			return mapError(err)
		}
	}
	changed, err := q.FinishRefusedMail(ctx, db.FinishRefusedMailParams{ID: id, Copy: CopyKept})
	if err != nil {
		return mapError(err)
	}
	if changed == 0 {
		return ErrRefusedMailGivenUp
	}
	return mapError(tx.Commit(ctx))
}

// failRefusedMail works also when ctx has ended. If it fails too, the clean-up
// does the same some minutes later.
func (s *Store) failRefusedMail(ctx context.Context, q *db.Queries, id int64) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_, err := q.FinishRefusedMail(ctx, db.FinishRefusedMailParams{ID: id, Copy: CopyFailed})
	return errors.Join(err, q.FlushStatistics(ctx))
}

// FailUnfinishedRefusedMails gives up the copies that are still being written
// and did not begin within age before now. Those of the future are given up as
// well: the clock was wrong.
func (s *Store) FailUnfinishedRefusedMails(ctx context.Context, now time.Time, age time.Duration) (int64, error) {
	return db.New(s.pool).FailUnfinishedRefusedMails(ctx, db.FailUnfinishedRefusedMailsParams{After: tstz(now.Add(-age)), Before: tstz(now.Add(age))})
}

func refusedMail(r db.RefusedMailRow) RefusedMail {
	m := RefusedMail{ID: r.ID, KEKID: r.KekID, ReceivedAt: r.ReceivedAt.Time, Size: r.Size, ServerID: r.ServerID, Server: r.Server, Reason: r.Reason, Copy: r.Copy, Details: r.Details, Pieces: r.Pieces}
	copy(m.UID[:], r.Uid)
	return m
}

func noRefusedMail(id int64) error {
	return &refusal{ErrNotFound, fmt.Sprintf("no refused mail %d", id)}
}

// RefusedMail is one refused mail.
func (s *Store) RefusedMail(ctx context.Context, id int64) (RefusedMail, error) {
	r, err := db.New(s.pool).RefusedMail(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return RefusedMail{}, noRefusedMail(id)
	}
	return refusedMail(r), err
}

// RefusedMailPiece is piece n of a copy, sealed. No transaction stays open: a
// reader that stands still must not hold up VACUUM.
func (s *Store) RefusedMailPiece(ctx context.Context, id int64, n int) ([]byte, error) {
	sealed, err := db.New(s.pool).RefusedMailPiece(ctx, db.RefusedMailPieceParams{MailID: id, N: int32(n)}) //nolint:gosec // at most 25 pieces
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("piece %d of the refused mail %d: %w", n, id, ErrNotFound)
	}
	return sealed, err
}

// WalkRefusedMails calls visit for the refused mails, the newest first, until
// it returns false. It holds one row at a time: all together can have several
// hundred MiB.
func (s *Store) WalkRefusedMails(ctx context.Context, visit func(RefusedMail) bool) error {
	rows, err := s.pool.Query(ctx, `SELECT m.id, m.uid, m.kek_id, m.received_at, m.size, m.server_id, s.name, m.reason, m.copy, m.details,
	(SELECT count(*) FROM refused_mail_pieces p WHERE p.mail_id = m.id)
FROM refused_mails m JOIN servers s ON s.id = m.server_id ORDER BY m.id DESC`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r db.RefusedMailRow
		if err := rows.Scan(&r.ID, &r.Uid, &r.KekID, &r.ReceivedAt, &r.Size, &r.ServerID, &r.Server, &r.Reason, &r.Copy, &r.Details, &r.Pieces); err != nil {
			return err
		}
		if !visit(refusedMail(r)) {
			break
		}
	}
	rows.Close()
	return rows.Err()
}

// RefusedMailStates counts the refused mails by the state of their copy.
func (s *Store) RefusedMailStates(ctx context.Context) (map[string]int64, error) {
	rows, err := db.New(s.pool).CountRefusedMailCopies(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, r := range rows {
		out[r.Copy] = r.Mails
	}
	return out, nil
}

// LogRefusedMails adds an audit row about refused mails. That of a look comes
// before the look: without the row there is no output.
func (s *Store) LogRefusedMails(ctx context.Context, action, object string, details map[string]any) error {
	return s.direct(ctx, action, func(context.Context, *db.Queries) (audit, error) {
		return audit{object: object, details: details}, nil
	})
}

// RefusedFilter chooses refused mails: those that arrived before a time and,
// if Reason is set, only of this kind.
type RefusedFilter struct {
	Before time.Time
	Reason string
}

// CountRefusedMails counts the mails that DeleteRefusedMails deletes.
func (s *Store) CountRefusedMails(ctx context.Context, f RefusedFilter) (int64, error) {
	return db.New(s.pool).CountRefusedMails(ctx, db.CountRefusedMailsParams{Before: tstz(f.Before), Reason: f.Reason})
}

// refusedBatch is how many mails one transaction deletes.
const refusedBatch = 50

// DeleteRefusedMails deletes the mails of f with their copies, some in each
// transaction, and returns how many, also with an error. The caller adds the
// audit row and frees the space (VacuumRefusedMails). A copy that is still
// being written stays.
func (s *Store) DeleteRefusedMails(ctx context.Context, f RefusedFilter) (deleted int64, err error) {
	for {
		tx, err := s.pool.BeginTx(ctx, readCommitted)
		if err != nil {
			return deleted, err
		}
		n, err := deleteRefusedBatch(ctx, tx, s.lockTimeout, f)
		if err != nil {
			_ = tx.Rollback(ctx)
			return deleted, mapError(err)
		}
		deleted += n
		if n < refusedBatch {
			return deleted, nil
		}
	}
}

func deleteRefusedBatch(ctx context.Context, tx pgx.Tx, timeout time.Duration, f RefusedFilter) (int64, error) {
	q := db.New(tx)
	if err := q.SetLockTimeout(ctx, pgDuration(timeout)); err != nil {
		return 0, err
	}
	n, err := q.DeleteRefusedMails(ctx, db.DeleteRefusedMailsParams{Before: tstz(f.Before), Reason: f.Reason, MaxRows: refusedBatch})
	if err != nil {
		return 0, err
	}
	if err := q.FlushStatistics(ctx); err != nil {
		return 0, err
	}
	return n, tx.Commit(ctx)
}

// DeleteRefusedMailsByID deletes these mails, all of them or none.
func (s *Store) DeleteRefusedMailsByID(ctx context.Context, ids []int64) error {
	ids = slices.Compact(slices.Sorted(slices.Values(ids)))
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		names = append(names, strconv.FormatInt(id, 10))
	}
	object := strings.Join(names, " ")
	if len(object) > 320 { // the bound of the column
		object = "several"
	}
	return s.direct(ctx, "quarantine.delete", func(ctx context.Context, q *db.Queries) (audit, error) {
		for _, id := range ids {
			n, err := q.DeleteRefusedMail(ctx, id)
			if err != nil {
				return audit{}, err
			}
			if n == 0 {
				if _, err := q.RefusedMail(ctx, id); errors.Is(err, pgx.ErrNoRows) {
					return audit{}, noRefusedMail(id)
				}
				return audit{}, refusef("the refused mail %d is being stored right now: try again in a few minutes", id)
			}
		}
		return audit{object: object, details: map[string]any{"ids": ids}}, q.FlushStatistics(ctx)
	})
}

// VacuumRefusedMails makes the space of deleted copies and broken uploads
// usable again. Autovacuum comes too late for that. Reading and writing go on.
func (s *Store) VacuumRefusedMails(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, "VACUUM refused_mail_pieces, refused_mails")
	return err
}

// RefusedMailDays is how many days a refused mail is kept.
func (s *Store) RefusedMailDays(ctx context.Context) (int, error) {
	n, err := db.New(s.pool).RefusedMailDays(ctx)
	return int(n), err
}

// RefusedMailsDue is the time before which a mail that arrived is due.
func RefusedMailsDue(now time.Time, days int) time.Time {
	return now.Add(-time.Duration(days) * 24 * time.Hour)
}

// SetRefusedMailDays sets how many days a refused mail is kept, for the mails
// that are there as well. If some of them are due with it, it changes nothing
// without yes. It returns how many are due.
func (s *Store) SetRefusedMailDays(ctx context.Context, days int, yes bool, now time.Time) (due int64, err error) {
	if days < 1 || days > 90 {
		return 0, refusef("refused mail can be kept for 1 to 90 days, not %d", days)
	}
	stored := int32(days) // here, not in the closure: the check above bounds it
	err = s.direct(ctx, "quarantine.retention", func(ctx context.Context, q *db.Queries) (audit, error) {
		if due, err = q.CountRefusedMails(ctx, db.CountRefusedMailsParams{Before: tstz(RefusedMailsDue(now, days))}); err != nil {
			return audit{}, err
		}
		if due > 0 && !yes {
			return audit{}, errNoChange
		}
		old, err := q.RefusedMailDays(ctx)
		if err != nil {
			return audit{}, err
		}
		return audit{object: strconv.Itoa(days), details: map[string]any{"before": old, "due": due}}, q.SetRefusedMailDays(ctx, stored)
	})
	return due, err
}
