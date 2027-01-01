package store

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/pklnx/nuntius/internal/store/db"
)

// The release of refused mail (pklnx/nuntius#167): the operator orders it, one row for
// each mailbox, and an edge asks for it, gets it for some minutes and reports what became
// of it. Each mailbox has its own result, so a repetition goes only where the mail is
// missing.

// The states of a release to one mailbox.
const (
	ReleaseWaiting = "waiting"
	ReleaseSending = "sending"
	ReleaseDone    = "done"
	ReleaseFailed  = "failed"
	// ReleaseUnclear: the mail went out and nothing says that it did not arrive.
	ReleaseUnclear = "unclear"
)

// Why a try did not reach a mailbox.
const (
	ReleaseFull    = "full"    // the mailbox is full
	ReleaseStore   = "store"   // its store cannot be reached
	ReleaseRefused = "refused" // its store refused the mail
	ReleaseEdge    = "edge"    // the edge could not finish
	ReleaseOff     = "off"     // the mailbox is switched off
	ReleaseCopy    = "copy"    // the copy is damaged or gone
)

const (
	// ReleaseLease is how long a try belongs to its edge. It is above everything that
	// an edge does for one mail together (internal/agent/refused.go).
	ReleaseLease = 10 * time.Minute
	// MaxReleaseMailboxes bounds one mail.
	MaxReleaseMailboxes = 100
	// MaxOpenReleases bounds all that are not over.
	MaxOpenReleases = 1000
)

// releaseRetry is the time before each further try. After the last one a release ends.
var releaseRetry = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

// maxUnknown is how often a mail goes out to a mailbox without an answer: once, and once
// more. So it arrives twice at most.
const maxUnknown = 2

// Release is what became of a refused mail for one mailbox.
type Release struct {
	MailboxID int64
	Address   string
	State     string
	Tries     int
	// Unknown is how often it went out without an answer.
	Unknown int
	Ordered time.Time
	// Due is when the next try can begin.
	Due time.Time
	// Ended is zero while the release is open.
	Ended time.Time
	// Cause is why the last try failed, or empty.
	Cause string
}

// Open says that the release goes on by itself.
func (r Release) Open() bool { return r.State == ReleaseWaiting || r.State == ReleaseSending }

// Releases are the releases of a refused mail, by address. A try whose time is over counts
// as waiting: the next edge that asks takes it.
func (s *Store) Releases(ctx context.Context, mail int64, now time.Time) ([]Release, error) {
	return releases(ctx, db.New(s.pool), mail, now)
}

func releases(ctx context.Context, q *db.Queries, mail int64, now time.Time) ([]Release, error) {
	rows, err := q.ListReleases(ctx, mail)
	if err != nil {
		return nil, err
	}
	out := make([]Release, 0, len(rows))
	for _, r := range rows {
		v := Release{MailboxID: r.MailboxID, Address: r.Address, State: r.State, Tries: int(r.Tries), Unknown: int(r.Unknown), Ordered: r.OrderedAt.Time, Due: r.DueAt.Time, Ended: r.EndedAt.Time}
		if r.Error != nil {
			v.Cause = *r.Error
		}
		if v.State == ReleaseSending && !r.LeaseUntil.Time.After(now) {
			v.State = ReleaseWaiting
		}
		out = append(out, v)
	}
	return out, nil
}

// Recipients looks up whom an address leads to now, in the transaction of an order. It is
// a Directory of internal/edgereplica, whose lookups have no error: the first one stays.
type Recipients struct {
	ctx context.Context
	q   *db.Queries
	err error
}

func (r *Recipients) failed(err error) bool {
	if err != nil && !errors.Is(err, pgx.ErrNoRows) && r.err == nil {
		r.err = err
	}
	return err != nil || r.err != nil
}

// Domain is the domain of this name or alias domain, and whether its mail is taken.
func (r *Recipients) Domain(name string) (int64, bool) {
	d, err := r.q.RecipientDomain(r.ctx, name)
	if r.failed(err) {
		return 0, false
	}
	return d.ID, d.Active
}

// Mailbox is a mailbox, also a disabled one.
func (r *Recipients) Mailbox(domain int64, local string) int64 {
	id, err := r.q.RecipientMailbox(r.ctx, db.RecipientMailboxParams{DomainID: domain, LocalPart: local})
	if r.failed(err) {
		return 0
	}
	return id
}

// Alias is an alias; an empty local part is the catch-all.
func (r *Recipients) Alias(domain int64, local string) (int64, bool) {
	arg := db.RecipientAliasParams{DomainID: domain}
	if local != "" {
		arg.LocalPart = &local
	}
	a, err := r.q.RecipientAlias(r.ctx, arg)
	if r.failed(err) {
		return 0, false
	}
	return a.ID, a.Active
}

// ReleaseOrder is the operator's order for one refused mail.
type ReleaseOrder struct {
	Mail int64
	// To are the recipients that the mail had, and Find says whom one of them leads to
	// now: a mailbox or an alias, or 0 for none.
	To   []string
	Find func(*Recipients, string) (mailbox, alias int64)
	// Again also delivers to the mailboxes that have the mail, or may have it.
	Again bool
	// Virus is for the audit row: the operator knows that the mail has one.
	Virus bool
}

// ReleaseOrdered is what an order did.
type ReleaseOrdered struct {
	// Mailboxes are those that the recipients lead to, with what holds for them now.
	Mailboxes []Release
	// New is how many of them the order began. With 0 it changed nothing.
	New int
	// Outside are the targets that are not here. They get nothing.
	Outside []string
}

// OrderRelease orders the delivery of a refused mail to the mailboxes here that its
// recipients lead to now. The audit row with their addresses is part of it, so without the
// row there is no delivery. A mailbox to which the mail is on its way gets no second one.
func (s *Store) OrderRelease(ctx context.Context, o ReleaseOrder, now time.Time) (out ReleaseOrdered, err error) {
	err = s.direct(ctx, "quarantine.release", func(ctx context.Context, q *db.Queries) (audit, error) {
		if err := q.AdvisoryXactLock(ctx, db.AdvisoryXactLockParams{Class: LockClassRelease, Key: 0}); err != nil {
			return audit{}, err
		}
		if state, err := q.LockRefusedMail(ctx, o.Mail); errors.Is(err, pgx.ErrNoRows) {
			return audit{}, noRefusedMail(o.Mail)
		} else if err != nil {
			return audit{}, err
		} else if state != CopyKept { // it can have made room just now
			return audit{}, refusef("there is no copy of mail %d, so it cannot be released", o.Mail)
		}
		boxes, outside, err := mailboxesOf(ctx, q, o)
		if err != nil {
			return audit{}, err
		}
		out.Outside = outside
		if len(boxes) == 0 {
			return audit{}, errNoChange
		}
		if len(boxes) > MaxReleaseMailboxes {
			return audit{}, refusef("the recipients of the mail %d lead to %d mailboxes, more than the %d that one release can reach. Nothing was released", o.Mail, len(boxes), MaxReleaseMailboxes)
		}
		before, err := releases(ctx, q, o.Mail, now)
		if err != nil {
			return audit{}, err
		}
		for _, r := range before {
			if r.Open() || !o.Again && r.State != ReleaseFailed {
				delete(boxes, r.MailboxID)
			}
		}
		ids := slices.Sorted(maps.Keys(boxes))
		if len(ids) > 0 {
			open, err := q.CountOpenReleases(ctx)
			if err != nil {
				return audit{}, err
			}
			if open+int64(len(ids)) > MaxOpenReleases {
				return audit{}, refusef("%d deliveries of released mail are still open, and at most %d can be. Nothing was released: try again when some have ended", open, MaxOpenReleases)
			}
		}
		addresses := make([]string, 0, len(ids))
		for _, id := range ids {
			if _, err := q.OrderRelease(ctx, db.OrderReleaseParams{MailID: o.Mail, MailboxID: id, Now: tstz(now), Forget: o.Again}); err != nil {
				return audit{}, err
			}
			addresses = append(addresses, boxes[id])
		}
		out.New = len(ids)
		if out.Mailboxes, err = releases(ctx, q, o.Mail, now); err != nil {
			return audit{}, err
		}
		if out.New == 0 {
			return audit{}, errNoChange
		}
		slices.Sort(addresses)
		return audit{object: strconv.FormatInt(o.Mail, 10), details: map[string]any{"mailboxes": addresses, "again": o.Again, "virus": o.Virus}}, nil
	})
	if err != nil {
		return ReleaseOrdered{}, err
	}
	return out, nil
}

// mailboxesOf are the active mailboxes here that the recipients lead to now, and the
// addresses outside.
func mailboxesOf(ctx context.Context, q *db.Queries, o ReleaseOrder) (boxes map[int64]string, outside []string, err error) {
	boxes = map[int64]string{}
	look := &Recipients{ctx: ctx, q: q}
	for _, to := range o.To {
		mailbox, alias := o.Find(look, to)
		if look.err != nil {
			return nil, nil, look.err
		}
		if mailbox == 0 && alias == 0 {
			continue
		}
		found, err := q.ActiveMailboxes(ctx, db.ActiveMailboxesParams{MailboxID: mailbox, AliasID: alias})
		if err != nil {
			return nil, nil, err
		}
		for _, m := range found {
			boxes[m.ID] = m.Address
		}
		more, err := q.OutsideTargets(ctx, alias)
		if err != nil {
			return nil, nil, err
		}
		outside = append(outside, more...)
	}
	slices.Sort(outside)
	return boxes, slices.Compact(outside), nil
}

// ReleaseTarget is a mailbox of a try.
type ReleaseTarget struct {
	MailboxID int64
	Address   string
}

// ExpireReleases ends the tries whose edge did not report in time. A mail whose last piece
// the edge got may have arrived. If there were any, the transaction must end before
// ClaimRelease: only here one locks several mails, in their order.
func (t *AgentTx) ExpireReleases(ctx context.Context, now time.Time) (some bool, err error) {
	q := db.New(t.tx)
	mails, err := q.ExpiredReleases(ctx, tstz(now))
	if err != nil {
		return false, err
	}
	for _, mail := range mails {
		if _, err := q.LockRefusedMail(ctx, mail); errors.Is(err, pgx.ErrNoRows) {
			continue
		} else if err != nil {
			return false, err
		}
		rows, err := q.ExpiredClaims(ctx, db.ExpiredClaimsParams{MailID: mail, Now: tstz(now)})
		if err != nil {
			return false, err
		}
		for _, r := range rows {
			result := ReleaseResult{MailboxID: r.MailboxID, State: ReleaseFailed, Cause: ReleaseEdge}
			if r.LastPiece {
				result = ReleaseResult{MailboxID: r.MailboxID, State: ReleaseUnclear}
			}
			if err := endTry(ctx, q, mail, r.Tries, r.Unknown, result, now); err != nil {
				return false, err
			}
		}
	}
	return len(mails) > 0, nil
}

// ClaimRelease gives the mail that waits longest to a server for ReleaseLease, for all of
// its mailboxes that are due. claim is the secret name of the try. A mailbox that is
// switched off meanwhile gets nothing. ok is false if there was nothing to give, and more
// says that the next call may find something.
func (t *AgentTx) ClaimRelease(ctx context.Context, server int64, claim [16]byte, now time.Time) (m RefusedMail, to []ReleaseTarget, more bool, err error) {
	q := db.New(t.tx)
	mail, err := q.DueRelease(ctx, tstz(now))
	if errors.Is(err, pgx.ErrNoRows) {
		return m, nil, false, nil
	}
	if err != nil {
		return m, nil, false, err
	}
	if _, err := q.LockRefusedMail(ctx, mail); errors.Is(err, pgx.ErrNoRows) {
		return m, nil, true, nil
	} else if err != nil {
		return m, nil, false, err
	}
	if _, err := q.EndReleasesOfClosedMailboxes(ctx, db.EndReleasesOfClosedMailboxesParams{MailID: mail, Now: tstz(now)}); err != nil {
		return m, nil, false, err
	}
	n, err := q.ClaimReleases(ctx, db.ClaimReleasesParams{MailID: mail, ServerID: &server, Claim: claim[:], LeaseUntil: tstz(now.Add(ReleaseLease)), Now: tstz(now)})
	if err != nil || n == 0 {
		return m, nil, err == nil, err
	}
	rows, err := q.ClaimedMailboxes(ctx, claim[:])
	if err != nil {
		return m, nil, false, err
	}
	for _, r := range rows {
		to = append(to, ReleaseTarget{r.MailboxID, r.Address})
	}
	r, err := q.RefusedMail(ctx, mail)
	return refusedMail(r), to, false, err
}

// ReleasePiece is a sealed piece of the mail of a try, only for the server that has it now.
// ErrNotFound is the answer to every other question. n counts from 0, and last is the
// number of the mail's last piece: who got it may have delivered the mail.
func (t *AgentTx) ReleasePiece(ctx context.Context, server int64, claim [16]byte, n int, last func(RefusedMail) int, now time.Time) (RefusedMail, []byte, error) {
	q := db.New(t.tx)
	arg := db.ClaimedMailParams{Claim: claim[:], ServerID: &server, Now: tstz(now)}
	mail, err := q.ClaimedMail(ctx, arg)
	if err == nil {
		_, err = q.LockRefusedMail(ctx, mail)
	}
	if err == nil {
		_, err = q.ClaimedMail(ctx, arg) // again: a report may have ended the try
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return RefusedMail{}, nil, ErrNotFound
	}
	if err != nil {
		return RefusedMail{}, nil, err
	}
	r, err := q.RefusedMail(ctx, mail)
	if err != nil {
		return RefusedMail{}, nil, err
	}
	m := refusedMail(r)
	if n > last(m) {
		return m, nil, ErrNotFound
	}
	sealed, err := q.RefusedMailPiece(ctx, db.RefusedMailPieceParams{MailID: mail, N: int32(n)}) //nolint:gosec // at most the last one
	if errors.Is(err, pgx.ErrNoRows) {
		return m, nil, nil // the copy is damaged
	}
	if err == nil && n == last(m) {
		err = q.MarkLastPiece(ctx, claim[:])
	}
	return m, sealed, err
}

// ReleaseResult is what became of a try for one mailbox: ReleaseDone, ReleaseFailed with
// its cause, or ReleaseUnclear if the store's answer did not come.
type ReleaseResult struct {
	MailboxID int64
	State     string
	Cause     string
}

// ReportRelease takes the results of a try. "It arrived" counts at any time, also after
// another edge took the mail. The others count only while the try is the current one, so a
// late one never touches the try of another edge.
func (t *AgentTx) ReportRelease(ctx context.Context, claim [16]byte, results []ReleaseResult, now time.Time) error {
	q := db.New(t.tx)
	mail, err := q.MailOfClaim(ctx, claim[:])
	if err == nil {
		_, err = q.LockRefusedMail(ctx, mail)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // the mail is deleted, or the operator ordered it again
	}
	if err != nil {
		return err
	}
	rows, err := q.ReleaseOfClaim(ctx, db.ReleaseOfClaimParams{MailID: mail, Claim: claim[:]})
	if err != nil {
		return err
	}
	for _, r := range rows {
		i := slices.IndexFunc(results, func(x ReleaseResult) bool { return x.MailboxID == r.MailboxID })
		if i < 0 {
			continue
		}
		current := r.State == ReleaseSending && bytes.Equal(r.Claim, claim[:])
		if !current && (results[i].State != ReleaseDone || r.State == ReleaseDone) {
			continue
		}
		if err := endTry(ctx, q, mail, r.Tries, r.Unknown, results[i], now); err != nil {
			return err
		}
	}
	return nil
}

// endTry writes the result of a try and says whether there is another one.
func endTry(ctx context.Context, q *db.Queries, mail int64, tries, unknown int32, r ReleaseResult, now time.Time) error {
	arg := db.EndTryParams{MailID: mail, MailboxID: r.MailboxID, State: ReleaseDone, Unknown: unknown, EndedAt: tstz(now)}
	if r.State != ReleaseDone {
		if r.State == ReleaseUnclear {
			arg.Unknown++
		} else {
			arg.Error = ptr(cmp.Or(r.Cause, ReleaseEdge))
		}
		switch {
		case arg.Unknown < maxUnknown && int(tries) <= len(releaseRetry):
			arg.State, arg.EndedAt = ReleaseWaiting, pgtype.Timestamptz{}
			arg.DueAt = tstz(now.Add(releaseRetry[max(tries, 1)-1]))
		case arg.Unknown > 0:
			arg.State = ReleaseUnclear
		default:
			arg.State = ReleaseFailed
		}
	}
	return q.EndTry(ctx, arg)
}

// FailReleases ends the open releases of a mail whose copy cannot be read.
func (t *AgentTx) FailReleases(ctx context.Context, mail int64, now time.Time) error {
	q := db.New(t.tx)
	if _, err := q.LockRefusedMail(ctx, mail); errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	return q.FailReleasesOfMail(ctx, db.FailReleasesOfMailParams{MailID: mail, Now: tstz(now)})
}

// FiltersWithoutQuarantine are the servers whose filter has no certificate for the way to
// the quarantine now: they refuse mail, and no copy of it arrives.
func (s *Store) FiltersWithoutQuarantine(ctx context.Context, now time.Time) ([]string, error) {
	return db.New(s.pool).FiltersWithoutQuarantine(ctx, tstz(now))
}
