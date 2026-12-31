package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/pklnx/nuntius/internal/store/db"
)

// MailGroup is one group of waiting mail. Oldest is when its oldest mail came, nil
// without mail.
type MailGroup struct {
	Mails  int
	Oldest *time.Time
}

// MailQueue is the waiting mail of an edge at the time Counted: for mailboxes here,
// for other servers, and without a reason yet.
type MailQueue struct {
	Counted                time.Time
	Here, Outside, Untried MailGroup
	// NoConnection is how many of Outside got no connection at all, and Servers to
	// how many different servers there was none.
	NoConnection, Servers int
}

// Signatures is what the filter's clamd said about its virus signatures at the time Asked.
// Made is nil, and Number 0, if it names none.
type Signatures struct {
	Asked      time.Time
	Number     int
	Made       *time.Time
	NewestFail bool // the newest ones do not load, and older ones are in use
	FirstDay   bool // the filter is new, and the first ones are still to be fetched
}

// FilterChecks is what the filter's rspamd wrote at the time Written.
type FilterChecks struct {
	Written      time.Time
	Spam, Normal int        // learned mails
	ValkeyDown   *time.Time // since when filter-valkey does not answer
	// Lists are the block lists that are on; Refused and Silent are some of them.
	Lists, Refused, Silent []string
}

// MailStatus is what a server said last about its mail.
type MailStatus struct {
	Reported time.Time
	// FilterOpen: mail gets to the filter.
	FilterOpen bool
	// FilterSince is since when that is so. A report does not set it.
	FilterSince time.Time
	// Data is the time of the signed data that the edge works with, nil if unknown.
	Data *time.Time
	// Queue is nil without the role edge, or if there are no numbers.
	Queue *MailQueue
	// Both nil without the role filter, or if there are no numbers.
	Signatures *Signatures
	Checks     *FilterChecks
}

// ServerMailStatus is the status of one server; nil before its first report.
type ServerMailStatus struct {
	Server string
	Roles  []string
	Status *MailStatus
}

func timeOrNull(t *time.Time) pgtype.Timestamptz {
	if t == nil {
		return pgtype.Timestamptz{}
	}
	return tstz(*t)
}

// ReportMailStatus replaces what the server said before. The caller has authorized
// it and checked the numbers. It makes no new generation and no audit row.
func (t *AgentTx) ReportMailStatus(ctx context.Context, serverID int64, m MailStatus) error {
	p := db.UpsertMailStatusParams{ServerID: serverID, ReportedAt: tstz(m.Reported), FilterOpen: m.FilterOpen, DataAt: timeOrNull(m.Data)}
	if q := m.Queue; q != nil {
		p.CountedAt = tstz(q.Counted)
		p.HereMails, p.HereOldest = int32(q.Here.Mails), timeOrNull(q.Here.Oldest)             // #nosec G115 -- the caller checked the range
		p.OutsideMails, p.OutsideOldest = int32(q.Outside.Mails), timeOrNull(q.Outside.Oldest) // #nosec G115 -- as above
		p.UntriedMails, p.UntriedOldest = int32(q.Untried.Mails), timeOrNull(q.Untried.Oldest) // #nosec G115 -- as above
		p.NoConnection, p.UnreachedServers = int32(q.NoConnection), int32(q.Servers)           // #nosec G115 -- as above
	}
	if g := m.Signatures; g != nil {
		p.SignaturesAt, p.SignaturesMade, p.SignaturesFail, p.SignaturesFirstDay = tstz(g.Asked), timeOrNull(g.Made), &g.NewestFail, &g.FirstDay
		p.SignaturesNumber = new(int32(g.Number)) // #nosec G115 -- as above
	}
	if c := m.Checks; c != nil {
		p.CheckedAt, p.ValkeyDownSince = tstz(c.Written), timeOrNull(c.ValkeyDown)
		p.LearnedSpam, p.LearnedNormal = new(int32(c.Spam)), new(int32(c.Normal)) // #nosec G115 -- as above
		p.Lists, p.ListsRefused, p.ListsSilent = c.Lists, c.Refused, c.Silent
	}
	return t.PKI.q.UpsertMailStatus(ctx, p)
}

// ListMailStatus lists every joined server with the role edge or filter by its name.
func (s *Store) ListMailStatus(ctx context.Context) ([]ServerMailStatus, error) {
	rows, err := db.New(s.pool).ListMailStatus(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ServerMailStatus, 0, len(rows))
	for _, r := range rows {
		sv := ServerMailStatus{Server: r.Name, Roles: r.Roles}
		if r.Reported {
			sv.Status = &MailStatus{Reported: r.ReportedAt.Time, FilterOpen: *r.FilterOpen, FilterSince: r.FilterSince.Time, Data: optionalTime(r.DataAt)}
			if r.CountedAt.Valid {
				group := func(n *int32, oldest pgtype.Timestamptz) MailGroup { return MailGroup{int(*n), optionalTime(oldest)} }
				sv.Status.Queue = &MailQueue{Counted: r.CountedAt.Time, Here: group(r.HereMails, r.HereOldest), Outside: group(r.OutsideMails, r.OutsideOldest), Untried: group(r.UntriedMails, r.UntriedOldest),
					NoConnection: int(*r.NoConnection), Servers: int(*r.UnreachedServers)}
			}
		}
		if r.SignaturesAt.Valid {
			sv.Status.Signatures = &Signatures{Asked: r.SignaturesAt.Time, Number: int(*r.SignaturesNumber), Made: optionalTime(r.SignaturesMade), NewestFail: *r.SignaturesFail, FirstDay: *r.SignaturesFirstDay}
		}
		if r.CheckedAt.Valid {
			sv.Status.Checks = &FilterChecks{Written: r.CheckedAt.Time, Spam: int(*r.LearnedSpam), Normal: int(*r.LearnedNormal), ValkeyDown: optionalTime(r.ValkeyDownSince),
				Lists: r.Lists, Refused: r.ListsRefused, Silent: r.ListsSilent}
		}
		out = append(out, sv)
	}
	return out, nil
}
