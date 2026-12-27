package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/banlist"
	"github.com/pklnx/nuntius/internal/store/db"
)

// banKeep is how long a ban stays in the table after its end.
const banKeep = 30 * 24 * time.Hour

// lateReport is the age from which a report came late: the edge had no control
// for a time. Its ban keeps the hour that the edge gave it, so an outage makes
// no ban longer.
const lateReport = 2 * time.Minute

// BanReport is a ban that an edge made itself. The network is a /32 or a /64.
type BanReport struct {
	ID       string
	Network  netip.Prefix
	Protocol string
	Guesses  int
	Age      time.Duration
}

// ActiveBan is a ban that is not over.
type ActiveBan struct {
	Network netip.Prefix
	Ends    time.Time
}

// Ban is a ban as `ban list` shows it.
type Ban struct {
	Network        netip.Prefix
	Started, Ends  time.Time
	Lifted         *time.Time
	Protocol, Edge string
	Guesses        int
}

func lockBans(ctx context.Context, q *db.Queries) error {
	return q.AdvisoryXactLock(ctx, db.AdvisoryXactLockParams{Class: LockClassBans, Key: 0})
}

// BanExchange is the answer to an edge.
type BanExchange struct {
	Taken  []string // the ids
	Active []ActiveBan
	Full   bool // a report was not taken because there was no room
}

// ExchangeBans takes the reports of an edge and returns the ids of those that
// it took, and the active bans of all edges. The caller has authorized the edge
// and so holds its servers row. The reports that are not taken stay with their
// edge: their network is never banned, or there is no room. An exchange makes
// no new generation and no audit row.
func (t *AgentTx) ExchangeBans(ctx context.Context, serverID int64, reports []BanReport, now time.Time) (BanExchange, error) {
	x := BanExchange{Taken: []string{}}
	q := t.PKI.q
	if err := lockBans(ctx, q); err != nil {
		return x, err
	}
	n, err := q.CountActiveBans(ctx, db.CountActiveBansParams{ServerID: serverID, AtTime: tstz(now)})
	if err != nil {
		return x, err
	}
	for _, r := range reports {
		known, err := q.BanReportKnown(ctx, db.BanReportKnownParams{ServerID: serverID, ReportID: r.ID, Network: r.Network})
		if err != nil {
			return x, err
		}
		if !known.Known {
			if known.Allowed || banlist.Never(r.Network.Addr()) {
				continue
			}
			start := now.Add(-r.Age)
			length, err := banLength(ctx, q, r, start, now)
			if err != nil {
				return x, err
			}
			if length > 0 {
				if n.Total >= banlist.MaxActive || n.OfServer >= banlist.MaxOwn {
					x.Full = true
					continue
				}
				if err := q.InsertBan(ctx, db.InsertBanParams{ServerID: serverID, ReportID: r.ID, Network: r.Network, Protocol: r.Protocol, Guesses: int32(r.Guesses), StartedAt: tstz(start), EndsAt: tstz(start.Add(length))}); err != nil { // #nosec G115 -- the caller checked the range
					return x, err
				}
				n.Total++
				n.OfServer++
			}
		}
		x.Taken = append(x.Taken, r.ID)
	}
	if err := q.PurgeBans(ctx, db.PurgeBansParams{Before: tstz(now.Add(-banKeep)), AtTime: tstz(now)}); err != nil {
		return x, err
	}
	rows, err := q.ActiveBans(ctx, db.ActiveBansParams{AtTime: tstz(now), MaxRows: banlist.MaxActive})
	if err != nil {
		return x, err
	}
	x.Active = make([]ActiveBan, 0, len(rows))
	for _, r := range rows {
		x.Active = append(x.Active, ActiveBan{Network: r.Network, Ends: r.EndsAt.Time})
	}
	return x, nil
}

// banLength is how long a new ban lasts from its start, or 0 if the report
// changes nothing: the network is banned already, the operator removed its ban
// after this one began at the edge, or this one is over.
func banLength(ctx context.Context, q *db.Queries, r BanReport, start, now time.Time) (time.Duration, error) {
	last, err := q.LastBan(ctx, r.Network)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return 0, err
	case last.LiftedAt.Valid:
		if !last.LiftedAt.Time.Before(start) {
			return 0, nil
		}
	case last.EndsAt.Time.After(now):
		return 0, nil
	case r.Age <= lateReport && start.Sub(last.EndsAt.Time) < banlist.Again:
		if last.EndsAt.Time.Sub(last.StartedAt.Time) <= banlist.First {
			return banlist.Second, nil
		}
		return banlist.Longest, nil
	}
	if r.Age >= banlist.First {
		return 0, nil
	}
	return banlist.First, nil
}

// ListBans lists the active bans, the newest first, and with past also those of
// the last 30 days that ended or were removed.
func (s *Store) ListBans(ctx context.Context, past bool, now time.Time) ([]Ban, error) {
	rows, err := db.New(s.pool).ListBans(ctx, db.ListBansParams{WithPast: past, AtTime: tstz(now)})
	if err != nil {
		return nil, err
	}
	out := make([]Ban, 0, len(rows))
	for _, r := range rows {
		b := Ban{Network: r.Network, Started: r.StartedAt.Time, Ends: r.EndsAt.Time, Protocol: r.Protocol, Edge: r.Edge, Guesses: int(r.Guesses)}
		if r.LiftedAt.Valid {
			b.Lifted = &r.LiftedAt.Time
		}
		out = append(out, b)
	}
	return out, nil
}

// RemoveBan ends every active ban that contains network. It makes no new
// generation: the edges learn it with their next exchange.
func (s *Store) RemoveBan(ctx context.Context, network netip.Prefix, now time.Time) error {
	tx, err := s.pool.BeginTx(ctx, readCommitted)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // a no-op after the commit
	q := db.New(tx)
	if err := q.SetLockTimeout(ctx, pgDuration(s.lockTimeout)); err != nil {
		return mapError(err)
	}
	if err := lockBans(ctx, q); err != nil {
		return mapError(err)
	}
	n, err := q.LiftBansOf(ctx, db.LiftBansOfParams{AtTime: tstz(now), Network: network})
	if err != nil {
		return mapError(err)
	}
	if n == 0 {
		return &refusal{ErrNotFound, fmt.Sprintf("no active ban for %s", network)}
	}
	details, err := json.Marshal(map[string]any{"bans": n})
	if err != nil {
		return err
	}
	if err := q.InsertAudit(ctx, db.InsertAuditParams{Actor: s.actor, Action: "ban.remove", Object: network.String(), Details: details}); err != nil {
		return mapError(err)
	}
	if err := q.PurgeAudit(ctx); err != nil {
		return mapError(err)
	}
	return mapError(tx.Commit(ctx))
}

// AllowNetwork says that network is never banned, and ends the active bans
// inside it. It returns how many.
func (s *Store) AllowNetwork(ctx context.Context, network netip.Prefix, now time.Time) (ended int64, err error) {
	err = s.write(ctx, "ban.allow", func(ctx context.Context, q *db.Queries) (audit, error) {
		if err := lockBans(ctx, q); err != nil {
			return audit{}, err
		}
		err := q.InsertBanAllowed(ctx, network)
		if Rule(mapError(err)) == "ban_allowed_networks_pkey" {
			return audit{}, existsf("%s is already never banned", network)
		}
		if err != nil {
			return audit{}, err
		}
		n, err := q.CountBanAllowed(ctx)
		if err != nil {
			return audit{}, err
		}
		if n > banlist.MaxAllowed {
			return audit{}, refusef("the installation has the maximum of %d networks that are never banned: remove some first", banlist.MaxAllowed)
		}
		ended, err = q.LiftBansInside(ctx, db.LiftBansInsideParams{AtTime: tstz(now), Network: network})
		return audit{object: network.String(), details: map[string]any{"bans": ended}}, err
	})
	return ended, err
}

// DisallowNetwork takes network off the list of those that are never banned.
func (s *Store) DisallowNetwork(ctx context.Context, network netip.Prefix) error {
	return s.write(ctx, "ban.disallow", func(ctx context.Context, q *db.Queries) (audit, error) {
		if err := lockBans(ctx, q); err != nil {
			return audit{}, err
		}
		n, err := q.DeleteBanAllowed(ctx, network)
		if err == nil && n == 0 {
			err = &refusal{ErrNotFound, fmt.Sprintf("%s is not on the list of networks that are never banned", network)}
		}
		return audit{object: network.String()}, err
	})
}

// AllowedNetworks lists the networks that are never banned.
func (s *Store) AllowedNetworks(ctx context.Context) ([]netip.Prefix, error) {
	return db.New(s.pool).ListBanAllowed(ctx)
}
