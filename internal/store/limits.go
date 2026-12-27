package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store/db"
)

// What one publication can carry. Edges refuse a larger one, and then no
// change reaches any edge, so control refuses the change that would exceed a
// limit. This is the only definition: internal/edgereplica and internal/pki
// take their numbers from here.
const (
	MaxRecords   = 100000
	MaxMailboxes = 20000
	MaxAliases   = 20000
	MaxTargets   = 100
	// MaxCRLEntries is the number of entries of one revocation list.
	MaxCRLEntries = 1024
	// CRLCount is the number of revocation lists in a publication, one for
	// each anchor (pki.Anchors).
	CRLCount = 4
	// MaxRows is what control accepts of the MaxRecords. The rest is kept for
	// the lists, so that a revocation can always be published.
	MaxRows = MaxRecords - CRLCount*MaxCRLEntries
	// MaxDKIMKeys keeps the keys at about 282 KiB of the 704 KiB of an export:
	// enough for 60 domains in the middle of a rotation.
	MaxDKIMKeys = 128
	// MaxExternalTargets is for all aliases together. They also count as
	// targets of their alias and as records.
	MaxExternalTargets = 1000
	// MaxTrustedSenders is for all domains together.
	MaxTrustedSenders = 1000
	// MaxFilterServers counts the servers with the role filter that are not
	// removed.
	MaxFilterServers = 8
	// MaxSendingLimit is the highest number of recipients of any limit.
	MaxSendingLimit = 100000
)

// growth is the kind of row that a change adds.
type growth int

const (
	growsRows growth = iota // a row with no limit of its own
	growsMailboxes
	growsAliases
)

// checkLimits refuses a change that added rows if a limit that it moves
// towards is now exceeded. Every function that inserts a published row calls
// it (or checkTargets) after the insert, in the same transaction. That
// transaction holds the desired-state lock, so no other change can add rows
// between the count and the commit. A change that adds nothing does not call
// it, and so works above a limit too.
func checkLimits(ctx context.Context, q *db.Queries, g growth) error {
	n, err := q.CountPublishedRows(ctx)
	if err != nil {
		return err
	}
	switch {
	case g == growsMailboxes && n.Mailboxes > MaxMailboxes:
		return fmt.Errorf("the installation has the maximum of %d mailboxes, disabled ones included: %w", MaxMailboxes, ErrRefused)
	case g == growsAliases && n.Aliases > MaxAliases:
		return fmt.Errorf("the installation has the maximum of %d aliases, disabled ones included: %w", MaxAliases, ErrRefused)
	}
	if rows := n.Mailboxes + n.Aliases + n.Others; rows > MaxRows {
		return fmt.Errorf("the installation would have %d records, the limit is %d (every group, domain, alias domain, mailbox, alias, alias target, send-as grant, server and store is one): %w", rows, MaxRows, ErrRefused)
	}
	return nil
}

// checkFilterServers refuses one more server with the role filter. The caller
// holds the desired-state lock and has not added the server yet.
func checkFilterServers(ctx context.Context, q *db.Queries) error {
	n, err := q.CountFilterServers(ctx)
	if err != nil {
		return err
	}
	if n >= MaxFilterServers {
		return refusef("there are already %d servers with the role filter", MaxFilterServers)
	}
	return nil
}

// checkTargets is checkLimits for a change that added targets to alias.
func checkTargets(ctx context.Context, q *db.Queries, alias int64, addr Address, g growth) error {
	n, err := q.CountAliasTargets(ctx, alias)
	if err != nil {
		return err
	}
	if n > MaxTargets {
		return fmt.Errorf("alias %s would have %d targets, the limit is %d: %w", addr, n, MaxTargets, ErrRefused)
	}
	return checkLimits(ctx, q, g)
}

// PublicationState tells whether the edges can get the current data.
type PublicationState struct {
	// Published is the time of the last publication, nil before the first.
	Published *time.Time
	// Current is false while a change waits for its publication.
	Current bool
	// Exceeded names every limit that the data exceeds; at most ten aliases.
	// Between MaxRows and MaxRecords a publication still works, so that is no
	// reason.
	Exceeded []string
}

// PublicationState reads the state of the publication for the operator.
func (s *Store) PublicationState(ctx context.Context) (PublicationState, error) {
	q := db.New(s.pool)
	var p PublicationState
	head, err := q.PublicationHead(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrDesiredStateUnavailable
	}
	if err != nil {
		return p, err
	}
	p.Published, p.Current = optionalTime(head.PublishedAt), head.Current
	n, err := q.CountPublishedRows(ctx)
	if err != nil {
		return p, err
	}
	for _, l := range []struct {
		what   string
		n, max int64
	}{{"mailboxes", n.Mailboxes, MaxMailboxes}, {"aliases", n.Aliases, MaxAliases}, {"records", n.Mailboxes + n.Aliases + n.Others, MaxRecords}} {
		if l.n > l.max {
			p.Exceeded = append(p.Exceeded, fmt.Sprintf("%d %s, the limit is %d", l.n, l.what, l.max))
		}
	}
	aliases, err := q.AliasesAboveTargets(ctx, MaxTargets)
	if err != nil {
		return p, err
	}
	for _, a := range aliases {
		addr := Address{Domain: a.DomainName}
		if a.LocalPart != nil {
			addr.LocalPart = *a.LocalPart
		}
		p.Exceeded = append(p.Exceeded, fmt.Sprintf("alias %s has %d targets, the limit is %d", addr, a.Targets, MaxTargets))
	}
	return p, nil
}
