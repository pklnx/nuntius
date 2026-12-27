package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store/db"
)

// Alias delivers to one or more mailboxes of its own group (T4). An
// Address with an empty local part is the domain's catch-all. At commit,
// every alias has at least one target (T6).
type Alias struct {
	ID      int64
	Address Address
	Group   string
	Active  bool
	Targets []Address
	// External are the addresses outside this installation, sorted.
	External  []string
	CreatedAt time.Time
}

// SealSRSKey seals a fresh SRS key as version 1 (secrets.WithSRSKey).
type SealSRSKey func() SecretRow

// NewAlias is an alias to add. Targets are mailbox addresses. External are
// addresses outside; with them SealSRS must be there, and the caller holds the
// bootstrap lock.
type NewAlias struct {
	Address  Address
	Targets  []Address
	External []string
	SealSRS  SealSRSKey
}

// CreateAlias is AddAlias with mailboxes only.
func (s *Store) CreateAlias(ctx context.Context, addr Address, targets []Address) (Alias, error) {
	return s.AddAlias(ctx, NewAlias{Address: addr, Targets: targets})
}

// AddAlias adds an alias. Its address must not be a mailbox (T5,
// address_taken).
func (s *Store) AddAlias(ctx context.Context, n NewAlias) (Alias, error) {
	var a Alias
	addr, targets := n.Address, n.Targets
	err := s.write(ctx, "alias.add", func(ctx context.Context, q *db.Queries) (audit, error) {
		row, err := q.InsertAlias(ctx, db.InsertAliasParams{DomainName: addr.Domain, LocalPart: optional(addr.LocalPart)})
		if errors.Is(err, pgx.ErrNoRows) {
			return audit{}, notFound("domain", addr.Domain)
		}
		if err != nil {
			return audit{}, err
		}
		for _, t := range targets {
			if err := addTarget(ctx, q, row.ID, t); err != nil {
				return audit{}, err
			}
		}
		if err := addExternal(ctx, q, row.ID, addr, n.External, n.SealSRS, 0, "--target"); err != nil {
			return audit{}, err
		}
		if err := checkTargets(ctx, q, row.ID, addr, growsAliases); err != nil {
			return audit{}, err
		}
		a = Alias{ID: row.ID, Address: addr, Active: row.Active, Targets: targets, External: n.External, CreatedAt: row.CreatedAt.Time}
		details := map[string]any{"targets": addressTexts(targets)}
		if len(n.External) > 0 {
			details["external"] = n.External
		}
		return audit{object: addr.String(), details: details}, nil
	})
	return a, err
}

// AliasChange is the change of UpdateAlias. Add and Remove are mailbox
// addresses, AddExternal and RemoveExternal addresses outside; a nil Active is
// kept. SealSRS is as in NewAlias, for AddExternal.
type AliasChange struct {
	Add, Remove                 []Address
	AddExternal, RemoveExternal []string
	SealSRS                     SealSRSKey
	Active                      *bool
}

// UpdateAlias changes the alias addr. Its first statement locks the alias
// row FOR UPDATE, before any target is inserted or deleted, so two
// concurrent updates of one alias queue instead of deadlocking in T6 (C1).
func (s *Store) UpdateAlias(ctx context.Context, addr Address, c AliasChange) error {
	return s.write(ctx, "alias.set", func(ctx context.Context, q *db.Queries) (audit, error) {
		id, err := q.LockAlias(ctx, db.LockAliasParams{DomainName: addr.Domain, LocalPart: optional(addr.LocalPart)})
		if errors.Is(err, pgx.ErrNoRows) {
			return audit{}, notFound("alias", addr.String())
		}
		if err != nil {
			return audit{}, err
		}
		details := map[string]any{}
		if c.Active != nil {
			if err := q.SetAliasActive(ctx, db.SetAliasActiveParams{ID: id, Active: *c.Active}); err != nil {
				return audit{}, err
			}
			details["active"] = *c.Active
		}
		for _, t := range c.Add {
			if err := addTarget(ctx, q, id, t); err != nil {
				return audit{}, err
			}
		}
		for _, t := range c.Remove {
			n, err := q.DeleteAliasTarget(ctx, db.DeleteAliasTargetParams{AliasID: id, DomainName: t.Domain, LocalPart: t.LocalPart})
			if err != nil {
				return audit{}, err
			}
			if n == 0 {
				return audit{}, notFound("alias target", t.String())
			}
		}
		if err := addExternal(ctx, q, id, addr, c.AddExternal, c.SealSRS, len(c.RemoveExternal), "--add-target"); err != nil {
			return audit{}, err
		}
		for _, t := range c.RemoveExternal {
			n, err := q.DeleteExternalTarget(ctx, db.DeleteExternalTargetParams{AliasID: id, Address: t})
			if err != nil {
				return audit{}, err
			}
			if n == 0 {
				return audit{}, notFound("outside target", t)
			}
		}
		// Every Add is a new row and every Remove a deleted one, so an
		// update that does not grow the alias passes above a limit too.
		if len(c.Add)+len(c.AddExternal) > len(c.Remove)+len(c.RemoveExternal) {
			if err := checkTargets(ctx, q, id, addr, growsRows); err != nil {
				return audit{}, err
			}
		}
		if len(c.Add) > 0 {
			details["add"] = addressTexts(c.Add)
		}
		if len(c.Remove) > 0 {
			details["remove"] = addressTexts(c.Remove)
		}
		if len(c.AddExternal) > 0 {
			details["add_external"] = c.AddExternal
		}
		if len(c.RemoveExternal) > 0 {
			details["remove_external"] = c.RemoveExternal
		}
		return audit{object: addr.String(), details: details}, nil
	})
}

func addTarget(ctx context.Context, q *db.Queries, alias int64, t Address) error {
	n, err := q.InsertAliasTarget(ctx, db.InsertAliasTargetParams{AliasID: alias, DomainName: t.Domain, LocalPart: t.LocalPart})
	if err != nil {
		return err
	}
	if n == 0 {
		return notFound("mailbox", t.String())
	}
	return nil
}

// addExternal adds outside addresses to the alias addr. Whether an address is
// outside, and that sending is on, are rules of the commands: the edge's file
// checks only the form of an address. The first outside target of the
// installation makes the SRS key. removes is how many outside targets the same
// change takes away later. targetOption is the command's option for a mailbox.
func addExternal(ctx context.Context, q *db.Queries, alias int64, addr Address, addresses []string, seal SealSRSKey, removes int, targetOption string) error {
	if len(addresses) == 0 {
		return nil
	}
	if addr.LocalPart == "" {
		return refusef("a catch-all cannot lead outside")
	}
	d, err := sendingDomain(ctx, q, addr.Domain)
	if err != nil {
		return err
	}
	if !d.Sending {
		return refusef("sending is off for %s: an alias can lead outside only when it is on", addr.Domain)
	}
	settings, err := mailSettings(ctx, q)
	if err != nil {
		return err
	}
	for _, address := range addresses {
		_, domain, _ := strings.Cut(address, "@")
		if domain == settings.MailName {
			return refusef("%s is at the mail name of this installation, which has no mailboxes", address)
		}
		_, err := q.MailDomain(ctx, domain)
		if err == nil {
			return refusef("%s is in a domain of this installation: use %s", address, targetOption)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		err = q.InsertExternalTarget(ctx, db.InsertExternalTargetParams{AliasID: alias, Address: address})
		if Rule(mapError(err)) == "alias_external_targets_pkey" {
			return existsf("alias %s already leads to %s", addr, address)
		}
		if err != nil {
			return err
		}
	}
	n, err := q.CountExternalTargets(ctx)
	if err != nil {
		return err
	}
	if n -= int64(removes); n > MaxExternalTargets {
		return refusef("the installation would have %d outside targets, the limit is %d", n, MaxExternalTargets)
	}
	_, err = q.LatestSRSKey(ctx)
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if seal == nil {
		return errors.New("an outside target needs a sealed SRS key")
	}
	return insertMailSecret(ctx, q, seal())
}

// AliasFilter selects aliases; an empty field matches all.
type AliasFilter struct {
	Domain, Group string
}

// ListAliases lists the aliases that f selects with their targets, by
// address (a domain's catch-all first); the targets are sorted.
func (s *Store) ListAliases(ctx context.Context, f AliasFilter) ([]Alias, error) {
	q := db.New(s.pool)
	rows, err := q.ListAliases(ctx, db.ListAliasesParams{DomainName: optional(f.Domain), GroupName: optional(f.Group)})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return []Alias{}, nil
	}
	out := make([]Alias, 0, len(rows))
	index := make(map[int64]int, len(rows))
	ids := make([]int64, 0, len(rows))
	for _, r := range rows {
		a := Alias{ID: r.ID, Address: Address{Domain: r.DomainName}, Group: r.GroupName, Active: r.Active, CreatedAt: r.CreatedAt.Time}
		if r.LocalPart != nil {
			a.Address.LocalPart = *r.LocalPart
		}
		index[r.ID] = len(out)
		ids = append(ids, r.ID)
		out = append(out, a)
	}
	targets, err := q.ListAliasTargets(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, t := range targets {
		a := &out[index[t.AliasID]]
		a.Targets = append(a.Targets, Address{LocalPart: t.LocalPart, Domain: t.DomainName})
	}
	external, err := q.ListExternalTargets(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, t := range external {
		a := &out[index[t.AliasID]]
		a.External = append(a.External, t.Address)
	}
	return out, nil
}

func addressTexts(as []Address) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.String())
	}
	return out
}
