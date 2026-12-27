package store

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store/db"
)

// The data for sending to the internet (pklnx/nuntius#159). A private key is a
// sealed row of control_secrets: it comes in sealed, through a callback that
// gets the name it must be sealed under, and it never leaves here.

// The states of a DKIM key: made, in use, and replaced by another one.
const (
	DKIMNew    = "new"
	DKIMActive = "active"
	DKIMOld    = "old"
)

const (
	// DKIMKeep is how long the DNS record of a replaced key must stay: mail
	// signed with it can be on its way for some days.
	DKIMKeep = 14 * 24 * time.Hour
	// SRSKeep is the least time between two SRS keys: an address counts for 21
	// days, and only the last two keys are kept.
	SRSKeep = 22 * 24 * time.Hour
	// SRSSecretName is the SRS key's name in control_secrets.
	SRSSecretName = "srs"
)

// DKIMSecretName is the name in control_secrets of the DKIM key id.
func DKIMSecretName(id int64) string { return "dkim/" + strconv.FormatInt(id, 10) }

// DKIMKey is a DKIM key without its private part.
type DKIMKey struct {
	ID       int64
	Selector string
	State    string
	// Public is the public key in DER (SPKI).
	Public      []byte
	CreatedAt   time.Time
	ActivatedAt *time.Time
	ReplacedAt  *time.Time
}

// SendingDomain is a domain or an alias domain with its switch for sending and
// its DKIM keys: the new one, the active one, then the old ones.
type SendingDomain struct {
	Name    string
	Alias   bool
	Sending bool
	Keys    []DKIMKey

	id int64
}

// Key is the key with the selector, nil without one.
func (d SendingDomain) Key(selector string) *DKIMKey {
	for i := range d.Keys {
		if d.Keys[i].Selector == selector {
			return &d.Keys[i]
		}
	}
	return nil
}

// Active is the key in use, nil without one.
func (d SendingDomain) Active() *DKIMKey {
	for i := range d.Keys {
		if d.Keys[i].State == DKIMActive {
			return &d.Keys[i]
		}
	}
	return nil
}

// owner is the domain id and the alias domain id for the queries; one is nil.
func (d SendingDomain) owner() (domain, aliasDomain *int64) {
	if d.Alias {
		return nil, &d.id
	}
	return &d.id, nil
}

func sendingDomain(ctx context.Context, q *db.Queries, name string) (SendingDomain, error) {
	row, err := q.MailDomain(ctx, name)
	if errors.Is(err, pgx.ErrNoRows) {
		return SendingDomain{}, notFound("domain", name)
	}
	if err != nil {
		return SendingDomain{}, err
	}
	d := SendingDomain{Name: name, Alias: row.IsAlias, Sending: row.Sending, id: row.ID}
	domain, aliasDomain := d.owner()
	keys, err := q.ListDKIMKeys(ctx, db.ListDKIMKeysParams{DomainID: domain, AliasDomainID: aliasDomain})
	if err != nil {
		return SendingDomain{}, err
	}
	for _, k := range keys {
		d.Keys = append(d.Keys, DKIMKey{
			ID: k.ID, Selector: k.Selector, State: k.State, Public: k.Public,
			CreatedAt: k.CreatedAt.Time, ActivatedAt: optionalTime(k.ActivatedAt), ReplacedAt: optionalTime(k.ReplacedAt),
		})
	}
	return d, nil
}

// SendingDomain reads the domain or alias domain name.
func (s *Store) SendingDomain(ctx context.Context, name string) (SendingDomain, error) {
	return sendingDomain(ctx, db.New(s.pool), name)
}

func insertMailSecret(ctx context.Context, q *db.Queries, r SecretRow) error {
	return q.InsertMailSecret(ctx, db.InsertMailSecretParams{Name: r.Name, Version: int32(r.Version), Public: r.Public, KekID: r.KEKID, Sealed: r.Sealed}) //nolint:gosec // the callers check the range
}

// AddDKIMKey adds a new key for the domain or alias domain name. seal gets the
// name that the key must be sealed under and returns version 1 of it. Both rows
// are one transaction. The caller holds the bootstrap lock.
func (s *Store) AddDKIMKey(ctx context.Context, name, selector string, seal func(secretName string) SecretRow) (DKIMKey, error) {
	var key DKIMKey
	err := s.write(ctx, "dkim.add", func(ctx context.Context, q *db.Queries) (audit, error) {
		d, err := sendingDomain(ctx, q, name)
		if err != nil {
			return audit{}, err
		}
		if d.Key(selector) != nil {
			return audit{}, existsf("%s already has a key %s: choose another name with --selector", name, selector)
		}
		if len(d.Keys) > 0 && d.Keys[0].State == DKIMNew {
			old := d.Keys[0].Selector
			return audit{}, refusef("%s already has the new key %s: activate it, or delete it with nuntius dkim retire %s --selector %s", name, old, name, old)
		}
		n, err := q.CountDKIMKeys(ctx)
		if err != nil {
			return audit{}, err
		}
		if n >= MaxDKIMKeys {
			return audit{}, refusef("the installation has the maximum of %d DKIM keys: retire old ones first", MaxDKIMKeys)
		}
		id, err := q.NextDKIMKeyID(ctx)
		if err != nil {
			return audit{}, err
		}
		r := seal(DKIMSecretName(id))
		if err := insertMailSecret(ctx, q, r); err != nil {
			return audit{}, err
		}
		domain, aliasDomain := d.owner()
		if err := q.InsertDKIMKey(ctx, db.InsertDKIMKeyParams{ID: id, DomainID: domain, AliasDomainID: aliasDomain, Selector: selector}); err != nil {
			return audit{}, err
		}
		key = DKIMKey{ID: id, Selector: selector, State: DKIMNew, Public: r.Public}
		return audit{object: name, details: map[string]any{"selector": selector}}, nil
	})
	return key, err
}

func missingKey(d SendingDomain, selector string) error {
	return notFound("DKIM key", selector+" of "+d.Name)
}

// ActivateDKIMKey puts the key into use, a new one or an old one, and makes the
// key that was in use an old one. It returns the domain as it was before.
func (s *Store) ActivateDKIMKey(ctx context.Context, name, selector string, now time.Time) (SendingDomain, error) {
	var before SendingDomain
	err := s.write(ctx, "dkim.activate", func(ctx context.Context, q *db.Queries) (audit, error) {
		var err error
		if before, err = sendingDomain(ctx, q, name); err != nil {
			return audit{}, err
		}
		key, active := before.Key(selector), before.Active()
		if key == nil {
			return audit{}, missingKey(before, selector)
		}
		if key == active {
			return audit{}, errNoChange
		}
		details := map[string]any{"selector": selector}
		if active != nil {
			if err := q.ReplaceDKIMKey(ctx, db.ReplaceDKIMKeyParams{ID: active.ID, AtTime: tstz(now)}); err != nil {
				return audit{}, err
			}
			details["replaced"] = active.Selector
		}
		if err := q.ActivateDKIMKey(ctx, db.ActivateDKIMKeyParams{ID: key.ID, AtTime: tstz(now)}); err != nil {
			return audit{}, err
		}
		return audit{object: name, details: details}, nil
	})
	return before, err
}

// RetireDKIMKey deletes the key, its row and its sealed private part, in one
// transaction, and returns what it was. A key that was replaced less than
// DKIMKeep ago needs force. The key in use cannot go while sending is on.
func (s *Store) RetireDKIMKey(ctx context.Context, name, selector string, force bool, now time.Time) (DKIMKey, error) {
	var key DKIMKey
	err := s.write(ctx, "dkim.retire", func(ctx context.Context, q *db.Queries) (audit, error) {
		d, err := sendingDomain(ctx, q, name)
		if err != nil {
			return audit{}, err
		}
		k := d.Key(selector)
		if k == nil {
			return audit{}, missingKey(d, selector)
		}
		key = *k
		if k.State == DKIMActive && d.Sending {
			return audit{}, refusef("%s is the key in use: activate another one or switch sending off first", selector)
		}
		if k.State == DKIMOld && !force && now.Before(k.ReplacedAt.Add(DKIMKeep)) {
			return audit{}, refusef("%s was in use until %s: mail signed with it can still be on its way. Retire it from %s, or use --now if the key was stolen",
				selector, utcDate(*k.ReplacedAt), firstDate(k.ReplacedAt.Add(DKIMKeep)))
		}
		if err := q.DeleteDKIMKey(ctx, k.ID); err != nil {
			return audit{}, err
		}
		if err := q.DeleteDKIMSecret(ctx, k.ID); err != nil {
			return audit{}, err
		}
		return audit{object: name, details: map[string]any{"selector": selector, "state": k.State, "now": force}}, nil
	})
	return key, err
}

func utcDate(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// firstDate is the first day on which t has passed for the whole day.
func firstDate(t time.Time) string {
	day := t.UTC().Truncate(24 * time.Hour)
	if day.Before(t) {
		day = day.AddDate(0, 0, 1)
	}
	return utcDate(day)
}

// SetSending switches sending for the domain or alias domain name. It needs an
// active DKIM key (T10). waiting is the number of the domain's aliases whose
// mail to outside targets waits after a switch off.
func (s *Store) SetSending(ctx context.Context, name string, on bool) (waiting int64, err error) {
	err = s.write(ctx, "domain.sending", func(ctx context.Context, q *db.Queries) (audit, error) {
		d, err := sendingDomain(ctx, q, name)
		if err != nil {
			return audit{}, err
		}
		if on && d.Active() == nil {
			return audit{}, refusef("%s has no active DKIM key: run nuntius dkim add, publish the record and run nuntius dkim activate first", name)
		}
		if !on && !d.Alias {
			if waiting, err = q.CountExternalAliases(ctx, d.id); err != nil {
				return audit{}, err
			}
		}
		if d.Sending == on {
			return audit{}, errNoChange
		}
		if d.Alias {
			err = q.SetAliasDomainSending(ctx, db.SetAliasDomainSendingParams{ID: d.id, Sending: on})
		} else {
			err = q.SetDomainSending(ctx, db.SetDomainSendingParams{ID: d.id, Sending: on})
		}
		return audit{object: name, details: map[string]any{"sending": on}}, err
	})
	return waiting, err
}

// MailSettings are the settings of the whole installation. The limits are
// numbers of recipients.
type MailSettings struct {
	// MailName is the name of the mail server in DNS, "" while it is not known.
	MailName string
	Limits   SendingLimits
}

// SendingLimits are the recipients that a mailbox without limits of its own
// reaches in an hour and in a day, and all mailboxes of one edge in an hour.
type SendingLimits struct {
	MailboxHour, MailboxDay, EdgeHour int32
}

// MailboxHourMax is the most that one mailbox gets of the edge's hour: half of
// it, rounded up, so that one stolen password does not stop everybody. The edge
// enforces it with edgereplica.MailboxHourMax, and a test in internal/desiredstate
// keeps the two the same (pklnx/nuntius#136).
func (l SendingLimits) MailboxHourMax() int32 { return (l.EdgeHour + 1) / 2 }

func mailSettings(ctx context.Context, q *db.Queries) (MailSettings, error) {
	r, err := q.MailSettings(ctx)
	if err != nil {
		return MailSettings{}, err
	}
	m := MailSettings{Limits: SendingLimits{MailboxHour: r.MailboxHour, MailboxDay: r.MailboxDay, EdgeHour: r.EdgeHour}}
	if r.MailName != nil {
		m.MailName = *r.MailName
	}
	return m, nil
}

// MailSettings reads the settings.
func (s *Store) MailSettings(ctx context.Context) (MailSettings, error) {
	return mailSettings(ctx, db.New(s.pool))
}

// SetMailName stores the mail name and returns the one before, "" without one.
// The same name changes nothing.
func (s *Store) SetMailName(ctx context.Context, name string) (old string, err error) {
	err = s.write(ctx, "mail-name.set", func(ctx context.Context, q *db.Queries) (audit, error) {
		m, err := mailSettings(ctx, q)
		if err != nil {
			return audit{}, err
		}
		old = m.MailName
		if old == name {
			return audit{}, errNoChange
		}
		used, err := q.ExternalTargetAt(ctx, name)
		if err != nil {
			return audit{}, err
		}
		if used {
			return audit{}, refusef("aliases lead to outside addresses at %s: remove these targets first", name)
		}
		return audit{object: name, details: map[string]any{"old": old}}, q.SetMailName(ctx, name)
	})
	return old, err
}

// SetSendingLimits changes the limits that c gives; 0 keeps one. It returns the
// limits that hold now.
func (s *Store) SetSendingLimits(ctx context.Context, c SendingLimits) (SendingLimits, error) {
	var l SendingLimits
	err := s.write(ctx, "sending-limit.set", func(ctx context.Context, q *db.Queries) (audit, error) {
		m, err := mailSettings(ctx, q)
		if err != nil {
			return audit{}, err
		}
		l = m.Limits
		for _, f := range []struct {
			to   *int32
			from int32
		}{{&l.MailboxHour, c.MailboxHour}, {&l.MailboxDay, c.MailboxDay}, {&l.EdgeHour, c.EdgeHour}} {
			if f.from != 0 {
				*f.to = f.from
			}
		}
		if l == m.Limits {
			return audit{}, errNoChange
		}
		if l.MailboxHour > l.MailboxDay {
			return audit{}, refusef("the hour limit of a mailbox would be %d and its day limit %d: the hour limit cannot be higher; give --mailbox-hour and --mailbox-day together", l.MailboxHour, l.MailboxDay)
		}
		return audit{object: "installation", details: map[string]any{"mailbox_hour": l.MailboxHour, "mailbox_day": l.MailboxDay, "edge_hour": l.EdgeHour}},
			q.SetSendingLimits(ctx, db.SetSendingLimitsParams{MailboxHour: l.MailboxHour, MailboxDay: l.MailboxDay, EdgeHour: l.EdgeHour})
	})
	return l, err
}

// MailboxLimit is a mailbox with limits of its own; 0 is the default.
type MailboxLimit struct {
	Address   Address
	Hour, Day int32
}

// ListMailboxLimits lists the mailboxes with limits of their own, by address.
func (s *Store) ListMailboxLimits(ctx context.Context) ([]MailboxLimit, error) {
	rows, err := db.New(s.pool).ListMailboxLimits(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]MailboxLimit, 0, len(rows))
	for _, r := range rows {
		m := MailboxLimit{Address: Address{LocalPart: r.LocalPart, Domain: r.DomainName}}
		if r.LimitHour != nil {
			m.Hour = *r.LimitHour
		}
		if r.LimitDay != nil {
			m.Day = *r.LimitDay
		}
		out = append(out, m)
	}
	return out, nil
}

// TrustedSender is a network whose mail as an address of the domain is no
// forgery.
type TrustedSender struct {
	Domain  string
	Network netip.Prefix
}

// trustedDomain is the id of a domain; an alias domain is not one.
func trustedDomain(ctx context.Context, q *db.Queries, name string) (int64, error) {
	row, err := q.MailDomain(ctx, name)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, notFound("domain", name)
	}
	if err != nil {
		return 0, err
	}
	if row.IsAlias {
		return 0, refusef("%s is an alias domain: give the domain that it stands for", name)
	}
	return row.ID, nil
}

// AddTrustedSender adds t.
func (s *Store) AddTrustedSender(ctx context.Context, t TrustedSender) error {
	return s.write(ctx, "trusted-sender.add", func(ctx context.Context, q *db.Queries) (audit, error) {
		id, err := trustedDomain(ctx, q, t.Domain)
		if err != nil {
			return audit{}, err
		}
		n, err := q.CountTrustedSenders(ctx)
		if err != nil {
			return audit{}, err
		}
		if n >= MaxTrustedSenders {
			return audit{}, refusef("the installation has the maximum of %d trusted senders: remove some first", MaxTrustedSenders)
		}
		err = q.InsertTrustedSender(ctx, db.InsertTrustedSenderParams{DomainID: id, Network: t.Network})
		if Rule(mapError(err)) == "trusted_senders_pkey" {
			err = existsf("%s is already a trusted sender for %s", t.Network, t.Domain)
		}
		return audit{object: t.Domain, details: map[string]any{"network": t.Network.String()}}, err
	})
}

// RemoveTrustedSender removes t.
func (s *Store) RemoveTrustedSender(ctx context.Context, t TrustedSender) error {
	return s.write(ctx, "trusted-sender.remove", func(ctx context.Context, q *db.Queries) (audit, error) {
		id, err := trustedDomain(ctx, q, t.Domain)
		if err != nil {
			return audit{}, err
		}
		n, err := q.DeleteTrustedSender(ctx, db.DeleteTrustedSenderParams{DomainID: id, Network: t.Network})
		if err == nil && n == 0 {
			err = notFound("trusted sender", t.Network.String()+" for "+t.Domain)
		}
		return audit{object: t.Domain, details: map[string]any{"network": t.Network.String()}}, err
	})
}

// ListTrustedSenders lists the trusted senders, only those of domain unless it
// is empty.
func (s *Store) ListTrustedSenders(ctx context.Context, domain string) ([]TrustedSender, error) {
	rows, err := db.New(s.pool).ListTrustedSenders(ctx, optional(domain))
	if err != nil {
		return nil, err
	}
	out := make([]TrustedSender, 0, len(rows))
	for _, r := range rows {
		out = append(out, TrustedSender{Domain: r.DomainName, Network: r.Network})
	}
	return out, nil
}

// RotateSRSKey adds a version of the SRS key and keeps the one before, or with
// force keeps only the new one. Without force it refuses within SRSKeep of the
// last change, because addresses made with the key that would go still count.
// The first key is made with the first outside target, not here. seal gets the
// version. The caller holds the bootstrap lock.
func (s *Store) RotateSRSKey(ctx context.Context, force bool, now time.Time, seal func(version int) SecretRow) error {
	return s.write(ctx, "srs.rotate", func(ctx context.Context, q *db.Queries) (audit, error) {
		last, err := q.LatestSRSKey(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return audit{}, refusef("there is no SRS key yet: nuntius makes it with the first alias that leads outside")
		}
		if err != nil {
			return audit{}, err
		}
		if next := last.CreatedAt.Time.Add(SRSKeep); !force && now.Before(next) {
			return audit{}, refusef("the SRS key was changed on %s, and addresses count for 21 days. Change it again from %s, or use --now if the key was stolen",
				utcDate(last.CreatedAt.Time), firstDate(next))
		}
		if last.Version == math.MaxInt32 {
			return audit{}, refusef("the SRS key has no further version")
		}
		version, oldest := last.Version+1, last.Version
		if force {
			oldest = version
		}
		if err := insertMailSecret(ctx, q, seal(int(version))); err != nil {
			return audit{}, err
		}
		if _, err := q.DeleteSRSKeysBefore(ctx, oldest); err != nil {
			return audit{}, err
		}
		return audit{object: SRSSecretName, details: map[string]any{"version": version, "now": force}}, nil
	})
}
