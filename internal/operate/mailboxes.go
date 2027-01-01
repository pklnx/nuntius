package operate

import (
	"context"

	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/store"
)

// checkPassword checks a new password or an imported hash; an empty one is not
// given. The errors quote neither.
func checkPassword(pw, hash string) error {
	if pw != "" && hash != "" {
		return invalidf("give only one of a password and a password hash")
	}
	if pw != "" {
		if err := password.Check(pw); err != nil {
			return &InvalidError{err}
		}
	}
	if hash != "" {
		if _, err := password.ValidateStored(hash); err != nil {
			return &InvalidError{err}
		}
	}
	return nil
}

func checkQuota(n int64) error {
	if n < 0 {
		return invalidf("invalid quota %d: want 0 (unlimited) or a number of bytes", n)
	}
	return nil
}

// AddMailbox adds a mailbox with a new password or an imported hash, on r.Store
// or on the store that placement chooses.
func AddMailbox(ctx context.Context, st *store.Store, r store.AddMailboxRequest) (store.Mailbox, error) {
	var err error
	if r.Address, err = ParseAddress(r.Address.String(), false); err != nil {
		return store.Mailbox{}, err
	}
	if err := checkQuota(r.QuotaBytes); err != nil {
		return store.Mailbox{}, err
	}
	if r.Store, err = optional(r.Store, ParseStoreName); err != nil {
		return store.Mailbox{}, err
	}
	if r.Password == "" && r.PasswordHash == "" {
		return store.Mailbox{}, invalidf("a new mailbox needs a password")
	}
	if err := checkPassword(r.Password, r.PasswordHash); err != nil {
		return store.Mailbox{}, err
	}
	return st.AddMailbox(ctx, r)
}

// ListMailboxes lists the mailboxes that f selects, by address.
func ListMailboxes(ctx context.Context, st *store.Store, f store.MailboxFilter) ([]store.Mailbox, error) {
	var err error
	if f.Domain, err = optional(f.Domain, ParseDomain); err != nil {
		return nil, err
	}
	if f.Group, err = optional(f.Group, ParseGroup); err != nil {
		return nil, err
	}
	if f.Store, err = optional(f.Store, ParseStoreName); err != nil {
		return nil, err
	}
	return st.ListMailboxes(ctx, f)
}

// HourAboveDay tells whether c sets an hour limit above the day limit it sets.
// If c has only one of the two, the store compares it with the other one.
func HourAboveDay(c store.MailboxChange) bool {
	return c.LimitHour != nil && c.LimitDay != nil && *c.LimitDay != 0 && *c.LimitHour > *c.LimitDay
}

// MailboxChanged is what the caller of SetMailbox must be told after a change.
// The change stands, also if one of the two reads behind it failed.
type MailboxChanged struct {
	// HourTooHigh: of the new hour limit only Limits.MailboxHourMax() counts.
	HourTooHigh bool
	// Limits are the installation's limits; they are read only for a new hour limit.
	Limits    store.SendingLimits
	LimitsErr error
	// Outdated are the servers that do not get the change before their update. They
	// are read only for a change of who can log in, which must reach every server.
	Outdated    []store.OutdatedServer
	OutdatedErr error
}

// SetMailbox changes the mailbox at addr: c, and with pw also its password.
func SetMailbox(ctx context.Context, st *store.Store, addr store.Address, pw string, c store.MailboxChange) (MailboxChanged, error) {
	addr, err := checkMailboxChange(addr, pw, c)
	if err != nil {
		return MailboxChanged{}, err
	}
	if pw != "" {
		err = st.SetMailboxPassword(ctx, addr, pw, c)
	} else {
		err = st.UpdateMailbox(ctx, addr, c)
	}
	if err != nil {
		return MailboxChanged{}, err
	}
	var done MailboxChanged
	if c.LimitHour != nil {
		m, err := st.MailSettings(ctx)
		done.Limits, done.LimitsErr = m.Limits, err
		done.HourTooHigh = err == nil && *c.LimitHour > m.Limits.MailboxHourMax()
	}
	if pw != "" || c.PasswordHash != nil || c.State != nil || c.IMAP != nil || c.POP3 != nil || c.SMTP != nil {
		done.Outdated, done.OutdatedErr = st.OutdatedServers(ctx)
	}
	return done, nil
}

// checkMailboxChange checks the arguments of SetMailbox and returns the address
// in lower case.
func checkMailboxChange(addr store.Address, pw string, c store.MailboxChange) (store.Address, error) {
	addr, err := ParseAddress(addr.String(), false)
	if err != nil {
		return addr, err
	}
	if c == (store.MailboxChange{}) && pw == "" {
		return addr, invalidf("no change for the mailbox %s", addr)
	}
	if c.QuotaBytes != nil {
		if err := checkQuota(*c.QuotaBytes); err != nil {
			return addr, err
		}
	}
	if c.State != nil {
		if _, err := ParseState(*c.State); err != nil {
			return addr, err
		}
	}
	for _, n := range []*int32{c.LimitHour, c.LimitDay} {
		if n != nil && (*n < 0 || *n > store.MaxSendingLimit) {
			return addr, invalidf("invalid limit %d: want 0 (the default), or a number of recipients from 1 to %d", *n, store.MaxSendingLimit)
		}
	}
	if HourAboveDay(c) {
		return addr, invalidf("the limit of %d for an hour is higher than the limit of %d for a day", *c.LimitHour, *c.LimitDay)
	}
	if c.PasswordHash == nil {
		return addr, checkPassword(pw, "")
	}
	if *c.PasswordHash == "" {
		return addr, invalidf("the password hash is empty")
	}
	return addr, checkPassword(pw, *c.PasswordHash)
}
