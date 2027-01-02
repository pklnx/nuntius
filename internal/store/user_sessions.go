package store

import (
	"context"
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/store/db"
)

// Logins and sessions of the users' page; sessions.go has what both pages share.

// UserActor is the audit_log actor of the user of a mailbox (WithActor).
func UserActor(mailbox int64) string { return "user:" + strconv.FormatInt(mailbox, 10) }

// UserPassword is what the login of a user is checked against.
type UserPassword struct {
	Mailbox int64
	Address Address
	Hash    string
}

// UserPassword reads the mailbox at addr. It gives ErrNotFound also if the mailbox
// or its domain is locked.
func (s *Store) UserPassword(ctx context.Context, addr Address) (UserPassword, error) {
	r, err := db.New(s.pool).UserLogin(ctx, db.UserLoginParams{LocalPart: addr.LocalPart, DomainName: addr.Domain})
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return UserPassword{Mailbox: r.ID, Address: addr, Hash: r.PasswordHash}, err
}

// LogInUser adds a session for the mailbox of u, whose password was right. It gives
// ErrOutdated if the password changed or the mailbox is locked since then.
func (s *Store) LogInUser(ctx context.Context, u UserPassword, n NewSession) error {
	return s.direct(ctx, "user.login", func(ctx context.Context, q *db.Queries) (audit, error) {
		if err := samePage(ctx, q, n.Page, func(r db.ShareWebNamesRow) *string { return r.UserName }); err != nil {
			return audit{}, err
		}
		m, err := q.ShareMailbox(ctx, u.Mailbox)
		if errors.Is(err, pgx.ErrNoRows) {
			return audit{}, ErrOutdated
		}
		if err != nil {
			return audit{}, err
		}
		active, err := q.ShareDomain(ctx, m.DomainID)
		if err != nil {
			return audit{}, err
		}
		if !active || m.State != MailboxActive || m.PasswordHash != u.Hash {
			return audit{}, ErrOutdated
		}
		if n.Before != nil {
			if err := q.DeleteUserSession(ctx, n.Before[:]); err != nil {
				return audit{}, err
			}
		}
		if err := q.DeleteOldUserSessions(ctx); err != nil {
			return audit{}, err
		}
		return audit{object: u.Address.String()}, q.InsertUserSession(ctx, db.InsertUserSessionParams{TokenHash: n.Token[:], MailboxID: u.Mailbox})
	})
}

// UseUserSession reads whose session it is and notes its use, as UseAdminSession.
func (s *Store) UseUserSession(ctx context.Context, token TokenHash) (Address, error) {
	r, err := db.New(s.pool).UseUserSession(ctx, token[:])
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return Address{LocalPart: r.LocalPart, Domain: r.DomainName}, err
}

// EndUserSession ends the session.
func (s *Store) EndUserSession(ctx context.Context, token TokenHash) error {
	return db.New(s.pool).DeleteUserSession(ctx, token[:])
}

// RehashMailbox stores hash, a new hash of the same password, in place of the one
// that u was checked against. It ends the mailbox's sessions, as every change of
// the hash does, so a login comes after it.
func (s *Store) RehashMailbox(ctx context.Context, u UserPassword, hash string) error {
	return s.write(ctx, "mailbox.rehash", func(ctx context.Context, q *db.Queries) (audit, error) {
		n, err := q.ReplaceMailboxHash(ctx, db.ReplaceMailboxHashParams{ID: u.Mailbox, OldHash: u.Hash, NewHash: hash})
		if err == nil && n != 1 {
			err = ErrOutdated
		}
		return audit{object: u.Address.String(), details: map[string]any{"old_scheme": password.Scheme(u.Hash), "scheme": password.Scheme(hash)}}, err
	})
}
