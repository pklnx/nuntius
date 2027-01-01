package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store/db"
)

// The administrators and the names of the pages (pklnx/nuntius#219).

// adminActorPrefix and the name are the audit_log actor of an administrator.
const adminActorPrefix = "admin:"

// MaxAdminName is the longest name of an administrator: with the prefix it fits
// into the 64 characters of an audit_log actor.
const MaxAdminName = maxActor - len(adminActorPrefix)

// AdminActor is the audit_log actor of the administrator name (WithActor).
func AdminActor(name string) string { return adminActorPrefix + name }

// Admin is an administrator as `admin list` shows it: how it can log in, never
// with what.
type Admin struct {
	Name string
	// Password says that it has a password, and with it a TOTP secret.
	Password  bool
	Passkeys  int64
	CreatedAt time.Time
	// LinkExpires is the end of its last one-time link if nobody has used that,
	// also when it is over; nil without one.
	LinkExpires *time.Time
}

// AdminLink is a one-time link for the set-up of an administrator's login. Its
// secret is only here: the database has a hash, so print the URL and keep it
// nowhere.
type AdminLink struct {
	URL     string
	Expires time.Time
}

// String keeps the secret out of a log that gets the whole value.
func (AdminLink) String() string { return "one-time link (not shown)" }

// AddAdmin adds the administrator name and returns the link for its set-up.
func (s *Store) AddAdmin(ctx context.Context, name string) (AdminLink, error) {
	var link AdminLink
	err := s.direct(ctx, "admin.add", func(ctx context.Context, q *db.Queries) (audit, error) {
		page, err := adminPage(ctx, q)
		if err != nil {
			return audit{}, err
		}
		handle := make([]byte, 64)
		if _, err := rand.Read(handle); err != nil {
			return audit{}, err
		}
		id, err := q.InsertAdmin(ctx, db.InsertAdminParams{Name: name, Handle: handle})
		if Rule(mapError(err)) == "admins_name_key" {
			return audit{}, existsf("the administrator %s already exists: admin reset makes a new link", name)
		}
		if err != nil {
			return audit{}, err
		}
		link, err = newAdminLink(ctx, q, page, id)
		return audit{object: name}, err
	})
	if err != nil {
		return AdminLink{}, err
	}
	return link, nil
}

// ResetAdmin ends the sessions of the administrator name, removes its password,
// its TOTP secret, its passkeys and the link before, and returns a new link.
func (s *Store) ResetAdmin(ctx context.Context, name string) (AdminLink, error) {
	var link AdminLink
	err := s.direct(ctx, "admin.reset", func(ctx context.Context, q *db.Queries) (audit, error) {
		page, err := adminPage(ctx, q)
		if err != nil {
			return audit{}, err
		}
		a, err := lockAdmin(ctx, q, name)
		if err != nil {
			return audit{}, err
		}
		if err := q.ClearAdminPassword(ctx, a.ID); err != nil {
			return audit{}, err
		}
		// The sessions first: with a passkey go its sessions, and then they are not counted.
		sessions, err := q.DeleteSessionsOfAdmin(ctx, a.ID)
		if err != nil {
			return audit{}, err
		}
		passkeys, err := q.DeletePasskeysOfAdmin(ctx, a.ID)
		if err != nil {
			return audit{}, err
		}
		link, err = newAdminLink(ctx, q, page, a.ID)
		return audit{object: name, details: map[string]any{"password": a.HasPassword, "passkeys": passkeys, "sessions": sessions}}, err
	})
	if err != nil {
		return AdminLink{}, err
	}
	return link, nil
}

// RemoveAdmin removes the administrator name with all it has. Its audit rows
// stay.
func (s *Store) RemoveAdmin(ctx context.Context, name string) error {
	return s.direct(ctx, "admin.remove", func(ctx context.Context, q *db.Queries) (audit, error) {
		a, err := lockAdmin(ctx, q, name)
		if err != nil {
			return audit{}, err
		}
		return audit{object: name}, q.DeleteAdmin(ctx, a.ID)
	})
}

// ListAdmins lists the administrators by name.
func (s *Store) ListAdmins(ctx context.Context) ([]Admin, error) {
	rows, err := db.New(s.pool).ListAdmins(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Admin, 0, len(rows))
	for _, r := range rows {
		out = append(out, Admin{Name: r.Name, Password: r.HasPassword, Passkeys: r.Passkeys, CreatedAt: r.CreatedAt.Time, LinkExpires: optionalTime(r.LinkExpiresAt)})
	}
	return out, nil
}

func lockAdmin(ctx context.Context, q *db.Queries, name string) (db.LockAdminRow, error) {
	a, err := q.LockAdmin(ctx, name)
	if errors.Is(err, pgx.ErrNoRows) {
		err = notFound("administrator", name)
	}
	return a, err
}

// adminPage is the name of the administrators' page, which stays until the end
// of the transaction. Links, passkeys and the check of Origin need it.
func adminPage(ctx context.Context, q *db.Queries) (string, error) {
	n, err := q.ShareWebNames(ctx)
	if err != nil {
		return "", err
	}
	if n.AdminName == nil {
		return "", refusef("the page of the administrators has no name yet, and the link needs it: set it with web set --admin-name <name>")
	}
	return *n.AdminName, nil
}

// newAdminLink makes the link of the administrator id, in place of the one
// before. The secret stands after the #, which a browser never sends.
func newAdminLink(ctx context.Context, q *db.Queries, page string, id int64) (AdminLink, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return AdminLink{}, err
	}
	hash := sha256.Sum256(secret)
	expires, err := q.ReplaceAdminLink(ctx, db.ReplaceAdminLinkParams{AdminID: id, SecretHash: hash[:]})
	if err != nil {
		return AdminLink{}, err
	}
	return AdminLink{URL: "https://" + page + "/setup#" + base64.RawURLEncoding.EncodeToString(secret), Expires: expires.Time}, nil
}

// WebNames are the names of the page for administrators and of the one for
// users; "" is not set.
type WebNames struct {
	Admin, User string
}

// WebNames reads the names of the pages.
func (s *Store) WebNames(ctx context.Context) (WebNames, error) {
	r, err := db.New(s.pool).WebNames(ctx)
	return WebNames{Admin: orEmpty(r.AdminName), User: orEmpty(r.UserName)}, err
}

// SetWebNames stores the names that n gives; "" keeps one. It returns the names
// that hold now and, after a change of the administrators' name, who needs an
// admin reset.
//
// A passkey, a link and a cookie work only at the name that they were made for.
// So a new name ends the sessions of its page, and the one for administrators
// also removes every passkey and every link. If there are administrators, that
// needs confirmed: without it nothing changes, and the error says what would end.
func (s *Store) SetWebNames(ctx context.Context, n WebNames, confirmed bool) (now WebNames, reset []string, err error) {
	err = s.direct(ctx, "web.set", func(ctx context.Context, q *db.Queries) (audit, error) {
		row, err := q.LockWebNames(ctx)
		if err != nil {
			return audit{}, err
		}
		old := WebNames{Admin: orEmpty(row.AdminName), User: orEmpty(row.UserName)}
		now = old
		if n.Admin != "" {
			now.Admin = n.Admin
		}
		if n.User != "" {
			now.User = n.User
		}
		if now == old {
			return audit{}, errNoChange
		}
		if now.Admin == now.User {
			return audit{}, refusef("both pages would have the name %s: each needs a name of its own", now.Admin)
		}
		details := map[string]any{}
		if now.Admin != old.Admin {
			if err := freeWebName(ctx, q, now.Admin); err != nil {
				return audit{}, err
			}
			details["admin_name"], details["old_admin_name"] = now.Admin, old.Admin
			if reset, err = endAdminLogins(ctx, q, old.Admin, now.Admin, confirmed); err != nil {
				return audit{}, err
			}
		}
		if now.User != old.User {
			if err := freeWebName(ctx, q, now.User); err != nil {
				return audit{}, err
			}
			details["user_name"], details["old_user_name"] = now.User, old.User
			if _, err := q.DeleteUserSessions(ctx); err != nil {
				return audit{}, err
			}
		}
		return audit{object: "web", details: details}, q.SetWebNames(ctx, db.SetWebNamesParams{AdminName: optional(now.Admin), UserName: optional(now.User)})
	})
	if err != nil {
		return WebNames{}, nil, err
	}
	return now, reset, nil
}

// freeWebName refuses a name that mail has: port 443 tells the two apart by it.
func freeWebName(ctx context.Context, q *db.Queries, name string) error {
	used, err := q.IsMailName(ctx, name)
	if err == nil && used {
		err = refusef("%s is a name of the mail server: a page needs a name of its own", name)
	}
	return err
}

// endAdminLogins removes what works only at the old name, and returns the
// administrators who then have no way to log in.
func endAdminLogins(ctx context.Context, q *db.Queries, old, name string, confirmed bool) (reset []string, err error) {
	admins, err := q.LockAdmins(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range admins {
		if !a.HasPassword {
			reset = append(reset, a.Name)
		}
	}
	// The sessions first, as in ResetAdmin.
	sessions, err := q.DeleteAdminSessions(ctx)
	if err != nil {
		return nil, err
	}
	passkeys, err := q.DeleteAdminPasskeys(ctx)
	if err != nil {
		return nil, err
	}
	links, err := q.DeleteAdminLinks(ctx)
	if err != nil {
		return nil, err
	}
	if len(admins) > 0 && !confirmed {
		who := "nobody"
		if len(reset) > 0 {
			who = strings.Join(reset, ", ")
		}
		// The error undoes the deletions above.
		return nil, refusef("with %s instead of %s every passkey of the administrators ends (%d), and so do their open links (%d) and sessions (%d). "+
			"Who then needs admin reset: %s. Add --yes if you want that; nothing is changed", name, old, passkeys, links, sessions, who)
	}
	return reset, nil
}

func orEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
