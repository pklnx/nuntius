package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/banlist"
	"github.com/pklnx/nuntius/internal/sourcelimit"
	"github.com/pklnx/nuntius/internal/store/db"
)

// Logins and sessions of the two pages (pklnx/nuntius#219). A session and a link
// are known here only by the SHA-256 of their secret. What a login rests on was
// checked before its transaction, so that checks it again (locks.go).

// ErrOutdated is a login or a set-up whose password, code, link or page name does
// not count any more: it changed, or was used, after the check.
var ErrOutdated = errors.New("the login is out of date")

// TokenHash is the SHA-256 of the secret of a session or of a link.
type TokenHash [32]byte

// NewSession is the session that a login adds.
type NewSession struct {
	// Page is the name of the page that the login began with.
	Page  string
	Token TokenHash
	// Before is the session that the browser had; it ends. Nil without one.
	Before *TokenHash
}

// AdminPassword is what a login with password and code is checked against.
type AdminPassword struct {
	ID            int64
	Name          string
	Handle        [64]byte
	Hash          string
	KEKID, Sealed []byte // the TOTP secret
}

// AdminPassword reads the administrator name. It gives ErrNotFound also for one
// without a password.
func (s *Store) AdminPassword(ctx context.Context, name string) (AdminPassword, error) {
	r, err := db.New(s.pool).AdminLogin(ctx, name)
	if errors.Is(err, pgx.ErrNoRows) {
		return AdminPassword{}, ErrNotFound
	}
	if err != nil {
		return AdminPassword{}, err
	}
	a := AdminPassword{ID: r.ID, Name: r.Name, Hash: r.PasswordHash, KEKID: r.TotpKekID, Sealed: r.TotpSealed}
	copy(a.Handle[:], r.Handle)
	return a, nil
}

// LogInAdmin adds a session for the administrator a, whose password and code of
// the time step were right, and takes the code: it counts once. It gives
// ErrOutdated if something of that does not hold any more.
func (s *Store) LogInAdmin(ctx context.Context, a AdminPassword, step int64, n NewSession) error {
	return s.direct(ctx, "admin.login", func(ctx context.Context, q *db.Queries) (audit, error) {
		if err := samePage(ctx, q, n.Page, func(r db.ShareWebNamesRow) *string { return r.AdminName }); err != nil {
			return audit{}, err
		}
		taken, err := q.TakeAdminCode(ctx, db.TakeAdminCodeParams{Step: step, ID: a.ID, PasswordHash: a.Hash, TotpSealed: a.Sealed})
		if err != nil {
			return audit{}, err
		}
		if taken != 1 {
			return audit{}, ErrOutdated
		}
		return audit{object: a.Name, details: map[string]any{"by": "password"}}, addAdminSession(ctx, q, a.ID, n)
	})
}

// addAdminSession is the end of every login and set-up of an administrator. The
// caller holds the row of the administrator.
func addAdminSession(ctx context.Context, q *db.Queries, admin int64, n NewSession) error {
	if n.Before != nil {
		if err := q.DeleteAdminSession(ctx, n.Before[:]); err != nil {
			return err
		}
	}
	if err := q.DeleteOldAdminSessions(ctx); err != nil {
		return err
	}
	return q.InsertAdminSession(ctx, db.InsertAdminSessionParams{TokenHash: n.Token[:], AdminID: admin})
}

// samePage holds the names of the pages until the end of the transaction, and
// gives ErrOutdated if the page has not the name began any more.
func samePage(ctx context.Context, q *db.Queries, began string, of func(db.ShareWebNamesRow) *string) error {
	names, err := q.ShareWebNames(ctx)
	if err != nil {
		return err
	}
	if orEmpty(of(names)) != began {
		return ErrOutdated
	}
	return nil
}

// LinkOwner is the administrator whose login a one-time link sets up.
type LinkOwner struct {
	Name    string
	Handle  [64]byte
	Expires time.Time
}

// LinkOwner reads whose the link is. It does not use it up. ErrNotFound is a link
// that is over, used or wrong.
func (s *Store) LinkOwner(ctx context.Context, link TokenHash) (LinkOwner, error) {
	r, err := db.New(s.pool).AdminOfLink(ctx, link[:])
	if errors.Is(err, pgx.ErrNoRows) {
		return LinkOwner{}, ErrNotFound
	}
	if err != nil {
		return LinkOwner{}, err
	}
	o := LinkOwner{Name: r.Name, Expires: r.ExpiresAt.Time}
	copy(o.Handle[:], r.Handle)
	return o, nil
}

// NewAdminPassword is a password with its TOTP secret. Step is the time step of
// the code that proved the secret, so that code does not count again.
type NewAdminPassword struct {
	Hash          string
	KEKID, Sealed []byte
	Step          int64
}

// SetUpAdmin uses the link of the administrator name up, sets its password and
// adds its session; every other session of it ends. It gives ErrOutdated if the
// link does not count any more.
func (s *Store) SetUpAdmin(ctx context.Context, name string, link TokenHash, p NewAdminPassword, n NewSession) error {
	return s.direct(ctx, "admin.set-up", func(ctx context.Context, q *db.Queries) (audit, error) {
		if err := samePage(ctx, q, n.Page, func(r db.ShareWebNamesRow) *string { return r.AdminName }); err != nil {
			return audit{}, err
		}
		a, err := q.LockAdmin(ctx, name)
		if errors.Is(err, pgx.ErrNoRows) {
			return audit{}, ErrOutdated
		}
		if err != nil {
			return audit{}, err
		}
		used, err := q.UseAdminLink(ctx, db.UseAdminLinkParams{AdminID: a.ID, SecretHash: link[:]})
		if err != nil {
			return audit{}, err
		}
		if used != 1 {
			return audit{}, ErrOutdated
		}
		if err := q.SetAdminPassword(ctx, db.SetAdminPasswordParams{ID: a.ID, PasswordHash: p.Hash, TotpKekID: p.KEKID, TotpSealed: p.Sealed, TotpStep: p.Step}); err != nil {
			return audit{}, err
		}
		if _, err := q.DeleteSessionsOfAdmin(ctx, a.ID); err != nil {
			return audit{}, err
		}
		return audit{object: name, details: map[string]any{"by": "password"}}, addAdminSession(ctx, q, a.ID, n)
	})
}

// AdminSession is a session of the administrators' page that counts.
type AdminSession struct {
	Name string
	// RecentLogin: the login is not older than 5 minutes.
	RecentLogin bool
}

// UseAdminSession reads the session and notes its use. ErrNotFound is one that
// ended, is too old or never was.
func (s *Store) UseAdminSession(ctx context.Context, token TokenHash) (AdminSession, error) {
	r, err := db.New(s.pool).UseAdminSession(ctx, token[:])
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return AdminSession{Name: r.Name, RecentLogin: r.RecentLogin}, err
}

// EndAdminSession ends the session.
func (s *Store) EndAdminSession(ctx context.Context, token TokenHash) error {
	return db.New(s.pool).DeleteAdminSession(ctx, token[:])
}

// WebOrigin is what the bans say about the address of a browser.
type WebOrigin struct {
	// Exempt: the address is never banned.
	Exempt bool
	// BannedUntil is the end of a ban by this or any edge, zero without one.
	BannedUntil time.Time
}

// WebOrigin reads what the bans say about client.
func (s *Store) WebOrigin(ctx context.Context, client netip.Addr, now time.Time) (WebOrigin, error) {
	return webOrigin(ctx, db.New(s.pool), client, now)
}

func webOrigin(ctx context.Context, q *db.Queries, client netip.Addr, now time.Time) (WebOrigin, error) {
	if banlist.Never(client) {
		return WebOrigin{Exempt: true}, nil
	}
	r, err := q.WebOrigin(ctx, db.WebOriginParams{Client: client, Network: sourcelimit.Source(client), AtTime: tstz(now)})
	if err != nil || r.Allowed {
		return WebOrigin{Exempt: r.Allowed}, err
	}
	return WebOrigin{BannedUntil: r.BannedUntil.Time}, nil
}

// BanWebClient bans the network of client after guesses at a page, as an edge's
// report does, for all edges and both pages. The pages have a limit of their own,
// banlist.MaxOwn, so that they leave places to the edges.
func (s *Store) BanWebClient(ctx context.Context, client netip.Addr, guesses int32, now time.Time) error {
	return s.direct(ctx, "ban.web", func(ctx context.Context, q *db.Queries) (audit, error) {
		if err := lockBans(ctx, q); err != nil {
			return audit{}, err
		}
		o, err := webOrigin(ctx, q, client, now)
		if err != nil {
			return audit{}, err
		}
		if o.Exempt {
			return audit{}, errNoChange
		}
		network := sourcelimit.Source(client)
		length, err := banLength(ctx, q, BanReport{Network: network}, now, now)
		if err != nil {
			return audit{}, err
		}
		if length == 0 {
			return audit{}, errNoChange
		}
		n, err := q.CountWebBans(ctx, tstz(now))
		if err != nil {
			return audit{}, err
		}
		if n.Total >= banlist.MaxActive || n.OfWeb >= banlist.MaxOwn {
			return audit{}, refusef("there are too many bans")
		}
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return audit{}, err
		}
		return audit{object: network.String(), details: map[string]any{"guesses": guesses, "hours": length.Hours()}},
			q.InsertWebBan(ctx, db.InsertWebBanParams{ReportID: hex.EncodeToString(id), Network: network, Guesses: guesses, StartedAt: tstz(now), EndsAt: tstz(now.Add(length))})
	})
}
