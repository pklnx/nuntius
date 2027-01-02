package webapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/operate"
	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/sourcelimit"
	"github.com/pklnx/nuntius/internal/store"
)

// unknownHash is a hash as a new password gets it, and of no password.
func unknownHash() string {
	salt, key := make([]byte, 16), make([]byte, 32)
	_, _ = rand.Read(salt) // it never fails
	_, _ = rand.Read(key)
	return password.EncodeArgon2ID(password.Argon2ID{Memory: 64 << 10, Time: 3, Threads: 1, Salt: salt, Key: key})
}

// parseSecret reads the 32 bytes of a session or of a link, and returns their hash.
func parseSecret(s string) (store.TokenHash, bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return sha256.Sum256(b), err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == s
}

// cookieName has the prefix with which a browser takes the cookie only from this
// exact name, over HTTPS and for all paths.
func cookieName(page Page) string { return "__Host-nuntius-" + string(page) }

// setCookie gives the browser the secret of its session; an empty one removes the
// cookie.
func setCookie(w http.ResponseWriter, page Page, secret string) {
	maxAge := 0
	if secret == "" {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName(page), Value: secret, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// tokenOf is the session that the request names, nil without a usable one.
func tokenOf(r *http.Request, page Page) *store.TokenHash {
	given := r.CookiesNamed(cookieName(page))
	if len(given) != 1 {
		return nil
	}
	if t, ok := parseSecret(given[0].Value); ok {
		return &t
	}
	return nil
}

// newSession is a session for the login of c, and the secret for its cookie. The
// handler sets the cookie once the session is stored.
func (c *Call) newSession() (store.NewSession, string) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret) // it never fails
	return store.NewSession{Page: c.name, Token: sha256.Sum256(secret), Before: c.token},
		base64.RawURLEncoding.EncodeToString(secret)
}

// findSession fills in whose session it is.
func (a *API) findSession(ctx context.Context, c *Call) error {
	if c.token == nil {
		return errNoSession
	}
	var err error
	if c.page == Admin {
		var s store.AdminSession
		s, err = a.store.UseAdminSession(ctx, *c.token)
		c.who = sessionInfo(s)
	} else {
		var addr store.Address
		addr, err = a.store.UseUserSession(ctx, *c.token)
		c.who = sessionInfo{Name: addr.String()}
	}
	if errors.Is(err, store.ErrNotFound) {
		return errNoSession
	}
	return err
}

func (a *API) session(_ context.Context, c *Call) (any, error) { return c.who, nil }

func (a *API) logOut(ctx context.Context, c *Call) (any, error) {
	end := a.store.EndUserSession
	if c.page == Admin {
		end = a.store.EndAdminSession
	}
	if err := end(ctx, *c.token); err != nil {
		return nil, err
	}
	c.cookie = new(string)
	return struct{}{}, nil
}

// checkable tells whether pw can be the password of anybody.
func checkable(pw string) bool {
	return pw != "" && len(pw) <= password.MaxVerifyBytes && strings.IndexByte(pw, 0) < 0
}

// guarded runs check, a login for account with the password pw, under the limits
// against guessing. check says whether all of it was right. With an error nobody
// knows, and it does not count.
func (a *API) guarded(ctx context.Context, c *Call, account, pw string, check func() (bool, error)) error {
	origin, err := a.store.WebOrigin(ctx, c.client, a.now())
	if err != nil {
		return err
	}
	if wait := origin.BannedUntil.Sub(a.now()); wait > 0 {
		return tooMany(wait)
	}
	source := sourcelimit.Source(c.client)
	guesses := a.guesses[c.page]
	t, wait, warn := guesses.take(a.now(), source, origin.Exempt, account, guesses.login(account, pw))
	if warn {
		a.log.Warn("too many wrong logins from many addresses: for up to 10 minutes nobody can log in at this page with a password", "page", c.page)
	}
	if t == nil {
		return tooMany(wait)
	}
	good, err := check()
	if err != nil {
		guesses.undo(t)
		return err
	}
	if good {
		guesses.good(t, a.now())
		return nil
	}
	if n := guesses.fail(t, a.now()); n > 0 {
		a.ban(ctx, c, source, n)
	}
	return errLoginFailed
}

// ban also runs when the browser has gone. If it fails, the counter still holds the
// address back.
func (a *API) ban(ctx context.Context, c *Call, source netip.Prefix, guesses int) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := a.store.BanWebClient(ctx, c.client, int32(min(guesses, 100)), a.now()); err != nil { // #nosec G115 -- at most 100
		a.log.Warn("an address that guesses at a page was not banned", "page", c.page, "address", source.String(), "err", err)
		return
	}
	a.guesses[c.page].banned(source)
	a.log.Info("address banned", "address", source.String(), "protocol", "web", "page", c.page, "guesses", guesses)
}

// logInAdmin takes name, password and code in one call. So there is no login that
// is half done, and no answer that says which of the three was wrong.
func (a *API) logInAdmin(ctx context.Context, c *Call) (any, error) {
	var in struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if !checkable(in.Password) || !isCode(in.Code) {
		return nil, errBadRequest
	}
	name := operate.LowerASCII(in.Name)
	err := a.guarded(ctx, c, name, in.Password, func() (bool, error) { return a.checkAdmin(ctx, c, name, in.Password, in.Code) })
	if err != nil {
		return nil, err
	}
	return sessionInfo{Name: name, RecentLogin: true}, nil
}

func (a *API) checkAdmin(ctx context.Context, c *Call, name, pw, code string) (bool, error) {
	// A name outside the rule is as unknown as any other, without a question to the
	// database.
	var admin store.AdminPassword
	err := store.ErrNotFound
	if operate.IsAdminName(name) {
		admin, err = a.store.AdminPassword(ctx, name)
	}
	known := err == nil
	if errors.Is(err, store.ErrNotFound) {
		admin.Hash = a.unknown
	} else if err != nil {
		return false, err
	}
	var good bool
	if err := a.hashing.run(ctx, c, func() (err error) { good, err = a.verify(admin.Hash, []byte(pw)); return err }); err != nil {
		return false, err
	}
	if !known || !good {
		return false, nil
	}
	secret, err := a.key.Open(secrets.AdminHandle(admin.Handle), admin.KEKID, admin.Sealed)
	if err != nil {
		// Not a guess, but the browser gets the same answer.
		a.log.Error("the TOTP secret of an administrator cannot be opened: admin reset makes a new login", "admin", name, "err", err)
		return false, errLoginFailed
	}
	// Who has come so far knows the password. So the code has a limit of its own,
	// which only such a person can reach, and the answer does not say so. It belongs
	// to this TOTP secret and not to the name: a new set-up starts from zero.
	t, _, _ := a.codes.take(a.now(), netip.Prefix{}, false, string(admin.Sealed), 0)
	if t == nil {
		a.log.Warn("10 wrong codes with the right password of an administrator in 24 hours: no login with the password for now. If that was not the administrator, run admin reset", "admin", name)
		return false, nil
	}
	step, right := matchTOTP(secret, code, a.now())
	if !right {
		a.log.Warn("right password and wrong code at the administrators' page", "admin", name)
		return false, nil
	}
	st, err := a.store.WithActor(store.AdminActor(admin.Name))
	if err != nil {
		return false, err
	}
	session, cookie := c.newSession()
	err = st.LogInAdmin(ctx, admin, step, session)
	if errors.Is(err, store.ErrOutdated) {
		return false, nil // above all a code that was used before
	}
	a.codes.undo(t)
	if err != nil {
		return false, err
	}
	c.cookie = &cookie
	return true, nil
}
