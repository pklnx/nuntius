package webapi

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

// The set-up with the one-time link has two calls. The first shows a TOTP secret
// and changes nothing. The second brings a password and a code from that secret;
// it uses the link up. Between the two the secret is only here, in memory.

// setUps has the newest started set-up of each link. Only who has a link makes an
// entry, and it goes with the link, so there are few.
type setUps struct {
	mu   sync.Mutex
	open map[store.TokenHash]setUp
}

type setUp struct {
	id      string
	secret  []byte
	expires time.Time
}

func (s *setUps) begin(link store.TokenHash, u setUp, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open == nil {
		s.open = map[store.TokenHash]setUp{}
	}
	for l, old := range s.open {
		if !old.expires.After(now) {
			delete(s.open, l)
		}
	}
	s.open[link] = u
}

// find gives the secret of the set-up id, if it is the newest of its link.
func (s *setUps) find(link store.TokenHash, id string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.open[link]
	return u.secret, ok && u.id == id
}

func (s *setUps) end(link store.TokenHash) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, link)
}

// linkOwner reads whose login the link sets up.
func (a *API) linkOwner(ctx context.Context, secret string) (store.TokenHash, store.LinkOwner, error) {
	link, ok := parseSecret(secret)
	if !ok {
		return link, store.LinkOwner{}, errLinkInvalid
	}
	owner, err := a.store.LinkOwner(ctx, link)
	if errors.Is(err, store.ErrNotFound) {
		err = errLinkInvalid
	}
	return link, owner, err
}

func (a *API) beginSetUp(ctx context.Context, c *Call) (any, error) {
	var in struct {
		Link string `json:"link"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	link, owner, err := a.linkOwner(ctx, in.Link)
	if err != nil {
		return nil, err
	}
	u := setUp{id: rand.Text(), secret: newTOTPSecret(), expires: owner.Expires}
	uri := totpURI(c.name, owner.Name, u.secret)
	rows, err := qrRows(uri)
	if err != nil {
		return nil, err
	}
	a.setUps.begin(link, u, a.now())
	return struct {
		SetUp  string   `json:"setup"`
		Name   string   `json:"name"`
		Secret string   `json:"secret"`
		URI    string   `json:"uri"`
		QR     []string `json:"qr"`
	}{u.id, owner.Name, base32Text.EncodeToString(u.secret), uri, rows}, nil
}

func (a *API) finishSetUp(ctx context.Context, c *Call) (any, error) {
	var in struct {
		Link     string `json:"link"`
		SetUp    string `json:"setup"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	link, owner, err := a.linkOwner(ctx, in.Link)
	if err != nil {
		return nil, err
	}
	secret, ok := a.setUps.find(link, in.SetUp)
	if !ok {
		return nil, errSetUpOld
	}
	if err := checkNewPassword(in.Password); err != nil {
		return nil, err
	}
	step, right := matchTOTP(secret, in.Code, a.now())
	if !right {
		return nil, errCodeWrong
	}
	p := store.NewAdminPassword{Sealed: a.key.Seal(secrets.AdminHandle(owner.Handle), secret), Step: step}
	kek := a.key.KEKID()
	p.KEKID = kek[:]
	if err := a.hashing.run(ctx, c, func() (err error) { p.Hash, err = password.Hash(in.Password); return err }); err != nil {
		return nil, err
	}
	st, err := a.store.WithActor(store.AdminActor(owner.Name))
	if err != nil {
		return nil, err
	}
	session, cookie := c.newSession()
	err = st.SetUpAdmin(ctx, owner.Name, link, p, session)
	if errors.Is(err, store.ErrOutdated) {
		return nil, errLinkInvalid
	}
	if err != nil {
		return nil, err
	}
	a.setUps.end(link)
	c.cookie = &cookie
	return sessionInfo{Name: owner.Name, RecentLogin: true}, nil
}

// checkNewPassword is the password rule (password.Check), with a code for each part.
func checkNewPassword(pw string) error {
	switch n := utf8.RuneCountInString(pw); {
	case n < password.MinLength:
		return errPasswordLow
	case n > password.MaxLength:
		return errPasswordHigh
	case password.Check(pw) != nil:
		return errPasswordForm
	}
	return nil
}
