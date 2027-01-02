package webapi

import (
	"context"
	"errors"

	"github.com/pklnx/nuntius/internal/operate"
	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/store"
)

// logInUser takes the address and the main password of a mailbox.
func (a *API) logInUser(ctx context.Context, c *Call) (any, error) {
	var in struct {
		Address  string `json:"address"`
		Password string `json:"password"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if !checkable(in.Password) {
		return nil, errBadRequest
	}
	address := operate.LowerASCII(in.Address)
	err := a.guarded(ctx, c, address, in.Password, func() (bool, error) { return a.checkUser(ctx, c, address, in.Password) })
	if err != nil {
		return nil, err
	}
	return sessionInfo{Name: address}, nil
}

func (a *API) checkUser(ctx context.Context, c *Call, address, pw string) (bool, error) {
	var user store.UserPassword
	addr, err := operate.ParseAddress(address, false)
	if err == nil {
		user, err = a.store.UserPassword(ctx, addr)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return false, err
		}
	}
	known := err == nil
	if !known {
		user.Hash = a.unknown
	}
	var good bool
	rehashed := ""
	err = a.hashing.run(ctx, c, func() (err error) {
		if good, err = a.verify(user.Hash, []byte(pw)); err != nil || !known {
			return err
		}
		// An imported hash can be much quicker than Argon2id. A right password gets a
		// new hash, and a wrong one costs an Argon2id on top, so it is never quicker
		// than one for an unknown address. With a slow old hash it takes longer.
		if old, err := password.NeedsRehash(user.Hash); err != nil || !old {
			return err
		}
		if good {
			// bcrypt looks at 72 bytes only: what is behind them can be wrong.
			if password.Scheme(user.Hash) != password.SchemeBlfCrypt || len(pw) <= 72 {
				rehashed, err = password.Hash(pw)
			}
			return err
		}
		_, err = a.verify(a.unknown, []byte(pw))
		return err
	})
	if err != nil || !known || !good {
		return false, err
	}
	st, err := a.store.WithActor(store.UserActor(user.Mailbox))
	if err != nil {
		return false, err
	}
	if rehashed != "" {
		// Before the session: the change of the hash ends those that are there.
		if err := st.RehashMailbox(ctx, user, rehashed); err != nil {
			a.log.Warn("the old password hash of a mailbox stays for now", "mailbox", user.Mailbox, "err", err)
		} else {
			user.Hash = rehashed
		}
	}
	session, cookie := c.newSession()
	err = st.LogInUser(ctx, user, session)
	if errors.Is(err, store.ErrOutdated) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	c.cookie = &cookie
	return true, nil
}
