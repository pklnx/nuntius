package store_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/pklnx/nuntius/internal/store"
)

// A user's login that began before the password changed, the mailbox or its domain
// was locked, or the page got another name leaves no session, whichever of the two
// commits first.
func TestNoUserLoginSurvivesAChange(t *testing.T) {
	d := newAdminDB(t)
	seed(t, d)
	ctx := context.Background()
	alice := store.Address{LocalPart: "alice", Domain: "example.org"}
	for change, run := range map[string]func() error{
		"password": func() error {
			return d.st.UpdateMailbox(ctx, alice, store.MailboxChange{PasswordHash: ptr(testHash + "A")})
		},
		"mailbox": func() error {
			return d.st.UpdateMailbox(ctx, alice, store.MailboxChange{State: ptr(store.MailboxDisabled)})
		},
		"domain": func() error { return d.st.SetDomainActive(ctx, "example.org", false) },
		"new name": func() error {
			_, _, err := d.st.SetWebNames(ctx, store.WebNames{User: "new.example.test"}, true)
			return err
		},
	} {
		for _, changeFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/change first %t", change, changeFirst), func(t *testing.T) {
				exec(t, d.conn, "DELETE FROM user_sessions")
				exec(t, d.conn, "UPDATE web_names SET user_name = 'account.example.test'")
				exec(t, d.conn, "UPDATE mailboxes SET password_hash = $1, state = 'active'", testHash)
				exec(t, d.conn, "UPDATE domains SET active = true")
				u, err := d.st.UserPassword(ctx, alice)
				must(t, err)
				login := func(ctx context.Context) error {
					return d.st.LogInUser(ctx, u, store.NewSession{Page: "account.example.test", Token: sessionToken("new")})
				}
				if changeFirst {
					must(t, run())
					if err := login(ctx); !errors.Is(err, store.ErrOutdated) {
						t.Errorf("after the change: %v, want ErrOutdated", err)
					}
				} else {
					raceAfter(t, d, login, run, change)
				}
				if n := count(t, d.conn, "SELECT count(*) FROM user_sessions"); n != 0 {
					t.Errorf("%d sessions survive", n)
				}
				if _, err := d.st.UserPassword(ctx, alice); errors.Is(err, store.ErrNotFound) != (change == "mailbox" || change == "domain") {
					t.Errorf("a new login finds: %v", err)
				}
			})
		}
	}
}

// A new hash of the same password replaces only the hash that was checked.
func TestRehashMailbox(t *testing.T) {
	d := newAdminDB(t)
	seed(t, d)
	ctx := context.Background()
	u, err := d.st.UserPassword(ctx, store.Address{LocalPart: "alice", Domain: "example.org"})
	must(t, err)
	must(t, d.st.RehashMailbox(ctx, u, testHash+"A"))
	if err := d.st.RehashMailbox(ctx, u, testHash+"B"); !errors.Is(err, store.ErrOutdated) {
		t.Errorf("over a hash that changed: %v, want ErrOutdated", err)
	}
	if n := count(t, d.conn, "SELECT count(*) FROM mailboxes WHERE password_hash = $1", testHash+"A"); n != 1 {
		t.Errorf("%d mailboxes have the new hash, want alice's", n)
	}
}
