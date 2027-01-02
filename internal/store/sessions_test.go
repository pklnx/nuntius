package store_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/banlist"
	"github.com/pklnx/nuntius/internal/store"
)

func sessionToken(s string) store.TokenHash { return sha256.Sum256([]byte(s)) }

// A session counts for 30 minutes after its last use and 12 hours in all, and its
// login is recent for 5 minutes. A clock that goes back breaks nothing.
func TestSessionTimes(t *testing.T) {
	d := newAdminDB(t)
	f := seed(t, d)
	ctx := context.Background()
	_, err := d.st.AddAdmin(ctx, "anna")
	must(t, err)
	for _, c := range []struct {
		created, used, login string // ago
		counts, recent       bool
	}{
		{"0", "0", "0", true, true},
		{"4 minutes 50 seconds", "0", "4 minutes 50 seconds", true, true},
		{"5 minutes 1 second", "0", "5 minutes 1 second", true, false},
		{"2 hours", "29 minutes 50 seconds", "2 hours", true, false},
		{"2 hours", "30 minutes 1 second", "2 hours", false, false},
		{"11 hours 59 minutes", "1 minute", "11 hours 59 minutes", true, false},
		{"12 hours 1 second", "0", "0", false, false},
		{"-10 minutes", "-10 minutes", "-10 minutes", true, true},
	} {
		name := fmt.Sprintf("begun %s, used %s, login %s ago", c.created, c.used, c.login)
		exec(t, d.conn, "DELETE FROM admin_sessions")
		exec(t, d.conn, "DELETE FROM user_sessions")
		exec(t, d.conn, `INSERT INTO admin_sessions (token_hash, admin_id, created_at, used_at, login_at)
			SELECT sha256('s'), id, now() - $1::text::interval, now() - $2::text::interval, now() - $3::text::interval FROM admins`, c.created, c.used, c.login)
		exec(t, d.conn, `INSERT INTO user_sessions (token_hash, mailbox_id, created_at, used_at)
			VALUES (sha256('s'), $1, now() - $2::text::interval, now() - $3::text::interval)`, f.alice, c.created, c.used)
		s, err := d.st.UseAdminSession(ctx, sessionToken("s"))
		if c.counts != (err == nil) || (err != nil && !errors.Is(err, store.ErrNotFound)) || s.RecentLogin != c.recent || (c.counts && s.Name != "anna") {
			t.Errorf("%s: administrator %+v, %v", name, s, err)
		}
		a, err := d.st.UseUserSession(ctx, sessionToken("s"))
		if c.counts != (err == nil) || (err != nil && !errors.Is(err, store.ErrNotFound)) || (c.counts && a.String() != "alice@example.org") {
			t.Errorf("%s: user %v, %v", name, a, err)
		}
		for _, table := range []string{"admin_sessions", "user_sessions"} {
			if n := count(t, d.conn, "SELECT count(*) FROM "+table+" WHERE used_at >= now() - interval '10 seconds'"); (n == 1) != (c.counts || c.used == "0") {
				t.Errorf("%s: the use is not noted in %s", name, table)
			}
		}
	}
}

// A login ends the session that the browser had, and clears away those that are
// too old, of everybody. All others stay.
func TestLoginEndsOldSessions(t *testing.T) {
	d := newAdminDB(t)
	f := seed(t, d)
	ctx := context.Background()
	_, err := d.st.AddAdmin(ctx, "anna")
	must(t, err)
	equip(t, d.conn, "anna", true, 0)
	for _, s := range []struct{ name, created, used string }{
		{"browser", "1 hour", "0"}, {"other", "1 hour", "29 minutes"}, {"unused", "1 hour", "31 minutes"}, {"long", "13 hours", "0"},
	} {
		exec(t, d.conn, `INSERT INTO admin_sessions (token_hash, admin_id, created_at, used_at)
			SELECT sha256($1::text::bytea), id, now() - $2::text::interval, now() - $3::text::interval FROM admins`, s.name, s.created, s.used)
		exec(t, d.conn, `INSERT INTO user_sessions (token_hash, mailbox_id, created_at, used_at)
			VALUES (sha256($1::text::bytea), $2, now() - $3::text::interval, now() - $4::text::interval)`, s.name, f.bob, s.created, s.used)
	}
	before := sessionToken("browser")
	a, err := d.st.AdminPassword(ctx, "anna")
	must(t, err)
	must(t, d.st.LogInAdmin(ctx, a, 2, store.NewSession{Page: adminPage, Token: sessionToken("new"), Before: &before}))
	u, err := d.st.UserPassword(ctx, store.Address{LocalPart: "alice", Domain: "example.org"})
	must(t, err)
	must(t, d.st.LogInUser(ctx, u, store.NewSession{Page: "account.example.test", Token: sessionToken("new"), Before: &before}))
	for _, table := range []string{"admin_sessions", "user_sessions"} {
		if n, all := count(t, d.conn, "SELECT count(*) FROM "+table+" WHERE token_hash IN (sha256('new'), sha256('other'))"), count(t, d.conn, "SELECT count(*) FROM "+table); n != 2 || all != 2 {
			t.Errorf("%s has %d sessions, %d of them right; want the new one and the other one", table, all, n)
		}
	}
}

// A login, a set-up and a ban make no new generation: no server gets them.
func TestLoginsAndTheGeneration(t *testing.T) {
	d := newAdminDB(t)
	seed(t, d)
	ctx := context.Background()
	link, err := d.st.AddAdmin(ctx, "anna")
	must(t, err)
	before := desiredWriterCounts(t, d)
	release := holdLock(t, d, store.LockClassDesiredState, "0")
	must(t, d.short.SetUpAdmin(ctx, "anna", sha256.Sum256(linkSecret(t, adminPage, link)), store.NewAdminPassword{Hash: testHash, KEKID: make([]byte, 16), Sealed: make([]byte, 48), Step: 1}, store.NewSession{Page: adminPage, Token: sessionToken("1")}))
	a, err := d.short.AdminPassword(ctx, "anna")
	must(t, err)
	must(t, d.short.LogInAdmin(ctx, a, 2, store.NewSession{Page: adminPage, Token: sessionToken("2")}))
	u, err := d.short.UserPassword(ctx, store.Address{LocalPart: "alice", Domain: "example.org"})
	must(t, err)
	must(t, d.short.LogInUser(ctx, u, store.NewSession{Page: "account.example.test", Token: sessionToken("3")}))
	must(t, d.short.BanWebClient(ctx, netip.MustParseAddr("198.51.100.7"), 10, time.Now()))
	release()
	if got := desiredWriterCounts(t, d); got != [2]int64{before[0], before[1] + 4} {
		t.Errorf("revision and audit rows: %v, before %v", got, before)
	}
}

// A ban from a page is one for all edges too, gets longer like theirs, and never
// takes a place that an edge needs.
func TestBanWebClient(t *testing.T) {
	b := newBanFixture(t)
	ctx := context.Background()
	client := netip.MustParseAddr("198.51.100.7")
	ban := func(want time.Duration) {
		t.Helper()
		must(t, b.st.BanWebClient(ctx, client, 10, b.now))
		o, err := b.st.WebOrigin(ctx, client, b.now)
		must(t, err)
		if got := b.left(bannedNetwork); got != want || o.BannedUntil.Sub(b.now) != want || o.Exempt {
			t.Errorf("banned for %v, for the pages %+v; want %v", got, o, want)
		}
		b.now = b.now.Add(want)
		if o, err := b.st.WebOrigin(ctx, client, b.now); err != nil || !o.BannedUntil.IsZero() {
			t.Errorf("after its end the ban still counts: %+v, %v", o, err)
		}
	}
	ban(time.Hour)
	ban(4 * time.Hour)
	ban(24 * time.Hour)
	// During a ban a second one changes nothing, and a removed one counts no more.
	b.now = b.now.Add(48 * time.Hour)
	must(t, b.st.BanWebClient(ctx, client, 10, b.now))
	must(t, b.st.BanWebClient(ctx, client, 10, b.now))
	if n := b.rows(); n != 4 {
		t.Errorf("%d bans, want 4", n)
	}
	must(t, b.st.RemoveBan(ctx, netip.MustParsePrefix(bannedNetwork), b.now))
	if o, err := b.st.WebOrigin(ctx, client, b.now); err != nil || !o.BannedUntil.IsZero() {
		t.Errorf("a removed ban still counts: %+v, %v", o, err)
	}
	// A ban that an edge made holds for the pages, and an IPv6 network is a /64.
	b.takes(b.f.srv2, b.report(bannedIPv6, 0), time.Hour)
	for address, banned := range map[string]bool{"2001:db8:0:1::abcd": true, "2001:db8:0:2::1": false} {
		if o, err := b.st.WebOrigin(ctx, netip.MustParseAddr(address), b.now); err != nil || o.BannedUntil.IsZero() == banned {
			t.Errorf("%s: %+v, %v", address, o, err)
		}
	}
	// Never banned: private addresses, and what the operator says.
	_, err := b.st.AllowNetwork(ctx, netip.MustParsePrefix("203.0.113.0/24"), b.now)
	must(t, err)
	rows := b.rows()
	for _, address := range []string{"10.1.2.3", "fd00::1", "203.0.113.9"} {
		a := netip.MustParseAddr(address)
		must(t, b.st.BanWebClient(ctx, a, 10, b.now))
		if o, err := b.st.WebOrigin(ctx, a, b.now); err != nil || !o.Exempt || !o.BannedUntil.IsZero() {
			t.Errorf("%s: %+v, %v, want exempt", address, o, err)
		}
	}
	if b.rows() != rows {
		t.Error("an address that is never banned was banned")
	}
	// Like every write of bans it waits for the others.
	release := holdLock(t, b.testDB, store.LockClassBans, "0")
	if err := b.short.BanWebClient(ctx, netip.MustParseAddr("198.51.100.8"), 10, b.now); !errors.Is(err, store.ErrLockTimeout) {
		t.Errorf("while another write holds the bans: %v, want ErrLockTimeout", err)
	}
	release()
	// The pages have 1,000 places at most; an edge still gets one.
	exec(t, b.conn, `INSERT INTO bans (report_id, network, protocol, guesses, started_at, ends_at)
		SELECT 'f' || lpad(to_hex(n), 31, '0'), ('192.0.' || n / 256 || '.' || n % 256 || '/32')::cidr, 'web', 10, $1, $1::timestamptz + interval '1 hour' FROM generate_series(1, $2::integer) n`, b.now, banlist.MaxOwn-1)
	must(t, b.st.BanWebClient(ctx, netip.MustParseAddr("198.51.100.8"), 10, b.now))
	if err := b.st.BanWebClient(ctx, netip.MustParseAddr("198.51.100.9"), 10, b.now); !errors.Is(err, store.ErrRefused) {
		t.Errorf("ban %d of the pages: %v, want a refusal", banlist.MaxOwn+1, err)
	}
	b.takes(b.f.srv2, b.report("198.51.100.10/32", 0), time.Hour)
	// And all together have 2,000.
	exec(t, b.conn, "UPDATE bans SET server_id = $1, protocol = 'imap' WHERE protocol = 'web'", b.f.srv2)
	exec(t, b.conn, `INSERT INTO bans (server_id, report_id, network, protocol, guesses, started_at, ends_at)
		SELECT $3, 'e' || lpad(to_hex(n), 31, '0'), ('192.1.' || n / 256 || '.' || n % 256 || '/32')::cidr, 'imap', 10, $1, $1::timestamptz + interval '1 hour' FROM generate_series(1, $2::integer) n`, b.now, banlist.MaxActive-banlist.MaxOwn, b.f.srv4)
	if err := b.st.BanWebClient(ctx, netip.MustParseAddr("198.51.100.9"), 10, b.now); !errors.Is(err, store.ErrRefused) {
		t.Errorf("with %d bans of the edges: %v, want a refusal", banlist.MaxActive, err)
	}
}

// What a login leaves in the audit log: who, by which way, and no secret.
func TestLoginAudit(t *testing.T) {
	d := newAdminDB(t)
	ctx := context.Background()
	link, err := d.st.AddAdmin(ctx, "anna")
	must(t, err)
	as, err := d.st.WithActor(store.AdminActor("anna"))
	must(t, err)
	secret := linkSecret(t, adminPage, link)
	must(t, as.SetUpAdmin(ctx, "anna", sha256.Sum256(secret), store.NewAdminPassword{Hash: testHash, KEKID: make([]byte, 16), Sealed: make([]byte, 48), Step: 1}, store.NewSession{Page: adminPage, Token: sessionToken("1")}))
	a, err := as.AdminPassword(ctx, "anna")
	must(t, err)
	must(t, as.LogInAdmin(ctx, a, 2, store.NewSession{Page: adminPage, Token: sessionToken("2")}))
	entries, err := d.st.ListAudit(ctx, 2)
	must(t, err)
	for i, action := range []string{"admin.login", "admin.set-up"} {
		e := entries[i]
		if e.Actor != "admin:anna" || e.Action != action || e.Object != "anna" || !maps.Equal(e.Details, map[string]any{"by": "password"}) {
			t.Errorf("audit row %+v, want %s by anna", e, action)
		}
	}
}

// A login counts only with the password and the TOTP secret that it was checked
// against, also if just one of them is new.
func TestLoginChecksPasswordAndSecretAgain(t *testing.T) {
	d := newAdminDB(t)
	ctx := context.Background()
	_, err := d.st.AddAdmin(ctx, "anna")
	must(t, err)
	equip(t, d.conn, "anna", true, 0)
	began, err := d.st.AdminPassword(ctx, "anna")
	must(t, err)
	login := func(step int64, token string) error {
		return d.st.LogInAdmin(ctx, began, step, store.NewSession{Page: adminPage, Token: sessionToken(token)})
	}
	for _, change := range []string{"password_hash = password_hash || 'x'", "totp_sealed = sha256('other') || sha256('secret')"} {
		exec(t, d.conn, "UPDATE admins SET "+change)
		if err := login(2, change); !errors.Is(err, store.ErrOutdated) {
			t.Errorf("after %s: %v, want ErrOutdated", change, err)
		}
		exec(t, d.conn, "UPDATE admins SET password_hash = $1, totp_sealed = $2", began.Hash, began.Sealed)
	}
	must(t, login(2, "right"))
}

// A set-up ends the other sessions of its administrator, and of nobody else.
func TestSetUpEndsOtherSessions(t *testing.T) {
	d := newAdminDB(t)
	ctx := context.Background()
	link, err := d.st.AddAdmin(ctx, "anna")
	must(t, err)
	_, err = d.st.AddAdmin(ctx, "ben")
	must(t, err)
	exec(t, d.conn, "INSERT INTO admin_sessions (token_hash, admin_id) SELECT sha256(name::bytea), id FROM admins")
	must(t, d.st.SetUpAdmin(ctx, "anna", sha256.Sum256(linkSecret(t, adminPage, link)), store.NewAdminPassword{Hash: testHash, KEKID: make([]byte, 16), Sealed: make([]byte, 48), Step: 1}, store.NewSession{Page: adminPage, Token: sessionToken("new")}))
	if right, all := count(t, d.conn, "SELECT count(*) FROM admin_sessions WHERE token_hash IN (sha256('new'), sha256('ben'))"), count(t, d.conn, "SELECT count(*) FROM admin_sessions"); right != 2 || all != 2 {
		t.Errorf("%d sessions, %d of them right; want the new one and ben's", all, right)
	}
}
