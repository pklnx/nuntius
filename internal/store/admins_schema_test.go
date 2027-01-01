package store_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// adminRow is one administrator of the schema tests: the SQL of its columns.
func adminRow(name, handle, password, kek, sealed, step string) []string {
	return one("INSERT INTO admins (name, handle, password_hash, totp_kek_id, totp_sealed, totp_step) VALUES ('%s', %s, %s, %s, %s, %s)", name, handle, password, kek, sealed, step)
}

// zeros is a bytea of n bytes.
func zeros(n int) string { return fmt.Sprintf("decode(repeat('00', %d), 'hex')", n) }

// Each rule of 00017 refuses a bad row and takes the one next to it.
func TestAdminSchema(t *testing.T) {
	d := newTestDB(t)
	f := seed(t, d)
	exec(t, d.conn, "INSERT INTO admins (id, name, handle) OVERRIDING SYSTEM VALUE VALUES (900, 'first', decode(repeat('11', 64), 'hex'))")
	const hash = "'{ARGON2ID}x'"
	name := func(n string) []string { return adminRow(n, zeros(64), "NULL", "NULL", "NULL", "NULL") }
	totp := func(password, kek, sealed, step string) []string {
		return adminRow("a", zeros(64), password, kek, sealed, step)
	}
	passkey := func(id, rp, credential, label string) []string {
		return one("INSERT INTO admin_passkeys (admin_id, credential_id, rp_id, credential, label) VALUES (900, %s, '%s', %s, '%s')", id, rp, credential, label)
	}
	link := func(admin int, hash, expires string) []string {
		return one("INSERT INTO admin_links (admin_id, secret_hash, expires_at) VALUES (%d, %s, %s)", admin, hash, expires)
	}
	session := func(admin int, hash, used, login string) []string {
		return one("INSERT INTO admin_sessions (token_hash, admin_id, used_at, login_at) VALUES (%s, %d, %s, %s)", hash, admin, used, login)
	}
	user := func(mailbox int64, hash, used string) []string {
		return one("INSERT INTO user_sessions (token_hash, mailbox_id, used_at) VALUES (%s, %d, %s)", hash, mailbox, used)
	}
	web := func(set string) []string { return one("UPDATE web_names SET %s", set) }
	ban := func(server, protocol string) []string {
		return one("INSERT INTO bans (server_id, report_id, network, protocol, guesses, started_at, ends_at) VALUES (%s, md5('x'), '198.51.100.7/32', '%s', 10, now(), now() + interval '1 hour')", server, protocol)
	}
	two := func(a, b []string) []string { return append(a, b...) }
	edge := fmt.Sprint(f.srv2)
	const check, unique, foreign = "23514", "23505", "23503"
	runRuleCases(t, d.conn, []ruleCase{
		{name: "name of 58", stmts: name(strings.Repeat("a", 58))},
		{name: "name of 59", stmts: name(strings.Repeat("a", 59)), code: check, constraint: "admins_name_format"},
		{name: "name of 1", stmts: name("a")},
		{name: "empty name", stmts: name(""), code: check, constraint: "admins_name_format"},
		{name: "signs in the middle", stmts: name("a.b_c-d")},
		{name: "capital", stmts: name("Anna"), code: check, constraint: "admins_name_format"},
		{name: "colon", stmts: name("a:b"), code: check, constraint: "admins_name_format"},
		{name: "dot at the end", stmts: name("a."), code: check, constraint: "admins_name_format"},
		{name: "two lines", stmts: one("INSERT INTO admins (name, handle) VALUES (E'a\\nb', %s)", zeros(64)), code: check, constraint: "admins_name_format"},
		{name: "same name", stmts: name("first"), code: unique, constraint: "admins_name_key"},
		{name: "short handle", stmts: adminRow("a", zeros(63), "NULL", "NULL", "NULL", "NULL"), code: check, constraint: "admins_handle_length"},
		{name: "same handle", stmts: two(name("a"), name("b")), code: unique, constraint: "admins_handle_key"},

		{name: "password with TOTP", stmts: totp(hash, zeros(16), zeros(48), "1")},
		{name: "before the first code", stmts: totp(hash, zeros(16), zeros(48), "NULL")},
		{name: "password alone", stmts: totp(hash, "NULL", "NULL", "NULL"), code: check, constraint: "admins_password_with_totp"},
		{name: "TOTP alone", stmts: totp("NULL", zeros(16), zeros(48), "NULL"), code: check, constraint: "admins_password_with_totp"},
		{name: "TOTP without its KEK", stmts: totp(hash, "NULL", zeros(48), "NULL"), code: check, constraint: "admins_password_with_totp"},
		{name: "step without TOTP", stmts: totp("NULL", "NULL", "NULL", "1"), code: check, constraint: "admins_password_with_totp"},
		{name: "another scheme", stmts: totp("'{SSHA512}x'", zeros(16), zeros(48), "NULL"), code: check, constraint: "admins_password_hash_format"},
		{name: "KEK id of 15", stmts: totp(hash, zeros(15), zeros(48), "NULL"), code: check, constraint: "admins_totp_kek_id_length"},
		{name: "secret of 15", stmts: totp(hash, zeros(16), zeros(43), "NULL"), code: check, constraint: "admins_totp_sealed_length"},
		{name: "secret of 64", stmts: totp(hash, zeros(16), zeros(92), "NULL")},
		{name: "secret of 65", stmts: totp(hash, zeros(16), zeros(93), "NULL"), code: check, constraint: "admins_totp_sealed_length"},
		{name: "step below 0", stmts: totp(hash, zeros(16), zeros(48), "-1"), code: check, constraint: "admins_totp_step_range"},

		{name: "passkey", stmts: passkey(zeros(1023), "admin.example.test", "'{}'", "Key")},
		{name: "credential id of 1024", stmts: passkey(zeros(1024), "admin.example.test", "'{}'", "Key"), code: check, constraint: "admin_passkeys_credential_id_length"},
		{name: "empty credential id", stmts: passkey(zeros(0), "admin.example.test", "'{}'", "Key"), code: check, constraint: "admin_passkeys_credential_id_length"},
		{name: "same credential", stmts: two(passkey(zeros(8), "admin.example.test", "'{}'", "Key"), passkey(zeros(8), "admin.example.test", "'{}'", "Key")), code: unique, constraint: "admin_passkeys_credential_id_key"},
		{name: "passkey for no name", stmts: passkey(zeros(8), "admin", "'{}'", "Key"), code: check, constraint: "admin_passkeys_rp_id_format"},
		{name: "credential is a list", stmts: passkey(zeros(8), "admin.example.test", "'[]'", "Key"), code: check, constraint: "admin_passkeys_credential_object"},
		{name: "credential of 65536", stmts: passkey(zeros(8), "admin.example.test", "jsonb_build_object('a', repeat('x', 65527))", "Key")},
		{name: "credential of 65537", stmts: passkey(zeros(8), "admin.example.test", "jsonb_build_object('a', repeat('x', 65528))", "Key"), code: check, constraint: "admin_passkeys_credential_object"},
		{name: "no label", stmts: passkey(zeros(8), "admin.example.test", "'{}'", ""), code: check, constraint: "admin_passkeys_label_length"},
		{name: "label of 65", stmts: passkey(zeros(8), "admin.example.test", "'{}'", strings.Repeat("x", 65)), code: check, constraint: "admin_passkeys_label_length"},
		{name: "passkey of nobody", stmts: one("INSERT INTO admin_passkeys (admin_id, credential_id, rp_id, credential, label) VALUES (1, 'x', 'admin.example.test', '{}', 'Key')"), code: foreign, constraint: "admin_passkeys_admin_id_fkey"},

		{name: "link for an hour", stmts: link(900, zeros(32), "now() + interval '1 hour'")},
		{name: "link for longer", stmts: link(900, zeros(32), "now() + interval '1 hour 1 second'"), code: check, constraint: "admin_links_hour"},
		{name: "link that is over", stmts: link(900, zeros(32), "now()"), code: check, constraint: "admin_links_hour"},
		{name: "link with a short hash", stmts: link(900, zeros(31), "now() + interval '1 hour'"), code: check, constraint: "admin_links_secret_hash_length"},
		{name: "second link", stmts: two(link(900, zeros(32), "now() + interval '1 hour'"), link(900, "sha256('x')", "now() + interval '1 hour'")), code: unique, constraint: "admin_links_pkey"},
		{name: "same secret", stmts: two(two(name("b"), link(900, zeros(32), "now() + interval '1 hour'")), one("INSERT INTO admin_links (admin_id, secret_hash) SELECT id, %s FROM admins WHERE name = 'b'", zeros(32))), code: unique, constraint: "admin_links_secret_hash_key"},
		{name: "link of nobody", stmts: link(1, zeros(32), "now() + interval '1 hour'"), code: foreign, constraint: "admin_links_admin_id_fkey"},

		{name: "session", stmts: session(900, zeros(32), "now()", "now()")},
		{name: "session with a short hash", stmts: session(900, zeros(31), "now()", "now()"), code: check, constraint: "admin_sessions_token_hash_length"},
		{name: "session used before it began", stmts: session(900, zeros(32), "now() - interval '1 second'", "now()"), code: check, constraint: "admin_sessions_times"},
		{name: "login before it began", stmts: session(900, zeros(32), "now()", "now() - interval '1 second'"), code: check, constraint: "admin_sessions_times"},
		{name: "same session", stmts: two(session(900, zeros(32), "now()", "now()"), session(900, zeros(32), "now()", "now()")), code: unique, constraint: "admin_sessions_pkey"},
		{name: "session from a passkey", stmts: two(one("INSERT INTO admin_passkeys (id, admin_id, credential_id, rp_id, credential, label) OVERRIDING SYSTEM VALUE VALUES (901, 900, 'x', 'admin.example.test', '{}', 'Key')"), one("INSERT INTO admin_sessions (token_hash, admin_id, passkey_id) VALUES (%s, 900, 901)", zeros(32)))},
		{name: "session from no passkey", stmts: one("INSERT INTO admin_sessions (token_hash, admin_id, passkey_id) VALUES (%s, 900, 901)", zeros(32)), code: foreign, constraint: "admin_sessions_passkey_id_fkey"},
		{name: "session of nobody", stmts: session(1, zeros(32), "now()", "now()"), code: foreign, constraint: "admin_sessions_admin_id_fkey"},

		{name: "user's session", stmts: user(f.alice, zeros(32), "now()")},
		{name: "user's session with a short hash", stmts: user(f.alice, zeros(31), "now()"), code: check, constraint: "user_sessions_token_hash_length"},
		{name: "user's session used before it began", stmts: user(f.alice, zeros(32), "now() - interval '1 second'"), code: check, constraint: "user_sessions_times"},
		{name: "same user's session", stmts: two(user(f.alice, zeros(32), "now()"), user(f.bob, zeros(32), "now()")), code: unique, constraint: "user_sessions_pkey"},
		{name: "session of no mailbox", stmts: user(-1, zeros(32), "now()"), code: foreign, constraint: "user_sessions_mailbox_id_fkey"},

		{name: "two names", stmts: web("admin_name = 'admin.example.test', user_name = 'account.example.test'")},
		{name: "one name", stmts: web("user_name = 'account.example.test'")},
		{name: "the same name twice", stmts: web("admin_name = 'admin.example.test', user_name = 'admin.example.test'"), code: check, constraint: "web_names_differ"},
		{name: "no DNS name for administrators", stmts: web("admin_name = 'admin'"), code: check, constraint: "web_names_admin_name_format"},
		{name: "no DNS name for users", stmts: web("user_name = 'account'"), code: check, constraint: "web_names_user_name_format"},
		{name: "second row", stmts: one("INSERT INTO web_names DEFAULT VALUES"), code: unique, constraint: "web_names_pkey"},
		{name: "second row with another id", stmts: one("INSERT INTO web_names (id) VALUES (false)"), code: check, constraint: "web_names_single"},

		{name: "ban from a page", stmts: ban("NULL", "web")},
		{name: "ban of an edge", stmts: ban(edge, "imap")},
		{name: "an edge reports a page", stmts: ban(edge, "web"), code: check, constraint: "bans_web_has_no_edge"},
		{name: "a ban for IMAP without an edge", stmts: ban("NULL", "imap"), code: check, constraint: "bans_web_has_no_edge"},
		{name: "another protocol", stmts: ban("NULL", "dav"), code: check, constraint: "bans_protocol_check"},
	})
}

// addUserSession gives the mailbox one more session.
func addUserSession(t *testing.T, conn *pgx.Conn, mailbox int64) {
	t.Helper()
	exec(t, conn, "INSERT INTO user_sessions (token_hash, mailbox_id) VALUES (sha256(gen_random_uuid()::text::bytea), $1)", mailbox)
}

func count(t *testing.T, conn *pgx.Conn, sql string, args ...any) (n int) {
	t.Helper()
	if err := conn.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// An installation of 0.3.0 (migration 16) keeps its mailboxes and bans, and the way down leaves a
// schema that 0.3.0 works with, without the bans that it does not know.
func TestAdminMigrationKeepsData(t *testing.T) {
	ctx := context.Background()
	d := &testDB{url: storetest.NewUnmigrated(t)}
	d.st = open(t, d.url)
	must(t, d.st.MigrateUpTo(ctx, 16))
	d.conn = connect(t, d.url)
	f := seed(t, d)
	exec(t, d.conn, `INSERT INTO bans (server_id, report_id, network, protocol, guesses, started_at, ends_at)
		VALUES ($1, md5('a'), '198.51.100.7/32', 'smtp', 10, now(), now() + interval '1 hour')`, f.srv2)
	data := func() (s string) {
		t.Helper()
		must(t, d.conn.QueryRow(ctx, `SELECT (SELECT json_agg(b ORDER BY id)::text FROM bans b) || (SELECT json_agg(m ORDER BY id)::text FROM mailboxes m)
			|| (SELECT json_agg(x ORDER BY id)::text FROM domains x) || (SELECT row_to_json(h)::text FROM desired_state_head h)`).Scan(&s))
		return s
	}
	before := data()
	must(t, d.st.MigrateUpTo(ctx, 17))
	if after := data(); after != before {
		t.Fatalf("the migration changed data:\n%s\n%s", before, after)
	}
	exec(t, d.conn, `INSERT INTO bans (report_id, network, protocol, guesses, started_at, ends_at)
		VALUES (md5('b'), '198.51.100.8/32', 'web', 10, now(), now() + interval '1 hour')`)
	addUserSession(t, d.conn, f.alice)
	exec(t, d.conn, "INSERT INTO admins (name, handle) VALUES ('anna', decode(repeat('00', 64), 'hex'))")
	must(t, d.st.MigrateDownTo(ctx, 16))
	if after := data(); after != before {
		t.Fatalf("down changed data:\n%s\n%s", before, after)
	}
	exec(t, d.conn, "UPDATE mailboxes SET state = 'disabled' WHERE id = $1", f.alice)
}

// Every change of the password and every lock ends the sessions of exactly the
// mailboxes it is about, through the API and through SQL.
func TestUserSessionsEnd(t *testing.T) {
	d := newTestDB(t)
	f := seed(t, d)
	ctx := context.Background()
	alice := store.Address{LocalPart: "alice", Domain: "example.org"}
	sql := func(s string, args ...any) func() error {
		return func() error { _, err := d.conn.Exec(ctx, s, args...); return err }
	}
	for _, c := range []struct {
		name   string
		change func() error
		ends   bool // alice's sessions
		org    bool // those of her domain
	}{
		{"quota", func() error {
			return d.st.UpdateMailbox(ctx, alice, store.MailboxChange{QuotaBytes: ptr[int64](1 << 20)})
		}, false, false},
		{"the same password hash", sql("UPDATE mailboxes SET password_hash = password_hash WHERE id = $1", f.alice), false, false},
		{"password", func() error {
			return d.st.UpdateMailbox(ctx, alice, store.MailboxChange{PasswordHash: ptr(testHash + "A")})
		}, true, false},
		{"locked", func() error { return d.st.UpdateMailbox(ctx, alice, store.MailboxChange{State: ptr("disabled")}) }, true, false},
		{"unlocked", func() error { return d.st.UpdateMailbox(ctx, alice, store.MailboxChange{State: ptr("active")}) }, false, false},
		{"domain active as before", func() error { return d.st.SetDomainActive(ctx, "example.org", true) }, false, false},
		{"domain locked", func() error { return d.st.SetDomainActive(ctx, "example.org", false) }, true, true},
		{"domain unlocked", func() error { return d.st.SetDomainActive(ctx, "example.org", true) }, false, false},
	} {
		exec(t, d.conn, "DELETE FROM user_sessions")
		for _, m := range []int64{f.alice, f.alice, f.carol, f.bob} {
			addUserSession(t, d.conn, m)
		}
		must(t, c.change())
		want := map[int64]int{f.alice: 2, f.carol: 1, f.bob: 1}
		if c.ends {
			want[f.alice] = 0
		}
		if c.org {
			want[f.carol] = 0
		}
		for m, n := range want {
			if got := count(t, d.conn, "SELECT count(*) FROM user_sessions WHERE mailbox_id = $1", m); got != n {
				t.Errorf("%s: mailbox %d has %d sessions, want %d", c.name, m, got, n)
			}
		}
	}
}

// A ban from the pages counts on every edge, is in the list, and ends as any other.
func TestWebBanCountsEverywhere(t *testing.T) {
	b := newBanFixture(t)
	exec(t, b.conn, `INSERT INTO bans (report_id, network, protocol, guesses, started_at, ends_at)
		VALUES (md5('w'), $1::text::cidr, 'web', 10, $2::timestamptz, $2::timestamptz + interval '1 hour')`, bannedNetwork, b.now)
	if got := b.left(bannedNetwork); got != time.Hour {
		t.Fatalf("an edge has the ban for %v", got)
	}
	// The same address at an edge: taken, and no second ban.
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), time.Hour)
	bans, err := b.st.ListBans(context.Background(), false, b.now)
	must(t, err)
	if len(bans) != 1 || bans[0].Protocol != "web" || bans[0].Edge != "control" {
		t.Fatalf("bans %+v", bans)
	}
}
