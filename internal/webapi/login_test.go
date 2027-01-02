package webapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// Test vectors of RFC 6238, appendix B, for SHA-1: the last 6 of their 8 digits.
func TestTOTPCodes(t *testing.T) {
	secret := []byte(strings.Repeat("1234567890", 2))
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := totpCode(secret, at/30); got != want {
			t.Errorf("at %d: %s, want %s", at, got, want)
		}
		if at < 90 {
			continue // the time before 1970
		}
		for late, counts := range map[int64]bool{-60: false, -30: true, 0: true, 30: true, 60: false} {
			if step, ok := matchTOTP(secret, want, time.Unix(at+late, 0)); ok != counts || (ok && step != at/30) {
				t.Errorf("the code of %d, %d seconds later: %d, %t", at, late, step, ok)
			}
		}
	}
}

func TestQRCode(t *testing.T) {
	rows, err := qrRows(totpURI("admin.example.test", strings.Repeat("a", store.MaxAdminName), newTOTPSecret()))
	must(t, err)
	// The corner that every QR code has, dark on light.
	for y, want := range []string{"11111110", "10000010", "10111010", "10111010", "10111010", "10000010", "11111110", "00000000"} {
		if len(rows[y]) != len(rows) || !strings.HasPrefix(rows[y], want) {
			t.Errorf("row %d of %d: %s", y, len(rows), rows[y])
		}
	}
}

func TestAdminLogin(t *testing.T) {
	f := newFixture(t)
	b := f.browser(Admin, "198.51.100.1")
	anna := b.newAdmin("anna")
	first := b.cookie
	r := b.call("GET", "/api/session", nil)
	if r.status != 200 || r.fields["name"] != "anna" || r.fields["recent_login"] != true {
		t.Errorf("the session after the set-up: %d %s", r.status, r.body)
	}
	// A new login in the same browser ends the session before. The name is not
	// case-sensitive.
	r = b.logIn("Anna", anna.password, f.code(anna))
	f.wants("login", r, 200, "")
	if b.cookie == first || r.fields["name"] != "anna" || r.fields["recent_login"] != true {
		t.Errorf("login: %s", r.body)
	}
	set := r.header.Get("Set-Cookie")
	if want := "__Host-nuntius-admin=" + b.cookie + "; Path=/; HttpOnly; Secure; SameSite=Strict"; set != want {
		t.Errorf("the cookie's attributes: %s", strings.Replace(set, b.cookie, "…", 1))
	}
	old := f.browser(Admin, "198.51.100.1")
	old.cookie = first
	f.wants("the session before", old.call("GET", "/api/session", nil), 401, "no_session")
	// Another browser keeps its own.
	c := f.browser(Admin, "198.51.100.2")
	f.wants("a second browser", c.logIn("anna", anna.password, f.code(anna)), 200, "")
	f.wants("the first browser", b.call("GET", "/api/session", nil), 200, "")
	if n := f.count("SELECT count(*) FROM audit_log WHERE action IN ('admin.login', 'admin.set-up') AND actor = 'admin:anna' AND object = 'anna'"); n != 3 {
		t.Errorf("%d audit rows by anna, want one of the set-up and two of the logins", n)
	}
	// A removed and a reset administrator has no session.
	ben := f.browser(Admin, "198.51.100.3")
	ben.newAdmin("ben")
	must(t, f.st.RemoveAdmin(context.Background(), "ben"))
	f.wants("ben, removed", ben.call("GET", "/api/session", nil), 401, "no_session")
	_, err := f.st.ResetAdmin(context.Background(), "anna")
	must(t, err)
	f.wants("anna's session from before the reset", b.call("GET", "/api/session", nil), 401, "no_session")
	f.wants("anna's password from before the reset", b.logIn("anna", anna.password, f.code(anna)), 401, "login_failed")
}

func TestLogOut(t *testing.T) {
	f := newFixture(t)
	b := f.browser(Admin, "198.51.100.1")
	anna := b.newAdmin("anna")
	c := f.browser(Admin, "198.51.100.1")
	f.wants("a second browser", c.logIn("anna", anna.password, f.code(anna)), 200, "")
	was := b.cookie
	r := b.call("POST", "/api/logout", struct{}{})
	f.wants("logout", r, 200, "")
	if set := r.header.Get("Set-Cookie"); set != "__Host-nuntius-admin=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict" {
		t.Errorf("the cookie after the logout: %s", set)
	}
	b.cookie = was
	f.wants("after the logout", b.call("GET", "/api/session", nil), 401, "no_session")
	f.wants("the second browser", c.call("GET", "/api/session", nil), 200, "")
}

// Each part alone, a used, an old and another's code: always the same answer, after
// one check of an Argon2id hash with the same parameters. No session comes of it.
func TestWrongLoginsLookTheSame(t *testing.T) {
	f := newFixture(t)
	b := f.browser(Admin, "198.51.100.1")
	anna := b.newAdmin("anna")
	ben := b.newAdmin("ben")
	_, err := f.st.AddAdmin(context.Background(), "new")
	must(t, err)
	used := f.code(anna)
	f.wants("login", b.logIn("anna", anna.password, used), 200, "")
	sessions := f.count("SELECT count(*) FROM admin_sessions")
	wrong := rand.Text()
	f.learn(hashOfAnna, anna.password)
	type try struct{ name, pw, code string }
	var first reply
	for i, c := range []struct {
		what string
		try  func() try
	}{
		{"a used code", func() try { return try{"anna", anna.password, used} }},
		{"a code from before the used one", func() try {
			return try{"anna", anna.password, totpCode(anna.secret, f.now().Unix()/totpStep-1)}
		}},
		{"a code that is over", func() try {
			code := f.code(anna)
			f.later(2 * totpStep * time.Second)
			return try{"anna", anna.password, code}
		}},
		{"the code of another", func() try { return try{"anna", anna.password, f.code(ben)} }},
		{"wrong password, right code", func() try { return try{"anna", wrong, f.code(anna)} }},
		{"both of another", func() try { return try{"anna", ben.password, f.code(ben)} }},
		{"wrong name", func() try { return try{"nobody", anna.password, f.code(anna)} }},
		{"no name that can be", func() try { return try{"no such name!", anna.password, f.code(anna)} }},
		{"before the set-up", func() try { return try{"new", anna.password, f.code(anna)} }},
	} {
		f.checked = nil
		in := c.try()
		r := f.browser(Admin, fmt.Sprintf("198.51.100.%d", 10+i)).logIn(in.name, in.pw, in.code)
		f.wants(c.what, r, 401, "login_failed")
		r.header.Del("Date")
		if i == 0 {
			first = r
		}
		if r.body != first.body || fmt.Sprint(r.header) != fmt.Sprint(first.header) {
			t.Errorf("%s: another answer: %v %s", c.what, r.header, r.body)
		}
		if len(f.checked) != 1 {
			t.Fatalf("%s: %d checks of a password", c.what, len(f.checked))
		}
		if old, err := password.NeedsRehash(f.checked[0]); err != nil || old {
			t.Errorf("%s: checked with other parameters than those of a new password (%v)", c.what, err)
		}
	}
	if n := f.count("SELECT count(*) FROM admin_sessions"); n != sessions {
		t.Errorf("%d sessions, want %d", n, sessions)
	}
	f.wants("anna still logs in", b.logIn("anna", anna.password, f.code(anna)), 200, "")
}

// One code at many logins at the same moment makes one session.
func TestCodeCountsOnceInARace(t *testing.T) {
	f := newFixture(t)
	b := f.browser(Admin, "198.51.100.1")
	anna := b.newAdmin("anna")
	f.exec("DELETE FROM admin_sessions")
	code := f.code(anna)
	const logins = maxOfSource
	status := make(chan int, logins)
	for range logins {
		go func() {
			r, err := f.browser(Admin, "198.51.100.1").send(context.Background(), "POST", "/api/login", map[string]string{"name": "anna", "password": anna.password, "code": code})
			if err != nil {
				t.Error(err)
			}
			status <- r.status
		}()
	}
	good := 0
	for range logins {
		if <-status == 200 {
			good++
		}
	}
	if n := f.count("SELECT count(*) FROM admin_sessions"); good != 1 || n != 1 {
		t.Errorf("%d logins and %d sessions with one code", good, n)
	}
}

func TestSetUp(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	b := f.browser(Admin, "198.51.100.1")
	annaLink, benLink := f.link(f.st.AddAdmin(ctx, "anna")), f.link(f.st.AddAdmin(ctx, "ben"))
	pw := rand.Text()
	finish := func(link, setup, pw, code string) reply {
		t.Helper()
		return b.call("POST", "/api/setup/password", map[string]string{"link": link, "setup": setup, "password": pw, "code": code})
	}
	code := func(secret []byte) string { return f.code(admin{secret: secret}) }

	for what, link := range map[string]string{"no link": "", "a wrong one": base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "a short one": annaLink[:40], "one with a NUL": annaLink[:42] + "\x00"} {
		f.wants("begin with "+what, b.call("POST", "/api/setup/totp", map[string]string{"link": link}), 403, "link_invalid")
		f.wants("finish with "+what, finish(link, "", pw, "000000"), 403, "link_invalid")
	}
	// The steps in the wrong order, and a step of another set-up.
	f.wants("finish before begin", finish(annaLink, "", pw, "000000"), 409, "setup_outdated")
	old, oldSecret := b.beginSetUp(annaLink)
	setup, secret := b.beginSetUp(annaLink)
	bens, bensSecret := b.beginSetUp(benLink)
	f.wants("the set-up before", finish(annaLink, old, pw, code(oldSecret)), 409, "setup_outdated")
	f.wants("the set-up of another", finish(annaLink, bens, pw, code(bensSecret)), 409, "setup_outdated")
	f.wants("the secret of another", finish(annaLink, setup, pw, code(bensSecret)), 422, "code_wrong")
	f.wants("no code", finish(annaLink, setup, pw, ""), 422, "code_wrong")
	// The password rule.
	f.wants("a short password", finish(annaLink, setup, "elf Zeichen", code(secret)), 422, "password_too_short")
	f.wants("a long password", finish(annaLink, setup, strings.Repeat("ä", 257), code(secret)), 422, "password_too_long")
	f.wants("a NUL in the password", finish(annaLink, setup, "\x00"+pw, code(secret)), 422, "password_not_allowed")
	f.wants("a NUL in the code", finish(annaLink, setup, pw, "00000\x00"), 422, "code_wrong")
	f.wants("a NUL in the set-up", finish(annaLink, setup+"\x00", pw, code(secret)), 409, "setup_outdated")
	f.wants("a tab in the password", finish(annaLink, setup, "\t"+pw, code(secret)), 422, "password_not_allowed")
	if n := f.count("SELECT count(*) FROM admin_links") + 10*f.count("SELECT count(*) FROM admins WHERE password_hash IS NOT NULL") + 100*f.count("SELECT count(*) FROM admin_sessions"); n != 2 || b.cookie != "" {
		t.Errorf("before the end something changed: %d", n)
	}
	last := code(secret)
	f.wants("the end", finish(annaLink, setup, pw, last), 200, "")
	f.wants("the session", b.call("GET", "/api/session", nil), 200, "")
	f.wants("the code of the set-up at a login", b.logIn("anna", pw, last), 401, "login_failed")
	// A used link.
	f.wants("finish again", finish(annaLink, setup, rand.Text(), code(secret)), 403, "link_invalid")
	f.wants("begin again", b.call("POST", "/api/setup/totp", map[string]string{"link": annaLink}), 403, "link_invalid")
	f.wants("login", b.logIn("anna", pw, code(secret)), 200, "")
	// Too late.
	f.exec("UPDATE admin_links SET created_at = now() - interval '61 minutes', expires_at = now() - interval '1 minute'")
	f.wants("finish too late", finish(benLink, bens, pw, code(bensSecret)), 403, "link_invalid")
	f.wants("begin too late", b.call("POST", "/api/setup/totp", map[string]string{"link": benLink}), 403, "link_invalid")
	// A link from before a reset.
	before := f.link(f.st.ResetAdmin(ctx, "ben"))
	bens, bensSecret = b.beginSetUp(before)
	after := f.link(f.st.ResetAdmin(ctx, "ben"))
	f.wants("the link before the reset", finish(before, bens, pw, code(bensSecret)), 403, "link_invalid")
	f.wants("a set-up of the link before", finish(after, bens, pw, code(bensSecret)), 409, "setup_outdated")
}

// What is in the log, in the audit log and in the database after all kinds of
// logins: no password, code, cookie, link or TOTP secret.
func TestNoSecretIsKept(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	b := f.browser(Admin, "198.51.100.1")
	link := f.link(f.st.AddAdmin(ctx, "anna"))
	setup, secret := b.beginSetUp(link)
	anna := admin{"anna", rand.Text(), secret}
	code1, code2 := f.code(anna), f.code(anna)
	f.wants("the set-up", b.call("POST", "/api/setup/password", map[string]string{"link": link, "setup": setup, "password": anna.password, "code": code1}), 200, "")
	cookie1 := b.cookie
	f.wants("login", b.logIn("anna", anna.password, code2), 200, "")
	f.learn(hashOfAnna, anna.password)
	cookie2, typo, alice := b.cookie, rand.Text(), rand.Text()
	hash, err := password.Hash(alice)
	must(t, err)
	f.newUser("alice@example.test", hash)
	f.learn(hashOfAlice, alice)
	u := f.browser(User, "198.51.100.1")
	f.wants("alice", u.userLogIn("alice@example.test", alice), 200, "")
	for i := range guessesOfKnown {
		b.logIn(typo+fmt.Sprint(i), anna.password, code2) // the password in the field of the name
		u.userLogIn(typo+"@example.test", typo)
	}
	f.wants("banned", b.logIn("anna", anna.password, f.code(anna)), 429, "too_many_attempts")
	c := f.browser(Admin, "203.0.113.1")
	f.wants("a used code", c.logIn("anna", anna.password, code2), 401, "login_failed")
	f.wants("a wrong one", c.logIn("anna", anna.password, "000000"), 401, "login_failed")
	// An error of the database.
	f.exec("ALTER TABLE admin_sessions RENAME TO away")
	f.wants("without the table", c.logIn("anna", anna.password, f.code(anna)), 503, "unavailable")
	f.wants("a session without the table", b.call("GET", "/api/session", nil), 503, "unavailable")
	f.exec("ALTER TABLE away RENAME TO admin_sessions")

	var kept strings.Builder
	kept.WriteString(f.log.String())
	rows, err := f.conn.Query(ctx, "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'")
	must(t, err)
	var tables []string
	for rows.Next() {
		var s string
		must(t, rows.Scan(&s))
		tables = append(tables, s)
	}
	must(t, rows.Err())
	for _, table := range tables {
		var s string
		must(t, f.conn.QueryRow(ctx, "SELECT coalesce(json_agg(x)::text, '') FROM "+table+" x").Scan(&s))
		kept.WriteString(s)
	}
	if !strings.Contains(kept.String(), "address banned") || !strings.Contains(kept.String(), "admin.login") || !strings.Contains(kept.String(), "cannot answer") {
		t.Fatal("the test does not see the log and the database")
	}
	raw := func(s string) []byte { b, err := base64.RawURLEncoding.DecodeString(s); must(t, err); return b }
	for what, s := range map[string]string{
		"password": anna.password, "user's password": alice, "typed name": typo, "link": link, "cookie": cookie1, "second cookie": cookie2, "user's cookie": u.cookie,
		"link's bytes": hex.EncodeToString(raw(link)), "cookie's bytes": hex.EncodeToString(raw(cookie2)), "TOTP secret": base32Text.EncodeToString(secret), "secret's bytes": hex.EncodeToString(secret), "set-up": setup,
	} {
		if s == "" || strings.Contains(strings.ToLower(kept.String()), strings.ToLower(s)) {
			t.Errorf("the %s is in the log or the database", what)
		}
	}
	if strings.Contains(f.log.String(), code1) || strings.Contains(f.log.String(), code2) {
		t.Error("a code is in the log")
	}
}

// Another key-encryption key is no guess and no other answer, and the log says what
// helps.
func TestLoginUnderAnotherKEK(t *testing.T) {
	f := newFixture(t)
	b := f.browser(Admin, "198.51.100.1")
	anna := b.newAdmin("anna")
	other, err := secrets.Bootstrap(context.Background(), storetest.New(t), secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek")})
	must(t, err)
	f.learn(hashOfAnna, anna.password)
	right := f.key
	f.key = other.Keyring.TOTP()
	for range guessesOfSource + 1 {
		f.wants("login", b.logIn("anna", anna.password, f.code(anna)), 401, "login_failed")
	}
	if log := f.log.String(); !strings.Contains(log, "admin reset") || !strings.Contains(log, "admin=anna") {
		t.Errorf("the log does not help:\n%s", log)
	}
	f.key = right
	f.wants("with the right key", b.logIn("anna", anna.password, f.code(anna)), 200, "")
}

// Users: the address in any case, only an active mailbox, and never at the other page.
func TestUserLogin(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	pw := rand.Text()
	hash, err := password.Hash(pw)
	must(t, err)
	f.newUser("alice@example.test", hash)
	b := f.browser(User, "198.51.100.1")
	r := b.userLogIn("Alice@Example.Test", pw)
	f.wants("login", r, 200, "")
	if set := r.header.Get("Set-Cookie"); set != "__Host-nuntius-user="+b.cookie+"; Path=/; HttpOnly; Secure; SameSite=Strict" {
		t.Error("the cookie has other attributes")
	}
	r = b.call("GET", "/api/session", nil)
	if r.status != 200 || strings.TrimSpace(r.body) != `{"name":"alice@example.test"}` {
		t.Errorf("session: %d %s", r.status, r.body)
	}
	if n := f.count("SELECT count(*) FROM audit_log WHERE action = 'user.login' AND object = 'alice@example.test' AND actor = 'user:' || (SELECT id FROM mailboxes)"); n != 1 {
		t.Errorf("%d audit rows of the login", n)
	}
	f.learn(hashOfAlice, pw)
	var first reply
	wrong := func(what, address, pw string) {
		t.Helper()
		f.checked = nil
		r := b.userLogIn(address, pw)
		f.wants(what, r, 401, "login_failed")
		r.header.Del("Date")
		if first.body == "" {
			first = r
		}
		if r.body != first.body || fmt.Sprint(r.header) != fmt.Sprint(first.header) {
			t.Errorf("%s: another answer: %v %s", what, r.header, r.body)
		}
		if old, err := password.NeedsRehash(f.checked[0]); len(f.checked) != 1 || err != nil || old {
			t.Errorf("%s: other work", what)
		}
	}
	wrong("wrong password", "alice@example.test", rand.Text())
	wrong("no such mailbox", "bob@example.test", pw)
	wrong("no such domain", "alice@example.org", pw)
	wrong("no address", "alice", pw)
	alice, off := store.Address{LocalPart: "alice", Domain: "example.test"}, store.MailboxDisabled
	must(t, f.st.UpdateMailbox(ctx, alice, store.MailboxChange{State: &off}))
	f.wants("the session of a locked mailbox", b.call("GET", "/api/session", nil), 401, "no_session")
	wrong("a locked mailbox", "alice@example.test", pw)
	on := store.MailboxActive
	must(t, f.st.UpdateMailbox(ctx, alice, store.MailboxChange{State: &on}))
	must(t, f.st.SetDomainActive(ctx, "example.test", false))
	wrong("a locked domain", "alice@example.test", pw)
}

// An imported hash is replaced at the first right login. A wrong password for it
// costs an Argon2id too, like one for an unknown address.
func TestOldHashIsReplaced(t *testing.T) {
	f := newFixture(t)
	pw := rand.Text()
	// Dovecot's {SSHA256}: the digest and the salt.
	stored := ssha256(pw)
	long := strings.Repeat("x", 73)
	bcrypted := blfCrypt(t, long)
	f.newUser("alice@example.test", stored)
	f.newUser("bob@example.test", bcrypted)
	scheme := func(local string) (s string) {
		t.Helper()
		must(t, f.conn.QueryRow(context.Background(), "SELECT substring(password_hash FROM '^\\{([A-Z0-9-]+)\\}') FROM mailboxes WHERE local_part = $1", local).Scan(&s))
		return s
	}
	b := f.browser(User, "198.51.100.1")
	f.wants("wrong", b.userLogIn("alice@example.test", rand.Text()), 401, "login_failed")
	if len(f.checked) != 2 || f.checked[0] != stored || password.Scheme(f.checked[1]) != password.SchemeArgon2ID || scheme("alice") != password.SchemeSSHA256 {
		t.Errorf("a wrong password: %d checks, now %s", len(f.checked), scheme("alice"))
	}
	f.wants("right", b.userLogIn("alice@example.test", pw), 200, "")
	if scheme("alice") != password.SchemeArgon2ID {
		t.Errorf("the hash is still %s", scheme("alice"))
	}
	f.wants("the session", b.call("GET", "/api/session", nil), 200, "")
	f.wants("with the new hash", b.userLogIn("alice@example.test", pw), 200, "")
	// bcrypt reads 72 bytes, so the rest can be wrong and must not become the password.
	f.wants("a long password", b.userLogIn("bob@example.test", long[:72]+"y"), 200, "")
	if scheme("bob") != password.SchemeBlfCrypt {
		t.Error("a password that was not checked to its end was stored")
	}
	// If the new hash cannot be stored, the login still works.
	f.exec("UPDATE mailboxes SET password_hash = $1 WHERE local_part = 'alice'", stored)
	tx, err := f.conn.Begin(context.Background())
	must(t, err)
	_, err = tx.Exec(context.Background(), "SELECT pg_advisory_xact_lock($1, 0)", store.LockClassDesiredState)
	must(t, err)
	f.wants("while a command writes", b.userLogIn("alice@example.test", pw), 200, "")
	must(t, tx.Rollback(context.Background()))
	f.wants("its session", b.call("GET", "/api/session", nil), 200, "")
}

// The page's name can change between the check of a login and its session.
func TestNameChangesDuringALogin(t *testing.T) {
	f := newFixture(t)
	b := f.browser(Admin, "198.51.100.1")
	anna := b.newAdmin("anna")
	f.quick = func(string, []byte) bool {
		_, _, err := f.st.SetWebNames(context.Background(), store.WebNames{Admin: "new.example.test"}, true)
		return err == nil
	}
	f.wants("login", b.logIn("anna", anna.password, f.code(anna)), 401, "login_failed")
	if n := f.count("SELECT count(*) FROM admin_sessions"); n != 0 {
		t.Errorf("%d sessions at the new name", n)
	}
	f.quick = nil
	f.wants("the old name", b.logIn("anna", anna.password, f.code(anna)), 403, "wrong_origin")
	b.change = func(r *http.Request) { r.Header.Set("Origin", "https://new.example.test") }
	f.wants("the new name", b.logIn("anna", anna.password, f.code(anna)), 200, "")
}
