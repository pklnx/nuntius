package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pklnx/nuntius/internal/store"
)

const adminPage = "admin.example.test"

// newAdminDB is a migrated database with the names of both pages.
func newAdminDB(t *testing.T) *testDB {
	t.Helper()
	d := newTestDB(t)
	_, _, err := d.st.SetWebNames(context.Background(), store.WebNames{Admin: adminPage, User: "account.example.test"}, false)
	must(t, err)
	return d
}

// linkSecret wants a link to the set-up at page, and returns the bytes of its secret.
func linkSecret(t *testing.T, page string, l store.AdminLink) []byte {
	t.Helper()
	text, ok := strings.CutPrefix(l.URL, "https://"+page+"/setup#")
	secret, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if !ok || err != nil || len(secret) != 32 {
		t.Fatalf("the link is not https://%s/setup# with 32 bytes (%v)", page, err)
	}
	return secret
}

// linkOf is whose open link the secret opens, "" for nobody's.
func linkOf(t *testing.T, conn *pgx.Conn, secret []byte) (name string) {
	t.Helper()
	hash := sha256.Sum256(secret)
	err := conn.QueryRow(context.Background(), "SELECT a.name FROM admin_links l JOIN admins a ON a.id = l.admin_id WHERE l.secret_hash = $1 AND l.expires_at > now()", hash[:]).Scan(&name)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
	return name
}

// equip gives the administrator a password with TOTP, n passkeys and n sessions:
// with a password the first one is from it, all others are from a passkey each.
func equip(t *testing.T, conn *pgx.Conn, name string, password bool, n int) {
	t.Helper()
	if password {
		exec(t, conn, "UPDATE admins SET password_hash = '{ARGON2ID}x', totp_kek_id = decode(repeat('00', 16), 'hex'), totp_sealed = decode(repeat('00', 48), 'hex'), totp_step = 1 WHERE name = $1", name)
	}
	exec(t, conn, `INSERT INTO admin_passkeys (admin_id, credential_id, rp_id, credential, label)
		SELECT a.id, sha256(gen_random_uuid()::text::bytea), 'admin.example.test', '{}', 'Key' FROM admins a, generate_series(1, $2::integer) WHERE a.name = $1`, name, n)
	exec(t, conn, `INSERT INTO admin_sessions (token_hash, admin_id, passkey_id)
		SELECT sha256(gen_random_uuid()::text::bytea), p.admin_id, CASE WHEN $2 AND row_number() OVER (ORDER BY p.id) = 1 THEN NULL ELSE p.id END
		FROM admin_passkeys p JOIN admins a ON a.id = p.admin_id WHERE a.name = $1`, name, password)
}

// databaseText is every row of every table as text.
func databaseText(t *testing.T, d *testDB) string {
	t.Helper()
	var all strings.Builder
	for _, table := range tables(t, d.url) {
		var s string
		must(t, d.conn.QueryRow(context.Background(), "SELECT coalesce(json_agg(x)::text, '') FROM "+pgx.Identifier{table}.Sanitize()+" x").Scan(&s))
		all.WriteString(table + ": " + s + "\n")
	}
	return all.String()
}

func TestAddAdmin(t *testing.T) {
	d := newAdminDB(t)
	ctx := context.Background()
	link, err := d.st.AddAdmin(ctx, "anna")
	must(t, err)
	secret := linkSecret(t, adminPage, link)
	if got := linkOf(t, d.conn, secret); got != "anna" {
		t.Errorf("the link belongs to %q", got)
	}
	var hour bool
	must(t, d.conn.QueryRow(ctx, "SELECT expires_at = $1 AND expires_at = created_at + interval '1 hour' FROM admin_links", link.Expires).Scan(&hour))
	if !hour {
		t.Errorf("the link ends at %s, not after one hour", link.Expires)
	}
	// The same name: refused, and the link of the first stays.
	if _, err := d.st.AddAdmin(ctx, "anna"); !errors.Is(err, store.ErrExists) || !strings.Contains(err.Error(), "admin reset") {
		t.Errorf("added twice: %v", err)
	}
	if got := linkOf(t, d.conn, secret); got != "anna" {
		t.Error("the refused add changed the link")
	}
	other, err := d.st.AddAdmin(ctx, "ben")
	must(t, err)
	if slices.Equal(linkSecret(t, adminPage, other), secret) {
		t.Error("two links have the same secret")
	}
	if n := count(t, d.conn, "SELECT count(DISTINCT handle) FROM admins WHERE handle <> decode(repeat('00', 64), 'hex')"); n != 2 {
		t.Errorf("%d random handles for 2 administrators", n)
	}
	list, err := d.st.ListAdmins(ctx)
	must(t, err)
	if len(list) != 2 || list[0].Name != "anna" || list[1].Name != "ben" || list[0].Password || list[0].Passkeys != 0 || list[0].LinkExpires == nil || !list[0].LinkExpires.Equal(link.Expires) {
		t.Errorf("list %+v", list)
	}
}

// Without the name of the page there is no administrator and no link.
func TestAdminNeedsThePageName(t *testing.T) {
	d := newTestDB(t)
	ctx := context.Background()
	refused := func() {
		t.Helper()
		if _, err := d.st.AddAdmin(ctx, "anna"); !errors.Is(err, store.ErrRefused) || !strings.Contains(err.Error(), "web set --admin-name") {
			t.Errorf("without a name: %v", err)
		}
	}
	refused()
	_, _, err := d.st.SetWebNames(ctx, store.WebNames{User: "account.example.test"}, false)
	must(t, err)
	refused()
	if n := count(t, d.conn, "SELECT count(*) FROM admins"); n != 0 {
		t.Errorf("%d administrators", n)
	}
	_, _, err = d.st.SetWebNames(ctx, store.WebNames{Admin: adminPage}, false)
	must(t, err)
	_, err = d.st.AddAdmin(ctx, "anna")
	must(t, err)
}

// A reset leaves nothing that the administrator could log in with from before,
// and touches nobody else.
func TestResetAdmin(t *testing.T) {
	d := newAdminDB(t)
	ctx := context.Background()
	first, err := d.st.AddAdmin(ctx, "anna")
	must(t, err)
	other, err := d.st.AddAdmin(ctx, "ben")
	must(t, err)
	equip(t, d.conn, "anna", true, 2)
	equip(t, d.conn, "ben", true, 1)

	again, err := d.st.ResetAdmin(ctx, "anna")
	must(t, err)
	if got := linkOf(t, d.conn, linkSecret(t, adminPage, first)); got != "" {
		t.Error("the link before still works")
	}
	for name, l := range map[string]store.AdminLink{"anna": again, "ben": other} {
		if got := linkOf(t, d.conn, linkSecret(t, adminPage, l)); got != name {
			t.Errorf("the link of %s belongs to %q", name, got)
		}
	}
	left := func(name string) (n int) {
		t.Helper()
		return count(t, d.conn, `SELECT num_nonnulls(password_hash, totp_kek_id, totp_sealed, totp_step)
			+ (SELECT count(*) FROM admin_passkeys p WHERE p.admin_id = a.id)
			+ (SELECT count(*) FROM admin_sessions s WHERE s.admin_id = a.id) FROM admins a WHERE name = $1`, name)
	}
	if n := left("anna"); n != 0 {
		t.Errorf("anna still has %d parts of a login", n)
	}
	if n := left("ben"); n != 6 {
		t.Errorf("ben has %d parts of a login, want 6", n)
	}
	// An old link that is over gives way to one that holds for an hour.
	exec(t, d.conn, "UPDATE admin_links SET created_at = created_at - interval '2 hours', expires_at = expires_at - interval '2 hours'")
	again, err = d.st.ResetAdmin(ctx, "anna")
	must(t, err)
	if got := linkOf(t, d.conn, linkSecret(t, adminPage, again)); got != "anna" {
		t.Error("the new link in place of an old one does not work")
	}
	if _, err := d.st.ResetAdmin(ctx, "carl"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("reset of nobody: %v", err)
	}
}

func TestRemoveAdmin(t *testing.T) {
	d := newAdminDB(t)
	ctx := context.Background()
	for _, name := range []string{"anna", "ben"} {
		_, err := d.st.AddAdmin(ctx, name)
		must(t, err)
		equip(t, d.conn, name, true, 2)
	}
	must(t, d.st.RemoveAdmin(ctx, "anna"))
	for table, want := range map[string]int{"admins": 1, "admin_links": 1, "admin_passkeys": 2, "admin_sessions": 2} {
		if n := count(t, d.conn, "SELECT count(*) FROM "+table); n != want {
			t.Errorf("%s has %d rows, want %d", table, n, want)
		}
	}
	if err := d.st.RemoveAdmin(ctx, "anna"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("removed twice: %v", err)
	}
}

func TestSetWebNames(t *testing.T) {
	d := newTestDB(t)
	f := seed(t, d)
	ctx := context.Background()
	set := func(n store.WebNames, yes bool, want store.WebNames, wantReset ...string) {
		t.Helper()
		got, reset, err := d.st.SetWebNames(ctx, n, yes)
		must(t, err)
		stored, err := d.st.WebNames(ctx)
		must(t, err)
		if got != want || stored != want || !slices.Equal(reset, wantReset) {
			t.Errorf("set %+v: %+v, stored %+v, reset %v; want %+v, reset %v", n, got, stored, reset, want, wantReset)
		}
	}
	refused := func(n store.WebNames, parts ...string) {
		t.Helper()
		before := databaseText(t, d)
		_, _, err := d.st.SetWebNames(ctx, n, false)
		if !errors.Is(err, store.ErrRefused) {
			t.Fatalf("set %+v: %v, want a refusal", n, err)
		}
		for _, p := range parts {
			if !strings.Contains(err.Error(), p) {
				t.Errorf("set %+v: %q does not say %q", n, err, p)
			}
		}
		if databaseText(t, d) != before {
			t.Errorf("the refused set %+v changed something", n)
		}
	}
	both := store.WebNames{Admin: adminPage, User: "account.example.test"}
	set(store.WebNames{Admin: adminPage}, false, store.WebNames{Admin: adminPage})
	set(store.WebNames{User: both.User}, false, both)
	refused(store.WebNames{User: adminPage}, adminPage)
	refused(store.WebNames{Admin: both.User}, both.User)

	// Names of the mail server.
	_, err := d.st.SetMailName(ctx, "mail.example.test")
	must(t, err)
	exec(t, d.conn, `INSERT INTO public_tls_profile (mode, revision, epoch, tls_sequence, names) VALUES ('imported', 1, 1, 1, '{imap.example.org}')`)
	refused(store.WebNames{Admin: "mail.example.test"}, "mail.example.test")
	refused(store.WebNames{User: "imap.example.org"}, "imap.example.org")

	// No administrator: nothing ends, so nothing to confirm.
	set(store.WebNames{Admin: "a.example.test"}, false, store.WebNames{Admin: "a.example.test", User: both.User})
	set(both, false, both)

	for _, name := range []string{"ben", "anna", "carl"} {
		_, err := d.st.AddAdmin(ctx, name)
		must(t, err)
	}
	equip(t, d.conn, "anna", true, 1)
	equip(t, d.conn, "ben", false, 2)
	addUserSession(t, d.conn, f.alice)
	// The same names again end nothing.
	set(both, false, both)
	refused(store.WebNames{Admin: "new.example.test"}, "every passkey of the administrators ends (3)", "open links (3)", "sessions (3)", "ben, carl", "--yes")
	// The users' name does not concern the administrators, and the other way round.
	set(store.WebNames{User: "users.example.test"}, false, store.WebNames{Admin: adminPage, User: "users.example.test"})
	if n := count(t, d.conn, "SELECT count(*) FROM user_sessions"); n != 0 {
		t.Errorf("%d sessions of users at the old name", n)
	}
	if n := count(t, d.conn, "SELECT count(*) FROM admin_sessions"); n != 3 {
		t.Errorf("%d sessions of administrators, want 3", n)
	}
	addUserSession(t, d.conn, f.alice)
	set(store.WebNames{Admin: "new.example.test"}, true, store.WebNames{Admin: "new.example.test", User: "users.example.test"}, "ben", "carl")
	if n := count(t, d.conn, "SELECT (SELECT count(*) FROM admin_passkeys) + (SELECT count(*) FROM admin_links) + (SELECT count(*) FROM admin_sessions)"); n != 0 {
		t.Errorf("%d passkeys, links and sessions of the old name", n)
	}
	if n := count(t, d.conn, "SELECT (SELECT count(*) FROM admins WHERE password_hash IS NOT NULL) + (SELECT count(*) FROM user_sessions)"); n != 2 {
		t.Error("anna's password or the user's session ended too")
	}
	link, err := d.st.ResetAdmin(ctx, "ben")
	must(t, err)
	linkSecret(t, "new.example.test", link)
}

// What the audit log says about each command, and that no secret is anywhere in
// the database or in the text of a link that somebody logs.
func TestAdminSecretsStayOut(t *testing.T) {
	d := newAdminDB(t)
	ctx := context.Background()
	added, err := d.st.AddAdmin(ctx, "anna")
	must(t, err)
	equip(t, d.conn, "anna", true, 2)
	reset, err := d.st.ResetAdmin(ctx, "anna")
	must(t, err)
	_, _, err = d.st.SetWebNames(ctx, store.WebNames{Admin: "new.example.test"}, true)
	must(t, err)
	last, err := d.st.ResetAdmin(ctx, "anna")
	must(t, err)
	text := databaseText(t, d)
	hash := sha256.Sum256(linkSecret(t, "new.example.test", last))
	if n := strings.Count(text, hex.EncodeToString(hash[:])); n != 1 {
		t.Errorf("the hash of the open link is in the database %d times, want 1", n)
	}
	var log strings.Builder
	slog.New(slog.NewTextHandler(&log, nil)).Info("link", "link", last, "pointer", &last)
	slog.New(slog.NewJSONHandler(&log, nil)).Info("link", "text", fmt.Sprintf("%v %+v %s", last, last, last))
	for page, links := range map[string][]store.AdminLink{adminPage: {added, reset}, "new.example.test": {last}} {
		for _, l := range links {
			secret := linkSecret(t, page, l)
			for _, form := range []string{base64.RawURLEncoding.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret), hex.EncodeToString(secret)} {
				if strings.Contains(text, form) || strings.Contains(log.String(), form) {
					t.Error("the secret of a link is in the database or in a log")
				}
			}
		}
	}
	must(t, d.st.RemoveAdmin(ctx, "anna"))
	entries, err := d.st.ListAudit(ctx, 100)
	must(t, err)
	type row struct {
		action, object string
		details        map[string]any
	}
	got := make([]row, 0, len(entries))
	for _, e := range slices.Backward(entries) {
		if e.Actor != "cli" {
			t.Errorf("actor %q", e.Actor)
		}
		got = append(got, row{e.Action, e.Object, e.Details})
	}
	want := []row{
		{"web.set", "web", map[string]any{"admin_name": adminPage, "old_admin_name": "", "user_name": "account.example.test", "old_user_name": ""}},
		{"admin.add", "anna", map[string]any{}},
		{"admin.reset", "anna", map[string]any{"password": true, "passkeys": 2.0, "sessions": 2.0}},
		{"web.set", "web", map[string]any{"admin_name": "new.example.test", "old_admin_name": adminPage}},
		{"admin.reset", "anna", map[string]any{"password": false, "passkeys": 0.0, "sessions": 0.0}},
		{"admin.remove", "anna", map[string]any{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("audit rows:\n%v\nwant\n%v", got, want)
	}
}

// No server gets any of this: the commands wait for no publication and make no
// new generation.
func TestAdminsAndTheGeneration(t *testing.T) {
	d := newAdminDB(t)
	ctx := context.Background()
	before := desiredWriterCounts(t, d)
	release := holdLock(t, d, store.LockClassDesiredState, "0")
	_, err := d.short.AddAdmin(ctx, "anna")
	must(t, err)
	_, err = d.short.ResetAdmin(ctx, "anna")
	must(t, err)
	_, _, err = d.short.SetWebNames(ctx, store.WebNames{Admin: "new.example.test"}, true)
	must(t, err)
	must(t, d.short.RemoveAdmin(ctx, "anna"))
	release()
	if got := desiredWriterCounts(t, d); got != [2]int64{before[0], before[1] + 4} {
		t.Errorf("revision and audit rows: %v, before %v", got, before)
	}
}

// The lock order of locks.go: no link is made while the name changes, and a
// reset and a login of the same administrator wait for each other.
func TestAdminLocks(t *testing.T) {
	d := newAdminDB(t)
	ctx := context.Background()
	_, err := d.st.AddAdmin(ctx, "anna")
	must(t, err)
	add := func() error { _, err := d.short.AddAdmin(ctx, "ben"); return err }
	reset := func() error { _, err := d.short.ResetAdmin(ctx, "anna"); return err }
	set := func() error {
		_, _, err := d.short.SetWebNames(ctx, store.WebNames{Admin: "new.example.test"}, true)
		return err
	}
	for _, c := range []struct {
		name, held string
		try        func() error
		waits      bool
	}{
		{"add while the name changes", "SELECT 1 FROM web_names FOR UPDATE", add, true},
		{"reset while the name changes", "SELECT 1 FROM web_names FOR UPDATE", reset, true},
		{"reset while somebody makes a passkey", "SELECT 1 FROM web_names FOR SHARE", reset, false},
		{"the name changes while somebody makes a passkey", "SELECT 1 FROM web_names FOR SHARE", set, true},
		{"reset during a login", "SELECT 1 FROM admins FOR SHARE", reset, true},
		{"the name changes during a login", "SELECT 1 FROM admins FOR SHARE", set, true},
		{"removal during a login", "SELECT 1 FROM admins FOR SHARE", func() error { return d.short.RemoveAdmin(ctx, "anna") }, true},
	} {
		rollback := openTx(t, d, c.held)
		err := c.try()
		rollback()
		if waits := errors.Is(err, store.ErrLockTimeout); waits != c.waits || (!waits && err != nil) {
			t.Errorf("%s: %v, want a wait: %t", c.name, err, c.waits)
		}
	}
}

// One store writes for several administrators at once, each row with the right
// actor, and none of them can close it.
func TestWithActor(t *testing.T) {
	d := newAdminDB(t)
	ctx := context.Background()
	longest := strings.Repeat("a", store.MaxAdminName)
	_, err := d.st.AddAdmin(ctx, longest)
	must(t, err)
	actors := []string{"cli", store.AdminActor("anna"), store.AdminActor(longest), "user:17"}
	const each = 5
	var wg sync.WaitGroup
	errs := make(chan error, len(actors)*each)
	for i, actor := range actors {
		st := d.st
		if i > 0 {
			st, err = d.st.WithActor(actor)
			must(t, err)
			defer st.Close()
		}
		wg.Go(func() {
			for n := range each {
				_, err := st.CreateGroup(ctx, fmt.Sprintf("g%d-%d", i, n))
				errs <- err
				st.ListGroups(ctx) //nolint:errcheck // only to use the connections
				if i > 0 {
					st.Close()
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		must(t, err)
	}
	for i, actor := range actors {
		if n := count(t, d.conn, "SELECT count(*) FROM audit_log WHERE action = 'group.add' AND actor = $1 AND object LIKE $2", actor, fmt.Sprintf("g%d-%%", i)); n != each {
			t.Errorf("%s has %d rows, want %d", actor, n, each)
		}
	}
	// An actor of an actor, and the time limits stay.
	a, err := d.short.WithActor("user:1")
	must(t, err)
	b, err := a.WithActor("user:2")
	must(t, err)
	release := holdLock(t, d, store.LockClassDesiredState, "0")
	if _, err := b.CreateGroup(ctx, "late"); !errors.Is(err, store.ErrLockTimeout) {
		t.Errorf("the lock timeout is lost: %v", err)
	}
	release()
	for _, bad := range []string{"", "Admin:anna", "admin:a b", "admin:" + longest + "a", "user:1\n", "1"} {
		if st, err := d.st.WithActor(bad); err == nil || st != nil {
			t.Errorf("the actor %q was taken", bad)
		}
	}
	d.st.Close()
	if err := d.st.Ping(ctx); err == nil {
		t.Error("Close of the store itself does nothing")
	}
}

// A list shows an old link as what it is.
func TestListAdmins(t *testing.T) {
	d := newAdminDB(t)
	ctx := context.Background()
	_, err := d.st.AddAdmin(ctx, "anna")
	must(t, err)
	_, err = d.st.AddAdmin(ctx, "ben")
	must(t, err)
	equip(t, d.conn, "anna", true, 3)
	exec(t, d.conn, "DELETE FROM admin_links WHERE admin_id = (SELECT id FROM admins WHERE name = 'anna')")
	exec(t, d.conn, "UPDATE admin_links SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour'")
	list, err := d.st.ListAdmins(ctx)
	must(t, err)
	if len(list) != 2 || !list[0].Password || list[0].Passkeys != 3 || list[0].LinkExpires != nil || list[1].LinkExpires == nil || list[1].LinkExpires.After(time.Now()) {
		t.Errorf("list %+v", list)
	}
}

// errOutdated is a login or a set-up that rests on something that is gone.
var errOutdated = errors.New("outdated")

// adminWrite is the last transaction of a login or a set-up with a passkey, by the
// rule in locks.go: page is what it began with.
func adminWrite(ctx context.Context, tx pgx.Tx, page, kind string) error {
	var nowPage string
	if err := tx.QueryRow(ctx, "SELECT admin_name FROM web_names FOR SHARE").Scan(&nowPage); err != nil {
		return err
	}
	if nowPage != page {
		return errOutdated
	}
	var id int64
	lock := " FOR SHARE"
	if strings.HasPrefix(kind, "set-up") {
		lock = " FOR UPDATE"
	}
	if err := tx.QueryRow(ctx, "SELECT id FROM admins WHERE name = 'anna'"+lock).Scan(&id); err != nil {
		return err
	}
	const newPasskey = "INSERT INTO admin_passkeys (admin_id, credential_id, rp_id, credential, label) VALUES ($1, 'new', $2, '{}', 'New')"
	switch kind {
	case "passkey":
		_, err := tx.Exec(ctx, "INSERT INTO admin_sessions (token_hash, admin_id, passkey_id) VALUES (sha256('new'), $1, 900)", id)
		return err
	case "set-up in a session":
		var there bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM admin_sessions WHERE token_hash = sha256('old'))").Scan(&there); err != nil {
			return err
		}
		if !there {
			return errOutdated
		}
		_, err := tx.Exec(ctx, newPasskey, id, page)
		return err
	}
	return errors.New("no such kind")
}

// A login or a set-up that began before a reset or a new name leaves no session
// and no passkey behind, whichever of the two commits first. The kinds with a
// password are the real functions; those with a passkey are still adminWrite.
func TestNoLoginSurvivesAReset(t *testing.T) {
	d := newAdminDB(t)
	ctx := context.Background()
	for change, run := range map[string]func() error{
		"reset": func() error { _, err := d.st.ResetAdmin(ctx, "anna"); return err },
		"new name": func() error {
			_, _, err := d.st.SetWebNames(ctx, store.WebNames{Admin: "new.example.test"}, true)
			return err
		},
	} {
		for _, kind := range []string{"password", "passkey", "set-up in a session", "set-up with the link"} {
			for _, changeFirst := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/change first %t", change, kind, changeFirst), func(t *testing.T) {
					exec(t, d.conn, "DELETE FROM admins")
					exec(t, d.conn, "UPDATE web_names SET admin_name = $1", adminPage)
					_, err := d.st.AddAdmin(ctx, "anna")
					must(t, err)
					equip(t, d.conn, "anna", true, 0)
					exec(t, d.conn, "UPDATE admin_links SET secret_hash = sha256('link')")
					exec(t, d.conn, `INSERT INTO admin_passkeys (id, admin_id, credential_id, rp_id, credential, label) OVERRIDING SYSTEM VALUE
						SELECT 900, id, 'old', $1, '{}', 'Key' FROM admins`, adminPage)
					exec(t, d.conn, "INSERT INTO admin_sessions (token_hash, admin_id) SELECT sha256('old'), id FROM admins")

					began, err := d.st.AdminPassword(ctx, "anna")
					must(t, err)
					session := store.NewSession{Page: adminPage, Token: sha256.Sum256([]byte("new"))}
					var login func(context.Context) error
					switch kind {
					case "password":
						login = func(ctx context.Context) error { return d.st.LogInAdmin(ctx, began, 2, session) }
					case "set-up with the link":
						login = func(ctx context.Context) error {
							return d.st.SetUpAdmin(ctx, "anna", sha256.Sum256([]byte("link")), store.NewAdminPassword{Hash: "{ARGON2ID}y", KEKID: began.KEKID, Sealed: began.Sealed, Step: 2}, session)
						}
					}

					if changeFirst {
						must(t, run())
					}
					if login != nil {
						if changeFirst {
							if err := login(ctx); !errors.Is(err, store.ErrOutdated) {
								t.Errorf("after the change: %v, want ErrOutdated", err)
							}
						} else {
							raceAfter(t, d, login, run, change)
						}
						if n := count(t, d.conn, "SELECT count(*) FROM admin_sessions"); n != 0 {
							t.Errorf("%d sessions survive", n)
						}
						return
					}
					tx, err := connect(t, d.url).Begin(ctx)
					must(t, err)
					defer tx.Rollback(ctx) //nolint:errcheck // after the commit there is nothing to undo
					err = adminWrite(ctx, tx, adminPage, kind)
					if changeFirst {
						var refused *pgconn.PgError
						if !errors.Is(err, errOutdated) && (!errors.As(err, &refused) || refused.ConstraintName != "admin_sessions_passkey_id_fkey") {
							t.Errorf("after the change: %v, want a refusal", err)
						}
						if err == nil {
							must(t, tx.Commit(ctx))
						}
					} else {
						must(t, err)
						done := make(chan error, 1)
						go func() { done <- run() }()
						waitForLockWait(t, d.conn, done, change)
						must(t, tx.Commit(ctx))
						must(t, <-done)
					}
					if n := count(t, d.conn, "SELECT (SELECT count(*) FROM admin_sessions) + (SELECT count(*) FROM admin_passkeys)"); n != 0 {
						t.Errorf("%d sessions and passkeys survive", n)
					}
				})
			}
		}
	}
}

// raceAfter runs login up to its commit, then starts change, which must wait for
// it, and then lets login commit first.
func raceAfter(t *testing.T, d *testDB, login func(context.Context) error, change func() error, what string) {
	t.Helper()
	ready, commit := make(chan struct{}), make(chan struct{})
	loggedIn, changed := make(chan error, 1), make(chan error, 1)
	go func() {
		loggedIn <- login(store.WithBeforeCommit(context.Background(), func() { close(ready); <-commit }))
	}()
	select {
	case <-ready:
	case err := <-loggedIn:
		t.Fatalf("the login ended before its commit: %v", err)
	}
	go func() { changed <- change() }()
	func() {
		defer close(commit)
		waitForLockWait(t, d.conn, changed, what)
	}()
	must(t, <-loggedIn)
	must(t, <-changed)
}

// Removing one passkey ends the sessions from it, and no others.
func TestPasskeySessionsEnd(t *testing.T) {
	d := newAdminDB(t)
	_, err := d.st.AddAdmin(context.Background(), "anna")
	must(t, err)
	equip(t, d.conn, "anna", true, 3)
	exec(t, d.conn, "DELETE FROM admin_passkeys WHERE id = (SELECT max(passkey_id) FROM admin_sessions)")
	if n := count(t, d.conn, "SELECT count(*) FROM admin_sessions"); n != 2 {
		t.Errorf("%d sessions, want the one from the password and the one of the other passkey", n)
	}
}
