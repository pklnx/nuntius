package operate

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

const actor = "admin:test"

// open is a new database with the store of an administrator, and a connection to it.
func open(t *testing.T) (*store.Store, *pgx.Conn) {
	t.Helper()
	ctx := context.Background()
	url := storetest.NewUnmigrated(t)
	st, err := store.Open(ctx, url, store.WithAuditActor(actor))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	return st, conn
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// newPassword is a password of this run.
func newPassword() string { return rand.Text() }

// newHash is a stored hash of no known password.
func newHash() string {
	b := make([]byte, 72)
	_, _ = rand.Read(b)
	return "{SSHA512}" + base64.StdEncoding.EncodeToString(b)
}

func mailbox(name string) store.Address {
	return store.Address{LocalPart: name, Domain: "example.test"}
}

// seed adds the group acme, example.test and an active store.
func seed(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := t.Context()
	_, err := st.CreateGroup(ctx, "acme")
	check(t, err)
	_, err = AddDomain(ctx, st, "Example.TEST", "Acme")
	check(t, err)
	_, err = st.CreateServer(ctx, "one", []string{"store"})
	check(t, err)
	_, err = st.CreateStore(ctx, store.NewStore{Server: "one", GateName: "store-a", GateIPv4: netip.MustParseAddr("192.0.2.10"), EgressPort: 2000})
	check(t, err)
	check(t, st.SetStoreState(ctx, "store-a", store.StoreActive))
}

// The operations write, in the name of the store's actor, and read what they wrote.
func TestOperations(t *testing.T) {
	st, conn := open(t)
	ctx := t.Context()
	seed(t, st)
	pw, pw2, hash := newPassword(), newPassword(), newHash()

	check(t, SetDomainActive(ctx, st, "EXAMPLE.test", false))
	domains, err := ListDomains(ctx, st, "ACME")
	if err != nil || len(domains) != 1 || domains[0].Name != "example.test" || domains[0].Active {
		t.Errorf("domains: %+v, %v", domains, err)
	}
	m, err := AddMailbox(ctx, st, store.AddMailboxRequest{Address: store.Address{LocalPart: "Alice", Domain: "example.TEST"}, Password: pw, Store: "Store-A"})
	if err != nil || m.Address != mailbox("alice") || m.Store != "store-a" || m.Scheme != "ARGON2ID" {
		t.Errorf("alice: %+v, %v", m, err)
	}
	m, err = AddMailbox(ctx, st, store.AddMailboxRequest{Address: mailbox("bob"), PasswordHash: hash})
	if err != nil || m.Scheme != "SSHA512" {
		t.Errorf("bob: %+v, %v", m, err)
	}
	if _, err = SetMailbox(ctx, st, mailbox("BOB"), &pw2, store.MailboxChange{State: new(store.MailboxDisabled)}); err != nil {
		t.Error(err)
	}
	list, err := ListMailboxes(ctx, st, store.MailboxFilter{Domain: "Example.test", Group: "ACME", Store: "STORE-a"})
	if err != nil || len(list) != 2 || list[1].State != store.MailboxDisabled || list[1].Scheme != "ARGON2ID" {
		t.Errorf("mailboxes: %+v, %v", list, err)
	}

	rows, err := conn.Query(ctx, "SELECT action || ' ' || object || ' ' || details::text FROM audit_log WHERE actor = $1 AND action ~ '^(domain|mailbox)' ORDER BY id", actor)
	check(t, err)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	check(t, err)
	want := []string{
		`domain.add example.test {"group": "acme"}`,
		`domain.set example.test {"active": false}`,
		`mailbox.add alice@example.test {"store": "store-a", "scheme": "ARGON2ID", "quota_bytes": 0}`,
		`mailbox.add bob@example.test {"store": "store-a", "scheme": "SSHA512", "quota_bytes": 0}`,
		`mailbox.set bob@example.test {"state": "disabled", "scheme": "ARGON2ID", "password": "changed"}`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("audit rows:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Every operation checks its arguments itself, before it touches the store: here
// there is none.
func TestInvalidArguments(t *testing.T) {
	ctx, alice, long := t.Context(), mailbox("alice"), newPassword()
	set := func(addr store.Address, pw string, c store.MailboxChange) func() error {
		return func() error { _, err := SetMailbox(ctx, nil, addr, given(pw), c); return err }
	}
	add := func(r store.AddMailboxRequest) func() error {
		return func() error { _, err := AddMailbox(ctx, nil, r); return err }
	}
	list := func(f store.MailboxFilter) func() error {
		return func() error { _, err := ListMailboxes(ctx, nil, f); return err }
	}
	for name, call := range map[string]func() error{
		"domain":                 func() error { _, err := AddDomain(ctx, nil, "example", "acme"); return err },
		"group":                  func() error { _, err := AddDomain(ctx, nil, "example.test", ""); return err },
		"domain to set":          func() error { return SetDomainActive(ctx, nil, "a b.test", true) },
		"domain for its records": func() error { _, err := DomainRecords(ctx, nil, ""); return err },
		"group of the domains":   func() error { _, err := ListDomains(ctx, nil, "a_b"); return err },
		"domain of the list":     list(store.MailboxFilter{Domain: "example"}),
		"group of the list":      list(store.MailboxFilter{Group: "a_b"}),
		"store of the list":      list(store.MailboxFilter{Store: "192.0.2.1"}),

		"new: whole domain":      add(store.AddMailboxRequest{Address: store.Address{Domain: "example.test"}, Password: long}),
		"new: two @":             add(store.AddMailboxRequest{Address: store.Address{LocalPart: "a@example.test", Domain: "example.test"}, Password: long}),
		"new: quota":             add(store.AddMailboxRequest{Address: alice, Password: long, QuotaBytes: -1}),
		"new: store":             add(store.AddMailboxRequest{Address: alice, Password: long, Store: "a b"}),
		"new: no password":       add(store.AddMailboxRequest{Address: alice}),
		"new: a short password":  add(store.AddMailboxRequest{Address: alice, Password: long[:11]}),
		"new: no hash":           add(store.AddMailboxRequest{Address: alice, PasswordHash: long}),
		"new: password and hash": add(store.AddMailboxRequest{Address: alice, Password: long, PasswordHash: newHash()}),

		"whole domain":       set(store.Address{Domain: "example.test"}, long, store.MailboxChange{}),
		"nothing":            set(alice, "", store.MailboxChange{}),
		"quota":              set(alice, "", store.MailboxChange{QuotaBytes: new(int64(-1))}),
		"state":              set(alice, "", store.MailboxChange{State: new("locked")}),
		"limit below 0":      set(alice, "", store.MailboxChange{LimitHour: new(int32(-1))}),
		"limit too high":     set(alice, "", store.MailboxChange{LimitDay: new(int32(store.MaxSendingLimit + 1))}),
		"hour above day":     set(alice, "", store.MailboxChange{LimitHour: new(int32(5)), LimitDay: new(int32(4))}),
		"a short password":   set(alice, long[:11], store.MailboxChange{}),
		"no hash":            set(alice, "", store.MailboxChange{PasswordHash: new(long)}),
		"an empty hash":      set(alice, "", store.MailboxChange{PasswordHash: new("")}),
		"password and hash":  set(alice, long, store.MailboxChange{PasswordHash: new(newHash())}),
		"password and quota": set(alice, long, store.MailboxChange{QuotaBytes: new(int64(-1))}),
		"an empty password": func() error {
			_, err := SetMailbox(ctx, nil, alice, new(""), store.MailboxChange{QuotaBytes: new(int64(1))})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := call()
			if invalid := new(InvalidError); !errors.As(err, &invalid) {
				t.Errorf("%v, want an InvalidError", err)
			}
		})
	}
}

// What SetMailbox tells after a change.
func TestMailboxChanged(t *testing.T) {
	st, conn := open(t)
	ctx, alice := t.Context(), mailbox("alice")
	seed(t, st)
	_, err := AddMailbox(ctx, st, store.AddMailboxRequest{Address: alice, PasswordHash: newHash()})
	check(t, err)
	_, err = conn.Exec(ctx, `UPDATE servers SET joined_at = now()`)
	check(t, err)
	_, err = conn.Exec(ctx, `INSERT INTO agent_release SELECT id, '0.1.0', false, now() FROM servers`)
	check(t, err)
	m, err := st.MailSettings(ctx)
	check(t, err)
	half := m.Limits.MailboxHourMax()

	off := new(bool)
	for name, c := range map[string]struct {
		pw       string
		change   store.MailboxChange
		tooHigh  bool
		outdated bool
	}{
		"quota":              {change: store.MailboxChange{QuotaBytes: new(int64(1))}},
		"all of the hour":    {change: store.MailboxChange{LimitHour: &half, LimitDay: new(int32(0))}},
		"more than the hour": {change: store.MailboxChange{LimitHour: new(half + 1), LimitDay: new(half + 1)}, tooHigh: true},
		"password":           {pw: newPassword(), outdated: true},
		"hash":               {change: store.MailboxChange{PasswordHash: new(newHash())}, outdated: true},
		"state":              {change: store.MailboxChange{State: new(store.MailboxDisabled)}, outdated: true},
		"imap":               {change: store.MailboxChange{IMAP: off}, outdated: true},
		"pop3":               {change: store.MailboxChange{POP3: off}, outdated: true},
		"smtp":               {change: store.MailboxChange{SMTP: off}, outdated: true},
	} {
		got, err := SetMailbox(ctx, st, alice, given(c.pw), c.change)
		if err != nil || got.LimitsErr != nil || got.OutdatedErr != nil || got.HourTooHigh != c.tooHigh || (len(got.Outdated) == 1) != c.outdated {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}

	// The change stands although what comes after it cannot be read.
	_, err = conn.Exec(ctx, `ALTER TABLE agent_release RENAME TO away`)
	check(t, err)
	got, err := SetMailbox(ctx, st, alice, nil, store.MailboxChange{State: new(store.MailboxActive)})
	if err != nil || got.OutdatedErr == nil {
		t.Errorf("without the releases: %+v, %v", got, err)
	}
	if list, err := ListMailboxes(ctx, st, store.MailboxFilter{}); err != nil || list[0].State != store.MailboxActive {
		t.Errorf("the change is gone: %+v, %v", list, err)
	}
	_, err = conn.Exec(ctx, `ALTER TABLE away RENAME TO agent_release; ALTER TABLE mail_settings RENAME COLUMN edge_hour TO away`)
	check(t, err)
	got, err = SetMailbox(ctx, st, alice, nil, store.MailboxChange{State: new(store.MailboxDisabled), LimitHour: new(int32(7)), LimitDay: new(int32(8))})
	if err != nil || got.LimitsErr == nil || got.HourTooHigh || got.OutdatedErr != nil || len(got.Outdated) != 1 {
		t.Errorf("without the limits: %+v, %v", got, err)
	}
	if list, err := ListMailboxes(ctx, st, store.MailboxFilter{}); err != nil || list[0].State != store.MailboxDisabled {
		t.Errorf("the lock is gone: %+v, %v", list, err)
	}
}

// No error, result or audit row has a password or a hash, whatever goes wrong.
func TestPasswordsStayInside(t *testing.T) {
	st, conn := open(t)
	ctx, alice := t.Context(), mailbox("alice")
	seed(t, st)
	pw, hash := newPassword(), newHash()
	secrets := []string{pw, hash[9:25], pw[:11]}
	_, err := AddMailbox(ctx, st, store.AddMailboxRequest{Address: alice, Password: pw})
	check(t, err)
	quiet := func(what string, result any, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: no error", what)
		}
		text := fmt.Sprintf("%+v %v", result, err)
		for e := err; e != nil; e = errors.Unwrap(e) {
			text += fmt.Sprintf(" %+v", e)
		}
		for _, s := range secrets {
			if strings.Contains(text, s) {
				t.Errorf("%s: %s", what, text)
			}
		}
	}
	refused := func(what string, pw, hash string) {
		t.Helper()
		for _, a := range []store.Address{alice, mailbox("nobody"), {LocalPart: "x", Domain: "missing.test"}} {
			m, err := AddMailbox(ctx, st, store.AddMailboxRequest{Address: a, Password: pw, PasswordHash: hash, Store: "missing"})
			quiet(what+": add "+a.String(), m, err)
			c := store.MailboxChange{}
			if hash != "" {
				c.PasswordHash = &hash
			}
			if a != alice || what != "right" {
				done, err := SetMailbox(ctx, st, a, given(pw), c)
				quiet(what+": set "+a.String(), done, err)
			}
		}
	}
	refused("right", pw, "")
	refused("right", "", hash)
	refused("short", pw[:11], "")
	refused("control character", pw+"\x00", "")
	refused("no hash", "", pw)
	refused("another scheme", "", "{PLAIN}"+pw)
	refused("both", pw, hash)
	// PostgreSQL refuses the row, and quotes it in its own error.
	m, err := AddMailbox(ctx, st, store.AddMailboxRequest{Address: alice, PasswordHash: hash})
	quiet("the same address", m, err)
	_, err = conn.Exec(ctx, `ALTER TABLE mailboxes ADD CONSTRAINT no_more CHECK (false) NOT VALID`)
	check(t, err)
	done, err := SetMailbox(ctx, st, alice, nil, store.MailboxChange{PasswordHash: &hash})
	quiet("a refused row", done, err)

	var audit string
	check(t, conn.QueryRow(ctx, `SELECT coalesce(string_agg(a::text, ' '), '') FROM audit_log a`).Scan(&audit))
	for _, s := range secrets {
		if strings.Contains(audit, s) || !strings.Contains(audit, "mailbox.add") {
			t.Errorf("audit log: %s", audit)
		}
	}
}

// The package reaches nothing but the store: no standard input, environment, file,
// network or log. So a password can come only as an argument, and the commands need
// no running service.
func TestReachesOnlyTheStore(t *testing.T) {
	allowed := []string{"context", "encoding/base64", "errors", "fmt", "slices", "strings", "time",
		"github.com/pklnx/nuntius/internal/password", "github.com/pklnx/nuntius/internal/store"}
	for name, f := range sources(t) {
		for _, i := range f.Imports {
			if path, _ := strconv.Unquote(i.Path.Value); !slices.Contains(allowed, path) || i.Name != nil {
				t.Errorf("%s imports %s", name, i.Path.Value)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if x, ok := n.X.(*ast.Ident); ok && x.Name == "fmt" && n.Sel.Name != "Errorf" && n.Sel.Name != "Sprintf" {
					t.Errorf("%s uses fmt.%s", name, n.Sel.Name)
				}
			case *ast.CallExpr:
				if x, ok := n.Fun.(*ast.Ident); ok && (x.Name == "print" || x.Name == "println") {
					t.Errorf("%s uses %s", name, x.Name)
				}
			}
			return true
		})
	}
}

// sources are the package's files without its tests.
func sources(t *testing.T) map[string]*ast.File {
	t.Helper()
	names, err := filepath.Glob("*.go")
	check(t, err)
	out := map[string]*ast.File{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		check(t, err)
		out[name], err = parser.ParseFile(token.NewFileSet(), name, src, 0)
		check(t, err)
	}
	if len(out) == 0 {
		t.Fatal("no source files")
	}
	return out
}

// WarningKinds has every constant of the type, so that a caller can prove that it
// has words for each.
func TestWarningKinds(t *testing.T) {
	var declared []WarningKind
	for _, f := range sources(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			v, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			if x, ok := v.Type.(*ast.Ident); ok && x.Name == "WarningKind" {
				for _, value := range v.Values {
					s, err := strconv.Unquote(value.(*ast.BasicLit).Value)
					check(t, err)
					declared = append(declared, WarningKind(s))
				}
			}
			return true
		})
	}
	if !reflect.DeepEqual(declared, WarningKinds) {
		t.Errorf("declared %q, listed %q", declared, WarningKinds)
	}
}

// The records, each in one piece for a web form and split for a zone file.
func TestDomainRecords(t *testing.T) {
	st, _ := open(t)
	ctx := t.Context()
	seed(t, st)
	if _, err := DomainRecords(ctx, st, "example.test"); !errors.Is(err, ErrNoMailName) {
		t.Errorf("without a mail name: %v", err)
	}
	_, err := st.SetMailName(ctx, "mail.example.test")
	check(t, err)
	got, err := DomainRecords(ctx, st, "Example.test")
	want := DomainDNS{
		Domain: "example.test", MailName: "mail.example.test",
		MX:        DNSRecord{"example.test", "MX", "10 mail.example.test."},
		SPF:       DNSRecord{"example.test", "TXT", "v=spf1 mx ~all"},
		DMARC:     DNSRecord{"_dmarc.example.test", "TXT", "v=DMARC1; p=none"},
		ServerSPF: &DNSRecord{"mail.example.test", "TXT", "v=spf1 a -all"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, %v\nwant %+v", got, err, want)
	}
	_, err = st.SetMailName(ctx, "example.test")
	check(t, err)
	if got, err := DomainRecords(ctx, st, "example.test"); err != nil || got.ServerSPF != nil {
		t.Errorf("a second SPF record for one name: %+v, %v", got, err)
	}

	public := make([]byte, 294)
	r := DKIMRecord("example.test", store.DKIMKey{Selector: "one", Public: public})
	if r.Name != "one._domainkey.example.test" || r.Value != "v=DKIM1; k=rsa; p="+base64.StdEncoding.EncodeToString(public) {
		t.Errorf("DKIM record: %+v", r)
	}
	if line := r.ZoneLine(); line != r.Name+`. IN TXT "`+r.Value[:255]+`" "`+r.Value[255:]+`"` {
		t.Errorf("zone line: %s", line)
	}
}
