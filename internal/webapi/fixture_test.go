package webapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

var pageNames = map[Page]string{Admin: "admin.example.test", User: "account.example.test"}

// fixture is the API on its sockets, over a database of its own.
type fixture struct {
	*API
	t    *testing.T
	st   *store.Store // of a command
	conn *pgx.Conn
	dir  string
	log  *lockedBuffer
	stop func() error

	mu   sync.Mutex
	time time.Time
	// checked are the hashes that a login was checked against.
	checked []string
	// quick, when set, replaces the check of a password.
	quick func(stored string, pw []byte) bool
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func newFixture(t *testing.T, extra ...Route) *fixture {
	t.Helper()
	ctx := context.Background()
	url := storetest.NewUnmigrated(t)
	st, err := store.Open(ctx, url)
	must(t, err)
	t.Cleanup(st.Close)
	_, err = st.Migrate(ctx)
	must(t, err)
	conn, err := pgx.Connect(ctx, url)
	must(t, err)
	t.Cleanup(func() { _ = conn.Close(ctx) })
	_, _, err = st.SetWebNames(ctx, store.WebNames{Admin: pageNames[Admin], User: pageNames[User]}, false)
	must(t, err)
	keys, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek")})
	must(t, err)
	// A path of a Unix socket is short.
	dir, err := os.MkdirTemp("", "web")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	f := &fixture{t: t, st: st, conn: conn, dir: dir, log: &lockedBuffer{}, time: time.Now()}
	web, err := store.Open(ctx, url, store.WithMaxConnections(4), store.WithLockTimeout(2*time.Second), store.WithAuditActor("web-api"))
	must(t, err)
	t.Cleanup(web.Close)
	f.API, err = New(web, keys.Keyring.TOTP(), append(Routes(), extra...), slog.New(slog.NewTextHandler(f.log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	must(t, err)
	f.now = func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.time }
	f.verify = func(stored string, pw []byte) (bool, error) {
		f.mu.Lock()
		f.checked = append(f.checked, stored)
		quick := f.quick
		f.mu.Unlock()
		if quick != nil {
			return quick(stored, pw), nil
		}
		return password.Verify(stored, pw)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done, err := f.Start(runCtx, dir)
	must(t, err)
	f.stop = sync.OnceValue(func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(testwait.Limit(t)):
			t.Error("the API does not stop")
			return nil
		}
	})
	t.Cleanup(func() { must(t, f.stop()) })
	return f
}

// learn answers from now on without Argon2id, which takes a second under the race
// detector: of all hashes the one that the query gives has the password pw.
func (f *fixture) learn(query, pw string) {
	f.t.Helper()
	var hash string
	must(f.t, f.conn.QueryRow(context.Background(), query).Scan(&hash))
	f.mu.Lock()
	defer f.mu.Unlock()
	before := f.quick
	f.quick = func(stored string, given []byte) bool {
		return (stored == hash && string(given) == pw) || (before != nil && before(stored, given))
	}
}

const (
	hashOfAnna  = "SELECT password_hash FROM admins WHERE name = 'anna'"
	hashOfAlice = "SELECT password_hash FROM mailboxes WHERE local_part = 'alice'"
)

// later moves the clock of the API, not the one of the database.
func (f *fixture) later(d time.Duration) { f.mu.Lock(); defer f.mu.Unlock(); f.time = f.time.Add(d) }

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	_, err := f.conn.Exec(context.Background(), sql, args...)
	must(f.t, err)
}

func (f *fixture) count(sql string, args ...any) (n int) {
	f.t.Helper()
	must(f.t, f.conn.QueryRow(context.Background(), sql, args...).Scan(&n))
	return n
}

// browser is a browser at one page, with its cookies.
type browser struct {
	f       *fixture
	page    Page
	address string
	cookie  string // the value of the session's cookie
	// change, when set, changes each request before it goes out.
	change func(*http.Request)
}

func (f *fixture) browser(page Page, address string) *browser {
	return &browser{f: f, page: page, address: address}
}

type reply struct {
	status int
	body   string
	fields map[string]any
	header http.Header
}

func (r reply) code() string { s, _ := r.fields["error"].(string); return s }

// call sends body as JSON, as the page's script does.
func (b *browser) call(method, path string, body any) reply {
	b.f.t.Helper()
	r, err := b.send(context.Background(), method, path, body)
	must(b.f.t, err)
	return r
}

func (b *browser) send(ctx context.Context, method, path string, body any) (reply, error) {
	text, ok := body.(string)
	if !ok {
		raw, err := json.Marshal(body)
		if err != nil {
			return reply{}, err
		}
		text = string(raw)
	}
	if method == "GET" {
		text = ""
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+pageNames[b.page]+path, strings.NewReader(text))
	if err != nil {
		return reply{}, err
	}
	req.Header.Set(ClientHeader, b.address)
	if method != "GET" {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://"+pageNames[b.page])
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if b.cookie != "" {
		req.AddCookie(&http.Cookie{Name: "__Host-nuntius-" + string(b.page), Value: b.cookie})
	}
	if b.change != nil {
		b.change(req)
	}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(b.f.dir, string(b.page)+".sock"))
	}}
	resp, err := (&http.Client{Transport: transport, Timeout: testwait.Limit(b.f.t)}).Do(req)
	if err != nil {
		return reply{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return reply{}, err
	}
	out := reply{status: resp.StatusCode, body: string(raw), header: resp.Header}
	_ = json.Unmarshal(raw, &out.fields)
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-nuntius-"+string(b.page) {
			b.cookie = c.Value
		}
	}
	return out, nil
}

// wants checks the status and the code of an answer.
func (f *fixture) wants(what string, r reply, status int, code string) {
	f.t.Helper()
	if r.status != status || r.code() != code {
		f.t.Errorf("%s: %d %s, want %d %q", what, r.status, r.body, status, code)
	}
}

// admin is an administrator with a password and the app on the phone.
type admin struct {
	name, password string
	secret         []byte
}

func (f *fixture) code(a admin) string {
	// The next login of a can use the next step.
	f.later(totpStep * time.Second)
	return totpCode(a.secret, f.now().Unix()/totpStep)
}

func (f *fixture) link(l store.AdminLink, err error) string {
	f.t.Helper()
	must(f.t, err)
	_, secret, ok := strings.Cut(l.URL, "#")
	if !ok {
		f.t.Fatal("the link has no secret")
	}
	return secret
}

func (b *browser) beginSetUp(link string) (setup string, secret []byte) {
	b.f.t.Helper()
	r := b.call("POST", "/api/setup/totp", map[string]string{"link": link})
	b.f.wants("the set-up begins", r, 200, "")
	text, _ := r.fields["secret"].(string)
	secret, err := base32Text.DecodeString(text)
	must(b.f.t, err)
	setup, _ = r.fields["setup"].(string)
	return setup, secret
}

// newAdmin adds an administrator and sets it up in b, which then has its session.
func (b *browser) newAdmin(name string) admin {
	b.f.t.Helper()
	link := b.f.link(b.f.st.AddAdmin(context.Background(), name))
	a := admin{name: name, password: rand.Text()}
	setup, secret := b.beginSetUp(link)
	a.secret = secret
	r := b.call("POST", "/api/setup/password", map[string]string{"link": link, "setup": setup, "password": a.password, "code": b.f.code(a)})
	b.f.wants("the set-up of "+name, r, 200, "")
	return a
}

func (b *browser) logIn(name, pw, code string) reply {
	b.f.t.Helper()
	return b.call("POST", "/api/login", map[string]string{"name": name, "password": pw, "code": code})
}

// newUser adds a mailbox with the stored hash.
func (f *fixture) newUser(address, hash string) {
	f.t.Helper()
	ctx := context.Background()
	local, domain, _ := strings.Cut(address, "@")
	if f.count("SELECT count(*) FROM stores") == 0 {
		_, err := f.st.CreateServer(ctx, "one", []string{"store"})
		must(f.t, err)
		_, err = f.st.CreateStore(ctx, store.NewStore{Server: "one", GateName: "one.store.nuntius.internal", GateIPv4: netip.MustParseAddr("192.0.2.10"), EgressPort: 2000})
		must(f.t, err)
		must(f.t, f.st.SetStoreState(ctx, "one.store.nuntius.internal", store.StoreActive))
		_, err = f.st.CreateGroup(ctx, "g")
		must(f.t, err)
		_, err = f.st.CreateDomain(ctx, domain, "g")
		must(f.t, err)
	}
	_, err := f.st.AddMailbox(ctx, store.AddMailboxRequest{Address: store.Address{LocalPart: local, Domain: domain}, PasswordHash: hash})
	must(f.t, err)
}

func (b *browser) userLogIn(address, pw string) reply {
	b.f.t.Helper()
	return b.call("POST", "/api/login", map[string]string{"address": address, "password": pw})
}
