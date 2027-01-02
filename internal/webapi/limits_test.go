package webapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/testwait"
)

func ssha256(pw string) string {
	salt := rand.Text()[:8]
	sum := sha256.Sum256([]byte(pw + salt))
	return "{SSHA256}" + base64.StdEncoding.EncodeToString(append(sum[:], salt...))
}

func blfCrypt(t *testing.T, pw string) string {
	t.Helper()
	b, err := bcrypt.GenerateFromPassword([]byte(pw)[:min(len(pw), 72)], bcrypt.MinCost)
	must(t, err)
	return "{" + password.SchemeBlfCrypt + "}" + string(b)
}

func never(string, []byte) bool { return false }

// Ten wrong logins from an address ban it, for the other page and the edges too. A
// ban that the operator removes lets the address start again.
func TestGuessesFromOneAddress(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	b := f.browser(Admin, "2001:db8:0:1::1")
	anna := b.newAdmin("anna")
	f.quick = never
	for i := range guessesOfSource {
		b.address = fmt.Sprintf("2001:db8:0:1::%x", i) // one /64 is one address
		f.wants("guess", b.logIn(fmt.Sprintf("name%d", i), "x", "000000"), 401, "login_failed")
	}
	f.quick = nil
	r := b.logIn("anna", anna.password, f.code(anna))
	f.wants("the right login of a banned address", r, 429, "too_many_attempts")
	if s, err := strconv.Atoi(r.header.Get("Retry-After")); err != nil || s < 3500 || s > 3600 {
		t.Errorf("Retry-After %q, want about an hour", r.header.Get("Retry-After"))
	}
	f.wants("at the other page", f.browser(User, "2001:db8:0:1::5").userLogIn("a@example.test", "x"), 429, "too_many_attempts")
	if n := f.count("SELECT count(*) FROM bans WHERE network = '2001:db8:0:1::/64' AND protocol = 'web' AND guesses = 10"); n != 1 {
		t.Errorf("%d bans", n)
	}
	if n := f.count("SELECT count(*) FROM audit_log WHERE action = 'ban.web' AND actor = 'web-api'"); n != 1 {
		t.Errorf("%d audit rows", n)
	}
	f.wants("its session goes on", b.call("GET", "/api/session", nil), 200, "")
	f.wants("another address", f.browser(Admin, "2001:db8:0:2::1").logIn("anna", anna.password, f.code(anna)), 200, "")
	must(t, f.st.RemoveBan(ctx, netip.MustParsePrefix("2001:db8:0:1::/64"), f.now()))
	f.wants("without the ban", b.logIn("anna", anna.password, f.code(anna)), 200, "")
}

// If the ban cannot be stored, or the browser does not wait for its answer, the
// guesses count all the same.
func TestGuessesCountWithoutABan(t *testing.T) {
	f := newFixture(t)
	f.exec("ALTER TABLE bans ADD CONSTRAINT test_none CHECK (protocol <> 'web')")
	b := f.browser(Admin, "198.51.100.1")
	f.quick = never
	for range guessesOfSource {
		f.wants("guess", b.logIn(rand.Text(), "x", "000000"), 401, "login_failed")
	}
	f.wants("without a ban", b.logIn("anna", "x", "000000"), 429, "too_many_attempts")
	f.later(guessWindow)
	f.exec("ALTER TABLE bans DROP CONSTRAINT test_none")
	f.wants("10 minutes later", b.logIn("anna", "x", "000000"), 401, "login_failed")

	c := &Call{page: Admin, name: pageNames[Admin], client: netip.MustParseAddr("198.51.100.2")}
	for i := range guessesOfSource {
		ctx, cancel := context.WithCancel(context.Background())
		err := f.guarded(ctx, c, fmt.Sprint(i), func() (bool, error) { cancel(); return false, nil })
		if !errors.Is(err, errLoginFailed) {
			t.Fatal(err)
		}
	}
	if n := f.count("SELECT count(*) FROM bans WHERE network = '198.51.100.2/32'"); n != 1 {
		t.Error("who does not wait for the answer is not banned")
	}
}

// Addresses that are never banned have no limit of their own, but the others hold.
func TestGuessesFromANetworkNeverBanned(t *testing.T) {
	f := newFixture(t)
	b := f.browser(Admin, "10.0.0.1")
	f.quick = never
	for i := range guessesOfSource + 2 {
		f.wants("guess", b.logIn(fmt.Sprint("name", i), "x", "000000"), 401, "login_failed")
	}
	if n := f.count("SELECT count(*) FROM bans"); n != 0 || strings.Contains(f.log.String(), "address banned") {
		t.Errorf("%d bans, log:\n%s", n, f.log)
	}
	for range 10 {
		b.logIn("anna", "x", "000000")
	}
	f.wants("one account", b.logIn("anna", "x", "000000"), 429, "too_many_attempts")
}

// Guesses for one account from many addresses, for a name that exists and one that
// does not. The limit ends by itself, and the account of the same name at the other
// page has its own.
func TestGuessesForOneAccount(t *testing.T) {
	f := newFixture(t)
	anna := f.browser(Admin, "203.0.113.1").newAdmin("anna")
	for _, name := range []string{"anna", "nobody"} {
		f.quick = never
		for i := range 10 {
			f.wants("guess", f.browser(Admin, fmt.Sprintf("198.51.100.%d", i)).logIn(strings.ToUpper(name[:1])+name[1:], "x", "000000"), 401, "login_failed")
		}
		r := f.browser(Admin, "203.0.113.1").logIn(name, "x", "000000")
		f.wants("guess 11 for "+name, r, 429, "too_many_attempts")
		if s, err := strconv.Atoi(r.header.Get("Retry-After")); err != nil || s < 1 || s > 600 {
			t.Errorf("Retry-After %q", r.header.Get("Retry-After"))
		}
	}
	f.wants("the other page", f.browser(User, "203.0.113.1").userLogIn("anna", "x"), 401, "login_failed")
	f.quick = nil
	f.later(guessWindow)
	f.wants("10 minutes later", f.browser(Admin, "203.0.113.1").logIn("anna", anna.password, f.code(anna)), 200, "")
	// Then the limit counts from zero, and holds again.
	f.quick = never
	for i := range 10 {
		f.wants("a later guess", f.browser(Admin, fmt.Sprintf("198.51.100.%d", 20+i)).logIn("anna", "x", "000000"), 401, "login_failed")
	}
	f.wants("later guess 11", f.browser(Admin, "203.0.113.1").logIn("anna", "x", "000000"), 429, "too_many_attempts")
}

// All guesses at one page together have a limit, and those at the users' page do not
// touch the administrators.
func TestGuessesInAll(t *testing.T) {
	f := newFixture(t)
	anna := f.browser(Admin, "203.0.113.1").newAdmin("anna")
	f.quick = never
	guess := func(page Page, i int) reply {
		name := map[Page]string{Admin: "name", User: "address"}[page]
		in := map[string]string{name: fmt.Sprint("n", i), "password": "x"}
		if page == Admin {
			in["code"] = "000000"
		}
		return f.browser(page, fmt.Sprintf("198.51.100.%d", i/9)).call("POST", "/api/login", in)
	}
	for i := range 200 {
		f.wants("a user's guess", guess(User, i), 401, "login_failed")
	}
	f.wants("guess 201", guess(User, 200), 429, "too_many_attempts")
	f.quick = nil
	f.wants("an administrator", f.browser(Admin, "203.0.113.1").logIn("anna", anna.password, f.code(anna)), 200, "")
	f.quick = never
	for i := range 50 {
		f.wants("an administrator's guess", guess(Admin, i), 401, "login_failed")
	}
	f.wants("guess 51", guess(Admin, 50), 429, "too_many_attempts")
	if n := f.remembered(User); n > 200 {
		t.Errorf("%d guesses are remembered", n)
	}
}

// Many logins at once do not pass a limit together: each counts before its check.
func TestGuessesAtOnce(t *testing.T) {
	l := &attempts{window: guessWindow, all: 50, source: 10, account: 20}
	now, source := time.Now(), netip.MustParsePrefix("198.51.100.1/32")
	var wg sync.WaitGroup
	got := make(chan *attempt, 40)
	for i := range 40 {
		wg.Go(func() { a, _ := l.take(now, source, fmt.Sprint(i)); got <- a })
	}
	wg.Wait()
	close(got)
	taken := []*attempt{}
	for a := range got {
		if a != nil {
			taken = append(taken, a)
		}
	}
	if len(taken) != 10 {
		t.Fatalf("%d logins run at once, want 10", len(taken))
	}
	// Those that still run are no guesses yet.
	for i, a := range taken[:9] {
		if n := l.fail(a); n != 0 {
			t.Errorf("a ban after %d wrong logins", i+1)
		}
	}
	l.undo(taken[9])
	a, _ := l.take(now, source, "x")
	if a == nil || l.fail(a) != 10 {
		t.Error("no ban after 10 wrong logins")
	}
}

// Who knows the password cannot try codes for long, and does not learn that it is
// right. Others cannot bring an administrator to this limit.
func TestCodesForAKnownPassword(t *testing.T) {
	f := newFixture(t)
	anna := f.browser(Admin, "203.0.113.1").newAdmin("anna")
	f.quick = func(_ string, pw []byte) bool { return string(pw) == anna.password }
	try := func(i int, pw string, code func() string) reply {
		f.later(2 * time.Minute)
		return f.browser(Admin, fmt.Sprintf("198.51.100.%d", i)).logIn("anna", pw, code())
	}
	right := func() string { return f.code(anna) }
	wrong := func() string { // never a right one
		c := f.code(anna)
		return string('0'+(c[0]-'0'+5)%10) + c[1:]
	}
	for i := range 20 {
		f.wants("a wrong password", try(i, "x", wrong), 401, "login_failed")
	}
	for i := range 10 {
		f.wants("the right password", try(i, anna.password, right), 200, "")
	}
	for i := range 10 {
		f.wants("a wrong code", try(i, anna.password, wrong), 401, "login_failed")
	}
	f.wants("the right code after 10 wrong ones", try(30, anna.password, right), 401, "login_failed")
	if !strings.Contains(f.log.String(), "run admin reset") {
		t.Error("the log does not say what to do")
	}
	f.later(24 * time.Hour)
	f.wants("a day later", try(31, anna.password, right), 200, "")
}

// remembered is the number of guesses at the page that count now.
func (f *fixture) remembered(page Page) int {
	l := f.guesses[page]
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.list)
}

// waitFor wants n logins of the page in the queue.
func (f *fixture) waitFor(page Page, n int) {
	f.t.Helper()
	end := time.Now().Add(testwait.Limit(f.t))
	for {
		f.hashing.mu.Lock()
		got := len(f.hashing.waiting[page])
		f.hashing.mu.Unlock()
		if got == n {
			return
		}
		if time.Now().After(end) {
			f.t.Fatalf("%d logins wait at the page %s, want %d", got, page, n)
		}
		time.Sleep(time.Millisecond)
	}
}

// While a flood of users' logins holds the place and the queue, the next one gets an
// answer at once, an administrator goes first, and a command makes its hash.
func TestFloodOfLogins(t *testing.T) {
	f := newFixture(t)
	f.hashing.wait = testwait.Limit(t)
	started, goOn := make(chan string, 20), make(chan struct{})
	f.quick = func(_ string, pw []byte) bool { started <- string(pw); <-goOn; return false }
	var wg sync.WaitGroup
	defer wg.Wait()
	release := sync.OnceFunc(func() { close(goOn) })
	defer release()
	log := func(page Page, address, pw string) {
		wg.Go(func() {
			in := map[string]string{"address": rand.Text(), "password": pw}
			if page == Admin {
				in = map[string]string{"name": rand.Text(), "password": pw, "code": "000000"}
			}
			if r, err := f.browser(page, address).send(context.Background(), "POST", "/api/login", in); err != nil || r.code() != "login_failed" {
				t.Errorf("%s: %s, %v", pw, r.body, err)
			}
		})
	}
	log(User, "198.51.100.1", "running")
	if got := <-started; got != "running" {
		t.Fatal(got)
	}
	for i := range maxWaiting {
		log(User, fmt.Sprintf("198.51.100.%d", 1+i/2), "user")
		f.waitFor(User, i+1)
	}
	busy := f.browser(User, "203.0.113.1").userLogIn("a@example.test", "x")
	f.wants("with a full queue", busy, 503, "busy")
	if busy.header.Get("Retry-After") != "1" {
		t.Errorf("Retry-After %q", busy.header.Get("Retry-After"))
	}
	if n := f.remembered(User); n != 1+maxWaiting {
		t.Errorf("%d guesses, want %d: who was sent away made none", n, 1+maxWaiting)
	}
	for i := range maxOfSource {
		log(Admin, "198.51.100.1", "administrator")
		f.waitFor(Admin, i+1)
	}
	f.wants("a fifth from one address", f.browser(Admin, "198.51.100.1").logIn("a", "x", "000000"), 503, "busy")
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	if _, err := f.st.HashPassword(ctx, rand.Text()); err != nil {
		t.Errorf("a command during the flood: %v", err)
	}
	release()
	for i := range maxOfSource + maxWaiting {
		want := "user"
		if i < maxOfSource {
			want = "administrator"
		}
		select {
		case got := <-started:
			if got != want {
				t.Errorf("turn %d: %s, want %s", i, got, want)
			}
		case <-ctx.Done():
			t.Fatalf("turn %d does not come", i)
		}
	}
	wg.Wait()
	f.quick = never
	f.wants("after the flood", f.browser(User, "203.0.113.1").userLogIn("a@example.test", "x"), 401, "login_failed")
}

// Who waits too long or goes away leaves the queue.
func TestQueueEnds(t *testing.T) {
	p := newPlace()
	p.wait = time.Millisecond
	call := func(page Page) *Call { return &Call{page: page, client: netip.MustParseAddr("198.51.100.1")} }
	ctx, cancel := context.WithCancel(context.Background())
	must(t, p.run(ctx, call(User), func() error {
		if err := p.run(ctx, call(Admin), func() error { t.Error("two at once"); return nil }); !errors.Is(err, errBusy) {
			t.Errorf("after the wait: %v", err)
		}
		p.wait = testwait.Limit(t)
		cancel()
		if err := p.run(ctx, call(Admin), func() error { t.Error("two at once"); return nil }); !errors.Is(err, errBusy) {
			t.Errorf("after the browser has gone: %v", err)
		}
		return nil
	}))
	if p.busy || len(p.waiting[Admin]) != 0 {
		t.Errorf("busy %t, %d wait", p.busy, len(p.waiting[Admin]))
	}
	ran := false
	must(t, p.run(context.Background(), call(Admin), func() error { ran = true; return nil }))
	if !ran {
		t.Error("the place is not free")
	}
}

// Right logins are no guesses, however many.
func TestRightLoginsDoNotCount(t *testing.T) {
	f := newFixture(t)
	b := f.browser(Admin, "198.51.100.1")
	anna := b.newAdmin("anna")
	f.quick = func(string, []byte) bool { return true }
	for range guessesOfSource + 2 {
		f.wants("login", b.logIn("anna", anna.password, f.code(anna)), 200, "")
	}
	if n := f.remembered(Admin); n != 0 {
		t.Errorf("%d guesses", n)
	}
}

// A name or an address that nobody can have is one that does not exist: the same
// answer, the same work and the same limits.
func TestNamesOutsideTheRule(t *testing.T) {
	f := newFixture(t)
	f.quick = never
	names := []string{"", "a\x00", "\x00", "a b", "\u212a", "-a", "a-", "\ufffd", strings.Repeat("a", 59), strings.Repeat("a", 4000)}
	for i, page := range []Page{Admin, User} {
		b := f.browser(page, fmt.Sprintf("198.51.100.%d", i))
		for _, name := range names {
			f.checked = nil
			var r reply
			if page == Admin {
				r = b.logIn(name, "x", "000000")
			} else {
				r = b.userLogIn(name, "x")
			}
			f.wants(fmt.Sprintf("%s: %.10q", page, name), r, 401, "login_failed")
			if len(f.checked) != 1 || f.checked[0] != f.unknown {
				t.Errorf("%s: %.10q: other work", page, name)
			}
		}
		if n := f.count("SELECT count(*) FROM bans WHERE network = $1::cidr", b.address+"/32"); n != 1 {
			t.Errorf("%s: %d bans after 10 of them", page, n)
		}
	}
	if strings.Contains(f.log.String(), "ERROR") {
		t.Errorf("log:\n%s", f.log)
	}
}
