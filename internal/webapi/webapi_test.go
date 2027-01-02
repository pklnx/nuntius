package webapi

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/password"
)

func answerNothing(*API, context.Context, *Call) (any, error) { return struct{}{}, nil }

// Without an access, a page or the rest there is no API.
func TestRouteWithoutAccess(t *testing.T) {
	for name, r := range map[string]Route{
		"no access":             {Page: Admin, Method: "GET", Path: "/api/x", Handle: answerNothing},
		"unknown access":        {Page: Admin, Method: "GET", Path: "/api/x", Access: RecentLogin + 1, Handle: answerNothing},
		"no page":               {Method: "GET", Path: "/api/x", Access: Session, Handle: answerNothing},
		"recent login of users": {Page: User, Method: "POST", Path: "/api/x", Access: RecentLogin, Handle: answerNothing},
		"no method":             {Page: Admin, Path: "/api/x", Access: Session, Handle: answerNothing},
		"no handler":            {Page: Admin, Method: "GET", Path: "/api/x", Access: Session},
		"twice":                 Routes()[0],
	} {
		if a, err := New(nil, nil, append(Routes(), r), slog.New(slog.DiscardHandler)); err == nil || a != nil {
			t.Errorf("%s: the API starts", name)
		}
	}
	if _, err := New(nil, nil, Routes(), slog.New(slog.DiscardHandler)); err != nil {
		t.Error(err)
	}
}

// Every route of both pages refuses who may not call it.
func TestEveryRoute(t *testing.T) {
	recent := Route{Admin, "POST", "/api/test-recent", RecentLogin, answerNothing}
	f := newFixture(t, recent)
	anna := f.browser(Admin, "198.51.100.1")
	anna.newAdmin("anna")
	pw := "user " + anna.cookie[:20]
	hash, err := password.Hash(pw)
	must(t, err)
	f.newUser("alice@example.test", hash)
	alice := f.browser(User, "198.51.100.2")
	f.wants("alice", alice.userLogIn("alice@example.test", pw), 200, "")
	sessions := map[Page]string{Admin: anna.cookie, User: alice.cookie}
	other := map[Page]Page{Admin: User, User: Admin}
	tables := map[Page]string{Admin: "admin_sessions", User: "user_sessions"}

	routes := append(Routes(), recent)
	on := map[string]bool{}
	for _, r := range routes {
		on[string(r.Page)+r.Path] = true
	}
	for _, r := range routes {
		name := string(r.Page) + " " + r.Method + " " + r.Path
		with := func(cookie string, change func(*http.Request)) reply {
			t.Helper()
			b := f.browser(r.Page, "198.51.100.3")
			b.cookie, b.change = cookie, change
			return b.call(r.Method, r.Path, "{}")
		}
		if !on[string(other[r.Page])+r.Path] {
			b := f.browser(other[r.Page], "198.51.100.3")
			b.cookie = sessions[other[r.Page]]
			f.wants(name+" on the other socket", b.call(r.Method, r.Path, "{}"), 404, "not_found")
		}
		for _, address := range [][]string{nil, {"x"}, {"198.51.100.3", "198.51.100.4"}} {
			f.wants(name+" without one address", with(sessions[r.Page], func(q *http.Request) { q.Header[ClientHeader] = address }), 400, "bad_request")
		}
		if r.Method != "GET" {
			for what, h := range map[string]http.Header{
				"neither header":         {},
				"another origin":         {"Origin": {"https://evil.example.test"}},
				"the other page":         {"Origin": {"https://" + pageNames[other[r.Page]]}},
				"no TLS":                 {"Origin": {"http://" + pageNames[r.Page]}},
				"an opaque origin":       {"Origin": {"null"}},
				"another site":           {"Sec-Fetch-Site": {"cross-site"}},
				"another host of ours":   {"Sec-Fetch-Site": {"same-site"}},
				"the address bar":        {"Sec-Fetch-Site": {"none"}},
				"right origin, not site": {"Origin": {"https://" + pageNames[r.Page]}, "Sec-Fetch-Site": {"cross-site"}},
				"right site, not origin": {"Origin": {"https://evil.example.test"}, "Sec-Fetch-Site": {"same-origin"}},
				"two origins":            {"Origin": {"https://" + pageNames[r.Page], "https://evil.example.test"}},
			} {
				f.wants(name+" with "+what, with(sessions[r.Page], func(q *http.Request) {
					q.Header.Del("Origin")
					q.Header.Del("Sec-Fetch-Site")
					for k, v := range h {
						q.Header[k] = v
					}
				}), 403, "wrong_origin")
			}
			for _, media := range []string{"", "text/plain", "application/x-www-form-urlencoded", "application/jsonp"} {
				f.wants(name+" as "+media, with(sessions[r.Page], func(q *http.Request) { q.Header.Set("Content-Type", media) }), 415, "not_json")
			}
		}
		if r.Access == Public {
			if got := with("", nil); got.code() == "no_session" {
				t.Errorf("%s needs a session", name)
			}
			continue
		}
		good := sessions[r.Page]
		changed := []byte(good)
		changed[5] ^= 1
		for what, cookie := range map[string]string{
			"no session": "", "a session of the other page": sessions[other[r.Page]], "a changed one": string(changed),
			"a longer one": good + "A", "a shorter one": good[:42], "no base64": strings.Repeat("!", 43),
		} {
			f.wants(name+" with "+what, with(cookie, nil), 401, "no_session")
		}
		f.wants(name+" with a cookie of another name", with("", func(q *http.Request) { q.AddCookie(&http.Cookie{Name: "nuntius-" + string(r.Page), Value: good}) }), 401, "no_session")
		f.wants(name+" with two cookies", with(good, func(q *http.Request) {
			q.AddCookie(&http.Cookie{Name: "__Host-nuntius-" + string(r.Page), Value: string(changed)})
		}), 401, "no_session")
		for what, old := range map[string]string{"unused for 31 minutes": "31 minutes", "older than 12 hours": "13 hours"} {
			f.exec("UPDATE " + tables[r.Page] + " SET created_at = now() - interval '14 hours', used_at = now() - interval '" + old + "'")
			f.wants(name+" with one that is "+what, with(good, nil), 401, "no_session")
		}
		f.exec("UPDATE " + tables[r.Page] + " SET used_at = now()")
		f.wants(name+" with one that is used and older than 12 hours", with(good, nil), 401, "no_session")
		f.exec("UPDATE " + tables[r.Page] + " SET used_at = now() + interval '1 minute', created_at = now() - interval '1 minute'")
		if r.Access == RecentLogin {
			f.exec("UPDATE admin_sessions SET created_at = now() - interval '7 minutes', login_at = now() - interval '6 minutes'")
			f.wants(name+" after 6 minutes", with(good, nil), 403, "recent_login_needed")
			f.exec("UPDATE admin_sessions SET login_at = now()")
		}
		if r.Path == "/api/logout" {
			continue // TestLogOut: it would end the session of this test
		}
		f.wants(name+" with its session", with(good, nil), 200, "")
	}
}

// A page without a name is off.
func TestPageWithoutName(t *testing.T) {
	f := newFixture(t)
	f.exec("UPDATE web_names SET user_name = NULL")
	f.wants("the page of the users", f.browser(User, "198.51.100.1").userLogIn("alice@example.test", "x"), 404, "not_found")
	f.wants("the page of the administrators", f.browser(Admin, "198.51.100.1").logIn("anna", "x", "000000"), 401, "login_failed")
}

func TestBodies(t *testing.T) {
	f := newFixture(t)
	b := f.browser(Admin, "198.51.100.1")
	for page, bodies := range map[Page][]string{
		Admin: {"", "null", "[]", "{}", `{"name":"a","password":"b","code":"000000","more":1}`, `{"name":"a","password":"b","code":"000000"} {}`,
			`{"name":"a","password":"b","code":"00000"}`, `{"name":"a","password":"b","code":"00000a"}`, `{"name":"a","password":"b","code":"00000\u0000"}`, `{"name":"a","password":"b"}`,
			`{"name":"a","code":"000000"}`, `{"name":"a","password":"b\u0000","code":"000000"}`, `{"name":"a","password":"` + strings.Repeat("b", 1025) + `","code":"000000"}`,
			`{"name":"a","password":"b","code":"000000"}` + strings.Repeat(" ", maxBody)},
		User: {"", "{}", `{"address":"a@example.test","password":""}`, `{"address":"a@example.test"}`, `{"address":"a@example.test","password":"b\u0000"}`,
			`{"address":"a@example.test","password":"` + strings.Repeat("b", 1025) + `"}`, `{"address":"a@example.test","password":"b","code":"000000"}`},
	} {
		for _, body := range bodies {
			f.wants(fmt.Sprintf("%s: %.60s", page, body), f.browser(page, "198.51.100.1").call("POST", "/api/login", body), 400, "bad_request")
		}
	}
	if len(f.checked) != 0 {
		t.Errorf("%d passwords checked", len(f.checked))
	}
	r := b.call("GET", "/api/session", nil)
	if r.header.Get("Cache-Control") != "no-store" || r.header.Get("X-Content-Type-Options") != "nosniff" || r.header.Get("Content-Type") != "application/json" {
		t.Errorf("headers %v", r.header)
	}
}

// Only this user can open the sockets. A socket of a serve that was killed gives
// way, another file does not.
func TestSockets(t *testing.T) {
	f := newFixture(t)
	for _, page := range []Page{Admin, User} {
		info, err := os.Stat(filepath.Join(f.dir, string(page)+".sock"))
		must(t, err)
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", page, info.Mode())
		}
	}
	must(t, f.stop())
	if left, err := os.ReadDir(f.dir); err != nil || len(left) != 0 {
		t.Errorf("after the end: %v, %v", left, err)
	}
	admin, user := filepath.Join(f.dir, "admin.sock"), filepath.Join(f.dir, "user.sock")
	ln, err := listen(context.Background(), admin)
	must(t, err)
	ln.(interface{ SetUnlinkOnClose(bool) }).SetUnlinkOnClose(false)
	must(t, ln.Close())
	if _, err := os.Lstat(admin); err != nil {
		t.Fatal("no socket is left over")
	}
	must(t, os.WriteFile(user, []byte("x"), 0o600))
	if _, err := f.Start(context.Background(), f.dir); err == nil {
		t.Fatal("started over a file")
	}
	if b, err := os.ReadFile(user); err != nil || string(b) != "x" {
		t.Error("the file is gone")
	}
	must(t, os.Remove(user))
	ctx, cancel := context.WithCancel(context.Background())
	done, err := f.Start(ctx, f.dir)
	must(t, err)
	f.wants("after a new start", f.browser(Admin, "198.51.100.1").call("GET", "/api/session", nil), 401, "no_session")
	cancel()
	must(t, <-done)
}
