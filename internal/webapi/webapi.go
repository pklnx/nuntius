// Package webapi is the API behind the two web pages (pklnx/nuntius#219). serve
// offers it on two Unix sockets, one for the page of the administrators and one
// for the page of the users. Only nuntius-web reaches them: it ends TLS, chooses
// the socket by the name of the page and passes the browser's address on in
// ClientHeader. It decides nothing. Every call is checked here: where it comes
// from, its session and its input.
//
// An answer is JSON. An error is {"error": "<code>"}; the codes are stable, and the
// pages have the text for each.
package webapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

// Page is one of the two pages. Each has its own socket, <page>.sock, and its own
// sessions, limits and cookie.
type Page string

// The pages.
const (
	Admin Page = "admin"
	User  Page = "user"
)

// Access says who may call a route. The zero value is none, and with it serve does
// not start.
type Access int

// The kinds of access.
const (
	// Public needs no session.
	Public Access = iota + 1
	// Session needs a session of the route's page.
	Session
	// RecentLogin needs one whose login is not older than 5 minutes. Only
	// administrators have it.
	RecentLogin
)

// Route is one call of the API.
type Route struct {
	Page         Page
	Method, Path string
	Access       Access
	// Handle gives the answer, or a *failure.
	Handle func(a *API, ctx context.Context, c *Call) (any, error)
}

// Routes lists every call. There is no other way into the API.
func Routes() []Route {
	return []Route{
		{Admin, "POST", "/api/login", Public, (*API).logInAdmin},
		{Admin, "POST", "/api/logout", Session, (*API).logOut},
		{Admin, "GET", "/api/session", Session, (*API).session},
		{Admin, "POST", "/api/setup/totp", Public, (*API).beginSetUp},
		{Admin, "POST", "/api/setup/password", Public, (*API).finishSetUp},

		{User, "POST", "/api/login", Public, (*API).logInUser},
		{User, "POST", "/api/logout", Session, (*API).logOut},
		{User, "GET", "/api/session", Session, (*API).session},
	}
}

func (r Route) check() error {
	problem := ""
	switch {
	case r.Page != Admin && r.Page != User:
		problem = "has no page"
	case r.Access < Public || r.Access > RecentLogin:
		problem = "names no access"
	case r.Access == RecentLogin && r.Page != Admin:
		problem = "wants a recent login, which only administrators have"
	case r.Method != "GET" && r.Method != "POST" && r.Method != "PUT" && r.Method != "DELETE":
		problem = "has no method that is allowed"
	case r.Handle == nil:
		problem = "does nothing"
	}
	if problem == "" {
		return nil
	}
	return fmt.Errorf("web API: the route %q %s %s %s", r.Page, r.Method, r.Path, problem)
}

// ClientHeader has the address of the browser's connection. nuntius-web sets it
// and drops one that the browser sent.
const ClientHeader = "Nuntius-Client"

const (
	maxBody     = 8 << 10
	requestTime = 20 * time.Second
	stopTime    = 5 * time.Second
)

// API is the API of both pages.
type API struct {
	store *store.Store
	key   *secrets.TOTPKey
	log   *slog.Logger
	pages map[Page]*http.ServeMux

	hashing place
	guesses map[Page]*attempts
	codes   *attempts
	setUps  setUps
	// unknown is what a login with a wrong name is checked against.
	unknown string

	// Tests replace these.
	now    func() time.Time
	verify func(stored string, pw []byte) (bool, error)
}

// New makes the API from routes, which are Routes() outside of tests. It fails if
// one of them has no access. The writes of a login get their actor from it; all
// others have the one of st.
func New(st *store.Store, key *secrets.TOTPKey, routes []Route, log *slog.Logger) (*API, error) {
	a := &API{
		store: st, key: key, log: log, unknown: unknownHash(), now: time.Now, verify: password.Verify,
		pages:   map[Page]*http.ServeMux{Admin: http.NewServeMux(), User: http.NewServeMux()},
		hashing: newPlace(),
		guesses: map[Page]*attempts{
			Admin: {window: guessWindow, all: 50, source: guessesOfSource, account: 10},
			User:  {window: guessWindow, all: 200, source: guessesOfSource, account: 10},
		},
		codes: &attempts{window: 24 * time.Hour, account: 10},
	}
	seen := map[string]bool{}
	for _, r := range routes {
		if err := r.check(); err != nil {
			return nil, err
		}
		pattern := r.Method + " " + r.Path
		if seen[string(r.Page)+pattern] {
			return nil, fmt.Errorf("web API: the route %s %s is there twice", r.Page, pattern)
		}
		seen[string(r.Page)+pattern] = true
		a.pages[r.Page].Handle(pattern, a.handler(r))
	}
	for _, mux := range a.pages {
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { answer(w, nil, errNotFound) })
	}
	return a, nil
}

// failure is an error that the browser gets.
type failure struct {
	status int
	code   string
	// wait is for Retry-After.
	wait time.Duration
}

func (f *failure) Error() string { return f.code }

var (
	errBadRequest   = &failure{status: 400, code: "bad_request"}
	errLoginFailed  = &failure{status: 401, code: "login_failed"}
	errNoSession    = &failure{status: 401, code: "no_session"}
	errWrongOrigin  = &failure{status: 403, code: "wrong_origin"}
	errRecentLogin  = &failure{status: 403, code: "recent_login_needed"}
	errLinkInvalid  = &failure{status: 403, code: "link_invalid"}
	errNotFound     = &failure{status: 404, code: "not_found"}
	errSetUpOld     = &failure{status: 409, code: "setup_outdated"}
	errNotJSON      = &failure{status: 415, code: "not_json"}
	errCodeWrong    = &failure{status: 422, code: "code_wrong"}
	errPasswordLow  = &failure{status: 422, code: "password_too_short"}
	errPasswordHigh = &failure{status: 422, code: "password_too_long"}
	errPasswordForm = &failure{status: 422, code: "password_not_allowed"}
	errBusy         = &failure{status: 503, code: "busy", wait: time.Second}
	errUnavailable  = &failure{status: 503, code: "unavailable", wait: 5 * time.Second}
)

func tooMany(wait time.Duration) *failure {
	return &failure{status: 429, code: "too_many_attempts", wait: wait}
}

// Call is one request after its checks.
type Call struct {
	page   Page
	name   string     // of the page
	client netip.Addr // of the browser
	body   []byte
	// token is the session that the browser sent, nil without one. Only for a
	// route that needs a session it is sure that it counts.
	token *store.TokenHash
	// who is the session's owner, for a route that needs one.
	who sessionInfo
	// cookie is set by a login and by a logout.
	cookie *http.Cookie
}

// sessionInfo is the answer about a session: an administrator's name or a user's
// address.
type sessionInfo struct {
	Name string `json:"name"`
	// RecentLogin is for administrators only, and not there if it is false.
	RecentLogin bool `json:"recent_login,omitempty"`
}

func (a *API) handler(route Route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTime)
		defer cancel()
		c := &Call{page: route.Page}
		out, err := a.call(ctx, route, c, r)
		var f *failure
		if err != nil && !errors.As(err, &f) {
			if ctx.Err() == nil {
				a.log.Error("the web API cannot answer", "page", route.Page, "path", route.Path, "err", err)
			}
			f = errUnavailable
		}
		if f == nil && c.cookie != nil {
			http.SetCookie(w, c.cookie)
		}
		answer(w, out, f)
	}
}

func answer(w http.ResponseWriter, out any, f *failure) {
	h, status := w.Header(), http.StatusOK
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if f != nil {
		out, status = map[string]string{"error": f.code}, f.status
		if f.wait > 0 {
			h.Set("Retry-After", strconv.Itoa(int((f.wait+time.Second-1)/time.Second)))
		}
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}

// call checks the request and runs the route.
func (a *API) call(ctx context.Context, route Route, c *Call, r *http.Request) (any, error) {
	given := r.Header.Values(ClientHeader)
	if len(given) != 1 {
		return nil, errBadRequest
	}
	client, err := netip.ParseAddr(given[0])
	if err != nil {
		return nil, errBadRequest
	}
	c.client = client.Unmap().WithZone("")
	names, err := a.store.WebNames(ctx)
	if err != nil {
		return nil, err
	}
	if c.name = names.User; route.Page == Admin {
		c.name = names.Admin
	}
	if c.name == "" {
		return nil, errNotFound // the page is off
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if !sameOrigin(r.Header, c.name) {
			return nil, errWrongOrigin
		}
		if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" {
			return nil, errNotJSON
		}
		if c.body, err = io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBody)); err != nil {
			return nil, errBadRequest
		}
	}
	c.token = tokenOf(r, c.page)
	if route.Access != Public {
		if err := a.findSession(ctx, c); err != nil {
			return nil, err
		}
		if route.Access == RecentLogin && !c.who.RecentLogin {
			return nil, errRecentLogin
		}
	}
	return route.Handle(a, ctx, c)
}

// sameOrigin tells whether a request that changes something comes from the page
// itself. A browser sends at least one of the two headers, and a script of another
// page cannot set them. Without both the request is refused.
func sameOrigin(h http.Header, name string) bool {
	origins, sites := h.Values("Origin"), h.Values("Sec-Fetch-Site")
	for _, o := range origins {
		if o != "https://"+name {
			return false
		}
	}
	for _, s := range sites {
		if s != "same-origin" {
			return false
		}
	}
	return len(origins)+len(sites) > 0
}

// decode reads the body into v: one JSON object with known fields.
func (c *Call) decode(v any) error {
	d := json.NewDecoder(bytes.NewReader(c.body))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return errBadRequest
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errBadRequest
	}
	return nil
}

// Start listens on <page>.sock for both pages in dir until ctx ends. The channel
// gets one value when both have stopped: nil, or why one of them failed. The end of
// ctx also ends the calls that run, and they get up to stopTime for it.
func (a *API) Start(ctx context.Context, dir string) (<-chan error, error) {
	var listeners []net.Listener
	for _, page := range []Page{Admin, User} {
		ln, err := listen(ctx, filepath.Join(dir, string(page)+".sock"))
		if err != nil {
			for _, l := range listeners {
				_ = l.Close()
			}
			return nil, fmt.Errorf("web API: %w", err)
		}
		listeners = append(listeners, ln)
	}
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		results := make(chan error, len(listeners))
		for i, page := range []Page{Admin, User} {
			go func() { results <- a.serve(ctx, page, listeners[i]) }()
		}
		// If one fails, the other stops too.
		first := <-results
		cancel()
		done <- errors.Join(first, <-results)
	}()
	return done, nil
}

// listen binds the socket, which only this user may open. What a serve that was
// killed left at its place goes; a file of another kind stays and is an error.
func listen(ctx context.Context, path string) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode().Type() == os.ModeSocket {
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func (a *API) serve(ctx context.Context, page Page, ln net.Listener) error {
	srv := &http.Server{
		Handler:                      a.pages[page],
		BaseContext:                  func(net.Listener) context.Context { return ctx },
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            5 * time.Second,
		ReadTimeout:                  10 * time.Second,
		WriteTimeout:                 requestTime + 10*time.Second,
		IdleTimeout:                  time.Minute,
		MaxHeaderBytes:               16 << 10,
		ErrorLog:                     log.New(io.Discard, "", 0), // its errors quote the input
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTime)
		defer cancel()
		if srv.Shutdown(end) != nil {
			_ = srv.Close()
		}
	}()
	err := srv.Serve(ln)
	if ctx.Err() == nil {
		return fmt.Errorf("the socket of the page %s: %w", page, err)
	}
	<-stopped
	return nil
}
