package edge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/password"
)

// Auth HTTP v1 (edge-service.md, "Dovecot authentication"): the Lua passdb
// posts to a fixed authority over the private auth socket.
const (
	maxAuthBody     = 4096
	maxAuthResponse = 8192
	authAuthority   = "nuntius-edge.invalid"
	verdictOK       = "ok"
	verdictFailed   = "auth_failed"
	verdictTempfail = "tempfail"
	masterUser      = "nuntius-master"
	// clientHeader carries the address of the mail program's connection. It is
	// not in the body, which the JSON adapter of the Dovecot image fixes.
	clientHeader = "Nuntius-Client"
)

type authRequest struct {
	Version  int    `json:"version"`
	User     string `json:"user"`
	Protocol string `json:"protocol"`
	Password string `json:"password_b64"`
	// client is the mail program's address, zero if it is not known.
	client netip.Addr
}

type authResponse struct {
	Version    int            `json:"version"`
	Verdict    string         `json:"verdict"`
	User       string         `json:"user"`
	Generation string         `json:"generation"`
	Proxy      *proxyResponse `json:"proxy,omitempty"`
	// session is the name for Postfix, for SMTP only (smtpName). It does not go
	// to the auth socket: nuntius.lua accepts only the canonical user.
	session string
}

type proxyResponse struct {
	Host   string `json:"host"`
	HostIP string `json:"hostip"`
	Port   int    `json:"port"`
	Master string `json:"master"`
	Pass   string `json:"pass"`
}

func (s *service) authServer() *http.Server {
	return &http.Server{Handler: http.HandlerFunc(s.authHTTP), ReadHeaderTimeout: ioTimeout, IdleTimeout: authIdleTimeout, WriteTimeout: authWriteTimeout, MaxHeaderBytes: authMaxHeader, ErrorLog: log.New(io.Discard, "", 0), ConnState: s.counters.connState}
}

// authListener bounds admission before Accept and records who closes each
// connection first.
func (s *service) authListener(l net.Listener) net.Listener {
	return closeOrderListener{limitListener(l, maxAuthConnections)}
}

func (s *service) authHTTP(w http.ResponseWriter, r *http.Request) {
	s.lifecycle.Lock()
	if s.closing {
		s.lifecycle.Unlock()
		w.Header().Set("Connection", "close")
		http.Error(w, "edge unavailable", http.StatusServiceUnavailable)
		return
	}
	s.handlers.Add(1)
	s.lifecycle.Unlock()
	defer s.handlers.Done()
	s.counters.add(&s.counters.authRequests)
	// Refuse before reading a body. Never log a URL, body or decoder error.
	fail := func(code int) {
		s.counters.verdict(verdictTempfail)
		w.Header().Set("Connection", "close")
		http.Error(w, "edge unavailable", code)
	}
	if r.Method != http.MethodPost || r.Host != authAuthority || r.ProtoMajor != 1 || r.URL.User != nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawPath != "" ||
		(r.URL.IsAbs() && (r.URL.Scheme != "http" || r.URL.Host != authAuthority)) ||
		(r.URL.Path != "/v1/auth" && r.URL.Path != "/v1/lookup") || r.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") || len(r.TransferEncoding) != 0 || r.ContentLength < 0 || r.ContentLength > maxAuthBody {
		fail(http.StatusBadRequest)
		return
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(params) != 0 {
		fail(http.StatusBadRequest)
		return
	}
	select {
	case s.requests <- struct{}{}:
		defer func() { <-s.requests }()
	default:
		fail(http.StatusServiceUnavailable)
		return
	}
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(time.Now().Add(ioTimeout)) != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
	defer func() { _ = r.Body.Close() }()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		fail(http.StatusBadRequest)
		return
	}
	defer clear(data)
	req, pw, err := decodeAuthRequest(data, r.URL.Path == "/v1/auth")
	if err != nil {
		fail(http.StatusBadRequest)
		return
	}
	defer clear(pw)
	req.client = clientAddress(r.Header.Values(clientHeader)...)
	response := s.authenticate(r.Context(), req, pw)
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > maxAuthResponse {
		fail(http.StatusServiceUnavailable)
		return
	}
	defer clear(encoded)
	s.counters.verdict(response.Verdict)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(encoded)
}

// clientAddress is the one address given, or zero: a login without a usable
// address is not refused, but all of them together are one source. So a fault
// here locks nobody out and gives nobody more places.
func clientAddress(given ...string) netip.Addr {
	if len(given) != 1 {
		return netip.Addr{}
	}
	a, _ := netip.ParseAddr(given[0])
	return a
}

// decodeAuthRequest accepts exactly the closed v1 request: /v1/auth with a
// password for imap, pop3 or smtp; /v1/lookup without one, for lmtp only.
func decodeAuthRequest(data []byte, auth bool) (authRequest, []byte, error) {
	bad := errors.New("invalid local request")
	fields := []string{"version", "user", "protocol"}
	if auth {
		fields = append(fields, "password_b64")
	}
	var req authRequest
	if exactObject(data, fields...) != nil || json.Unmarshal(data, &req) != nil || req.Version != 1 || len(req.User) == 0 || len(req.User) > 254 {
		return req, nil, bad
	}
	if !auth {
		if req.Protocol != "lmtp" {
			return req, nil, bad
		}
		return req, nil, nil
	}
	if req.Protocol != "imap" && req.Protocol != "pop3" && req.Protocol != "smtp" {
		return req, nil, bad
	}
	pw, err := base64.StdEncoding.Strict().DecodeString(req.Password)
	if err != nil || len(pw) == 0 || len(pw) > password.MaxVerifyBytes || bytes.IndexByte(pw, 0) >= 0 || base64.StdEncoding.EncodeToString(pw) != req.Password {
		clear(pw)
		return req, nil, bad
	}
	return req, pw, nil
}

// authenticate answers one request. Only a canonical mailbox authenticates;
// the LMTP lookup is password-free and LMTP only. A found result for imap,
// pop3 or lmtp always carries a complete, valid route (R-ROUTE-COMPLETE,
// R-ROUTE-VALID), SMTP never one (R-PROXY-FIELDS-SCOPE). A banned address gets
// the temporary answer before anything else, also with the right password.
func (s *service) authenticate(ctx context.Context, req authRequest, pw []byte) authResponse {
	r, hash := edgereplica.Result{Status: edgereplica.Temporary}, ""
	if l := s.loader.Load(); l != nil {
		if req.Protocol == "lmtp" {
			r = l.LookupLMTP(req.User)
		} else if from := s.origin(l, req.client); !s.bans.banned(from, s.elapsed()) {
			r, hash = s.verifyLogin(ctx, l, from, req, pw)
		}
	}
	response := authResponse{Version: 1, Verdict: verdictTempfail, Generation: strconv.FormatUint(r.Generation, 10)}
	if r.Status == edgereplica.Absent && req.Protocol != "lmtp" {
		response.Verdict = verdictFailed
	}
	if r.Status != edgereplica.Found {
		return response
	}
	if req.Protocol == "smtp" {
		if r.Route != nil {
			return response
		}
		response.session = s.smtpName(r.User, hash)
	} else if !validRoute(req.Protocol, s.gateIP, r.Route) {
		return response
	}
	if !s.places.take(req.Protocol, r.User, s.clock.Now()) {
		return response
	}
	response.Verdict, response.User = verdictOK, r.User
	if r.Route != nil {
		response.Proxy = &proxyResponse{r.Route.Host, r.Route.HostIP, r.Route.Port, r.Route.MasterUser, r.Route.MasterPassword}
	}
	return response
}

// verifyLogin runs the password verification under crypto admission. The
// worker slot is held until the algorithm has returned and its memory is
// released, even when the caller has gone. The second result is the stored hash
// that was checked: a new password can arrive at any moment, and a hash that is
// read afterwards would make the old password's session one of the new password.
//
// What ends as a wrong password counts for the ban of its origin, a user name
// that no mailbox can have excepted: that costs no check. A repeated wrong login
// gets its answer without a check. This is right only with the stored hash of
// this BeginAuth; asked before it, an old entry could answer for a new password.
func (s *service) verifyLogin(ctx context.Context, l *edgereplica.Loader, from origin, req authRequest, pw []byte) (edgereplica.Result, string) {
	a, status := l.BeginAuth(req.User, req.Protocol)
	user, named := edgereplica.LoginName(req.User)
	if status == edgereplica.Temporary || !named {
		return edgereplica.Result{Status: status}, ""
	}
	login := s.bans.login(user, a.StoredHash(), pw)
	if status != edgereplica.Found {
		s.wrongLogin(from, req.Protocol, login)
		return edgereplica.Result{Status: status}, ""
	}
	if s.bans.repeated(from, login, s.elapsed()) {
		return edgereplica.Result{Status: edgereplica.Absent}, ""
	}
	release, admitted := s.passwords.acquire(ctx, req.client, &s.counters)
	if !admitted {
		return edgereplica.Result{Status: edgereplica.Temporary}, ""
	}
	defer release()
	good, err := s.verify(a.StoredHash(), pw)
	// Only Argon2id allocates an array; also after a mismatch or an error.
	if password.Scheme(a.StoredHash()) == password.SchemeArgon2ID {
		s.passwords.free()
	}
	if err != nil {
		return edgereplica.Result{Status: edgereplica.Temporary}, ""
	}
	r := l.FinishAuth(a, good)
	if r.Status == edgereplica.Temporary {
		// New data can have arrived during the check, a change of any mailbox
		// (pklnx/nuntius#213): ask the new data once. The check holds only for the
		// hash it was made with, so with another one the answer stays Temporary.
		if b, status := l.BeginAuth(req.User, req.Protocol); status == edgereplica.Found && b.StoredHash() == a.StoredHash() {
			r = l.FinishAuth(b, good)
		}
	}
	switch r.Status {
	case edgereplica.Absent:
		s.wrongLogin(from, req.Protocol, login)
	case edgereplica.Found:
		s.bans.good(from, s.elapsed())
	}
	return r, a.StoredHash()
}

// validRoute is the service's own check of a route before it leaves the
// process, independent of the replica's validation and of the Lua adapter.
func validRoute(protocol, gateIP string, r *edgereplica.Route) bool {
	offset, ok := map[string]int{"imap": 0, "pop3": 1, "lmtp": 2}[protocol]
	if !ok || r == nil || !routeHost(r.Host) || r.HostIP != gateIP || r.Port%4 != offset || r.Port < 20000+offset || r.Port > 29996+offset || r.MasterUser != masterUser {
		return false
	}
	credential, err := base64.RawURLEncoding.Strict().DecodeString(r.MasterPassword)
	return err == nil && len(credential) == 32 && len(r.MasterPassword) == 43
}

// routeHost accepts a lowercase DNS name with at least one non-digit, the
// store gate SAN form.
func routeHost(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	letter := false
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z', c == '-':
				letter = true
			case c >= '0' && c <= '9':
			default:
				return false
			}
		}
	}
	return letter
}
