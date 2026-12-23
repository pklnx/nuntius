package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// adapterPeer stands in for nuntius-edge: it checks the fixed request
// contract and answers with a scripted verdict, raw body or status.
type adapterPeer struct {
	mu           sync.Mutex
	raw          []byte
	status       int
	wantPassword string
	requests     int
	err          string
	stall        <-chan struct{}
	failVerdict  string
}

func (s *adapterPeer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	if s.stall != nil {
		done := s.stall
		s.mu.Unlock()
		select {
		case <-done:
		case <-r.Context().Done():
		}
		s.mu.Lock()
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	if err != nil || len(raw) > 4096 {
		s.err = "request body bound"
	}
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil {
		s.err = "invalid request JSON"
	}
	lookup := body["protocol"] == "lmtp"
	path := "/v1/auth"
	fields := 4
	if lookup {
		path = "/v1/lookup"
		fields = 3
	}
	if r.Method != "POST" || r.Host != "nuntius-edge.invalid" || r.URL.Path != path || r.Header.Get("Content-Type") != "application/json" || body["version"] != float64(1) || len(body) != fields {
		s.err = "wrong fixed request contract"
	}
	good := lookup
	if !lookup {
		encoded, ok := body["password_b64"].(string)
		decoded, e := base64.StdEncoding.Strict().DecodeString(encoded)
		if !ok || e != nil || base64.StdEncoding.EncodeToString(decoded) != encoded {
			s.err = "noncanonical password base64"
		}
		good = string(decoded) == s.wantPassword
	}
	response := map[string]any{"version": 1, "verdict": s.failVerdict, "user": "", "generation": "18446744073709551615"}
	if good {
		response["verdict"] = "ok"
		response["user"] = strings.ToLower(body["user"].(string))
		if body["protocol"] != "smtp" {
			offset := map[string]int{"imap": 0, "pop3": 1, "lmtp": 2}[body["protocol"].(string)]
			response["proxy"] = map[string]any{"host": "s1.store.nuntius.internal", "hostip": "172.30.1.2", "port": 20000 + offset, "master": "nuntius-master", "pass": base64.RawURLEncoding.EncodeToString(make([]byte, 32))}
		}
	}
	if s.raw != nil {
		raw = s.raw
	} else {
		raw, _ = json.Marshal(response)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Connection", "close")
	w.WriteHeader(s.status)
	_, _ = w.Write(raw)
}

// TestDovecotAdapter runs the shipped Lua in nuntius-dovecot against a
// scripted peer: request contract, input guards, password bytes, SASL, the
// LMTP credential, every response-schema and route refusal, transport
// failures and the failure classes (plan tests 2 and 6).
func TestDovecotAdapter(t *testing.T) {
	dovecotImage(t)
	ipc := t.TempDir()
	if err := os.Chmod(ipc, 0o750); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(ipc, "auth.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(filepath.Join(ipc, "auth.sock"), 0660); err != nil {
		t.Fatal(err)
	}
	peer := &adapterPeer{status: 200, wantPassword: "short", failVerdict: "auth_failed"}
	srv := &http.Server{Handler: peer, ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	// PLAIN itself rejects embedded NUL, so independently drive the loaded
	// production verify function with exact bytes through this fixture wrapper.
	// Only this test's group is shared with Dovecot: the runner's uid may be
	// 1001, and the peer's socket parent is the test's own directory.
	p := startDovecotWith(t, ipc, append(productionLua(t), []byte(`
local production_verify = auth_password_verify
function auth_password_verify(req, pass)
  if req.user == "guardnul@example.test" then pass = "short" .. string.char(0) .. "tail" end
  if req.user == "guardempty@example.test" then pass = "" end
  if req.user == "guardlarge@example.test" then pass = string.rep("x", 1025) end
  return production_verify(req, pass)
end
`+credentialCheck)...), adapterConfig, strconv.Itoa(os.Getgid()))
	t.Run("input-guards", func(t *testing.T) {
		p := &dovecotProbe{t: t, name: p.name}
		for _, item := range []struct{ user, pw string }{{"guardnul@example.test", "short\x00tail"}, {"guardempty@example.test", ""}, {"guardlarge@example.test", strings.Repeat("x", 1025)}} {
			peer.mu.Lock()
			peer.wantPassword = item.pw
			before := peer.requests
			peer.mu.Unlock()
			p.auth("test", "smtp", item.user, "synthetic", 77)
			peer.mu.Lock()
			after := peer.requests
			peer.mu.Unlock()
			if after != before {
				t.Fatal("invalid password reached HTTP")
			}
		}
	})
	t.Run("password-bytes", func(t *testing.T) {
		p := &dovecotProbe{t: t, name: p.name}
		for _, protocol := range []string{"imap", "pop3", "smtp"} {
			for _, pw := range []string{"short", "päss🔐", strings.Repeat("x", 1024)} {
				peer.mu.Lock()
				peer.wantPassword = pw
				peer.mu.Unlock()
				out := p.auth("test", protocol, "probe@example.test", pw, 0)
				if protocol == "smtp" {
					for _, key := range []string{"proxy", "master", "pass=", "password=", "nopassword", "host="} {
						if strings.Contains(out, key) {
							t.Fatalf("SMTP exposed %s", key)
						}
					}
				} else if !strings.Contains(out, "proxy") {
					t.Fatal("missing proxy result")
				}
				p.auth("test", protocol, "probe@example.test", "wrong", 77)
			}
		}
	})
	peer.mu.Lock()
	peer.wantPassword = "short"
	peer.mu.Unlock()
	t.Run("sasl", func(t *testing.T) {
		p := &dovecotProbe{t: t, name: p.name}
		p.auth("login", "smtp", "probe@example.test", "short", 0)
		p.auth("login", "smtp", "probe@example.test", "wrong", 77)
		for _, pw := range []string{"short", "short\x00tail", "", strings.Repeat("x", 1025)} {
			want := "failed"
			if pw == "short" {
				want = "ok"
			}
			out, code := docker(t, "exec", p.name, "/probe", "-mode", "sasl", "-user", "probe@example.test", "-password-b64", base64.StdEncoding.EncodeToString([]byte(pw)), "-phase", want)
			if code != 0 {
				t.Fatal(out)
			}
		}
	})
	t.Run("lmtp-credential", func(t *testing.T) {
		p := &dovecotProbe{t: t, name: p.name}
		out := p.auth("lookup", "lmtp", "probe@example.test", "", 0)
		f := fields(out)
		if _, bad := f["nopassword"]; bad || f["fixture_credential"] != "plain-master" || f["port"] != "20002" || f["proxy"] == "" || f["master"] != "nuntius-master" || len(f["pass"]) != 43 {
			t.Fatalf("incomplete LMTP lookup: %s", out)
		}
	})
	t.Run("verdicts", func(t *testing.T) {
		p := &dovecotProbe{t: t, name: p.name}
		// tempfail stays temporary on every protocol; auth_failed refuses a
		// login (77) but an LMTP lookup stays temporary (R-EDGE-UNKNOWN-4XX).
		peer.mu.Lock()
		peer.wantPassword = "other"
		peer.failVerdict = "tempfail"
		peer.mu.Unlock()
		for _, protocol := range []string{"imap", "pop3", "smtp"} {
			p.auth("test", protocol, "probe@example.test", "short", 75)
		}
		peer.mu.Lock()
		peer.failVerdict = "auth_failed"
		peer.raw = []byte(`{"version":1,"verdict":"auth_failed","user":"","generation":"1"}`)
		peer.mu.Unlock()
		p.auth("lookup", "lmtp", "unknown@example.test", "", 75)
		peer.mu.Lock()
		peer.raw = nil
		peer.wantPassword = "short"
		peer.mu.Unlock()
	})
	base := `{"version":1,"verdict":"ok","user":"probe@example.test","generation":"1"}`
	cases := map[string]string{
		"unknown": strings.Replace(base, "{", `{"extra":1,`, 1), "wrong-version": strings.Replace(base, `"version":1`, `"version":2`, 1),
		"string-version": strings.Replace(base, `"version":1`, `"version":"1"`, 1), "missing": strings.Replace(base, `,"generation":"1"`, "", 1),
		"duplicate": strings.Replace(base, "{", `{"version":2,`, 1), "escaped-duplicate": strings.Replace(base, "{", `{"\u0076ersion":2,`, 1),
		"fraction": strings.Replace(base, `"version":1`, `"version":1.0`, 1), "null": strings.Replace(base, `"generation":"1"`, `"generation":null`, 1),
		"array": "[]", "trailing": base + "{}", "overflow": strings.Replace(base, `"generation":"1"`, `"generation":"18446744073709551616"`, 1),
		"zero": strings.Replace(base, `"generation":"1"`, `"generation":"0"`, 1), "leading-zero": strings.Replace(base, `"generation":"1"`, `"generation":"01"`, 1),
		"number": strings.Replace(base, `"generation":"1"`, `"generation":1`, 1), "wrong-user": strings.Replace(base, "probe@", "other@", 1),
		"verdict": strings.Replace(base, `"ok"`, `"accepted"`, 1), "smtp-proxy": strings.Replace(base, "{", `{"proxy":{},`, 1),
		"failure-user": strings.Replace(base, `"ok"`, `"auth_failed"`, 1), "large": base + strings.Repeat(" ", 8192), "noncanonical": strings.Replace(base, "probe@", "PROBE@", 1), "invalid": "{",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			peer.mu.Lock()
			peer.raw = []byte(raw)
			peer.mu.Unlock()
			(&dovecotProbe{t: t, name: p.name}).auth("test", "smtp", "probe@example.test", "short", 75)
		})
	}
	route := map[string]any{"host": "s1.store.nuntius.internal", "hostip": "172.30.1.2", "port": 20000, "master": "nuntius-master", "pass": base64.RawURLEncoding.EncodeToString(make([]byte, 32))}
	for name, change := range map[string]func(map[string]any){
		"host":               func(p map[string]any) { p["host"] = "UPPER.invalid" },
		"public-ip":          func(p map[string]any) { p["hostip"] = "8.8.8.8" },
		"noncanonical-ip":    func(p map[string]any) { p["hostip"] = "172.030.1.2" },
		"port-offset":        func(p map[string]any) { p["port"] = 20001 },
		"port-range":         func(p map[string]any) { p["port"] = 30000 },
		"port-type":          func(p map[string]any) { p["port"] = "20000" },
		"master":             func(p map[string]any) { p["master"] = "other" },
		"credential-length":  func(p map[string]any) { p["pass"] = "short" },
		"credential-padbits": func(p map[string]any) { p["pass"] = strings.Repeat("A", 42) + "B" },
		"unknown":            func(p map[string]any) { p["nopassword"] = "y" },
		"missing":            func(p map[string]any) { delete(p, "hostip") },
	} {
		t.Run("proxy-"+name, func(t *testing.T) {
			copy := make(map[string]any, len(route))
			for k, v := range route {
				copy[k] = v
			}
			change(copy)
			raw, _ := json.Marshal(map[string]any{"version": 1, "verdict": "ok", "user": "probe@example.test", "generation": "1", "proxy": copy})
			peer.mu.Lock()
			peer.raw = raw
			peer.mu.Unlock()
			(&dovecotProbe{t: t, name: p.name}).auth("test", "imap", "probe@example.test", "short", 75)
		})
	}
	t.Run("transport-lookup-refusal", func(t *testing.T) {
		p := &dovecotProbe{t: t, name: p.name}
		peer.mu.Lock()
		peer.raw = nil
		peer.status = 503
		peer.mu.Unlock()
		p.auth("test", "smtp", "probe@example.test", "short", 75)
		peer.mu.Lock()
		peer.status = 302
		peer.mu.Unlock()
		p.auth("test", "smtp", "probe@example.test", "short", 75)
		peer.mu.Lock()
		peer.status = 200
		before := peer.requests
		peer.mu.Unlock()
		for _, protocol := range []string{"imap", "pop3", "smtp"} {
			p.auth("lookup", protocol, "probe@example.test", "", 75)
		}
		peer.mu.Lock()
		defer peer.mu.Unlock()
		if peer.requests != before {
			t.Fatal("unsupported lookup reached HTTP")
		}
	})
	t.Run("response-timeout", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		peer.mu.Lock()
		peer.raw = nil
		peer.status = 200
		peer.stall = release
		peer.mu.Unlock()
		(&dovecotProbe{t: t, name: p.name}).auth("test", "smtp", "probe@example.test", "short", 75)
		peer.mu.Lock()
		peer.stall = nil
		peer.mu.Unlock()
	})
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if peer.err != "" {
		t.Fatal(peer.err)
	}
	// Every temporary failure names its class, never a user, password or
	// payload.
	logs := must(t, "logs", p.name)
	for _, class := range []string{"schema", "verdict", "http503"} {
		if !strings.Contains(logs, "nuntius: temporarily unavailable ("+class+")") {
			t.Errorf("no %s failure class logged", class)
		}
	}
	for _, line := range strings.Split(logs, "\n") {
		if _, detail, ok := strings.Cut(line, "nuntius: temporarily unavailable ("); ok {
			if class, _, _ := strings.Cut(detail, ")"); strings.ContainsAny(class, "@ =") || len(class) > 12 {
				t.Errorf("failure class carries data: %q", line)
			}
		}
		for _, secret := range []string{"short", base64.RawURLEncoding.EncodeToString(make([]byte, 32))} {
			if strings.Contains(line, secret) {
				t.Errorf("Dovecot logged a password or credential: %q", line)
			}
		}
	}
}

// Without nuntius-edge (no socket), every login and lookup is a temporary
// failure (http9xxx), never a refusal or a success.
func TestDovecotAdapterWithoutService(t *testing.T) {
	dovecotImage(t)
	ipc := t.TempDir()
	if err := os.Chmod(ipc, 0o750); err != nil {
		t.Fatal(err)
	}
	p := startDovecotWith(t, ipc, productionLua(t), adapterConfig, strconv.Itoa(os.Getgid()))
	for _, protocol := range []string{"imap", "pop3", "smtp"} {
		p.auth("test", protocol, "one@example.test", "short", 75)
	}
	p.auth("lookup", "lmtp", "one@example.test", "", 75)
	// A SASL client (Postfix) gets FAIL with code=temp_fail, not a refusal.
	if out, code := docker(t, "exec", p.name, "/probe", "-mode", "sasl", "-phase", "tempfail"); code != 0 {
		t.Fatal(out)
	}
	if logs := must(t, "logs", p.name); !strings.Contains(logs, "nuntius: temporarily unavailable (http900") {
		t.Fatalf("missing transport failure class: %s", logs)
	}
}
