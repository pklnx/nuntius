package dovecotapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/testwait"
)

// testKey is built at run time: a hex literal looks like a leaked key to the
// secret scan.
var testKey = strings.Repeat("a5", 32)

// fake is a doveadm HTTP API on a Unix socket. answer gets the request's tag
// and returns the raw HTTP answer; nil leaves the connection open and silent.
type fake struct {
	path     string
	requests chan []byte
}

var tagPattern = regexp.MustCompile(`"(k[0-9a-f]{24})"\]\]$`)

func newFake(t *testing.T, mode os.FileMode, answer func(tag string) []byte) *fake {
	t.Helper()
	dir, err := os.MkdirTemp("", "k39")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f := &fake{path: filepath.Join(dir, "doveadm.sock"), requests: make(chan []byte, 16)}
	l, err := net.Listen("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.path, mode); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				req, err := http.ReadRequest(r)
				if err != nil {
					return
				}
				var body bytes.Buffer
				_, _ = body.ReadFrom(req.Body)
				var head bytes.Buffer
				_ = req.Header.Write(&head)
				f.requests <- append(append([]byte(req.Proto+"\n"), head.Bytes()...), body.Bytes()...)
				tag := ""
				if m := tagPattern.FindSubmatch(body.Bytes()); m != nil {
					tag = string(m[1])
				}
				a := answer(tag)
				if a == nil {
					<-done
					return
				}
				_, _ = c.Write(a)
			}()
		}
	}()
	return f
}

func ok(body string) []byte {
	return []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body)
}

func client(t *testing.T, f *fake, r Role) *Client {
	t.Helper()
	c, err := New(f.path, testKey, r)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReloadExactResponseAndRequest(t *testing.T) {
	f := newFake(t, 0o660, func(tag string) []byte { return ok(`[["doveadmResponse",[],"` + tag + `"]]`) })
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	if err := client(t, f, Store).Reload(ctx); err != nil {
		t.Fatal(err)
	}
	req := string(<-f.requests)
	// HTTP/1.1, the exact key, and never "Connection: close" (2.4.5 does not
	// answer a refused request that carries it).
	if !strings.HasPrefix(req, "HTTP/1.1\n") || !strings.Contains(req, "Authorization: X-Dovecot-API "+base64.StdEncoding.EncodeToString([]byte(testKey))) {
		t.Fatalf("request:\n%s", req)
	}
	for _, h := range []string{"Connection", "Accept-Encoding", "Proxy"} {
		if strings.Contains(req, h) {
			t.Fatalf("request carries %s:\n%s", h, req)
		}
	}
	if !strings.HasSuffix(req, `[["reload",{},"`+tagPattern.FindStringSubmatch(req)[1]+`"]]`) {
		t.Fatalf("body: %s", req)
	}
}

// Counter-proof row: accepting an HTTP 200 error tuple fails "error-tuple-200".
func TestStrictResponses(t *testing.T) {
	cases := map[string]struct {
		answer func(tag string) []byte
		want   error
	}{
		"error-tuple-200": {func(tag string) []byte { return ok(`[["error",{"type":"unknownMethod","exitCode":0},"` + tag + `"]]`) }, &CommandError{}},
		"error-unauthorized-200": {func(tag string) []byte {
			return ok(`[["error",{"type":"unAuthorized","exitCode":0},"` + tag + `"]]`)
		}, &CommandError{}},
		"other-tag": {func(string) []byte { return ok(`[["doveadmResponse",[],"k000000000000000000000000"]]`) }, ErrProtocol},
		"two-tuples": {func(tag string) []byte {
			return ok(`[["doveadmResponse",[],"` + tag + `"],["doveadmResponse",[],"` + tag + `"]]`)
		}, ErrProtocol},
		"no-tuple":       {func(string) []byte { return ok(`[]`) }, ErrProtocol},
		"short-tuple":    {func(tag string) []byte { return ok(`[["doveadmResponse","` + tag + `"]]`) }, ErrProtocol},
		"unknown-kind":   {func(tag string) []byte { return ok(`[["doveadmResult",[],"` + tag + `"]]`) }, ErrProtocol},
		"trailing":       {func(tag string) []byte { return ok(`[["doveadmResponse",[],"` + tag + `"]]x`) }, ErrProtocol},
		"not-json":       {func(string) []byte { return ok(`OK`) }, ErrProtocol},
		"data-not-empty": {func(tag string) []byte { return ok(`[["doveadmResponse",[{"x":"1"}],"` + tag + `"]]`) }, ErrProtocol},
		"error-no-type":  {func(tag string) []byte { return ok(`[["error",{},"` + tag + `"]]`) }, ErrProtocol},
		"error-type-ctl": {func(tag string) []byte { return ok(`[["error",{"type":"un\u001bAuth"},"` + tag + `"]]`) }, ErrProtocol},
		"error-type-spc": {func(tag string) []byte { return ok(`[["error",{"type":"un Auth"},"` + tag + `"]]`) }, ErrProtocol},
		"status-401": {func(string) []byte {
			return []byte("HTTP/1.1 401 Authentication required\r\nContent-Length: 0\r\nWWW-Authenticate: X-Dovecot-API\r\n\r\n")
		}, ErrUnauthorized},
		"status-500": {func(string) []byte { return []byte("HTTP/1.1 500 Internal\r\nContent-Length: 0\r\n\r\n") }, ErrProtocol},
		"redirect": {func(string) []byte {
			return []byte("HTTP/1.1 302 Found\r\nLocation: http://x/\r\nContent-Length: 0\r\n\r\n")
		}, ErrProtocol},
		"compressed": {func(tag string) []byte {
			return bytes.Replace(ok(`[["doveadmResponse",[],"`+tag+`"]]`), []byte("\r\n\r\n"), []byte("\r\nContent-Encoding: gzip\r\n\r\n"), 1)
		}, ErrProtocol},
		"oversize": {func(string) []byte { return ok(`[["doveadmResponse",[],"` + strings.Repeat("x", MaxBody) + `"]]`) }, ErrTooLarge},
		"long-header": {func(string) []byte {
			return []byte("HTTP/1.1 200 OK\r\nX: " + strings.Repeat("x", MaxBody+2*maxHeader) + "\r\n\r\n")
		}, ErrUnavailable},
		"not-http":  {func(string) []byte { return []byte("* OK IMAP\r\n") }, ErrUnavailable},
		"truncated": {func(string) []byte { return []byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n[[") }, ErrUnavailable},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFake(t, 0o660, tc.answer)
			ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
			defer cancel()
			err := client(t, f, Store).Reload(ctx)
			var ce, want *CommandError
			if errors.As(tc.want, &want) {
				if !errors.As(err, &ce) || ce.Type == "" {
					t.Fatalf("error tuple accepted: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSilentServerIsBounded(t *testing.T) {
	f := newFake(t, 0o660, func(string) []byte { return nil })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	c := client(t, f, Edge)
	go func() { done <- c.Reload(ctx) }()
	<-f.requests
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(testwait.Limit(t)):
		t.Fatal("request outlived its context")
	}
}

func TestSocketChecks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	f := newFake(t, 0o666, func(tag string) []byte { return ok(`[["doveadmResponse",[],"` + tag + `"]]`) })
	if err := client(t, f, Edge).Reload(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("world-accessible socket used: %v", err)
	}
	link := filepath.Join(filepath.Dir(f.path), "link.sock")
	if err := os.Chmod(f.path, 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.path, link); err != nil {
		t.Fatal(err)
	}
	c, err := New(link, testKey, Edge)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Reload(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("symlink followed: %v", err)
	}
	// The cause stays wrapped under the sentinel.
	gone, err := New(filepath.Join(filepath.Dir(f.path), "absent.sock"), testKey, Edge)
	if err != nil {
		t.Fatal(err)
	}
	if err := gone.Reload(ctx); !errors.Is(err, ErrUnavailable) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing socket: %v", err)
	}
	for name, args := range map[string][3]string{
		"relative":  {"doveadm.sock", testKey, "edge"},
		"unclean":   {"/run/x/../doveadm.sock", testKey, "edge"},
		"long":      {"/" + strings.Repeat("x", 120), testKey, "edge"},
		"no-key":    {"/run/doveadm.sock", "", "edge"},
		"short-key": {"/run/doveadm.sock", testKey[:62], "edge"},
		"upper-key": {"/run/doveadm.sock", strings.ToUpper(testKey), "edge"},
		"role":      {"/run/doveadm.sock", testKey, "filter"},
	} {
		if _, err := New(args[0], args[1], Role(args[2])); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s accepted", name)
		}
	}
}

func whoAnswer(rows int) func(string) []byte {
	return func(tag string) []byte {
		var b strings.Builder
		b.WriteString(`[["doveadmResponse",[`)
		for i := range rows {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"username":"u%d@example.test","service":"imap-login","pid":"%d","ip":"192.0.2.%d","dest_ip":"10.1.0.20"}`, i, 100+i, i%250+1)
		}
		b.WriteString(`],"` + tag + `"]]`)
		return ok(b.String())
	}
}

// Counter-proof row: accepting a who of 1025 rows on the edge fails here.
func TestWhoRowAndByteCaps(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	for _, tc := range []struct {
		role Role
		rows int
		want error
	}{{Edge, EdgeWhoRows, nil}, {Edge, EdgeWhoRows + 1, ErrTooLarge}, {Store, StoreWhoRow, nil}, {Store, StoreWhoRow + 1, ErrTooLarge}} {
		f := newFake(t, 0o660, whoAnswer(tc.rows))
		rows, err := client(t, f, tc.role).Who(ctx)
		if !errors.Is(err, tc.want) || (tc.want == nil && len(rows) != tc.rows) {
			t.Fatalf("%s %d rows: %d %v", tc.role, tc.rows, len(rows), err)
		}
		if tc.want == nil {
			if req := string(<-f.requests); !strings.Contains(req, `[["who",{"separateConnections":true},"k`) {
				t.Fatalf("who request: %s", req)
			}
			if rows[3] != (Session{Username: "u3@example.test", Service: "imap-login", PID: 103, IP: mustAddr("192.0.2.4"), DestIP: mustAddr("10.1.0.20")}) {
				t.Fatalf("row: %+v", rows[3])
			}
		}
	}
	big := func(tag string) []byte {
		row := `{"username":"` + strings.Repeat("a", 300) + `@example.test","service":"imap","pid":"1"},`
		return ok(`[["doveadmResponse",[` + strings.Repeat(row, MaxWhoBody/len(row)) + `{"username":"u","service":"imap","pid":"1"}],"` + tag + `"]]`)
	}
	f := newFake(t, 0o660, big)
	if _, err := client(t, f, Edge).Who(ctx); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("who above %d bytes: %v", MaxWhoBody, err)
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestWhoRefusesUnexpectedRows(t *testing.T) {
	for name, rows := range map[string]string{
		"extra-column": `[{"username":"u@example.test","service":"imap","pid":"1","guid":"x"}]`,
		"no-username":  `[{"service":"imap","pid":"1"}]`,
		"space-user":   `[{"username":"u ser","service":"imap","pid":"1"}]`,
		"control-user": `[{"username":"u\u0000","service":"imap","pid":"1"}]`,
		"zero-pid":     `[{"username":"u","service":"imap","pid":"0"}]`,
		"padded-pid":   `[{"username":"u","service":"imap","pid":"01"}]`,
		"number-pid":   `[{"username":"u","service":"imap","pid":1}]`,
		"bad-ip":       `[{"username":"u","service":"imap","pid":"1","ip":"300.1.1.1"}]`,
		"zone-ip":      `[{"username":"u","service":"imap","pid":"1","ip":"fe80::1%eth0"}]`,
		"not-list":     `{"username":"u"}`,
		"nested":       `[[{"username":"u","service":"imap","pid":"1"}]]`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseWho(json.RawMessage(rows), EdgeWhoRows); !errors.Is(err, ErrProtocol) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
	got, err := parseWho(json.RawMessage(`[{"username":"u@example.test","service":"lmtp","pid":"7","ip":"","dest_ip":""}]`), StoreWhoRow)
	if err != nil || len(got) != 1 || got[0].IP.IsValid() {
		t.Fatalf("store LMTP row without ip: %+v %v", got, err)
	}
}

func TestProxyKick(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	f := newFake(t, 0o660, func(tag string) []byte { return ok(`[["doveadmResponse",[{"count":"3"}],"` + tag + `"]]`) })
	c := client(t, f, Edge)
	n, err := c.ProxyKick(ctx, []string{"a@example.test", "b.c@example.test"}, netip.Addr{})
	if err != nil || n != 3 {
		t.Fatalf("kick: %d %v", n, err)
	}
	if req := string(<-f.requests); !strings.Contains(req, `[["proxyKick",{"mask":["a@example.test","b.c@example.test"]},"k`) {
		t.Fatalf("kick request: %s", req)
	}
	// A mask character or an unsafe name never reaches the API.
	many := make([]string, MaxKickBatch+1)
	for i := range many {
		many[i] = fmt.Sprintf("u%d@example.test", i)
	}
	for name, users := range map[string][]string{
		"star": {"*"}, "question": {"a?@example.test"}, "suffix-star": {"a@example.*"}, "space": {"a b@example.test"},
		"empty-name": {""}, "address": {"192.0.2.1"}, "prefix": {"0.0.0.0/1"}, "address6": {"2001:db8::1"}, "none": {}, "batch": many, "control": {"a\n@example.test"},
	} {
		if _, err := c.ProxyKick(ctx, users, netip.Addr{}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s sent: %v", name, err)
		}
	}
	// A store client never kicks: refused before any I/O.
	if _, err := client(t, f, Store).ProxyKick(ctx, []string{"a@example.test"}, netip.Addr{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("store kick sent: %v", err)
	}
	select {
	case req := <-f.requests:
		t.Fatalf("refused kick reached the API: %s", req)
	default:
	}
	for name, body := range map[string]string{
		"no-count": `[{}]`, "two": `[{"count":"1"},{"count":"1"}]`, "negative": `[{"count":"-1"}]`, "number": `[{"count":1}]`,
	} {
		f := newFake(t, 0o660, func(tag string) []byte { return ok(`[["doveadmResponse",` + body + `,"` + tag + `"]]`) })
		if _, err := client(t, f, Edge).ProxyKick(ctx, []string{"a@example.test"}, netip.Addr{}); !errors.Is(err, ErrProtocol) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
}

// Counter-proof row: an API key in a log line or error fails this test.
func TestKeyNeverPrinted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	encoded := base64.StdEncoding.EncodeToString([]byte(testKey))
	answers := []func(string) []byte{
		func(string) []byte {
			return []byte("HTTP/1.1 401 Authentication required\r\nContent-Length: 0\r\n\r\n")
		},
		func(tag string) []byte { return ok(`[["error",{"type":"unAuthorized","exitCode":0},"` + tag + `"]]`) },
		func(string) []byte { return ok(`garbage`) },
	}
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	for _, a := range answers {
		f := newFake(t, 0o660, a)
		c := client(t, f, Edge)
		err := c.Reload(ctx)
		log.Error("reload", "client", c, "err", err)
		fmt.Fprintf(&out, "%v %+v %#v %s %q %v\n", c, c, c, c, c, err)
	}
	if _, err := (&Client{socket: "/nonexistent/doveadm.sock", key: testKey, maxRows: 1, dial: (&Client{socket: "/nonexistent/doveadm.sock"}).dialSocket}).Who(ctx); err != nil {
		fmt.Fprintf(&out, "%v\n", err)
	}
	// The pointer that carries the key in nuntius.conf prints without it too.
	ptr := dovecotset.Pointer{Role: dovecotset.Edge, Set: 1, APIKey: testKey, Marker: strings.Repeat("0", 32)}
	log.Error("pointer", "pointer", ptr, "ref", &ptr)
	fmt.Fprintf(&out, "%v %+v %#v %s %q %v %+v\n", ptr, ptr, ptr, ptr, ptr, &ptr, []dovecotset.Pointer{ptr})
	if !strings.Contains(out.String(), "dovecotset.Pointer{") {
		t.Fatalf("pointer not printed at all:\n%s", out.String())
	}
	if strings.Contains(out.String(), testKey) || strings.Contains(out.String(), encoded) {
		t.Fatalf("key printed:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "dovecotapi.Client{") {
		t.Fatalf("client not printed at all:\n%s", out.String())
	}
}

func TestParseGreeting(t *testing.T) {
	const tt, ss = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	good := map[string]string{
		"capability": "* OK [CAPABILITY IMAP4rev1 LOGIN-REFERRALS ID ENABLE IDLE SASL-IR LITERAL+ AUTH=PLAIN] Nuntius ready " + tt + " " + ss + "\r\n",
		"plain":      "* OK Nuntius ready " + tt + " " + ss + "\r\n",
	}
	for name, line := range good {
		g, err := parseGreeting([]byte(line))
		if err != nil || g != (Greeting{Marker: tt, Start: ss}) {
			t.Fatalf("%s: %+v %v", name, g, err)
		}
	}
	if _, err := parseGreeting([]byte("* OK Waiting for authentication process to respond..\r\n")); !errors.Is(err, ErrNotYet) {
		t.Fatalf("waiting greeting: %v", err)
	}
	for name, line := range map[string]string{
		"dovecot-default": "* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n",
		"no-start":        "* OK Nuntius ready " + tt + "\r\n",
		"literal-env":     "* OK Nuntius ready " + tt + " %{env:NUNTIUS_START}\r\n",
		"upper":           "* OK Nuntius ready " + strings.ToUpper(tt) + " " + ss + "\r\n",
		"extra":           "* OK Nuntius ready " + tt + " " + ss + " x\r\n",
		"bye":             "* BYE Nuntius ready " + tt + " " + ss + "\r\n",
		"no-crlf":         "* OK Nuntius ready " + tt + " " + ss + "\n",
		"open-code":       "* OK [CAPABILITY IMAP4rev1 Nuntius ready " + tt + " " + ss + "\r\n",
		"other-code":      "* OK [ALERT] Nuntius ready " + tt + " " + ss + "\r\n",
	} {
		if _, err := parseGreeting([]byte(line)); !errors.Is(err, ErrProtocol) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
}

func TestProbeGreetingBounded(t *testing.T) {
	const tt, ss = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	for name, tc := range map[string]struct {
		send string
		want error
	}{
		"ready":    {"* OK Nuntius ready " + tt + " " + ss + "\r\n", nil},
		"waiting":  {"* OK Waiting for authentication process to respond..\r\n", ErrNotYet},
		"overlong": {"* OK " + strings.Repeat("x", 2*maxGreeting) + "\r\n", ErrUnavailable},
		"silent":   {"", ErrUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			server, peer := net.Pipe()
			defer peer.Close()
			logout := make(chan string, 1)
			go func() {
				if tc.send != "" {
					_, _ = peer.Write([]byte(tc.send))
					b := make([]byte, 64)
					n, _ := peer.Read(b)
					logout <- string(b[:n])
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
			defer cancel()
			dialed := make(chan struct{})
			if tc.send == "" {
				// The silent server: cancelling the dialed probe ends it.
				go func() { <-dialed; cancel() }()
			}
			g, err := ProbeGreeting(ctx, func(context.Context) (net.Conn, error) { close(dialed); return server, nil })
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %+v %v", g, err)
			}
			if tc.want == nil {
				if g.Marker != tt || g.Start != ss || <-logout != "k LOGOUT\r\n" {
					t.Fatalf("greeting %+v", g)
				}
			}
		})
	}
}

// TestProxyKickMasks: users and one full-length prefix in one mask, the
// address as who gave it.
// Counter-proof rows: Unmap() on the address fails "mapped"; a mask without
// the prefix fails "pair".
func TestProxyKickMasks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	f := newFake(t, 0o660, func(tag string) []byte { return ok(`[["doveadmResponse",[{"count":"1"}],"` + tag + `"]]`) })
	c := client(t, f, Edge)
	for name, tc := range map[string]struct {
		users []string
		ip    string
		want  string
	}{
		"pair":    {[]string{"a@example.test", "b@example.test"}, "192.0.2.7", `["a@example.test","b@example.test","192.0.2.7/32"]`},
		"ip-only": {nil, "192.0.2.7", `["192.0.2.7/32"]`},
		"v6":      {[]string{"a@example.test"}, "2001:db8::7", `["a@example.test","2001:db8::7/128"]`},
		"mapped":  {[]string{"a@example.test"}, "::ffff:192.0.2.7", `["a@example.test","::ffff:192.0.2.7/128"]`},
	} {
		if _, err := c.ProxyKick(ctx, tc.users, netip.MustParseAddr(tc.ip)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if req := string(<-f.requests); !strings.Contains(req, `{"mask":`+tc.want+`}`) {
			t.Fatalf("%s: %s", name, req)
		}
	}
	if _, err := c.ProxyKick(ctx, nil, netip.MustParseAddr("fe80::1%eth0")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zone sent: %v", err)
	}
}

// TestStop: a dropped connection is ErrUnavailable (sent), a refusal is told
// apart, and a store client sends nothing.
// Counter-proof row: a Stop open to the store role fails this test.
func TestStop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	dropped := newFake(t, 0o660, func(string) []byte { return []byte{} })
	if err := client(t, dropped, Edge).Stop(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("dropped connection: %v", err)
	}
	if req := string(<-dropped.requests); !strings.Contains(req, `[["stop",{},"k`) {
		t.Fatalf("stop request: %s", req)
	}
	refused := newFake(t, 0o660, func(tag string) []byte {
		return ok(`[["error",{"type":"unAuthorized","exitCode":0},"` + tag + `"]]`)
	})
	var ce *CommandError
	if err := client(t, refused, Edge).Stop(ctx); !errors.As(err, &ce) || ce.Type != "unAuthorized" {
		t.Fatalf("refused stop: %v", err)
	}
	<-refused.requests
	if err := client(t, refused, Store).Stop(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("store stop: %v", err)
	}
	select {
	case req := <-refused.requests:
		t.Fatalf("store stop reached the API: %s", req)
	default:
	}
}
