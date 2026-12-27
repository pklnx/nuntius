package edge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

func pointer[T any](v T) *T { return &v }

type testClock struct {
	signal testwait.Signal
	mu     sync.Mutex
	now    time.Time
	timers []*testTimer
	looks  int // until the jump
	then   time.Time
}
type testTimer struct {
	c       *testClock
	due     time.Time
	f       func()
	stopped bool
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.looks > 0 {
		if c.looks--; c.looks == 0 {
			c.now = c.then
		}
	}
	return c.now
}

// jump sets the clock to then at the n-th look at it from now on, and reports
// whether an earlier jump was still to come.
func (c *testClock) jump(n int, then time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	waiting := c.looks > 0
	c.looks, c.then = n, then
	return waiting
}
func (c *testClock) AfterFunc(d time.Duration, f func()) edgereplica.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &testTimer{c: c, due: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	c.signal.Notify()
	return t
}
func (t *testTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := !t.stopped
	t.stopped = true
	return was
}
func (c *testClock) set(now time.Time) {
	c.mu.Lock()
	c.now = now
	var callbacks []func()
	for _, t := range c.timers {
		if !t.stopped && !now.Before(t.due) {
			t.stopped = true
			callbacks = append(callbacks, t.f)
		}
	}
	c.mu.Unlock()
	for _, f := range callbacks {
		f()
	}
}

type edgeFixture struct {
	s      *service
	l      *edgereplica.Loader
	id     edgereplica.Identity
	p      edgereplica.Payload
	anchor *pki.Anchor
	clock  *testClock
}

// storedHash is a stored password hash that is cheap to check.
func storedHash(pw string) string {
	digest := sha256.Sum256([]byte(pw + "salt"))
	return "{SSHA256}" + base64.StdEncoding.EncodeToString(append(digest[:], []byte("salt")...))
}

func newFixture(t *testing.T) *edgeFixture {
	t.Helper()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	id := edgereplica.Identity{DeploymentID: strings.Repeat("ab", 16), EdgeServerID: 1, EdgeGateIP: "172.30.1.2"}
	deployment, _ := hex.DecodeString(id.DeploymentID)
	a, err := pki.NewAnchor(pki.AnchorStoreClient, deployment, now)
	if err != nil {
		t.Fatal(err)
	}
	p := edgereplica.Payload{
		Groups:       []edgereplica.Group{{ID: 1, Name: "one"}, {ID: 2, Name: "two"}},
		Domains:      []edgereplica.Domain{{ID: 1, GroupID: 1, Name: "example.test", Active: true}, {ID: 2, GroupID: 2, Name: "other.test", Active: true}},
		AliasDomains: []edgereplica.AliasDomain{{ID: 1, Name: "alias.test", DomainID: 1, Active: true}},
		Stores:       []edgereplica.Store{{ID: 1, ServerID: 1, GateName: "store-one", GateIPv4: pointer("10.20.0.1"), EgressPort: pointer(20000), State: "active"}},
		Mailboxes: []edgereplica.Mailbox{
			{ID: 1, DomainID: 1, LocalPart: "one", StoreID: 1, PasswordHash: storedHash("päss"), IMAP: true, POP3: true, SMTP: true, State: "active"},
			{ID: 2, DomainID: 1, LocalPart: "disabled", StoreID: 1, PasswordHash: storedHash("päss"), IMAP: true, POP3: true, SMTP: true, State: "disabled"},
			{ID: 3, DomainID: 2, LocalPart: "other", StoreID: 1, PasswordHash: storedHash("päss"), IMAP: true, POP3: true, SMTP: true, State: "active"},
		},
		Aliases: []edgereplica.Alias{{ID: 1, DomainID: 1, LocalPart: pointer("list"), Active: true, Targets: []int64{1}}, {ID: 2, DomainID: 1, LocalPart: pointer("inactive"), Active: false, Targets: []int64{2}}, {ID: 3, DomainID: 1, LocalPart: pointer("empty"), Active: true, Targets: []int64{2}}, {ID: 4, DomainID: 1, Active: true, Targets: []int64{1}}},
		SendAs:  []edgereplica.SendAs{{ID: 1, MailboxID: 1, DomainID: 1, LocalPart: pointer("send"), Active: true}},
		Role:    edgereplica.Role{EdgeGateIPv4: id.EdgeGateIP, MasterUser: "nuntius-master", MasterPassword: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))},
	}.WithoutSending()
	c := &testClock{now: now}
	l, err := edgereplica.NewLoader(id, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	s := newService(c, id.EdgeGateIP)
	s.loader.Store(l)
	s.identity.Store(int32(identityPinned))
	f := &edgeFixture{s: s, l: l, id: id, p: p, anchor: a, clock: c}
	f.publish(t, 1, now)
	return f
}
func (f *edgeFixture) wire(t *testing.T, g uint64, now time.Time) []byte {
	t.Helper()
	der, err := pki.CreateCRL(f.anchor, int64(g), nil, now)
	if err != nil {
		t.Fatal(err)
	}
	f.p.Role.StoreClientMaterial = edgereplica.Material{Generation: g, AnchorDER: base64.StdEncoding.EncodeToString(f.anchor.Cert.Raw), CRLDER: base64.StdEncoding.EncodeToString(der)}
	data, err := edgereplica.Encode(f.id, g, f.p, now)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func (f *edgeFixture) publish(t *testing.T, g uint64, now time.Time) {
	t.Helper()
	if err := f.l.Load(f.wire(t, g, now)); err != nil {
		t.Fatal(err)
	}
}
func shortDir(t *testing.T) string {
	t.Helper()
	p, err := os.MkdirTemp("", "e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(p); err != nil {
			t.Error(err)
		}
	})
	return p
}

// authClient serves the auth socket of s on a private socket with the
// production modes (only the numeric group is the test process's) and
// returns an HTTP client dialing it.
func authClient(t *testing.T, s *service) (*http.Client, string) {
	t.Helper()
	dir := shortDir(t)
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "auth.sock")
	policy := authPolicy
	policy.gid = os.Getegid()
	l, err := privateListener(path, policy)
	if err != nil {
		t.Fatal(err)
	}
	server := s.authServer()
	done := make(chan error, 1)
	go func() { done <- server.Serve(s.authListener(l)) }()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		_ = server.Close()
		if err := receive(t, done); !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	return &http.Client{Transport: transport, Timeout: testwait.Limit(t)}, path
}

func requestBody(user, protocol, pw string) string {
	r := map[string]any{"version": 1, "user": user, "protocol": protocol}
	if protocol != "lmtp" {
		r["password_b64"] = base64.StdEncoding.EncodeToString([]byte(pw))
	}
	b, _ := json.Marshal(r)
	return string(b)
}

// testClient is the address of client i, 0 to 255.
func testClient(i int) netip.Addr { return netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}) }

func queryAuth(t *testing.T, c *http.Client, path, body string) (int, authResponse, []byte) {
	t.Helper()
	return queryAuthFrom(t, c, path, body)
}

// queryAuthFrom sends the given client addresses with the request.
func queryAuthFrom(t *testing.T, c *http.Client, path, body string, from ...string) (int, authResponse, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+authAuthority+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header[clientHeader] = from
	response, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(response.Body, maxAuthResponse+1))
	if err != nil {
		t.Fatal(err)
	}
	var out authResponse
	if response.StatusCode == 200 && json.Unmarshal(b, &out) != nil {
		t.Fatalf("bad response %q", b)
	}
	return response.StatusCode, out, b
}

func receive[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(testwait.Limit(t)):
		t.Fatal("bounded signal not received")
		var zero T
		return zero
	}
}
