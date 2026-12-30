//go:build linux

package edge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/testwait"
)

// testMapPolicy is mapPolicy with the test process's group: only the numeric
// group differs from production, the modes are the production ones.
func testMapPolicy() socketPolicy {
	p := mapPolicy
	p.gid = os.Getegid()
	return p
}

func TestPrivateSocketOwnershipAndStaleCleanup(t *testing.T) {
	dir := shortDir(t)
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "maps.sock")
	l, err := privateListener(path, testMapPolicy())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	st, err := os.Lstat(path)
	if err != nil || st.Mode().Perm() != 0660 || st.Mode()&os.ModeSocket == 0 {
		t.Fatal("socket permissions not private0660")
	}
	if second, err := privateListener(path, testMapPolicy()); err == nil {
		_ = second.Close()
		t.Fatal("running socket was replaced")
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("owned socket was not removed")
	}
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	_ = stale.Close()
	l, err = privateListener(path, testMapPolicy())
	if err != nil {
		t.Fatal("owned stale socket not recovered", err)
	}
	_ = l.Close()
	if err = os.WriteFile(path, []byte("do not remove"), 0600); err != nil {
		t.Fatal(err)
	}
	if l, err := privateListener(path, testMapPolicy()); err == nil {
		_ = l.Close()
		t.Fatal("regular file was replaced")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "do not remove" {
		t.Fatal("non-socket damaged")
	}
	if err = os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if l, err := privateListener(filepath.Join(dir, "other.sock"), testMapPolicy()); err == nil {
		_ = l.Close()
		t.Fatal("world-writable socket parent accepted")
	}
	if err = os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(shortDir(t), "link")
	if err = os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if l, err := privateListener(filepath.Join(link, "maps.sock"), testMapPolicy()); err == nil {
		_ = l.Close()
		t.Fatal("symlink socket parent accepted")
	}
}

// staleSocket leaves an owned socket at path that nothing listens on.
func staleSocket(t *testing.T, path string) uint64 {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	_ = l.Close()
	var st unix.Stat_t
	if err = unix.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

// sameInode reports whether path still names the given socket inode.
func sameInode(path string, inode uint64) bool {
	var st unix.Stat_t
	return unix.Lstat(path, &st) == nil && st.Ino == inode && st.Mode&unix.S_IFMT == unix.S_IFSOCK
}

// The three lifecycle guards of privateListener: the parent lock, removal only
// after ECONNREFUSED, and cleanup only of the inode we bound. (The owner check
// on an existing socket needs a second uid and is not tested here.)
func TestPrivateSocketLockProbeAndOwnedCleanup(t *testing.T) {
	setup := func(t *testing.T) (string, string) {
		t.Helper()
		dir := shortDir(t)
		if err := os.Chmod(dir, 0750); err != nil {
			t.Fatal(err)
		}
		return dir, filepath.Join(dir, "maps.sock")
	}
	t.Run("locked parent", func(t *testing.T) {
		dir, path := setup(t)
		inode := staleSocket(t, path)
		// Another edge daemon holds the parent's lock: nothing is probed or removed.
		lock, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = unix.Close(lock) }()
		if err = unix.Flock(lock, unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		if l, err := privateListener(path, testMapPolicy()); err == nil {
			_ = l.Close()
			t.Fatal("listener bound under another holder's parent lock")
		}
		if !sameInode(path, inode) {
			t.Fatal("socket removed under another holder's parent lock")
		}
	})
	t.Run("stale socket refusing with EACCES", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses the socket's mode, so the dial cannot fail with EACCES")
		}
		_, path := setup(t)
		inode := staleSocket(t, path)
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := net.Dial("unix", path); !errors.Is(err, unix.EACCES) {
			t.Fatalf("fixture dial: %v, want EACCES", err)
		}
		if l, err := privateListener(path, testMapPolicy()); err == nil {
			_ = l.Close()
			t.Fatal("socket refusing with EACCES was replaced")
		}
		if !sameInode(path, inode) {
			t.Fatal("socket refusing with EACCES was removed")
		}
	})
	t.Run("replaced after bind", func(t *testing.T) {
		_, path := setup(t)
		l, err := privateListener(path, testMapPolicy())
		if err != nil {
			t.Fatal(err)
		}
		if err = os.Remove(path); err != nil {
			t.Fatal(err)
		}
		inode := staleSocket(t, path)
		if err = l.Close(); err != nil {
			t.Fatal(err)
		}
		if !sameInode(path, inode) {
			t.Fatal("close removed a socket it did not bind")
		}
	})
}

// exactObject refuses what encoding/json would silently accept: a repeated
// member (last one wins) and a null member (field left at its zero value).
func TestExactObjectRefusesDuplicateAndNullMembers(t *testing.T) {
	fields := []string{"deployment_id", "edge_server_id"}
	if err := exactObject([]byte(`{"deployment_id":"ab","edge_server_id":1}`), fields...); err != nil {
		t.Fatalf("valid object refused: %v", err)
	}
	for _, c := range []string{
		`{"deployment_id":"ab","deployment_id":"cd","edge_server_id":1}`,
		`{"deployment_id":"ab","edge_server_id":1,"edge_server_id":2}`,
		`{"deployment_id":null,"edge_server_id":1}`,
		`{"deployment_id":"ab","edge_server_id":null}`,
	} {
		if exactObject([]byte(c), fields...) == nil {
			t.Fatalf("accepted %s", c)
		}
	}
}

func TestIdentityFileRejectsUnsafeSources(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, "identity.json")
	data := []byte(`{"deployment_id":"abababababababababababababababab","edge_server_id":1}`)
	// Absent is waiting, not refused; every unsafe source below is refused.
	if _, err := readIdentityFile(path); !errors.Is(err, errIdentityAbsent) {
		t.Fatalf("absent identity: %v", err)
	}
	if err := os.WriteFile(path, data, 0400); err != nil {
		t.Fatal(err)
	}
	if got, err := readIdentityFile(path); err != nil || string(got) != string(data) {
		t.Fatal("valid private identity refused")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readIdentityFile(path); err == nil || errors.Is(err, errIdentityAbsent) {
		t.Fatal("writable identity accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", path); err != nil {
		t.Fatal(err)
	}
	if _, err := readIdentityFile(path); err == nil || errors.Is(err, errIdentityAbsent) {
		t.Fatal("identity symlink followed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(path, 0400); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := readIdentityFile(path); done <- err }()
	if err := receive(t, done); err == nil {
		t.Fatal("identity FIFO accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, 1025), 0400); err != nil {
		t.Fatal(err)
	}
	if _, err := readIdentityFile(path); err == nil || errors.Is(err, errIdentityAbsent) {
		t.Fatal("oversize identity accepted")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := readIdentityFile(path); err == nil || errors.Is(err, errIdentityAbsent) {
		t.Fatal("public identity directory accepted")
	}
}

type countingListener struct {
	limit  int64
	calls  atomic.Int64
	closed chan struct{}
	once   sync.Once
	peers  []net.Conn
}

func (l *countingListener) Accept() (net.Conn, error) {
	n := l.calls.Add(1)
	if n <= l.limit {
		a, b := net.Pipe()
		l.peers = append(l.peers, b)
		return a, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}
func (l *countingListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *countingListener) Addr() net.Addr { return &net.UnixAddr{Name: "test", Net: "unix"} }

// The map and auth listeners hold a slot before Accept: with the base
// listener ready to hand out one more connection than the cap, the
// listener the service serves must still stop at the cap.
func TestConnectionAdmissionBeforeAccept(t *testing.T) {
	t.Run("maps", func(t *testing.T) {
		testAdmissionBeforeAccept(t, 128, func(l net.Listener) (net.Listener, *boundListener) {
			b := limitListener(l, maxMapConnections)
			return b, b
		})
	})
	t.Run("auth", func(t *testing.T) {
		s := newService(nil, "172.30.1.2")
		testAdmissionBeforeAccept(t, 64, func(l net.Listener) (net.Listener, *boundListener) {
			c := s.authListener(l).(closeOrderListener)
			return c, c.Listener.(*boundListener)
		})
	})
}

func testAdmissionBeforeAccept(t *testing.T, limit int, serve func(net.Listener) (net.Listener, *boundListener)) {
	base := &countingListener{limit: int64(limit) + 1, closed: make(chan struct{})}
	l, bound := serve(base)
	var conns []net.Conn
	for range limit {
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	done := make(chan error, 1)
	go func() { _, err := l.Accept(); done <- err }()
	_ = l.Close()
	if err := receive(t, done); !errors.Is(err, net.ErrClosed) {
		t.Fatal("bounded listener did not cancel")
	}
	if base.calls.Load() != int64(limit) {
		t.Fatal("accepted beyond pre-parser connection cap")
	}
	for _, c := range conns {
		_ = c.Close()
		_ = c.Close()
	}
	for _, c := range base.peers {
		_ = c.Close()
	}
	if len(bound.slots) != 0 {
		t.Fatal("connection token leaked or double released")
	}
}

// Socket modes of plan test 4 for the two part-1 sockets: maps 0660 in an
// owner+group 0750 parent of the map group, status 0600 in an owner-only 0700
// parent. Any other parent mode or group is refused before binding.
func TestMapAndStatusSocketModes(t *testing.T) {
	if mapPolicy != (socketPolicy{gid: 2525, dirMode: 0o750, sockMode: 0o660}) || statusPolicy != (socketPolicy{gid: -1, dirMode: 0o700, sockMode: 0o600}) {
		t.Fatalf("production socket policies changed: %+v %+v", mapPolicy, statusPolicy)
	}
	bind := func(dirMode os.FileMode, name string, p socketPolicy) (string, error) {
		t.Helper()
		dir := shortDir(t)
		if err := os.Chmod(dir, dirMode); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		l, err := privateListener(path, p)
		if err == nil {
			t.Cleanup(func() { _ = l.Close() })
		}
		return path, err
	}
	path, err := bind(0o750, "maps.sock", testMapPolicy())
	if err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Mode&0o7777 != 0o660 || st.Gid != uint32(os.Getegid()) || st.Uid != uint32(os.Geteuid()) {
		t.Fatalf("map socket mode %o gid %d", st.Mode&0o7777, st.Gid)
	}
	status := statusPolicy
	path, err = bind(0o700, "status.sock", status)
	if err != nil {
		t.Fatal(err)
	}
	if unix.Lstat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Mode&0o7777 != 0o600 || st.Uid != uint32(os.Geteuid()) {
		t.Fatalf("status socket mode %o", st.Mode&0o7777)
	}
	otherGroup := testMapPolicy()
	otherGroup.gid++
	for _, c := range []struct {
		what    string
		dirMode os.FileMode
		policy  socketPolicy
	}{
		{"map parent 0700", 0o700, testMapPolicy()}, {"map parent 0770", 0o770, testMapPolicy()}, {"map parent 0755", 0o755, testMapPolicy()}, {"map parent 0775", 0o775, testMapPolicy()},
		{"map parent of another group", 0o750, otherGroup},
		{"status parent 0770", 0o770, status}, {"status parent 0750", 0o750, status}, {"status parent 0711", 0o711, status},
	} {
		if _, err := bind(c.dirMode, "x.sock", c.policy); err == nil {
			t.Fatalf("%s accepted", c.what)
		}
	}
}

// The auth socket of plan test 4: 0660 with the dedicated auth group 2526 in
// an owner+group 0750 parent of that group; any other parent is refused.
func TestAuthSocketMode(t *testing.T) {
	if authPolicy != (socketPolicy{gid: 2526, dirMode: 0o750, sockMode: 0o660}) {
		t.Fatalf("production auth socket policy changed: %+v", authPolicy)
	}
	policy := authPolicy
	policy.gid = os.Getegid()
	dir := shortDir(t)
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "auth.sock")
	l, err := privateListener(path, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Mode&0o7777 != 0o660 || st.Gid != uint32(os.Getegid()) || st.Uid != uint32(os.Geteuid()) {
		t.Fatalf("auth socket mode %o gid %d", st.Mode&0o7777, st.Gid)
	}
	otherGroup := policy
	otherGroup.gid++
	for _, c := range []struct {
		what    string
		dirMode os.FileMode
		policy  socketPolicy
	}{{"0770", 0o770, policy}, {"0755", 0o755, policy}, {"0700", 0o700, policy}, {"another group", 0o750, otherGroup}} {
		d := shortDir(t)
		if err := os.Chmod(d, c.dirMode); err != nil {
			t.Fatal(err)
		}
		if l, err := privateListener(filepath.Join(d, "auth.sock"), c.policy); err == nil {
			_ = l.Close()
			t.Fatalf("auth parent %s accepted", c.what)
		}
	}
}

// Header, idle and write bounds of the auth socket; incomplete requests are
// answered or closed by the server, never left waiting.
func TestHTTPParserAndDeadlineBounds(t *testing.T) {
	f := newFixture(t)
	_, path := authClient(t, f.s)
	if code := rawHTTP(t, path, "POST /v1/auth HTTP/1.1\r\nHost: "+authAuthority+"\r\nX-Long: "+strings.Repeat("a", 16384)+"\r\n\r\n"); code != 431 {
		t.Fatal("oversize header not refused before the handler")
	}
	for _, prefix := range []string{"", "POST /v1/auth HTTP/1.1\r\nHost: ", "POST /v1/auth HTTP/1.1\r\nHost: " + authAuthority + "\r\nContent-Type: application/json\r\nContent-Length: 20\r\n\r\n{"} {
		c, err := net.DialTimeout("unix", path, testwait.Limit(t))
		if err != nil {
			t.Fatal(err)
		}
		if err = c.SetDeadline(time.Now().Add(testwait.Limit(t))); err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(c, prefix); err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(io.LimitReader(c, 1024))
		_ = c.Close()
		if err != nil {
			t.Fatalf("server did not bound an incomplete client: %v", err)
		}
		if strings.Contains(string(b), `"verdict":"ok"`) {
			t.Fatal("incomplete request succeeded")
		}
	}
	server := f.s.authServer()
	if server.ReadHeaderTimeout != 2*time.Second || server.IdleTimeout != 10*time.Second || server.WriteTimeout != 15*time.Second || server.MaxHeaderBytes != 8192 || maxAuthBody != 4096 || maxAuthResponse != 8192 {
		t.Fatal("auth HTTP deadline, header or body bounds changed")
	}
}

func TestIdentityWaitingAndFreshnessHealth(t *testing.T) {
	f := newFixture(t)
	s := newService(f.clock, f.id.EdgeGateIP)
	dir := shortDir(t)
	cfg := Config{ReplicaDir: dir, IdentityFile: filepath.Join(dir, "identity.json"), EdgeGateIP: f.id.EdgeGateIP}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.load(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		if err := receive(t, done); err != nil {
			t.Error(err)
		}
	})
	timers := func(n int) func() bool {
		return func() bool { f.clock.mu.Lock(); defer f.clock.mu.Unlock(); return len(f.clock.timers) >= n }
	}
	// The fixture's own loader holds one timer; the identity wait adds one per round.
	testwait.Until(t, &f.clock.signal, "identity wait timer", timers(2))
	if s.loader.Load() != nil || s.status().RefusalCode != RefusalWaiting {
		t.Fatal("missing identity enabled replica or did not report waiting")
	}
	// A present identity with a foreign field is refused, not waited for.
	if err := os.WriteFile(cfg.IdentityFile, []byte(`{"deployment_id":"abababababababababababababababab","edge_server_id":1,"x":1}`), 0400); err != nil {
		t.Fatal(err)
	}
	f.clock.set(f.clock.Now().Add(ioTimeout))
	testwait.Until(t, &f.clock.signal, "identity refusal round", timers(3))
	if st := s.status(); s.loader.Load() != nil || st.RefusalCode != RefusalIdentityRefused || st.Ready || st.AppliedGeneration != nil {
		t.Fatalf("invalid identity not refused: %+v", st)
	}
	data := f.wire(t, 2, f.clock.Now())
	if err := os.WriteFile(filepath.Join(dir, "replica.json"), data, 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.IdentityFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.IdentityFile, []byte(`{"deployment_id":"abababababababababababababababab","edge_server_id":1}`), 0400); err != nil {
		t.Fatal(err)
	}
	f.clock.set(f.clock.Now().Add(ioTimeout))
	testwait.Until(t, &f.clock.signal, "provisioned loader", func() bool { l := s.loader.Load(); return l != nil && l.Health().Loaded })
	l := s.loader.Load()
	if !l.Health().StoreReady || !s.status().Ready {
		t.Fatal("valid provision did not become ready")
	}
	f.clock.set(f.clock.Now().Add(6 * 24 * time.Hour))
	if l.Health().StoreReady || s.status().RefusalCode != RefusalExpired {
		t.Fatal("idle service failed freshness timer")
	}
	f.clock.set(f.clock.Now().Add(-6 * 24 * time.Hour))
	if l.Health().StoreReady || s.status().RefusalCode != RefusalExpired {
		t.Fatal("backward clock resurrected service")
	}
}

// Plan test 1 and the first Done-when item: without identity and replica the
// real service starts without any database, health is 503, every map is TEMP
// and the status socket says waiting.
func TestRunWaitingWithoutDatabaseAndConfiguration(t *testing.T) {
	dir := shortDir(t)
	cfg := Config{ReplicaDir: filepath.Join(dir, "replica"), IdentityFile: filepath.Join(dir, "replica", "identity.json"), EdgeGateIP: "172.30.1.2", AuthSocket: filepath.Join(dir, "auth", "auth.sock"), MapSocket: filepath.Join(dir, "maps", "maps.sock"), StatusSocket: filepath.Join(dir, "status", "status.sock"), HealthListen: "127.0.0.1:0"}
	for p, mode := range map[string]os.FileMode{cfg.ReplicaDir: 0o700, filepath.Dir(cfg.AuthSocket): 0o750, filepath.Dir(cfg.MapSocket): 0o750, filepath.Dir(cfg.StatusSocket): 0o700} {
		if err := os.Mkdir(p, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("NUNTIUS_DATABASE_URL", "not-a-database")
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	// Only the numeric auth and map groups are adapted to the test process.
	// Production Run passes privateListener directly with 2526 and 2525.
	go func() {
		done <- run(ctx, cfg, Options{Ready: func(a net.Addr) { ready <- a }}, func(path string, p socketPolicy) (net.Listener, error) {
			if p.gid >= 0 {
				p.gid = os.Getegid()
			}
			return privateListener(path, p)
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := receive(t, done); err != nil {
			t.Error(err)
		}
	})
	addr := receive(t, ready)
	client := &http.Client{Timeout: testwait.Limit(t)}
	r, err := client.Get("http://" + addr.String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	var health edgereplica.Health
	if json.NewDecoder(r.Body).Decode(&health) != nil || r.StatusCode != 503 || health.Loaded || health.StoreReady {
		t.Fatal("missing replica did not fail health safely")
	}
	c := dialMap(t, cfg.MapSocket)
	for _, q := range []string{"domains example.test", "mailboxes one@example.test", "aliases one@example.test", "aliases_user one@example.test", "way_out <>", "way_out one@example.test", "sender_logins one@example.test", "smtp_session one@example.test"} {
		if got := mapRequest(t, c, q); got != "TEMP unavailable" {
			t.Fatalf("missing replica map %q was not temporary: %q", q, got)
		}
	}
	sasl := filepath.Join(filepath.Dir(cfg.MapSocket), saslSocketName)
	login := dialSASL(t, sasl)
	login.auth("PLAIN", plain("one@example.test", "päss"))
	if got := login.read(); got != "closed" {
		t.Fatalf("missing replica SMTP login was not temporary: %q", got)
	}
	policy := filepath.Join(filepath.Dir(cfg.MapSocket), policySocketName)
	c = dialMap(t, policy)
	for _, q := range []string{recipientQuestion("00000000/one@example.test", "", "one@example.test"), dataQuestion("00000000/one@example.test", 1)} {
		if got := policyRequest(t, c, q); got != policyUnavailable {
			t.Fatalf("missing replica sending limit was not temporary: %q", got)
		}
	}
	auth := &http.Client{Timeout: testwait.Limit(t), Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", cfg.AuthSocket)
	}}}
	defer auth.CloseIdleConnections()
	for _, protocol := range []string{"imap", "lmtp"} {
		path := "/v1/auth"
		if protocol == "lmtp" {
			path = "/v1/lookup"
		}
		if code, r, b := queryAuth(t, auth, path, requestBody("one@example.test", protocol, "päss")); code != 200 || r.Verdict != verdictTempfail || r.Proxy != nil {
			t.Fatalf("missing replica %s was not temporary: %d %s", protocol, code, b)
		}
	}
	code, st, _ := getStatus(t, cfg.StatusSocket, "GET /status HTTP/1.1\r\nHost: x\r\n\r\n")
	if code != 200 || st.Ready || st.RefusalCode != RefusalWaiting || st.AppliedGeneration != nil || st.ReplicaSHA256 != "" || st.StoreDeadline != "" {
		t.Fatalf("missing replica status: %d %+v", code, st)
	}
	if st.Counters != (Counters{AuthRequests: 3, AuthTempfail: 3}) {
		t.Fatalf("status counters do not count the auth socket: %+v", st.Counters)
	}
	for path, mode := range map[string]uint32{cfg.AuthSocket: 0o660, cfg.MapSocket: 0o660, sasl: 0o660, policy: 0o660, cfg.StatusSocket: 0o600} {
		var fs unix.Stat_t
		if unix.Lstat(path, &fs) != nil || fs.Mode&0o7777 != mode {
			t.Fatalf("%s mode %o want %o", path, fs.Mode&0o7777, mode)
		}
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.HealthListen = "0.0.0.0:8083" }, func(c *Config) { c.EdgeGateIP = "host.invalid" }, func(c *Config) { c.IdentityFile = "/other/identity.json" },
		func(c *Config) { c.StatusSocket = filepath.Join(filepath.Dir(c.MapSocket), "status.sock") }, func(c *Config) { c.MapSocket += "/../maps.sock" },
		func(c *Config) { c.StatusSocket = filepath.Join(c.ReplicaDir, "status.sock") }, func(c *Config) { c.MapSocket = filepath.Join(filepath.Dir(c.MapSocket), "other.sock") },
		func(c *Config) { c.AuthSocket = filepath.Join(filepath.Dir(c.MapSocket), "auth.sock") }, func(c *Config) { c.AuthSocket = filepath.Join(filepath.Dir(c.AuthSocket), "other.sock") },
		func(c *Config) { c.AuthSocket += "/../auth.sock" }, func(c *Config) { c.AuthSocket = "auth/auth.sock" }, func(c *Config) { c.AuthSocket = filepath.Join(c.ReplicaDir, "auth.sock") },
	} {
		bad := cfg
		mutate(&bad)
		if bad.validate() == nil {
			t.Fatal("unsafe role configuration accepted")
		}
	}
}
