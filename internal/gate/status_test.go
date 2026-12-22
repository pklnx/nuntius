package gate

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

func TestStatusAppliedTruth(t *testing.T) {
	h := newHarness(t, RoleStore)
	s := h.g.Status()
	if s.Ready || s.AppliedGeneration != nil || s.RefusalCode != "waiting" {
		t.Fatalf("waiting: %+v", s)
	}
	h.startWith()
	s = h.g.Status()
	if !s.Ready || s.AppliedGeneration == nil || *s.AppliedGeneration != 1 || len(s.MaterialSHA256) != 64 || len(s.Trust) != 2 {
		t.Fatalf("applied: %+v", s)
	}
	initial := s.MaterialSHA256
	for _, r := range s.Trust {
		if r.Anchor == string(pki.AnchorStoreClient) && r.Number != "1" {
			t.Fatal("wrong list")
		}
	}
	h.provide(2, nil)
	h.log.waitFor(t, "generation 2 refused", 1)
	s = h.g.Status()
	if s.Ready || s.RefusalCode != "target_refused" || *s.AppliedGeneration != 1 || s.MaterialSHA256 != initial {
		t.Fatalf("proposed material reported: %+v", s)
	}
	b := h.f.bundle(h.role, h.f.lists(h.role, 2, h.fc.Now()))
	h.provide(3, b)
	h.log.waitFor(t, `msg="applied generation 3"`, 1)
	s = h.g.Status()
	if !s.Ready || *s.AppliedGeneration != 3 || s.MaterialSHA256 == initial {
		t.Fatalf("new material absent: %+v", s)
	}
	h.fc.Advance(pki.CRLLifetime)
	s = h.g.Status()
	if s.Ready || s.RefusalCode != "expired" || *s.AppliedGeneration != 3 {
		t.Fatalf("expired: %+v", s)
	}
}
func TestStatusSnapshotDuringSwap(t *testing.T) {
	h := newHarness(t, RoleStore)
	h.startWith()
	old := h.g.Status()
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	h.g.mu.Lock()
	h.g.hooks.beforeSwap = func() { close(entered); <-release }
	h.g.mu.Unlock()
	h.provide(2, h.f.bundle(h.role, h.f.lists(h.role, 2, h.fc.Now())))
	select {
	case <-entered:
	case <-time.After(testwait.Limit(t)):
		t.Fatal("no swap")
	}
	done := make(chan Status, 1)
	go func() { done <- h.g.Status() }()
	select {
	case s := <-done:
		if *s.AppliedGeneration != 1 || s.MaterialSHA256 != old.MaterialSHA256 {
			t.Fatal("mixed snapshot")
		}
	case <-time.After(testwait.Limit(t)):
		unblock()
		t.Fatal("status blocks on swap")
	}
	unblock()
	h.log.waitFor(t, `msg="applied generation 2"`, 1)
	s := h.g.Status()
	if *s.AppliedGeneration != 2 || s.MaterialSHA256 == old.MaterialSHA256 {
		t.Fatal("snapshot not advanced")
	}
}

// statusSocketPath returns a client path to dir/status.sock that does not depend
// on the length of dir: Unix socket paths are bounded (108 bytes on Linux, 104
// on macOS) and t.TempDir() can exceed that under a long TMPDIR. The directory
// descriptor stays open until the test ends.
func statusSocketPath(t *testing.T, dir string) string {
	t.Helper()
	d, e := os.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = d.Close() })
	return "/proc/self/fd/" + strconv.Itoa(int(d.Fd())) + "/status.sock"
}

func TestStatusUnixBoundsAndRequests(t *testing.T) {
	h := newHarness(t, RoleEdge)
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	h.g.cfg.StatusDir = p
	stop, e := h.g.startStatus()
	if e != nil {
		t.Fatal(e)
	}
	defer func() { stop(); h.g.wg.Wait() }()
	path := statusSocketPath(t, p)
	fi, e := os.Stat(path)
	if e != nil || fi.Mode().Type() != os.ModeSocket || fi.Mode().Perm() != 0600 {
		t.Fatalf("socket mode: %v %v", fi, e)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		t.Fatalf("socket owner: %v", fi.Sys())
	}
	request := func(raw string) (int, []byte) {
		t.Helper()
		c, e := net.DialTimeout("unix", path, testwait.Limit(t))
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(testwait.Limit(t)))
		if _, e = io.WriteString(c, raw); e != nil {
			t.Fatal(e)
		}
		r, e := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: strings.Fields(raw)[0]})
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		b, e := io.ReadAll(io.LimitReader(r.Body, MaxStatusBytes+1))
		if e != nil {
			t.Fatal(e)
		}
		return r.StatusCode, b
	}
	code, b := request("GET /status HTTP/1.1\r\nHost: local\r\n\r\n")
	var s Status
	if code != 200 || len(b) > MaxStatusBytes || json.Unmarshal(b, &s) != nil || s.Ready || s.Role != RoleEdge {
		t.Fatalf("status: %d %s", code, b)
	}
	for _, raw := range []string{"HEAD /status HTTP/1.1\r\nHost: local\r\n\r\n", "POST /status HTTP/1.1\r\nHost: local\r\n\r\n", "GET /status?target=1 HTTP/1.1\r\nHost: local\r\n\r\n", "GET /status HTTP/1.1\r\nHost: local\r\nContent-Length: 1\r\n\r\nx"} {
		code, _ := request(raw)
		if code != 400 {
			t.Fatalf("request accepted: %d", code)
		}
	}
	// A pre-header client gets closed by the production one-second header deadline.
	c, e := net.DialTimeout("unix", path, testwait.Limit(t))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(testwait.Limit(t)))
	var one [1]byte
	if _, e = c.Read(one[:]); e == nil {
		t.Fatal("raw stall accepted")
	} else if ne := new(net.Error); errors.As(e, ne) && (*ne).Timeout() {
		t.Fatal("header deadline not enforced")
	}
	if _, e = h.g.startStatus(); e == nil {
		t.Fatal("second socket owner accepted")
	}
}
func TestStatusConnectionCapAndAbsoluteDeadline(t *testing.T) {
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	l := newStatusListener(ln)
	accepted := make(chan net.Conn, 5)
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			accepted <- c
		}
	}()
	for range 4 {
		c, e := net.DialTimeout("tcp", ln.Addr().String(), testwait.Limit(t))
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		select {
		case a := <-accepted:
			defer a.Close()
			sc := a.(*statusConn)
			if sc.bound(time.Now().Add(time.Hour)) != sc.until || sc.bound(time.Time{}) != sc.until {
				t.Fatal("absolute deadline extended")
			}
		case <-time.After(testwait.Limit(t)):
			t.Fatal("accept stalled")
		}
	}
	fifth, e := net.DialTimeout("tcp", ln.Addr().String(), testwait.Limit(t))
	if e != nil {
		t.Fatal(e)
	}
	defer fifth.Close()
	_ = fifth.SetReadDeadline(time.Now().Add(testwait.Limit(t)))
	var b [1]byte
	if _, e = fifth.Read(b[:]); e == nil {
		t.Fatal("fifth connection accepted")
	} else if ne := new(net.Error); errors.As(e, ne) && (*ne).Timeout() {
		t.Fatal("fifth connection was not rejected")
	}
}
func TestStatusHandlerAdmission(t *testing.T) {
	h := newHarness(t, RoleEdge)
	handler := h.g.StatusHandler()
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	done := make(chan struct{}, 2)
	for range 2 {
		go func() {
			handler.ServeHTTP(&blockedWriter{entered: entered, release: release}, httptest.NewRequest("GET", "/status", nil))
			done <- struct{}{}
		}()
	}
	for range 2 {
		select {
		case <-entered:
		case <-time.After(testwait.Limit(t)):
			t.Fatal("handler not active")
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/status", nil))
	if w.Code != 503 || !strings.Contains(w.Body.String(), "busy") {
		t.Fatal("third active request accepted")
	}
	unblock()
	for range 2 {
		select {
		case <-done:
		case <-time.After(testwait.Limit(t)):
			t.Fatal("handler stuck")
		}
	}
}

type blockedWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (*blockedWriter) Header() http.Header { return make(http.Header) }
func (*blockedWriter) WriteHeader(int)     {}
func (w *blockedWriter) Write(b []byte) (int, error) {
	w.entered <- struct{}{}
	<-w.release
	return len(b), nil
}

func TestStatusRoutesBindRefusalAndRemoval(t *testing.T) {
	h := newHarness(t, RoleEdge)
	first := h.edgeRoute(20000, netip.AddrPortFrom(h.mesh, 7143))
	writeEgress(t, h.dir, egressJSON(t, first))
	h.writeGen(1)
	h.start()
	h.log.waitFor(t, `msg="applied generation 1"`, 1)
	old := h.g.Status()
	if !old.Ready || len(old.RoutesSHA256) != 64 || old.MaterialSHA256 != "" || len(old.Trust) != 0 {
		t.Fatalf("edge receipt: %+v", old)
	}
	busy, e := net.Listen("tcp", h.addr(h.priv, 20004))
	if e != nil {
		t.Fatal(e)
	}
	defer busy.Close()
	added := h.edgeRoute(20004, netip.AddrPortFrom(h.mesh, 7143))
	writeEgress(t, h.dir, egressJSON(t, first, added))
	h.writeGen(2)
	h.log.waitFor(t, "generation 2 refused", 1)
	s := h.g.Status()
	if s.Ready || *s.AppliedGeneration != 1 || s.RoutesSHA256 != old.RoutesSHA256 {
		t.Fatal("failed bind acknowledged target")
	}
	writeEgress(t, h.dir, egressJSON(t))
	h.writeGen(3)
	h.log.waitFor(t, `msg="applied generation 3"`, 1)
	s = h.g.Status()
	if !s.Ready || *s.AppliedGeneration != 3 || s.RoutesSHA256 == old.RoutesSHA256 {
		t.Fatal("removed route remains in receipt")
	}
	if e := os.Remove(filepath.Join(h.dir, "generation")); e != nil {
		t.Fatal(e)
	}
	h.g.reload(true)
	s = h.g.Status()
	if s.Ready || *s.AppliedGeneration != 3 {
		t.Fatal("missing counter counted ready")
	}
}

func TestStatusStallsDoNotBlockForwarding(t *testing.T) {
	h := newHarness(t, RoleStore)
	h.target(143)
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	h.g.cfg.StatusDir = p
	h.startWith()
	sock := statusSocketPath(t, p)
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for range 4 {
		c, e := net.DialTimeout("unix", sock, testwait.Limit(t))
		if e != nil {
			t.Fatal(e)
		}
		held = append(held, c)
	}
	client := h.f.edgeDovecot(7, h.fc.Now())
	c, e := h.dialTLS(h.addr(h.mesh, PortIMAP), h.clientConfig(client.tlsCert()))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if e := echo(c, "status-stalls-forwarding"); e != nil {
		t.Fatal(e)
	}
}

func BenchmarkStatusReceipt(b *testing.B) {
	g := &Gate{cfg: Config{Role: RoleEdge}, clock: SystemClock{}}
	n := uint64(9999999999999999999)
	s := Status{Schema: 1, Role: RoleEdge, Ready: true, AppliedGeneration: &n, RoutesSHA256: strings.Repeat("a", 64), Trust: []StatusTrust{}}
	g.observed.Store(&observation{status: s})
	b.ReportAllocs()
	for b.Loop() {
		raw, e := json.Marshal(g.Status())
		if e != nil || len(raw) > MaxStatusBytes {
			b.Fatal("invalid status")
		}
	}
}

func TestStatusDirectoryFlags(t *testing.T) {
	for _, path := range []string{"", "relative", "/var/lib/nuntius/gate", "/tmp/../status"} {
		if _, e := ParseFlags(append(storeArgs(), "--status-dir", path)); e == nil {
			t.Fatalf("unsafe status path accepted: %q", path)
		}
	}
	c, e := ParseFlags(storeArgs())
	if e != nil || c.StatusDir != "/var/lib/nuntius/gate-status" {
		t.Fatalf("status default: %+v %v", c, e)
	}
}
