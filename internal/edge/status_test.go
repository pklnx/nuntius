package edge

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/testwait"
)

// statusSocket serves the real status server on a test Unix socket.
func statusSocket(t *testing.T, s *service) string {
	t.Helper()
	path := filepath.Join(shortDir(t), "status.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := s.statusServer()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(newStatusListener(ln)) }()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := receive(t, done); !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	return path
}

// getStatus sends one raw request and returns the status code, the decoded
// body (for 200) and the raw response.
func getStatus(t *testing.T, path, raw string) (int, Status, *http.Response) {
	t.Helper()
	c, err := net.DialTimeout("unix", path, testwait.Limit(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err = c.SetDeadline(time.Now().Add(testwait.Limit(t))); err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	var st Status
	// A refusal's body is not read: after an oversize header the server
	// closes with unread input, which resets the connection.
	if r.StatusCode == 200 {
		b, err := io.ReadAll(io.LimitReader(r.Body, MaxStatusBytes+1))
		if err != nil {
			t.Fatal(err)
		}
		checkStatusKeys(t, b)
		if err := json.Unmarshal(b, &st); err != nil {
			t.Fatal(err)
		}
	}
	return r.StatusCode, st, r
}

// checkStatusKeys asserts schema 1's exact key set, counters included.
func checkStatusKeys(t *testing.T, b []byte) {
	t.Helper()
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		t.Fatal(err)
	}
	keys := func(m map[string]json.RawMessage) []string {
		var k []string
		for name := range m {
			k = append(k, name)
		}
		slices.Sort(k)
		return k
	}
	want := []string{"applied_generation", "counters", "ready", "refusal_code", "replica_sha256", "schema", "store_deadline"}
	if got := keys(top); !slices.Equal(got, want) {
		t.Fatalf("status keys %v want %v", got, want)
	}
	var counters map[string]json.RawMessage
	if err := json.Unmarshal(top["counters"], &counters); err != nil {
		t.Fatal(err)
	}
	wantCounters := []string{"auth_failed", "auth_ok", "auth_requests", "auth_tempfail", "closes_client_first", "closes_server_idle", "queue_full"}
	if got := keys(counters); !slices.Equal(got, wantCounters) {
		t.Fatalf("counter keys %v want %v", got, wantCounters)
	}
	for name, v := range counters {
		var n uint64
		if json.Unmarshal(v, &n) != nil {
			t.Fatalf("counter %s is not an unsigned integer: %s", name, v)
		}
	}
	if string(top["schema"]) != "1" {
		t.Fatalf("schema %s", top["schema"])
	}
}

const statusGet = "GET /status HTTP/1.1\r\nHost: x\r\n\r\n"

func TestStatusSchemaOneReadyReceipt(t *testing.T) {
	f := newFixture(t)
	path := statusSocket(t, f.s)
	data := f.wire(t, 2, f.clock.Now())
	if err := f.l.Load(data); err != nil {
		t.Fatal(err)
	}
	code, st, r := getStatus(t, path, statusGet)
	sum := sha256.Sum256(data)
	if code != 200 || !st.Ready || st.RefusalCode != "" || st.AppliedGeneration == nil || *st.AppliedGeneration != 2 || st.ReplicaSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("ready status: %d %+v", code, st)
	}
	deadline, err := time.Parse(time.RFC3339, st.StoreDeadline)
	if err != nil || !deadline.Equal(f.l.Receipt().StoreDeadline.Truncate(time.Second)) || !strings.HasSuffix(st.StoreDeadline, "Z") {
		t.Fatalf("store deadline %q", st.StoreDeadline)
	}
	if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Cache-Control") != "no-store" || !r.Close {
		t.Fatalf("status headers %v close=%t", r.Header, r.Close)
	}
}

// Plan: a refused candidate keeps the previous applied_generation and
// replica_sha256, sets ready=false and refusal_code candidate_refused; maps
// keep answering from the applied replica. A valid higher candidate clears it.
func TestStatusRefusedCandidateKeepsGenerationAndDigest(t *testing.T) {
	f := newFixture(t)
	path := statusSocket(t, f.s)
	good := f.wire(t, 2, f.clock.Now())
	if err := f.l.Load(good); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(good)
	applied := hex.EncodeToString(sum[:])
	_, before, _ := getStatus(t, path, statusGet)
	if !before.Ready || *before.AppliedGeneration != 2 || before.ReplicaSHA256 != applied {
		t.Fatalf("before: %+v", before)
	}
	mixed := f.wire(t, 2, f.clock.Now().Add(-time.Second))
	rollback := f.wire(t, 1, f.clock.Now())
	empty := f.p
	f.p.Mailboxes, f.p.Aliases, f.p.SendAs = []edgereplica.Mailbox{}, []edgereplica.Alias{}, []edgereplica.SendAs{}
	emptyAfterNonempty := f.wire(t, 3, f.clock.Now())
	f.p = empty
	for name, candidate := range map[string][]byte{"invalid": []byte("{}"), "rollback": rollback, "mixed": mixed, "empty after nonempty": emptyAfterNonempty} {
		if f.l.Load(candidate) == nil {
			t.Fatalf("%s candidate applied", name)
		}
		code, st, _ := getStatus(t, path, statusGet)
		if code != 200 || st.Ready || st.RefusalCode != RefusalCandidateRefused || st.AppliedGeneration == nil || *st.AppliedGeneration != 2 || st.ReplicaSHA256 != applied || st.StoreDeadline != before.StoreDeadline {
			t.Fatalf("%s: %+v", name, st)
		}
		if got := f.s.mapReply([]byte("mailboxes one@example.test")); got != "OK 1" {
			t.Fatalf("%s: maps stopped serving the applied replica: %q", name, got)
		}
	}
	next := f.wire(t, 3, f.clock.Now())
	if err := f.l.Load(next); err != nil {
		t.Fatal(err)
	}
	sum = sha256.Sum256(next)
	if _, st, _ := getStatus(t, path, statusGet); !st.Ready || st.RefusalCode != "" || *st.AppliedGeneration != 3 || st.ReplicaSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("valid candidate did not clear the refusal: %+v", st)
	}
}

// An unreadable replica file is a refused candidate; an absent one is not.
func TestStatusReplicaFileRefusal(t *testing.T) {
	f := newFixture(t)
	dir := shortDir(t)
	if err := f.l.Reload(dir); err == nil {
		t.Fatal("absent replica loaded")
	}
	if st := f.s.status(); !st.Ready || st.RefusalCode != "" {
		t.Fatalf("absent file refused a candidate: %+v", st)
	}
	if err := os.WriteFile(filepath.Join(dir, "replica.json"), f.wire(t, 2, f.clock.Now()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.l.Reload(dir); err == nil {
		t.Fatal("writable replica loaded")
	}
	if st := f.s.status(); st.Ready || st.RefusalCode != RefusalCandidateRefused || *st.AppliedGeneration != 1 {
		t.Fatalf("unreadable file not refused: %+v", st)
	}
}

// Plan test 1: at the store deadline status says expired; refusal codes have
// a fixed precedence; a stopping service says stopped.
func TestStatusExpiredWaitingAndStopped(t *testing.T) {
	f := newFixture(t)
	deadline := f.l.Receipt().StoreDeadline
	f.clock.set(deadline.Add(-time.Second))
	if st := f.s.status(); !st.Ready {
		t.Fatalf("ready before the deadline: %+v", st)
	}
	f.clock.set(deadline)
	if st := f.s.status(); st.Ready || st.RefusalCode != RefusalExpired || *st.AppliedGeneration != 1 {
		t.Fatalf("at the deadline: %+v", st)
	}
	if f.l.Load([]byte("{}")) == nil {
		t.Fatal("invalid candidate applied")
	}
	if st := f.s.status(); st.RefusalCode != RefusalCandidateRefused {
		t.Fatalf("refusal precedence: %+v", st)
	}
	f.s.stopped.Store(true)
	if st := f.s.status(); st.Ready || st.RefusalCode != RefusalStopped {
		t.Fatalf("stopped: %+v", st)
	}
	fresh := newService(f.clock, f.id.EdgeGateIP)
	if st := fresh.status(); st.Ready || st.RefusalCode != RefusalWaiting || st.AppliedGeneration != nil {
		t.Fatalf("no identity: %+v", st)
	}
	fresh.identity.Store(int32(identityRefused))
	if st := fresh.status(); st.RefusalCode != RefusalIdentityRefused {
		t.Fatalf("refused identity: %+v", st)
	}
}

func TestStatusRequestAdmission(t *testing.T) {
	f := newFixture(t)
	path := statusSocket(t, f.s)
	for _, raw := range []string{
		"POST /status HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
		"GET /status?x=1 HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET http://x/status HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /status HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\nx",
		"GET /status HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
	} {
		if code, _, _ := getStatus(t, path, raw); code != http.StatusBadRequest {
			t.Fatalf("%q: %d", raw, code)
		}
	}
	if code, _, _ := getStatus(t, path, "GET /status HTTP/1.1\r\nHost: x\r\nX-Long: "+strings.Repeat("a", 16<<10)+"\r\n\r\n"); code != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("oversize header: %d", code)
	}
	srv := f.s.statusServer()
	if srv.ReadHeaderTimeout != time.Second || srv.ReadTimeout != 2*time.Second || srv.WriteTimeout != 2*time.Second || srv.MaxHeaderBytes != 4096 {
		t.Fatal("status deadlines or header bound changed")
	}
}

// The largest schema 1 body still fits the 4 KiB response bound.
func TestStatusResponseBound(t *testing.T) {
	g := uint64(math.MaxUint64)
	m := uint64(math.MaxUint64)
	st := Status{Schema: 1, AppliedGeneration: &g, ReplicaSHA256: strings.Repeat("f", 64), RefusalCode: RefusalCandidateRefused, StoreDeadline: "9999-12-31T23:59:59Z",
		Counters: Counters{AuthRequests: m, AuthOK: m, AuthFailed: m, AuthTempfail: m, ClosesClientFirst: m, ClosesServerIdle: m, QueueFull: m}}
	b, err := json.Marshal(st)
	if err != nil || MaxStatusBytes != 4096 || len(b) > MaxStatusBytes {
		t.Fatalf("largest status %d bytes, bound %d", len(b), MaxStatusBytes)
	}
}

// pipeListener hands out one in-memory connection per token on allow.
type pipeListener struct {
	allow  chan struct{}
	peers  chan net.Conn
	closed chan struct{}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case <-l.allow:
	}
	a, b := net.Pipe()
	l.peers <- b
	return a, nil
}
func (l *pipeListener) Close() error   { close(l.closed); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "test", Net: "unix"} }

// At most four raw connections are held; a fifth is closed at accept without
// a reply, and once a held connection closes the next one is admitted. Each
// held connection has an absolute deadline that later calls cannot extend.
func TestStatusListenerConnectionCap(t *testing.T) {
	base := &pipeListener{allow: make(chan struct{}), peers: make(chan net.Conn, 8), closed: make(chan struct{})}
	l := newStatusListener(base)
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				close(accepted)
				return
			}
			accepted <- c
		}
	}()
	var held []net.Conn
	for range maxStatusConnections {
		base.allow <- struct{}{}
		held = append(held, receive(t, accepted))
		<-base.peers
	}
	if cap(l.slots) != 4 {
		t.Fatal("status connection cap is not 4")
	}
	sc := held[0].(*statusConn)
	if d := time.Until(sc.until); d > statusDeadline || statusDeadline != 2*time.Second {
		t.Fatalf("status connection deadline %v", d)
	}
	if got := sc.bound(time.Now().Add(time.Hour)); !got.Equal(sc.until) {
		t.Fatal("deadline extended beyond the absolute bound")
	}
	// The fifth raw connection is closed by the listener: its peer reads EOF.
	base.allow <- struct{}{}
	fifth := receive(t, base.peers)
	// Setting the deadline fails once the listener has already closed it.
	if err := fifth.SetReadDeadline(time.Now().Add(testwait.Limit(t))); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if _, err := fifth.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("fifth connection not closed: %v", err)
	}
	// Closing a held connection releases its slot for the next one.
	_ = held[0].Close()
	base.allow <- struct{}{}
	sixth := receive(t, accepted)
	sixthPeer := receive(t, base.peers)
	if sixth == nil {
		t.Fatal("no connection after a slot was released")
	}
	_ = sixth.Close()
	_ = sixthPeer.Close()
	for _, h := range held[1:] {
		_ = h.Close()
	}
	_ = l.Close()
	if _, open := <-accepted; open {
		t.Fatal("listener accepted after close")
	}
}
