//go:build linux

package edge

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

// TestEdgeWorkload is the native workload of pklnx/nuntius#35 (plan revision
// 2 of pklnx/nuntius#4, part 3): the real service with the largest replica
// (100,000 records, Argon2id at today's parameters) under everything at
// once, inside nuntius-edge's budget. Opt-in, run by
// scripts/edge-workload-test.sh in a fresh container with nuntius-edge's
// limits (384 MiB without swap, 2 CPUs, pids 128, GOMAXPROCS=2):
//
//	NUNTIUS_EDGE_WORKLOAD  seconds of the flood before the first reload
//	NUNTIUS_EDGE_FREE      os or gc, as in TestEdgeThroughput
//
// While a distributed login flood (16 clients, Dovecot's auth worker limit,
// half of them with wrong passwords) runs and six higher publications are
// loaded one after another, 80 slow-header and 8 slow-body clients and 4
// idle keep-alive clients hold the auth socket and 140 idle clients the map
// socket. It requires: exactly 64 accepted auth and 128 accepted map
// connections at the peak (the overflow waits in the kernel backlog), slow
// headers and bodies and idle map connections cut by the server at 2 s,
// idle auth connections at 10 s, an oversized header refused with 431 and
// a valid lookup padded to 4097 bytes with 400, at most 2 verifications
// at once and 10 admitted (queue_full > 0), no wrong password accepted,
// maps, the LMTP lookup, loopback health and status each answered within
// 1 s throughout, every reload applied, then five concurrent logins of one
// user all ok, the live heap after the reloads at most one replica above
// the live heap before them, and under an enforced memory limit a peak at
// most 90 % of it without an OOM event. The bounds are literals here, so changing a constant in the
// service fails this test.
func TestEdgeWorkload(t *testing.T) {
	floodFor, err := strconv.Atoi(os.Getenv("NUNTIUS_EDGE_WORKLOAD"))
	if err != nil {
		t.Skip("opt-in: scripts/edge-workload-test.sh")
	}
	strategy := os.Getenv("NUNTIUS_EDGE_FREE")
	free := map[string]func(){"os": debug.FreeOSMemory, "gc": leaveToGC}[strategy]
	if free == nil || floodFor < 1 {
		t.Fatal("NUNTIUS_EDGE_FREE must be os or gc, NUNTIUS_EDGE_WORKLOAD positive")
	}
	limit := readMemoryMax(t)
	oomBefore := readMemoryEvents(t)
	f := maximumServiceFixture(t)
	f.s.passwords = newPasswordAdmission(cryptoWorkers, free)
	var active, activeMax atomic.Int64
	f.s.verify = func(stored string, pw []byte) (bool, error) {
		raise(&activeMax, active.Add(1))
		defer active.Add(-1)
		return password.Verify(stored, pw)
	}
	names := make([]string, 256)
	for i := range names {
		names[i] = f.p.Mailboxes[i*len(f.p.Mailboxes)/len(names)].LocalPart + "@example.test"
	}
	debug.FreeOSMemory()
	liveBefore := liveHeap()

	authGauge, mapGauge := newGauge(), newGauge()
	authPath := servedAuth(t, f.s, authGauge)
	mapPath := servedMaps(t, f.s, mapGauge)
	statusPath := statusSocket(t, f.s)
	healthAddr := servedHealth(t, f.s)

	// The probes' own connections and the flood's exist before the slow
	// and idle clients take the remaining slots.
	probe := unixHTTP(authPath, 1)
	mapConn, err := net.DialTimeout("unix", mapPath, testwait.Limit(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mapConn.Close() }()
	mapReader := bufio.NewReader(mapConn)
	if got := mapQuery(t, mapConn, mapReader, "mailboxes "+names[0]); got != "OK 1" {
		t.Fatalf("map before the workload: %q", got)
	}
	if code, out, _ := queryAuth(t, probe, "/v1/lookup", requestBody(names[0], "lmtp", "")); code != http.StatusOK || out.Verdict != verdictOK {
		t.Fatalf("LMTP lookup before the workload: %d %+v", code, out)
	}
	const floodClients = 16
	flood := unixHTTP(authPath, floodClients)
	var warm sync.WaitGroup
	for i := range floodClients {
		warm.Go(func() {
			code, out, _ := queryAuth(t, flood, "/v1/lookup", requestBody(names[i], "lmtp", ""))
			if code != http.StatusOK || out.Verdict != verdictOK {
				t.Errorf("flood connection %d: %d %+v", i, code, out)
			}
		})
	}
	warm.Wait()
	if t.Failed() {
		t.FailNow()
	}

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var attackers sync.WaitGroup
	attack := func(n int, f func(context.Context) error) {
		for range n {
			attackers.Go(func() {
				for ctx.Err() == nil {
					if err := f(ctx); err != nil && ctx.Err() == nil {
						t.Errorf("attacker: %v", err)
						return
					}
				}
			})
		}
	}
	// The last header line never ends: the server must cut at its 2 s header
	// deadline. The marker header lets the gauge tell these apart.
	attack(80, func(ctx context.Context) error {
		return heldConn(ctx, authPath, "POST /v1/auth HTTP/1.1\r\nHost: "+authAuthority+"\r\nX-Workload: slow-header\r\nContent-Type: appl", "")
	})
	// Complete headers, a body that never arrives: cut at the 2 s body deadline.
	attack(8, func(ctx context.Context) error {
		return heldConn(ctx, authPath, "POST /v1/auth HTTP/1.1\r\nHost: "+authAuthority+"\r\nX-Workload: slow-body\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{", "")
	})
	// One lookup, then idle on the kept-alive connection: closed by the
	// server at its 10 s idle timeout.
	lookup := requestBody(names[1], "lmtp", "")
	attack(4, func(ctx context.Context) error {
		return heldConn(ctx, authPath, fmt.Sprintf("POST /v1/lookup HTTP/1.1\r\nHost: %s\r\nX-Workload: idle\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", authAuthority, len(lookup), lookup), "HTTP/1.1 200 OK")
	})
	// Map clients that send nothing: cut at the 2 s read deadline.
	attack(140, func(ctx context.Context) error { return heldConn(ctx, mapPath, "", "") })

	// The flood: until the reloads are done, half the clients with the
	// right password, half with a wrong one.
	reloadsDone := make(chan struct{})
	type outcome struct{ ok, failed, tempfail, wrongAccepted, errors atomic.Int64 }
	var floodOut outcome
	var floodWG sync.WaitGroup
	var admittedMax atomic.Int64
	floodStart := time.Now()
	cpuBefore := processCPU(t)
	for i := range floodClients {
		floodWG.Go(func() {
			pw := throughputPassword
			if i%2 == 1 {
				pw = "wrong-" + throughputPassword
			}
			for n := i; ; n += floodClients {
				select {
				case <-reloadsDone:
					return
				default:
				}
				verdict, err := workloadAuth(t.Context(), flood, names[n%len(names)], pw)
				switch {
				case err != nil:
					floodOut.errors.Add(1)
					t.Errorf("flood login: %v", err)
					return
				case verdict == verdictOK && i%2 == 1:
					floodOut.wrongAccepted.Add(1)
				case verdict == verdictOK:
					floodOut.ok.Add(1)
				case verdict == verdictFailed:
					floodOut.failed.Add(1)
				default:
					floodOut.tempfail.Add(1)
				}
			}
		})
	}
	// Admission is sampled: the semaphore's fill is the admitted requests.
	go func() {
		for {
			select {
			case <-reloadsDone:
				return
			case <-time.After(time.Millisecond):
				raise(&admittedMax, int64(len(f.s.passwords.admitted)))
			}
		}
	}()
	// Six higher publications, the first after the flood has run for its
	// time, each encoded and loaded as the agent's write and the watcher's
	// read would (the test's encoding counts in the peak, an upper bound).
	reloadErr := make(chan error, 1)
	go func() {
		defer close(reloadsDone)
		select {
		case <-time.After(time.Duration(floodFor) * time.Second):
		case <-ctx.Done():
			reloadErr <- ctx.Err()
			return
		}
		for g := uint64(3); g <= 8; g++ {
			if err := reloadMaximum(f, g); err != nil {
				reloadErr <- fmt.Errorf("generation %d: %w", g, err)
				return
			}
			time.Sleep(time.Second)
		}
		reloadErr <- nil
	}()

	// Probes back to back until the reloads are done, and the one-shot
	// bound checks in between.
	var mapMax, lmtpMax, healthMax, statusMax time.Duration
	probes := 0
	oversized := make(chan error, 2)
	go func() {
		oversized <- rawStatus(authPath, "POST /v1/auth HTTP/1.1\r\nHost: "+authAuthority+"\r\nX-Pad: "+strings.Repeat("x", 16<<10)+"\r\n\r\n", 431)
	}()
	// A valid lookup padded to 4097 bytes: refused for its length alone.
	padded := requestBody(names[2], "lmtp", "")
	padded += strings.Repeat(" ", 4097-len(padded))
	go func() {
		oversized <- rawStatus(authPath, fmt.Sprintf("POST /v1/lookup HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", authAuthority, len(padded), padded), 400)
	}()
	for running := true; running; probes++ {
		select {
		case <-reloadsDone:
			running = false
		default:
		}
		name := names[probes%len(names)]
		mapMax = max(mapMax, timed(t, func() {
			if got := mapQuery(t, mapConn, mapReader, "mailboxes "+name); got != "OK 1" {
				t.Fatalf("map during the workload: %q", got)
			}
		}))
		lmtpMax = max(lmtpMax, timed(t, func() {
			code, out, _ := queryAuth(t, probe, "/v1/lookup", requestBody(name, "lmtp", ""))
			if code != http.StatusOK || out.Verdict != verdictOK {
				t.Fatalf("LMTP lookup during the workload: %d %+v", code, out)
			}
		}))
		healthMax = max(healthMax, timed(t, func() {
			if code := healthGet(t, healthAddr); code != http.StatusOK {
				t.Fatalf("health during the workload: %d", code)
			}
		}))
		statusMax = max(statusMax, timed(t, func() {
			if code, st, _ := getStatus(t, statusPath, "GET /status HTTP/1.1\r\nHost: edge\r\n\r\n"); code != http.StatusOK || !st.Ready {
				t.Fatalf("status during the workload: %d %+v", code, st)
			}
		}))
	}
	floodWG.Wait()
	elapsed := time.Since(floodStart)
	cpu := processCPU(t) - cpuBefore
	if err := receive(t, reloadErr); err != nil {
		t.Fatalf("reload under the workload: %v", err)
	}
	for range 2 {
		if err := receive(t, oversized); err != nil {
			t.Error(err)
		}
	}
	// The idle keep-alive clients need the server's 10 s idle timeout.
	for deadline := time.Now().Add(30 * time.Second); f.s.counters.snapshot().ClosesServerIdle < 4 && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
	}
	stop()
	attackers.Wait()
	counters := f.s.counters.snapshot()

	// Five concurrent logins of one user on the service the workload left.
	var five sync.WaitGroup
	fiveOK := atomic.Int64{}
	fiveClient := unixHTTP(authPath, 5)
	for range 5 {
		five.Go(func() {
			if verdict, err := workloadAuth(t.Context(), fiveClient, names[3], throughputPassword); err == nil && verdict == verdictOK {
				fiveOK.Add(1)
			}
		})
	}
	five.Wait()
	_, st, _ := getStatus(t, statusPath, "GET /status HTTP/1.1\r\nHost: edge\r\n\r\n")
	fiveClient.CloseIdleConnections()
	probe.CloseIdleConnections()
	flood.CloseIdleConnections()
	liveAfter := liveHeap()

	peak := readMemoryPeak(t)
	oomAfter := readMemoryEvents(t)
	logins := floodOut.ok.Load() + floodOut.failed.Load()
	line := fmt.Sprintf("edge_workload arch=%s free=%s gomemlimit_mib=%d elapsed=%s logins=%d logins_per_s=%.2f cpu_per_login=%s ok=%d failed=%d tempfail=%d queue_full=%d active_max=%d admitted_max=%d auth_conns_max=%d map_conns_max=%d slow_header_max=%s slow_body_max=%s idle_auth_max=%s idle_map_max=%s closes_server_idle=%d map_max=%s lmtp_max=%s health_max=%s status_max=%s probes=%d generation=%v five_ok=%d live_before_mib=%.1f live_after_mib=%.1f peak_mib=%.1f limit_mib=%.1f oom_delta=%d",
		runtime.GOARCH, strategy, debug.SetMemoryLimit(-1)>>20, elapsed.Round(time.Millisecond), logins, float64(logins)/elapsed.Seconds(), (cpu / time.Duration(max(logins, 1))).Round(time.Millisecond),
		floodOut.ok.Load(), floodOut.failed.Load(), floodOut.tempfail.Load(), counters.QueueFull, activeMax.Load(), admittedMax.Load(), authGauge.max.Load(), mapGauge.max.Load(),
		authGauge.longest("slow-header"), authGauge.longest("slow-body"), authGauge.longest("idle"), mapGauge.longest(""), counters.ClosesServerIdle,
		mapMax.Round(time.Microsecond), lmtpMax.Round(time.Microsecond), healthMax.Round(time.Microsecond), statusMax.Round(time.Microsecond), probes, generationOf(st), fiveOK.Load(),
		float64(liveBefore)/(1<<20), float64(liveAfter)/(1<<20), float64(peak)/(1<<20), float64(limit)/(1<<20), oomAfter-oomBefore)
	t.Log(line)

	check := func(ok bool, what string) {
		if !ok {
			t.Errorf("%s: %s", what, line)
		}
	}
	check(authGauge.max.Load() == 64, "accepted auth connections at the peak, want exactly 64")
	check(mapGauge.max.Load() == 128, "accepted map connections at the peak, want exactly 128")
	slowHeader, slowBody, idleAuth, idleMap := authGauge.longest("slow-header"), authGauge.longest("slow-body"), authGauge.longest("idle"), mapGauge.longest("")
	check(slowHeader >= 2*time.Second && slowHeader < 3*time.Second, "slow header connections not cut at 2 s")
	check(slowBody >= 2*time.Second && slowBody < 3*time.Second, "slow body connections not cut at 2 s")
	check(idleMap >= 2*time.Second && idleMap < 3*time.Second, "idle map connections not cut at 2 s")
	check(idleAuth >= 10*time.Second && idleAuth < 11*time.Second && counters.ClosesServerIdle >= 4, "idle auth connections not closed by the server at 10 s")
	check(authGauge.count("slow-header") > 80 && authGauge.count("slow-body") >= 8 && mapGauge.count("") > 140, "the slow and idle clients did not cycle")
	check(activeMax.Load() == 2, "verifications at once, want 2")
	check(admittedMax.Load() == 10 && counters.QueueFull > 0, "admitted verifications, want 10 with queue_full")
	check(floodOut.wrongAccepted.Load() == 0 && floodOut.errors.Load() == 0 && floodOut.ok.Load() > 0 && floodOut.failed.Load() > 0, "flood verdicts")
	check(mapMax <= time.Second && lmtpMax <= time.Second && healthMax <= time.Second && statusMax <= time.Second, "map, LMTP, health or status above 1 s")
	check(st.Ready && generationOf(st) == "8", "the six reloads were not all applied")
	check(fiveOK.Load() == 5, "five concurrent logins of one user")
	// After the six reloads the service holds one applied replica, as
	// before them: a replica kept per reload (about 7.8 MiB live each)
	// would leave the live heap at least one replica's size higher. The
	// collector under GOMEMLIMIT hides such a leak from the peak.
	check(liveAfter <= liveBefore+edgereplica.MaxBytes, "live heap after the reloads above the live heap before them plus one replica")
	if limit > 0 {
		check(peak <= limit*9/10 && oomAfter == oomBefore, "memory budget")
	}
}

// TestEdgeCPUCompetitor spins GOMAXPROCS goroutines for NUNTIUS_EDGE_SPIN
// seconds: the CPU competitor scripts/edge-workload-test.sh runs next to
// the workload, standing in for edge Dovecot and Postfix on the same CPUs.
func TestEdgeCPUCompetitor(t *testing.T) {
	seconds, err := strconv.Atoi(os.Getenv("NUNTIUS_EDGE_SPIN"))
	if err != nil {
		t.Skip("opt-in: scripts/edge-workload-test.sh")
	}
	until := time.Now().Add(time.Duration(seconds) * time.Second)
	var wg sync.WaitGroup
	var sink atomic.Uint64
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			x := uint64(1)
			for time.Now().Before(until) {
				for range 1 << 16 {
					x = x*6364136223846793005 + 1442695040888963407
				}
			}
			sink.Add(x)
		})
	}
	wg.Wait()
	t.Logf("spun %d s (%d)", seconds, sink.Load()&1)
}

func raise(v *atomic.Int64, n int64) {
	for {
		old := v.Load()
		if n <= old || v.CompareAndSwap(old, n) {
			return
		}
	}
}

func generationOf(s Status) string {
	if s.AppliedGeneration == nil {
		return "none"
	}
	return strconv.FormatUint(*s.AppliedGeneration, 10)
}

// gauge wraps the raw listener under the service's own admission
// (limitListener): it sees exactly the connections the service accepted,
// how many are open at once, and how long each lived from accept to the
// service's close, by the X-Workload marker of its first bytes.
type gauge struct {
	open, max atomic.Int64
	mu        sync.Mutex
	lives     map[string][]time.Duration
}

func newGauge() *gauge { return &gauge{lives: map[string][]time.Duration{}} }

func (g *gauge) wrap(l net.Listener) net.Listener { return gaugeListener{l, g} }

func (g *gauge) longest(kind string) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.lives[kind]) == 0 {
		return 0
	}
	return slices.Max(g.lives[kind])
}

func (g *gauge) count(kind string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.lives[kind])
}

type gaugeListener struct {
	net.Listener
	g *gauge
}

func (l gaugeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	raise(&l.g.max, l.g.open.Add(1))
	return &gaugeConn{Conn: c, g: l.g, accepted: time.Now()}, nil
}

type gaugeConn struct {
	net.Conn
	g        *gauge
	accepted time.Time
	mu       sync.Mutex
	head     []byte
	once     sync.Once
}

func (c *gaugeConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	if len(c.head) < 256 {
		c.head = append(c.head, p[:min(n, 256-len(c.head))]...)
	}
	c.mu.Unlock()
	return n, err
}

func (c *gaugeConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.g.open.Add(-1)
		c.mu.Lock()
		kind := "request"
		if len(c.head) == 0 {
			kind = ""
		} else if _, v, ok := strings.Cut(string(c.head), "X-Workload: "); ok {
			kind, _, _ = strings.Cut(v, "\r\n")
		}
		c.mu.Unlock()
		c.g.mu.Lock()
		c.g.lives[kind] = append(c.g.lives[kind], time.Since(c.accepted))
		c.g.mu.Unlock()
	})
	return err
}

// servedAuth serves the real auth server and listener stack of Run on a
// test socket, with the gauge under the admission.
func servedAuth(t *testing.T, s *service, g *gauge) string {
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
	go func() { done <- server.Serve(s.authListener(g.wrap(l))) }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := receive(t, done); !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	return path
}

func servedMaps(t *testing.T, s *service, g *gauge) string {
	t.Helper()
	dir := shortDir(t)
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "maps.sock")
	l, err := privateListener(path, socketPolicy{gid: os.Getegid(), dirMode: 0o750, sockMode: 0o660})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.serveMaps(ctx, s.mapListener(g.wrap(l))) }()
	t.Cleanup(func() {
		cancel()
		if err := receive(t, done); err != nil {
			t.Error(err)
		}
	})
	return path
}

// servedHealth is Run's health server and listener on a loopback port.
func servedHealth(t *testing.T, s *service) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := s.healthServer()
	done := make(chan error, 1)
	go func() { done <- server.Serve(healthListener(l)) }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := receive(t, done); !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	return l.Addr().String()
}

// healthGet is the healthcheck command's request: a fresh connection.
func healthGet(t *testing.T, addr string) int {
	t.Helper()
	c := &http.Client{Timeout: testwait.Limit(t), Transport: &http.Transport{DisableKeepAlives: true}}
	r, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, r.Body)
	_ = r.Body.Close()
	return r.StatusCode
}

func unixHTTP(path string, conns int) *http.Client {
	return &http.Client{Transport: &http.Transport{
		MaxIdleConnsPerHost: conns, MaxConnsPerHost: conns,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}}
}

// heldConn connects, sends prefix, optionally waits for an answer line, and
// then holds the connection until the server closes it (EOF or a reset).
// Only the caller's end of the test closes it from this side.
func heldConn(ctx context.Context, path, prefix, answer string) error {
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if prefix != "" {
		if _, err = io.WriteString(c, prefix); err != nil {
			return nil // cut before the prefix was sent
		}
	}
	r := bufio.NewReader(c)
	if answer != "" {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil
		}
		if !strings.HasPrefix(line, answer) {
			return fmt.Errorf("answer %q, want %q", line, answer)
		}
	}
	_, _ = io.Copy(io.Discard, r)
	return nil
}

// rawStatus sends one raw request and requires the status code.
func rawStatus(path, raw string, want int) error {
	c, err := net.DialTimeout("unix", path, 30*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	_, _ = io.WriteString(c, raw)
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return fmt.Errorf("want %d: %w", want, err)
	}
	_ = r.Body.Close()
	if r.StatusCode != want {
		return fmt.Errorf("status %d, want %d", r.StatusCode, want)
	}
	return nil
}

func workloadAuth(ctx context.Context, c *http.Client, user, pw string) (string, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+authAuthority+"/v1/auth", strings.NewReader(requestBody(user, "imap", pw)))
	if err != nil {
		return "", err
	}
	r.Header.Set("Content-Type", "application/json")
	response, err := c.Do(r)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	var out authResponse
	b, err := io.ReadAll(io.LimitReader(response.Body, maxAuthResponse+1))
	if err != nil || response.StatusCode != http.StatusOK || json.Unmarshal(b, &out) != nil {
		return "", fmt.Errorf("auth answer %d %q: %w", response.StatusCode, b, err)
	}
	return out.Verdict, nil
}

// reloadMaximum loads generation g of the maximum replica: the same records
// and revocations under a higher signed list number.
func reloadMaximum(f *edgeFixture, g uint64) error {
	now := f.clock.Now()
	revoked := make([]pki.Revoked, 1024)
	for i := range revoked {
		revoked[i] = pki.Revoked{Serial: big.NewInt(int64(i + 1)), RevokedAt: now, NotAfter: now.Add(pki.LeafLifetime)}
	}
	der, err := pki.CreateCRL(f.anchor, int64(g), revoked, now)
	if err != nil {
		return err
	}
	f.p.Role.StoreClientMaterial = edgereplica.Material{Generation: g, AnchorDER: base64.StdEncoding.EncodeToString(f.anchor.Cert.Raw), CRLDER: base64.StdEncoding.EncodeToString(der)}
	data, err := edgereplica.Encode(f.id, g, f.p, now)
	if err != nil {
		return err
	}
	defer clear(data)
	return f.l.Load(data)
}

// liveHeap is the heap the last full collection found live.
func liveHeap() uint64 {
	runtime.GC()
	sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(sample)
	return sample[0].Value.Uint64()
}
