//go:build linux

package edge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

const throughputPassword = "native-edge-fixture-password"

// freeStrategies are the tuning's strategies for the array of a returned
// verification.
var freeStrategies = map[string]func(){"collect": runtime.GC, "os": debug.FreeOSMemory, "gc": func() {}}

// TestEdgeThroughput is the throughput tuning of plan "Login throughput"
// (pklnx/nuntius#34): the real service with a serviceFixture replica, real
// Argon2id at today's parameters through the auth socket, the crypto
// admission saturated (workers + the queue of 8 clients) while maps, the
// LMTP lookup and health are queried. Opt-in, run by
// scripts/edge-throughput-test.sh inside the 384 MiB / 2 CPU / pids 128
// budget of nuntius-edge, once per variant:
//
//	NUNTIUS_EDGE_THROUGHPUT  logins to measure
//	NUNTIUS_EDGE_WORKERS     1 or 2 crypto workers
//	NUNTIUS_EDGE_FREE        collect (the service's: runtime.GC after each
//	                         verification), os (debug.FreeOSMemory there) or
//	                         gc (GOMEMLIMIT only)
//	NUNTIUS_EDGE_REPLICA     target or maximum (serviceFixture)
//
// It fails on any refused or temporary login, a login slower than
// admissionTimeout (on a slow machine: than slowRunner times one Argon2id
// computation alone, whichever is longer), a queue_full, a map, LMTP or
// health answer slower than 1 s, a heap that ever holds more than one
// array beyond the workers' own, or one in more than 5 % of the samples,
// and, under an enforced memory limit, a peak above 90 % of it or an OOM
// event.
func TestEdgeThroughput(t *testing.T) {
	logins, err := strconv.Atoi(os.Getenv("NUNTIUS_EDGE_THROUGHPUT"))
	if err != nil {
		t.Skip("opt-in: scripts/edge-throughput-test.sh")
	}
	workers, err := strconv.Atoi(os.Getenv("NUNTIUS_EDGE_WORKERS"))
	if err != nil || workers < 1 || workers > 2 || logins < 1 {
		t.Fatal("NUNTIUS_EDGE_WORKERS must be 1 or 2, NUNTIUS_EDGE_THROUGHPUT positive")
	}
	strategy := os.Getenv("NUNTIUS_EDGE_FREE")
	free := freeStrategies[strategy]
	if free == nil {
		t.Fatal("NUNTIUS_EDGE_FREE must be collect, os or gc")
	}
	limit := readMemoryMax(t)
	oomBefore := readMemoryEvents(t)
	f, _ := serviceFixture(t)
	mailboxes := len(f.p.Mailboxes)
	f.s.passwords = newPasswordAdmission(workers, free)
	// The test compares the slowest login with a bound that knows the machine
	// (below), so the queue must not give up first. TestPasswordAdmissionTimeout
	// pins the 5 s.
	f.s.passwords.wait = testwait.Limit(t)
	reference := argonReference()
	// The service holds only the loaded replica; the test drops its own copy
	// of the payload so the peak is the service's.
	names := make([]string, 256)
	for i := range names {
		names[i] = f.p.Mailboxes[i*len(f.p.Mailboxes)/len(names)].LocalPart + "@example.test"
	}
	f.p = edgereplica.Payload{}
	debug.FreeOSMemory()
	heapBefore := heapObjects()
	client, _ := authClient(t, f.s)
	maps := mapSocket(t, f.s)
	conn, err := net.DialTimeout("unix", maps, testwait.Limit(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)

	clients := workers + maxQueuedPasswords
	jobs := make(chan string, logins)
	for i := range logins {
		jobs <- names[i%len(names)]
	}
	close(jobs)
	type result struct {
		verdict string
		elapsed time.Duration
		err     error
	}
	results := make(chan result, logins)
	cpuBefore := processCPU(t)
	start := time.Now()
	var wg sync.WaitGroup
	for i := range clients {
		wg.Go(func() {
			for user := range jobs {
				began := time.Now()
				verdict, err := throughputAuth(t.Context(), client, testClient(i), user)
				results <- result{verdict, time.Since(began), err}
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	// Maps, the LMTP lookup and health stay answered during the saturation:
	// query them back to back until the last login has returned.
	var mapMax, lmtpMax, healthMax time.Duration
	probes := 0
	heapMax, piled := uint64(0), 0
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		mapMax = max(mapMax, timed(t, func() {
			if got := mapQuery(t, conn, reader, "mailboxes "+names[probes%len(names)]); got != "OK 1" {
				t.Fatalf("map during the login saturation: %q", got)
			}
		}))
		lmtpMax = max(lmtpMax, timed(t, func() {
			code, out, _ := queryAuth(t, client, "/v1/lookup", requestBody(names[probes%len(names)], "lmtp", ""))
			if code != http.StatusOK || out.Verdict != verdictOK {
				t.Fatalf("LMTP lookup during the login saturation: %d %+v", code, out)
			}
		}))
		healthMax = max(healthMax, timed(t, func() {
			w := httptest.NewRecorder()
			f.s.healthHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
			if w.Code != http.StatusOK {
				t.Fatalf("health during the login saturation: %d", w.Code)
			}
		}))
		heap := heapObjects()
		heapMax = max(heapMax, heap)
		if heap > heapBefore+uint64(workers+1)<<26 {
			piled++
		}
		probes++
	}
	elapsed := time.Since(start)
	cpu := processCPU(t) - cpuBefore
	close(results)
	var durations []time.Duration
	for r := range results {
		if r.err != nil || r.verdict != verdictOK {
			t.Fatalf("login under saturation: verdict %q, %v; counters %+v", r.verdict, r.err, f.s.counters.snapshot())
		}
		durations = append(durations, r.elapsed)
	}
	slices.Sort(durations)
	counters := f.s.counters.snapshot()
	if counters.QueueFull != 0 || counters.AuthOK != uint64(logins+probes) {
		t.Fatalf("counters after the saturation: %+v, %d logins, %d lookups", counters, logins, probes)
	}
	if bound := time.Second; mapMax > bound || lmtpMax > bound || healthMax > bound {
		t.Fatalf("map %s, LMTP %s or health %s above %s during the saturation", mapMax, lmtpMax, healthMax, bound)
	}
	// Before and after: a machine can become slow during the test.
	reference = max(reference, argonReference())
	loginMax, loginBound := durations[len(durations)-1], max(admissionTimeout, slowRunner*reference)
	peak := readMemoryPeak(t)
	oomAfter := readMemoryEvents(t)
	line := fmt.Sprintf("edge_throughput arch=%s mailboxes=%d workers=%d free=%s gomemlimit_mib=%d logins=%d clients=%d elapsed=%s logins_per_s=%.2f cpu_per_login=%s login_p50=%s login_max=%s login_bound=%s argon2id_alone=%s map_max=%s lmtp_max=%s health_max=%s probes=%d heap_max_mib=%.1f piled_pct=%d peak_mib=%.1f limit_mib=%.1f oom_delta=%d",
		runtime.GOARCH, mailboxes, workers, strategy, debug.SetMemoryLimit(-1)>>20, logins, clients, elapsed.Round(time.Millisecond), float64(logins)/elapsed.Seconds(),
		(cpu / time.Duration(logins)).Round(time.Millisecond), durations[len(durations)/2].Round(time.Millisecond), loginMax.Round(time.Millisecond), loginBound.Round(time.Millisecond), reference.Round(time.Millisecond),
		mapMax.Round(time.Microsecond), lmtpMax.Round(time.Microsecond), healthMax.Round(time.Microsecond), probes, float64(heapMax)/(1<<20), 100*piled/probes, float64(peak)/(1<<20), float64(limit)/(1<<20), oomAfter-oomBefore)
	t.Log(line)
	if loginMax > loginBound {
		t.Fatalf("login slower than its bound: %s", line)
	}
	// The arrays are 64 MiB each. A collection can miss one now and then;
	// half of one is slack for the requests. With a small replica a service
	// that frees nothing itself (gc) can stay just below that peak, but holds
	// a third whole array in 9 % of the samples and more; the service in none.
	if heapMax > heapBefore+uint64(workers+1)<<26+1<<25 || piled*20 > probes {
		t.Fatalf("finished arrays pile up in the heap: %s", line)
	}
	if limit > 0 && (peak > limit*9/10 || oomAfter != oomBefore) {
		t.Fatalf("memory budget: %s", line)
	}
}

// slowRunner is how many computations of argonReference a login may take under
// saturation. With 2 workers and 10 clients it takes about 5 of them, so a
// machine of normal speed keeps admissionTimeout as its bound.
const slowRunner = 20

// argonReference is the time of one Argon2id computation with nothing else
// running, the median of 3. It has its own literal parameters (64 MiB, 3
// passes, 1 thread) and does not use the service's code, so a service that
// computes more than that does not raise its own bound.
func argonReference() time.Duration {
	took := make([]time.Duration, 3)
	for i := range took {
		began := time.Now()
		argon2.IDKey([]byte(throughputPassword), make([]byte, 16), 3, 64<<10, 1, 32)
		took[i] = time.Since(began)
		runtime.GC()
	}
	slices.Sort(took)
	return took[1]
}

func timed(t *testing.T, f func()) time.Duration {
	t.Helper()
	began := time.Now()
	f()
	return time.Since(began)
}

// mapQuery sends one socketmap request in one write and reads its netstring.
func mapQuery(t *testing.T, c net.Conn, r *bufio.Reader, input string) string {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(testwait.Limit(t))); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(c, "%d:%s,", len(input), input); err != nil {
		t.Fatal(err)
	}
	size, err := r.ReadString(':')
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSuffix(size, ":"))
	if err != nil || n < 0 || n > 1<<16 {
		t.Fatalf("socketmap length %q", size)
	}
	b := make([]byte, n+1)
	if _, err = io.ReadFull(r, b); err != nil || b[n] != ',' {
		t.Fatalf("socketmap frame: %v", err)
	}
	return string(b[:n])
}

func throughputAuth(ctx context.Context, c *http.Client, from netip.Addr, user string) (string, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+authAuthority+"/v1/auth", strings.NewReader(requestBody(user, "smtp", throughputPassword)))
	if err != nil {
		return "", err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(clientHeader, from.String())
	response, err := c.Do(r)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(response.Body, maxAuthResponse+1))
	if err != nil {
		return "", err
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("auth status %d", response.StatusCode)
	}
	var out authResponse
	if err = json.Unmarshal(b, &out); err != nil {
		return "", err
	}
	return out.Verdict, nil
}

// serviceFixture is the service with the replica NUNTIUS_EDGE_REPLICA names,
// at generation 2: 64 stores, mailboxes with today's Argon2id hash of one
// synthetic password, as many aliases, and a signed list of revocations.
//
//	target   500 mailboxes, 500 aliases, 64 revocations: the target size of
//	         50 active mailboxes with a reserve (pklnx/nuntius#119); gated
//	maximum  20,000 mailboxes, 20,000 aliases, 1,024 revocations: the
//	         accepted maximum (100,000 records, near edgereplica.MaxBytes);
//	         reported only
//
// The returned function loads a generation of the same records with a
// higher signed list number, and returns the size of the encoded replica.
func serviceFixture(t *testing.T) (*edgeFixture, func(uint64) (int, error)) {
	t.Helper()
	size, revocations := 500, 64
	switch replica := os.Getenv("NUNTIUS_EDGE_REPLICA"); replica {
	case "target":
	case "maximum":
		size, revocations = 20000, 1024
	default:
		t.Fatalf("NUNTIUS_EDGE_REPLICA must be target or maximum, not %q", replica)
	}
	maximum := size == 20000
	f := newFixture(t)
	stored, err := password.Hash(throughputPassword)
	if err != nil {
		t.Fatal(err)
	}
	f.p.Groups = f.p.Groups[:1]
	f.p.Domains = f.p.Domains[:1]
	f.p.SendAs = []edgereplica.SendAs{}
	f.p.Stores = make([]edgereplica.Store, 64)
	for i := range f.p.Stores {
		f.p.Stores[i] = edgereplica.Store{ID: int64(i + 1), ServerID: int64(i + 1), GateName: fmt.Sprintf("store-%d", i), GateIPv4: pointer(fmt.Sprintf("10.20.0.%d", i+1)), EgressPort: pointer(20000 + i*4), State: "active"}
	}
	f.p.Mailboxes = make([]edgereplica.Mailbox, size)
	for i := range f.p.Mailboxes {
		f.p.Mailboxes[i] = edgereplica.Mailbox{ID: int64(i + 1), DomainID: 1, LocalPart: fmt.Sprintf("m%048d", i), StoreID: int64(i%64 + 1), PasswordHash: stored, IMAP: true, POP3: true, SMTP: true, State: "active"}
	}
	f.p.Aliases = make([]edgereplica.Alias, size)
	targets := 0
	for i := range f.p.Aliases {
		n := 3
		if i == 0 {
			n = 100
		} else if maximum && i >= size-1188 {
			n = 2
		}
		ids := make([]int64, n)
		for j := range ids {
			ids[j] = int64(j + 1)
		}
		targets += n
		f.p.Aliases[i] = edgereplica.Alias{ID: int64(i + 1), DomainID: 1, LocalPart: pointer(fmt.Sprintf("a%048d", i)), Active: true, Targets: ids}
	}
	if records := len(f.p.Groups) + len(f.p.Domains) + len(f.p.AliasDomains) + len(f.p.Stores) + len(f.p.Mailboxes) + len(f.p.Aliases) + len(f.p.SendAs) + targets + revocations; maximum && records != 100000 {
		t.Fatalf("maximum replica records=%d", records)
	}
	load := func(g uint64) (int, error) {
		now := f.clock.Now()
		revoked := make([]pki.Revoked, revocations)
		for i := range revoked {
			revoked[i] = pki.Revoked{Serial: big.NewInt(int64(i + 1)), RevokedAt: now, NotAfter: now.Add(pki.LeafLifetime)}
		}
		der, err := pki.CreateCRL(f.anchor, int64(g), revoked, now)
		if err != nil {
			return 0, err
		}
		f.p.Role.StoreClientMaterial = edgereplica.Material{Generation: g, AnchorDER: base64.StdEncoding.EncodeToString(f.anchor.Cert.Raw), CRLDER: base64.StdEncoding.EncodeToString(der)}
		data, err := edgereplica.Encode(f.id, g, f.p, now)
		if err != nil {
			return 0, err
		}
		defer clear(data)
		return len(data), f.l.Load(data)
	}
	encoded, err := load(2)
	if err != nil {
		t.Fatal(err)
	}
	if maximum && encoded < edgereplica.MaxBytes*9/10 {
		t.Fatalf("maximum replica bytes=%d", encoded)
	}
	return f, load
}

func processCPU(t *testing.T) time.Duration {
	t.Helper()
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		t.Fatal(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// The cgroup v2 files of the container the test binary runs in; zero when
// there is no enforced limit (a plain go test run measures no budget).
func readMemoryMax(t *testing.T) uint64 {
	t.Helper()
	b, err := os.ReadFile("/sys/fs/cgroup/memory.max")
	if err != nil {
		return 0
	}
	n, err := strconv.ParseUint(string(bytes.TrimSpace(b)), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func readMemoryPeak(t *testing.T) uint64 {
	t.Helper()
	b, err := os.ReadFile("/sys/fs/cgroup/memory.peak")
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(string(bytes.TrimSpace(b)), 10, 64)
	return n
}

func readMemoryEvents(t *testing.T) uint64 {
	t.Helper()
	b, err := os.ReadFile("/sys/fs/cgroup/memory.events")
	if err != nil {
		return 0
	}
	var n uint64
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, " "); ok && (k == "oom" || k == "oom_kill") {
			x, _ := strconv.ParseUint(v, 10, 64)
			n += x
		}
	}
	return n
}
