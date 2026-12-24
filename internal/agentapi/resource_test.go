package agentapi

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/proxyproto"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testfixtures/publicationfixture"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
	"github.com/pklnx/nuntius/internal/testwait"
)

type resourceTB struct {
	testing.TB
	dirs []string
}

func (t *resourceTB) TempDir() string { d := t.TB.TempDir(); t.dirs = append(t.dirs, d); return d }

type resourceSink struct{ bytes int }

func (s *resourceSink) Write(p []byte) (int, error) {
	if len(p) > 1<<20-s.bytes {
		return 0, errors.New("export fixture exceeds bound")
	}
	s.bytes += len(p)
	return len(p), nil
}

type resourceOperation struct {
	name       string
	start, end time.Time
	bytes      int
	err        error
}

type resourcePeer struct {
	conn   *net.TCPConn
	reader *bufio.Reader
}

func openResourcePeer(tb testing.TB, addr net.Addr, leaf []byte, slow bool) *resourcePeer {
	tb.Helper()
	d := net.Dialer{Timeout: testwait.Limit(tb)}
	if slow {
		// Before the handshake: the window offered there cannot shrink later.
		d.Control = func(_, _ string, raw syscall.RawConn) (err error) {
			if e := raw.Control(func(fd uintptr) {
				err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1024)
			}); e != nil {
				return e
			}
			return err
		}
	}
	c, err := d.Dial("tcp", addr.String())
	must(tb, err)
	tcp := c.(*net.TCPConn)
	tb.Cleanup(func() { _ = tcp.Close() })
	must(tb, tcp.SetDeadline(time.Now().Add(testwait.Limit(tb))))
	if leaf != nil {
		h, e := proxyproto.Encode(proxyproto.Header{Source: netip.MustParseAddrPort("203.0.113.1:1234"), Destination: netip.MustParseAddrPort("192.0.2.1:7400"), LeafDER: leaf})
		must(tb, e)
		_, e = tcp.Write(h)
		must(tb, e)
	}
	return &resourcePeer{tcp, bufio.NewReader(tcp)}
}
func (p *resourcePeer) get(tb testing.TB, path string, want int, drain bool) *http.Response {
	tb.Helper()
	_, err := fmt.Fprintf(p.conn, "GET %s HTTP/1.1\r\nHost: control.nuntius.internal\r\nNuntius-Agent-Release: dev\r\nNuntius-Agent-Schema: 1\r\n\r\n", path)
	must(tb, err)
	r, err := http.ReadResponse(p.reader, nil)
	must(tb, err)
	if r.StatusCode != want {
		tb.Fatalf("resource HTTP status=%d want=%d path=%s", r.StatusCode, want, path)
	}
	if drain {
		_, err = io.Copy(io.Discard, io.LimitReader(r.Body, 256<<10))
		must(tb, err)
		must(tb, r.Body.Close())
	}
	return r
}

// smallWrites limits what the kernel takes from a response writer, so that a
// response of the target size (about 140 KB) also blocks at a slow reader.
type smallWrites struct{ net.Listener }

func (l smallWrites) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return c, c.(*net.TCPConn).SetWriteBuffer(4096)
}
func resourceServe(tb testing.TB, s *Service, agent bool) net.Addr {
	tb.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(tb, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, smallWrites{ln}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, agent) }()
	tb.Cleanup(func() {
		cancel()
		select {
		case e := <-done:
			must(tb, e)
		case <-time.After(testwait.Limit(tb)):
			tb.Error("resource HTTP shutdown stuck")
		}
	})
	return ln.Addr()
}

// BenchmarkAgentAPIOverlap holds two real TCP response writers, with a bounded
// receive window, while a publication, real hash/export and twenty
// independent operator Store pools overlap. No synthetic response ownership or
// delayed production callback substitutes for a blocked socket write. The
// publication stays open until these operations overlap it
// (publicationfixture.HoldPublication).
func BenchmarkAgentAPIOverlap(b *testing.B) { benchmarkControlOverlap(b, false) }

// BenchmarkPublicTLSOverlap preserves the real API/publication workload
// and additionally runs the actual registered CLI in three child processes.
func BenchmarkPublicTLSOverlap(b *testing.B) { benchmarkControlOverlap(b, true) }

func benchmarkControlOverlap(b *testing.B, tlsOverlap bool) {
	for _, edges := range []int{64} {
		b.Run(fmt.Sprintf("edges-%d", edges), func(b *testing.B) {
			if b.N != 1 {
				b.Fatal("bounded fixture requires -benchtime=1x")
			}
			native := os.Getenv("NUNTIUS_AGENT_API_RESOURCE_NATIVE") == "1"
			if os.Getenv("CI") != "" && !native {
				b.Fatal("CI requires the native control-budget cgroup")
			}
			if runtime.GOMAXPROCS(0) != 2 {
				b.Fatal("resource fixture requires GOMAXPROCS=2")
			}
			b.StopTimer()
			resourceMemorySnapshot(b, native, "process-start")
			tb := &resourceTB{TB: b}
			f := publicationfixture.Maximum(tb, edges)
			resourceMemorySnapshot(b, native, "fixture-seeded")
			if len(tb.dirs) != 1 {
				b.Fatal("fixture private directory count changed")
			}
			cfg := secrets.Config{KEKFile: filepath.Join(tb.dirs[0], "kek"), Now: func() time.Time { return f.Now }}
			ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(b))
			defer cancel()
			pubStore, err := store.Open(ctx, f.URL, store.WithMaxConnections(1))
			must(b, err)
			defer pubStore.Close()
			p := &desiredstate.Publisher{Store: pubStore, Keyring: f.Keyring, Now: func() time.Time { return f.Now }, Mesh: f.Mesh, EdgePrivate: f.EdgePrivate}
			wrote, err := p.Publish(ctx, f.Now)
			must(b, err)
			if !wrote {
				b.Fatal("initial publication absent")
			}
			resourceMemorySnapshot(b, native, "initial-publication")
			apiStore, err := store.Open(ctx, f.URL, store.WithMaxConnections(4))
			must(b, err)
			defer apiStore.Close()
			s, err := New(apiStore, f.Keyring, "dev")
			must(b, err)
			s.Now = func() time.Time { return f.Now }
			addr, boot := resourceServe(b, s, true), resourceServe(b, s, false)
			obs, err := pgx.Connect(ctx, f.URL)
			must(b, err)
			defer func() { _ = obs.Close(context.Background()) }()
			rows, err := obs.Query(ctx, `SELECT c.der FROM certificates c JOIN servers s ON s.id=c.server_id WHERE c.purpose='agent' AND 'edge'=ANY(s.roles) AND c.revoked_at IS NULL ORDER BY s.id LIMIT 2`)
			must(b, err)
			var leaves [][]byte
			for rows.Next() {
				var der []byte
				must(b, rows.Scan(&der))
				leaves = append(leaves, der)
			}
			must(b, rows.Err())
			rows.Close()
			if len(leaves) != 2 {
				b.Fatal("fixture needs two independently authorized edge servers")
			}

			var tlsBundle, cli string
			if tlsOverlap {
				cli = os.Getenv("NUNTIUS_TLS_RESOURCE_CLI")
				if cli == "" {
					b.Fatal("actual CLI binary required for public TLS resource acceptance")
				}
				var ids []int64
				rows, e := obs.Query(ctx, `SELECT id FROM servers WHERE 'edge'=ANY(roles) ORDER BY id`)
				must(b, e)
				for rows.Next() {
					var id int64
					must(b, rows.Scan(&id))
					ids = append(ids, id)
				}
				must(b, rows.Err())
				rows.Close()
				if len(ids) != 64 {
					b.Fatal("TLS resource requires all 64 assigned edges")
				}
				must(b, secrets.ConfigureTLS(ctx, f.Store, cfg, secrets.TLSConfiguration{Mode: "imported", Names: []string{"mail.example.org"}, Edges: ids}))
				// A real, large signed fullchain, generated only in this private fixture.
				bundle := publictlsfixture.BundleAt(b, publictlsfixture.Key(b), []string{"mail.example.org"}, 23000, time.Now())
				tlsBundle = filepath.Join(tb.dirs[0], "synthetic-tls.pem")
				must(b, os.WriteFile(tlsBundle, bundle, 0600))
			}
			var readers []*resourcePeer
			var responses []*http.Response
			for _, leaf := range leaves {
				c := openResourcePeer(b, addr, leaf, true)
				r := c.get(b, "/agent/v1/bundles/edge?generation=1", 200, false)
				if mailboxes, _ := publicationfixture.Mailboxes(b); r.ContentLength <= int64(mailboxes)*200 || r.ContentLength > 8<<20 {
					b.Fatalf("response size=%d", r.ContentLength)
				}
				readers = append(readers, c)
				responses = append(responses, r)
			}
			if len(s.large) != 2 {
				b.Fatal("actual slow readers did not retain both response lanes")
			}
			resourceMemorySnapshot(b, native, "slow-readers-held")
			resourceFairness(b, s, addr, boot, leaves[0])
			_, err = f.Store.CreateGroup(ctx, "api-overlap-trigger")
			must(b, err)
			release := f.HoldPublication(ctx, b)
			var beforeRevision, beforeG int64
			must(b, obs.QueryRow(ctx, `SELECT data_revision,generation FROM desired_state_head WHERE id`).Scan(&beforeRevision, &beforeG))
			b.StartTimer()
			started := time.Now()
			var cpuStart int64
			if native {
				cpuStart = resourceCPU(b)
			}
			published := make(chan resourceOperation, 1)
			var wg sync.WaitGroup
			defer func() { cancel(); wg.Wait() }()
			wg.Go(func() {
				w, e := p.Publish(ctx, f.Now)
				if e == nil && !w {
					e = errors.New("overlap publication absent")
				}
				published <- resourceOperation{name: "publish", start: started, end: time.Now(), err: e}
			})
			var pid int32
			var txstart time.Time
			var grant time.Time
			for pid == 0 {
				e := obs.QueryRow(ctx, `SELECT l.pid,a.xact_start FROM pg_locks l JOIN pg_stat_activity a USING(pid) WHERE locktype='advisory' AND classid=9801 AND objid=0 AND objsubid=2 AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`).Scan(&pid, &txstart)
				if e != nil && !errors.Is(e, pgx.ErrNoRows) {
					b.Fatal(e)
				}
				if pid != 0 {
					grant = time.Now()
					break
				}
				select {
				case op := <-published:
					b.Fatalf("publication completed before observable overlap: %v", op.err)
				default:
				}
			}
			resourceMemorySnapshot(b, native, "publication-lock-observed")
			operationCount := 22
			if tlsOverlap {
				operationCount += 3
			}
			operations := make(chan resourceOperation, operationCount)
			var hashDone atomic.Bool
			launch := func(name string, fn func(*store.Store) (int, error)) {
				wg.Go(func() {
					op := resourceOperation{name: name, start: time.Now()}
					u, e := url.Parse(f.URL)
					if e == nil {
						q := u.Query()
						q.Set("application_name", "api-resource-"+name)
						u.RawQuery = q.Encode()
						st, openErr := store.Open(ctx, u.String())
						e = openErr
						if e == nil {
							op.bytes, e = fn(st)
							st.Close()
						}
					}
					op.err = e
					op.end = time.Now()
					operations <- op
					if name == "hash" {
						hashDone.Store(true)
					}
				})
			}
			launch("hash", func(st *store.Store) (int, error) {
				h, e := st.HashPassword(ctx, "synthetic resource password, never a credential")
				if e == nil {
					kind, v := password.ValidateStored(h)
					e = v
					if e == nil && (kind != "ARGON2ID" || !strings.Contains(h, "$m=65536,t=3,p=1$")) {
						e = errors.New("required real 64MiB Argon parameters absent")
					}
				}
				return len(h), e
			})
			launch("export", func(st *store.Store) (int, error) {
				var sink resourceSink
				e := secrets.Export(ctx, st, cfg, []byte("synthetic resource export passphrase"), &sink)
				return sink.bytes, e
			})

			if tlsOverlap {
				launch("cli-hash", func(_ *store.Store) (int, error) {
					return resourceTLSCLI(ctx, cli, f.URL, cfg, []byte("synthetic resource CLI password\n"), "mailbox", "set", "user1@example.test", "--password-stdin")
				})
				launch("cli-export", func(_ *store.Store) (int, error) {
					return resourceTLSCLI(ctx, cli, f.URL, cfg, []byte("synthetic resource CLI export passphrase\n"), "secrets", "export")
				})
				launch("cli-import", func(_ *store.Store) (int, error) {
					_, e := resourceTLSCLI(ctx, cli, f.URL, cfg, nil, "tls", "import", "--bundle-file", tlsBundle)
					return 1, e
				})
			}
			for i := range 20 {
				launch(fmt.Sprintf("operator-%02d", i), func(st *store.Store) (int, error) { return 0, st.SetDomainActive(ctx, "example.test", false) })
			}
			resourceMemorySnapshot(b, native, "operators-launched")
			var seenHash, seenExport, seenCLIImportWait, seenOperators, released bool
			var releasedAt time.Time
			var connections int
			for {
				// The held publication may write once the hash is done, the export's
				// hash was seen, and the operators and the CLI import wait for it.
				if !released && hashDone.Load() && seenExport && seenOperators && (seenCLIImportWait || !tlsOverlap) {
					release()
					released = true
				}
				var held, hash, export bool
				var count, queued int
				e := obs.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING(pid) WHERE pid=$1 AND a.xact_start=$2 AND locktype='advisory' AND classid=9801 AND objid=0 AND objsubid=2 AND granted), EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING(pid) WHERE locktype='advisory' AND classid=$3 AND objid=0 AND objsubid=2 AND granted AND a.datname=current_database() AND a.application_name='api-resource-hash'), EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING(pid) WHERE locktype='advisory' AND classid=$3 AND objid=0 AND objsubid=2 AND granted AND a.datname=current_database() AND a.application_name='api-resource-export'), (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()), (SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a USING(pid) WHERE locktype='advisory' AND classid=9801 AND objid=0 AND objsubid=2 AND NOT granted AND a.datname=current_database() AND a.application_name LIKE 'api-resource-operator-%')`, pid, txstart, store.LockClassHash).Scan(&held, &hash, &export, &count, &queued)
				must(b, e)
				connections = max(connections, count)
				if tlsOverlap && held {
					var waiting bool
					must(b, obs.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING(pid) WHERE locktype='advisory' AND classid=9801 AND NOT granted AND a.datname=current_database() AND a.application_name='api-resource-cli-tls')`).Scan(&waiting))
					seenCLIImportWait = seenCLIImportWait || waiting
				}
				if !held {
					releasedAt = time.Now()
					break
				}
				seenHash = seenHash || hash
				seenExport = seenExport || export
				seenOperators = seenOperators || queued == 20
			}
			var pub resourceOperation
			select {
			case pub = <-published:
			case <-ctx.Done():
				b.Fatal(ctx.Err())
			}
			must(b, pub.err)
			resourceMemorySnapshot(b, native, "publication-finished")
			var latencies []time.Duration
			var hashInside bool
			for range operationCount {
				select {
				case op := <-operations:
					must(b, op.err)
					if strings.HasPrefix(op.name, "operator-") {
						if !op.start.Before(releasedAt) {
							b.Fatal("operator did not contend during publication")
						}
						latencies = append(latencies, op.end.Sub(op.start))
					} else {
						b.Logf("real %s elapsed=%s bytes=%d end_relative=%s", op.name, op.end.Sub(op.start), op.bytes, op.end.Sub(started))
						if op.bytes == 0 {
							b.Fatal("hash/export produced no output")
						}
						if op.name == "hash" {
							hashInside = op.end.Before(releasedAt)
						}
					}
				case <-ctx.Done():
					b.Fatal(ctx.Err())
				}
			}
			b.StopTimer()
			if native {
				delta := resourceCPU(b) - cpuStart
				if delta <= 0 {
					b.Fatal("native CPU work missing")
				}
				b.ReportMetric(float64(delta), "cgroup-cpu-us")
			}
			if !seenHash || !seenExport || !hashInside || len(latencies) != 20 {
				b.Fatalf("overlap missing: hash=%v export=%v hash_completed=%v operators=%d", seenHash, seenExport, hashInside, len(latencies))
			}
			if len(s.large) != 2 {
				b.Fatal("response lane released before slow client completion")
			}
			resourceFairness(b, s, addr, boot, leaves[0])
			// Cancellation must release actual response bytes and admission. No forced
			// GC or memory-peak reset hides retirement costs from the native measurement.
			for i, c := range readers {
				must(b, c.conn.Close())
				_ = responses[i].Body.Close()
			}
			for len(s.large) != 0 {
				if ctx.Err() != nil {
					b.Fatal("slow reader cancellation retained admission")
				}
				runtime.Gosched()
			}
			resourceMemorySnapshot(b, native, "readers-retired")
			var revision, publishedRevision, g int64
			var exported *time.Time
			must(b, obs.QueryRow(ctx, `SELECT data_revision,published_revision,generation,(SELECT last_export_at FROM secret_keyring) FROM desired_state_head WHERE id`).Scan(&revision, &publishedRevision, &g, &exported))
			if revision != beforeRevision+20+map[bool]int64{false: 0, true: 1}[tlsOverlap] || publishedRevision != beforeRevision || g != beforeG+1 || exported == nil || (!tlsOverlap && !exported.Equal(f.Now)) {
				b.Fatalf("publication/operator/export state differs: revision=%d published=%d G=%d", revision, publishedRevision, g)
			}

			if tlsOverlap {
				var mode string
				var selected int
				var seq int64
				must(b, obs.QueryRow(ctx, `SELECT mode,active_version,tls_sequence FROM public_tls_profile`).Scan(&mode, &selected, &seq))
				if mode != "imported" || selected != 1 || seq != 2 || !seenCLIImportWait {
					b.Fatal("actual CLI import did not select exact version/T")
				}
				b.Logf("public_tls_overlap actual_cli_hash_export_import=3 assigned_edges=64 mode=%s active=%d T=%d", mode, selected, seq)
			}
			slices.Sort(latencies)
			p95 := latencies[(95*len(latencies)+99)/100-1]
			b.ReportMetric(float64(p95.Nanoseconds())/1e6, "operator-p95-ms")
			b.Logf("api_overlap edges=%d db_bytes=%d response_sizes=%d,%d publication=%s lock_observed=%s operators=20 success=20 p95=%s max_db_backends=%d hash_observed=%v export_hash_observed=%v retired_lanes=%d", edges, f.DBBytes, responses[0].ContentLength, responses[1].ContentLength, pub.end.Sub(started), releasedAt.Sub(grant), p95, connections, seenHash, seenExport, len(s.large))
			if native {
				resourceCgroup(b)
				workload := "agent_api"
				if tlsOverlap {
					workload = "public_tls"
				}
				// The outer harness requires both markers. Emit only after the
				// actual workload, state/retirement checks and cgroup acceptance.
				b.Logf("native_control_complete workload=%s assigned_edges=%d operators=%d held_readers=%d retired_lanes=%d actual_cli=%d", workload, edges, len(latencies), len(readers), len(s.large), operationCount-22)
			}
		})
	}
}

func resourceFairness(tb testing.TB, s *Service, addr, boot net.Addr, leaf []byte) {
	tb.Helper()
	start := time.Now()
	c := openResourcePeer(tb, addr, leaf, false)
	c.get(tb, "/agent/v1/manifest", 503, true)
	must(tb, c.conn.Close())
	bootstrap := openResourcePeer(tb, boot, nil, false)
	bootstrap.get(tb, "/join/v1/lists", 200, true)
	must(tb, bootstrap.conn.Close())
	if len(s.db) != 0 {
		tb.Fatal("slow response retained DB admission")
	}
	tb.Logf("slow_reader_fairness actual_manifest_busy_and_bootstrap_success elapsed=%s", time.Since(start))
}
func resourceCgroup(tb testing.TB) {
	tb.Helper()
	read := func(name string) string {
		b, e := os.ReadFile(filepath.Join("/sys/fs/cgroup", name))
		must(tb, e)
		return strings.TrimSpace(string(b))
	}
	const limit = 256 << 20
	if debug.SetMemoryLimit(-1) != publicationfixture.ControlGoMemoryLimit {
		tb.Fatal("native API fixture requires the Compose control Go memory limit of 128MiB")
	}
	if read("memory.max") != strconv.Itoa(limit) || read("pids.max") != "128" || read("cpu.max") != "200000 100000" {
		tb.Fatal("native API fixture requires unchanged control memory/CPU/pid limits")
	}
	peak, err := strconv.ParseInt(read("memory.peak"), 10, 64)
	must(tb, err)
	if peak <= 0 || peak >= limit {
		tb.Fatalf("native API cgroup peak=%d limit=%d", peak, limit)
	}
	for _, line := range strings.Split(read("memory.events"), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && (f[0] == "oom" || f[0] == "oom_kill") && f[1] != "0" {
			tb.Fatalf("native API memory failure: %s", line)
		}
	}
	tb.Logf("native_api cgroup_peak_bytes=%d memory_limit=%d go_memory_limit=%d pids_limit=128 oom=0", peak, limit, debug.SetMemoryLimit(-1))
}

// Retain phase evidence before a native OOM can prevent the final assertion.
// ReadMemStats observes the heap; it does not request GC or reset cgroup peaks.
func resourceMemorySnapshot(tb testing.TB, native bool, phase string) {
	if !native {
		return
	}
	tb.Helper()
	current, err := os.ReadFile("/sys/fs/cgroup/memory.current")
	must(tb, err)
	peak, err := os.ReadFile("/sys/fs/cgroup/memory.peak")
	must(tb, err)
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	tb.Logf("native_api_phase=%s current_bytes=%s peak_bytes=%s heap_alloc=%d heap_inuse=%d heap_sys=%d heap_idle=%d heap_released=%d next_gc=%d num_gc=%d", phase, strings.TrimSpace(string(current)), strings.TrimSpace(string(peak)), m.HeapAlloc, m.HeapInuse, m.HeapSys, m.HeapIdle, m.HeapReleased, m.NextGC, m.NumGC)
}

// Output is bounded and never logged (export stdout contains encrypted secrets).
func resourceTLSCLI(ctx context.Context, binary, dbURL string, cfg secrets.Config, input []byte, args ...string) (int, error) {
	u, err := url.Parse(dbURL)
	if err != nil {
		return 0, err
	}
	q := u.Query()
	q.Set("application_name", "api-resource-cli-"+args[0])
	u.RawQuery = q.Encode()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = append(os.Environ(), "NUNTIUS_DATABASE_URL="+u.String(), "NUNTIUS_KEK_FILE="+cfg.KEKFile)
	cmd.Stdin = bytes.NewReader(input)
	var output resourceSink
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return 0, fmt.Errorf("bounded synthetic TLS CLI %s failed: %w", args[0], err)
	}
	return output.bytes, nil
}

func resourceCPU(tb testing.TB) int64 {
	tb.Helper()
	data, err := os.ReadFile("/sys/fs/cgroup/cpu.stat")
	must(tb, err)
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "usage_usec" {
			n, err := strconv.ParseInt(f[1], 10, 64)
			must(tb, err)
			return n
		}
	}
	tb.Fatal("native cgroup CPU accounting missing")
	return 0
}
