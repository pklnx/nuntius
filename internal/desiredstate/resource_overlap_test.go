package desiredstate

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testwait"
)

// Record the existing fixture's private bootstrap directory without copying the
// fixture or changing its signature. No key bytes leave secrets.Export.
type overlapFixtureTB struct {
	testing.TB
	dirs []string
}

func (t *overlapFixtureTB) TempDir() string {
	d := t.TB.TempDir()
	t.dirs = append(t.dirs, d)
	return d
}

type overlapDiscard struct{ bytes int }

func (w *overlapDiscard) Write(p []byte) (int, error) {
	if len(p) > 1<<20-w.bytes {
		return 0, errors.New("synthetic export exceeded 1 MiB")
	}
	w.bytes += len(p)
	return len(p), nil
}

type overlapOperation struct {
	name       string
	start, end time.Time
	err        error
	bytes      int
}

type overlapSample struct{ before, after time.Time }
type overlapMeasurement struct {
	exportHashObserved, operatorsWaited          bool
	hashFirst, hashLast, exportFirst, exportLast time.Time
	started, finished                            time.Time
	grant, release                               overlapSample
	grantLower, releaseLower                     time.Time
	observations, connections                    int
	hashObserved                                 bool
	operations                                   []overlapOperation
	rendered                                     int64
	err                                          error
}

// This is foundation overlap, not HTTP saturation: two real encoded edge
// objects stay live while a maximum publication, existing hash/export APIs and
// twenty bounded operator attempts use their own default CLI Store pools. -benchtime=1x
// is mandatory. edges-1 is the race/preflight case; native acceptance uses64.
func BenchmarkPublicationOverlap(b *testing.B) {
	for _, edges := range []int{1, 64} {
		b.Run(fmt.Sprintf("edges-%d", edges), func(b *testing.B) {
			if b.N != 1 {
				b.Fatal("bounded overlap requires -benchtime=1x")
			}
			if os.Getenv("CI") != "" && os.Getenv("NUNTIUS_PUBLICATION_RESOURCE_NATIVE") != "1" {
				b.Fatal("CI overlap requires the native control-budget cgroup")
			}
			if runtime.GOMAXPROCS(0) != 2 {
				b.Fatal("overlap requires GOMAXPROCS=2")
			}
			b.StopTimer()
			fixture := &overlapFixtureTB{TB: b}
			p, f := publicationMaximumFixture(fixture, edges)
			url, dbBytes, now := f.URL, f.DBBytes, f.Now
			if len(fixture.dirs) != 1 {
				b.Fatalf("fixture bootstrap directory contract changed: %d directories", len(fixture.dirs))
			}
			config := secrets.Config{KEKFile: filepath.Join(fixture.dirs[0], "kek"), Now: func() time.Time { return now }}
			ctx := context.Background()
			if wrote, err := p.Publish(ctx, now); err != nil || !wrote {
				b.Fatalf("initial G: wrote=%v err=%v", wrote, err)
			}
			retained := overlapResponses(b, p, now)
			conn, err := pgx.Connect(ctx, url)
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = conn.Close(context.Background()) }()
			pool, err := pgxpool.ParseConfig(url)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := p.Store.CreateGroup(ctx, "overlap-trigger"); err != nil {
				b.Fatal(err)
			}
			var revision, generation int64
			if err := conn.QueryRow(ctx, `SELECT data_revision,generation FROM desired_state_head WHERE id`).Scan(&revision, &generation); err != nil {
				b.Fatal(err)
			}
			release := f.HoldPublication(ctx, b)
			var before syscall.Rusage
			if err := syscall.Getrusage(syscall.RUSAGE_SELF, &before); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			measured := measurePublicationOverlap(b, p, conn, url, config, now, release)
			b.StopTimer()
			if measured.finished.IsZero() {
				runtime.KeepAlive(retained)
				b.Fatalf("overlap could not finish measurement: %v", measured.err)
			}
			// Keep both complete response bodies live through publication AND all queued
			// operations. The earlier Publication object is no longer retained.
			runtime.KeepAlive(retained)
			var after syscall.Rusage
			if err := syscall.Getrusage(syscall.RUSAGE_SELF, &after); err != nil {
				b.Fatal(err)
			}
			cpu := after.Utime.Nano() + after.Stime.Nano() - before.Utime.Nano() - before.Stime.Nano()
			b.ReportMetric(float64(cpu)/1e6, "overlap-cpu-ms")
			b.ReportMetric(float64(after.Maxrss)*1024, "process-peak-RSS-bytes")
			b.ReportMetric(float64(len(retained[0])+len(retained[1])), "retained-response-bytes")
			b.ReportMetric(float64(measured.finished.Sub(measured.started).Nanoseconds())/1e6, "publish-ms")
			b.Logf("fixture edges=%d db_bytes=%d retained_sizes=%v per_CLI_pool_max_conns=%d max_observed_own_db_backends=%d observations=%d hash_lock_observed=%v export_hash_lock_observed=%v", edges, dbBytes, []int{len(retained[0]), len(retained[1])}, pool.MaxConns, measured.connections, measured.observations, measured.hashObserved, measured.exportHashObserved)
			b.Logf("source-lock first-grant/first-release query windows=[%s,%s]/[%s,%s]; acquisition bounds=[%s,%s] release bounds=[%s,%s]; hold bounds=[%s,%s] (all relative to publication start; SQL observations, not exact lock timestamps)", measured.grant.before.Sub(measured.started), measured.grant.after.Sub(measured.started), measured.release.before.Sub(measured.started), measured.release.after.Sub(measured.started), measured.grantLower.Sub(measured.started), measured.grant.after.Sub(measured.started), measured.releaseLower.Sub(measured.started), measured.release.after.Sub(measured.started), measured.releaseLower.Sub(measured.grant.after), measured.release.after.Sub(measured.grantLower))
			b.Logf("hash lock observations relative to publication start: CLI=[%s,%s] export=[%s,%s] (lock ownership observations, not exact Argon allocation lifetime)", measured.hashFirst.Sub(measured.started), measured.hashLast.Sub(measured.started), measured.exportFirst.Sub(measured.started), measured.exportLast.Sub(measured.started))
			b.ReportMetric(float64(measured.releaseLower.Sub(measured.grant.after).Nanoseconds())/1e6, "source-lock-lower-ms")
			b.ReportMetric(float64(measured.release.after.Sub(measured.grantLower).Nanoseconds())/1e6, "source-lock-upper-ms")
			reportOverlapOperations(b, measured)
			if os.Getenv("NUNTIUS_PUBLICATION_RESOURCE_NATIVE") == "1" {
				reportPublicationCgroup(b, edges)
			}
			if measured.err != nil {
				b.Fatal(measured.err)
			}
			if measured.rendered != int64(edges) {
				b.Fatalf("overlap omitted projections: got=%d want=%d", measured.rendered, edges)
			}
			if !measured.hashObserved || !measured.exportHashObserved {
				b.Fatal("real hash work was not observed under its advisory lock during publication")
			}
			var current, published, g int64
			var exported *time.Time
			if err := conn.QueryRow(ctx, `SELECT data_revision,published_revision,generation,(SELECT last_export_at FROM secret_keyring) FROM desired_state_head WHERE id`).Scan(&current, &published, &g, &exported); err != nil {
				b.Fatal(err)
			}
			var oldestReturn, latestReturn time.Time
			for _, op := range measured.operations {
				if strings.HasPrefix(op.name, "operator-") && op.err == nil {
					if oldestReturn.IsZero() || op.end.Before(oldestReturn) {
						oldestReturn = op.end
					}
					if op.end.After(latestReturn) {
						latestReturn = op.end
					}
				}
			}
			b.Logf("dirty lag observation: elapsed since earliest/latest successful CLI return=[%s,%s]; next worker reconciliation is not driven by this benchmark", time.Since(oldestReturn), time.Since(latestReturn))
			b.Logf("latest publication lag: source_revision=%d published_revision=%d delta=%d generation=%d; operations completed %s after publication", current, published, current-published, g, latestReturn.Sub(measured.finished))
			if current != revision+20 || published != revision || g != generation+1 {
				b.Fatalf("racing source revisions lost or extra publication: data=%d published=%d G=%d", current, published, g)
			}
			if exported == nil || !exported.Equal(now) {
				b.Fatal("real export did not persist last_export_at")
			}
			if _, err := p.Current(ctx); !errors.Is(err, store.ErrDesiredStateUnavailable) {
				b.Fatalf("racing dirty head served: %v", err)
			}
		})
	}
}

func overlapResponses(tb testing.TB, p *Publisher, now time.Time) [2][]byte {
	tb.Helper()
	current, err := p.Current(context.Background())
	if err != nil {
		tb.Fatal(err)
	}
	var servers []int64
	for _, sv := range current.source.Servers {
		if slices.Contains(sv.Roles, "edge") {
			servers = append(servers, sv.ID)
		}
	}
	if len(servers) == 0 {
		tb.Fatal("fixture has no edge")
	}
	var out [2][]byte
	for i := range out {
		out[i], err = current.Bundle("edge", servers[i%len(servers)], p.Keyring, now)
		if err != nil {
			tb.Fatal(err)
		}
		if len(out[i]) == 0 || len(out[i]) > edgereplica.MaxBytes {
			tb.Fatalf("retained edge response bound: %d", len(out[i]))
		}
	}
	return out
}

// The observer only reads pg_locks/pg_stat_activity and does not take 9801. It
// calls release, which lets the held publication write, once the hash is done,
// the export's hash was seen and the twenty operators wait for the publication.
// Each query brackets its snapshot; the previous absent
// and final present observations bound acquisition and release respectively.
func measurePublicationOverlap(tb testing.TB, p *Publisher, obs *pgx.Conn, databaseURL string, config secrets.Config, now time.Time, release func()) overlapMeasurement {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(tb))
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait(); p.project = nil }()
	var rendered atomic.Int64
	p.project = func(pub *Publication, kind string, server int64, kr *secrets.Keyring, at time.Time) ([]byte, error) {
		raw, err := pub.Bundle(kind, server, kr, at)
		if err == nil && kind == "edge" {
			rendered.Add(1)
		}
		return raw, err
	}
	result := overlapMeasurement{started: time.Now()}
	published := make(chan overlapOperation, 1)
	wg.Go(func() {
		wrote, err := p.Publish(ctx, now)
		if err == nil && !wrote {
			err = errors.New("overlap candidate did not publish")
		}
		published <- overlapOperation{name: "publish", end: time.Now(), err: err}
	})
	var publisherPID int32
	var publisherStart time.Time
	result.grantLower = result.started
	for publisherPID == 0 {
		before := time.Now()
		err := obs.QueryRow(ctx, `SELECT l.pid,a.xact_start FROM pg_locks l JOIN pg_stat_activity a USING(pid) WHERE locktype='advisory' AND classid=9801 AND objid=0 AND objsubid=2 AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`).Scan(&publisherPID, &publisherStart)
		result.observations++
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			result.err = err
			return result
		}
		if err == nil && publisherPID != 0 {
			result.grant = overlapSample{before: before, after: time.Now()}
			break
		}
		result.grantLower = before
		select {
		case done := <-published:
			result.finished = done.end
			result.err = errors.Join(errors.New("publication finished before source-lock observation"), done.err)
			return result
		default:
		}
	}
	operations := make(chan overlapOperation, 22)
	var hashDone atomic.Bool
	launch := func(name string, fn func(*store.Store) (int, error)) {
		wg.Go(func() {
			start := time.Now()
			u, err := url.Parse(databaseURL)
			n := 0
			if err == nil {
				q := u.Query()
				q.Set("application_name", "overlap-"+name)
				u.RawQuery = q.Encode()
				st, openErr := store.Open(ctx, u.String())
				err = openErr
				if err == nil {
					n, err = fn(st)
					st.Close()
				}
			}
			operations <- overlapOperation{name: name, start: start, end: time.Now(), err: err, bytes: n}
			if name == "hash" {
				hashDone.Store(true)
			}
		})
	}
	launch("hash", func(st *store.Store) (int, error) {
		hash, err := st.HashPassword(ctx, "synthetic overlap password, never a credential")
		if err != nil {
			return 0, err
		}
		scheme, err := password.ValidateStored(hash)
		if err == nil && (scheme != "ARGON2ID" || !strings.Contains(hash, "$m=65536,t=3,p=1$")) {
			err = errors.New("CLI hash did not perform the required 64 MiB Argon2id parameters")
		}
		return len(hash), err
	})
	launch("export", func(st *store.Store) (int, error) {
		var sink overlapDiscard
		err := secrets.Export(ctx, st, config, []byte("synthetic export passphrase for resource measurement"), &sink)
		return sink.bytes, err
	})
	// Exactly twenty CLI-like attempts, each with the independent Store used
	// by an actual invocation. Connection setup is timed; OS process startup
	// and separate Go runtime overhead are outside this foundation benchmark.
	for i := 0; i < 20; i++ {
		launch(fmt.Sprintf("operator-%02d", i), func(st *store.Store) (int, error) { return 0, st.SetDomainActive(ctx, "example.test", false) })
	}
	for ready, released := false, false; ; {
		// One sample after the state was seen, so that the lock's lower release
		// bound is later than the end of the hash.
		if ready && !released {
			release()
			released = true
		}
		ready = hashDone.Load() && result.exportHashObserved && result.operatorsWaited
		sample := overlapSample{before: time.Now()}
		var held, hash, exportHash bool
		var connections, waiting int
		err := obs.QueryRow(ctx, `SELECT
   EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING(pid) WHERE pid=$1 AND a.xact_start=$2 AND locktype='advisory' AND classid=9801 AND objid=0 AND objsubid=2 AND granted),
   EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING(pid) WHERE locktype='advisory' AND classid=$3 AND objid=0 AND objsubid=2 AND granted AND a.datname=current_database() AND a.application_name='overlap-hash'),
   EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING(pid) WHERE locktype='advisory' AND classid=$3 AND objid=0 AND objsubid=2 AND granted AND a.datname=current_database() AND a.application_name='overlap-export'),
   (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()),
   (SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a USING(pid) WHERE locktype='advisory' AND classid=9801 AND objid=0 AND objsubid=2 AND NOT granted AND a.datname=current_database() AND a.application_name LIKE 'overlap-operator-%')`, publisherPID, publisherStart, store.LockClassHash).Scan(&held, &hash, &exportHash, &connections, &waiting)
		sample.after = time.Now()
		result.observations++
		result.connections = max(result.connections, connections)
		if err != nil {
			result.err = err
			return result
		}
		if !held {
			result.release = sample
			break
		}
		result.releaseLower = sample.before
		result.hashObserved = result.hashObserved || hash
		result.exportHashObserved = result.exportHashObserved || exportHash
		result.operatorsWaited = result.operatorsWaited || waiting == 20
		if hash {
			if result.hashFirst.IsZero() {
				result.hashFirst = sample.before
			}
			result.hashLast = sample.after
		}
		if exportHash {
			if result.exportFirst.IsZero() {
				result.exportFirst = sample.before
			}
			result.exportLast = sample.after
		}
	}
	select {
	case done := <-published:
		result.finished = done.end
		result.err = done.err
	case <-ctx.Done():
		result.err = ctx.Err()
		return result
	}
	for i := 0; i < 22; i++ {
		select {
		case op := <-operations:
			result.operations = append(result.operations, op)
		case <-ctx.Done():
			result.err = errors.Join(result.err, ctx.Err())
			return result
		}
	}
	result.rendered = rendered.Load()
	return result
}

func reportOverlapOperations(b *testing.B, m overlapMeasurement) {
	b.Helper()
	var all, success []time.Duration
	timeouts, other, overlapped := 0, 0, 0
	for _, op := range m.operations {
		duration := op.end.Sub(op.start)
		if op.name == "hash" || op.name == "export" {
			b.Logf("%s elapsed=%s bytes=%d completed_at=%s complete_inside_observed_publication=%v err=%v", op.name, duration, op.bytes, op.end.Sub(m.started), op.end.Before(m.releaseLower), op.err)
			if op.err != nil {
				b.Errorf("%s failed: %v", op.name, op.err)
			}
			if op.name == "hash" && !op.end.Before(m.releaseLower) {
				b.Error("CLI 64 MiB hash did not complete inside observed publication")
			}
			if op.name == "export" && op.bytes == 0 {
				b.Error("real export produced no bytes")
			}
			continue
		}
		if op.err != nil {
			b.Logf("operator sample %s: elapsed=%s err=%v", op.name, duration, op.err)
		}
		all = append(all, duration)
		if op.start.Before(m.releaseLower) {
			overlapped++
		}
		switch {
		case op.err == nil:
			success = append(success, duration)
		case errors.Is(op.err, store.ErrLockTimeout):
			timeouts++
		default:
			other++
		}
	}
	p95 := func(samples []time.Duration) time.Duration {
		if len(samples) == 0 {
			return 0
		}
		slices.Sort(samples)
		return samples[(95*len(samples)+99)/100-1]
	}
	allP95, successP95 := p95(all), p95(success)
	b.ReportMetric(float64(allP95.Nanoseconds())/1e6, "operator-all-p95-ms")
	b.ReportMetric(float64(successP95.Nanoseconds())/1e6, "operator-success-p95-ms")
	b.ReportMetric(float64(timeouts), "operator-lock-timeouts")
	b.Logf("operator attempts=%d successes=%d lock_timeouts=%d other_errors=%d started_during_observed_publication=%d all_p95=%s success_p95=%s all_sorted_latencies=%v", len(all), len(success), timeouts, other, overlapped, allP95, successP95, all)
	if len(all) != 20 || len(success) != 20 || overlapped != 20 {
		b.Error("bounded operator burst did not complete all 20 contending attempts successfully")
	}
}
