package agent

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testwait"
)

// Local maximum-shape preflight. This process also owns control and gates, so its
// RSS is deliberately not presented as the native agent's cgroup measurement.
func BenchmarkAgentMaximumLocal(b *testing.B) {
	if b.N != 1 {
		b.Fatal("maximum fixture is bounded to one iteration")
	}
	b.StopTimer()
	streamContext, stop := context.WithCancel(context.Background())
	defer stop()
	streams := &nativeStreams{dueBootstrap: true, ctx: streamContext, tb: b, changed: make(chan struct{}, 1), failure: make(chan error, 1)}
	f := newProducerFixture(b, streams)
	f.provision()
	renewed, e := x509.ParseCertificate(f.a.id.key("agent").Certificate)
	must(b, e)
	if renewed.NotBefore.Before(f.clock.Now().Add(-24 * time.Hour)) {
		b.Fatal("due bootstrap leaf was not renewed")
	}
	must(b, f.st.SetStoreState(f.ctx, f.cfg.Name+".store.nuntius.internal", store.StoreActive))
	_, e = f.st.CreateGroup(f.ctx, "maximum")
	must(b, e)
	domain := strings.Repeat("a", 59) + "." + strings.Repeat("b", 59) + "." + strings.Repeat("c", 59) + ".test"
	_, e = f.st.CreateDomain(f.ctx, domain, "maximum")
	must(b, e)
	hash := "{SSHA256}" + base64.StdEncoding.EncodeToString(make([]byte, 36))
	for first := 1; first <= 20000; first += 250 {
		must(b, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			_, e := tx.Tx.Exec(ctx, `INSERT INTO mailboxes(domain_id,local_part,password_hash,quota_bytes,store_id) SELECT d.id,'u'||repeat('x',55)||lpad(n::text,5,'0'),$1,1024,$2 FROM domains d CROSS JOIN generate_series($3::integer,$4::integer) n`, hash, f.storeID, first, min(first+249, 20000))
			return e
		}))
	}
	for first := 1; first <= 19960; first += 250 {
		must(b, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			_, e := tx.Tx.Exec(ctx, `INSERT INTO aliases(domain_id,local_part) SELECT d.id,'a'||repeat('x',55)||lpad(n::text,5,'0') FROM domains d CROSS JOIN generate_series($1::integer,$2::integer) n`, first, min(first+249, 19960))
			if e == nil {
				_, e = tx.Tx.Exec(ctx, `INSERT INTO alias_targets(alias_id,mailbox_id) SELECT a.id,m.id FROM aliases a CROSS JOIN (SELECT id FROM mailboxes ORDER BY id LIMIT 3) m WHERE a.id BETWEEN $1 AND $2`, first, min(first+249, 19960))
			}
			return e
		}))
	}
	must(b, f.st.SetDomainActive(f.ctx, domain, false))
	var databaseBytes int64
	must(b, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		return tx.Tx.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&databaseBytes)
	}))
	if databaseBytes > 200<<20 {
		b.Fatal("maximum disposable database exceeds fixture bound")
	}
	f.publish()
	manifest := agentManifest(b, f)
	originalG := f.a.journal.State().HighestGeneration
	streams.arm.Store(1)
	timeoutStart := time.Now()
	if e = f.a.Reconcile(f.ctx); e == nil || errors.Is(e, ErrNotReady) {
		b.Fatal("held maximum role did not fail at request deadline")
	}
	waitNativeStream(b, streams, 1)
	if streams.started.Load() != 1 || streams.ended.Load() != 1 || f.a.journal.State().HighestGeneration != originalG {
		b.Fatal("native slow response phase not observed or changed durable G")
	}
	b.ReportMetric(float64(time.Since(timeoutStart).Milliseconds()), "slow-timeout-ms")
	start := time.Now()
	b.StartTimer()
	e = f.a.Reconcile(f.ctx)
	b.StopTimer()
	if !errors.Is(e, ErrNotReady) {
		b.Fatal(e)
	}
	state := f.a.journal.State()
	if state.PendingGeneration != 0 || !state.NonemptyHistory {
		b.Fatal("maximum publication incomplete")
	}
	b.ReportMetric(float64(time.Since(start).Microseconds())/1000, "reconcile-ms")
	edgeBytes, storeBytes := 0, 0
	for _, role := range manifest.Bundles {
		switch role.Kind {
		case "edge":
			edgeBytes = role.Bytes
		case "store":
			storeBytes = role.Bytes
		}
	}
	stageEntries, e := os.ReadDir(f.cfg.StagingDir)
	must(b, e)
	if len(stageEntries) != 0 {
		b.Fatal("completed maximum retained consumed staging")
	}
	if edgeBytes < 7<<20 || storeBytes < 6<<20 {
		b.Fatal("maximum encoded role dimensions missing")
	}
	b.ReportMetric(float64(edgeBytes), "edge-bytes")
	b.ReportMetric(float64(storeBytes), "store-bytes")
	b.ReportMetric(float64(databaseBytes), "database-bytes")
	loader, e := edgereplica.NewLoader(edgereplica.Identity{DeploymentID: state.DeploymentID, EdgeServerID: state.ServerID, EdgeGateIP: f.cfg.EdgeGateIP}, replicaClock{f.clock})
	must(b, e)
	defer loader.Close()
	must(b, loader.Reload(f.cfg.Volumes[EdgeReplica]))
	if h := loader.Health(); !h.Loaded || !h.StoreReady || h.Generation != uint64(state.HighestGeneration) {
		b.Fatal("maximum shared replica did not load")
	}
	before, e := os.ReadFile(filepath.Join(f.cfg.Volumes[EdgeReplica], "replica.json"))
	must(b, e)
	beforeHash := sum(before)
	must(b, f.st.SetDomainActive(f.ctx, domain, true))
	f.publish()
	streams.arm.Store(2)
	cancelContext, cancelPull := context.WithCancel(f.ctx)
	defer cancelPull()
	result := make(chan error, 1)
	go func() { result <- f.a.Reconcile(cancelContext) }()
	guard := time.NewTimer(testwait.Limit(b))
	defer guard.Stop()
	for streams.started.Load() != 2 {
		select {
		case <-streams.changed:
		case <-guard.C:
			b.Fatal("partial maximum cancellation phase not reached")
		}
	}
	cancelPull()
	guard.Reset(min(testwait.Limit(b), 5*time.Second))
	select {
	case e = <-result:
		if e == nil || errors.Is(e, ErrNotReady) {
			b.Fatal("cancelled maximum role accepted")
		}
	case <-guard.C:
		b.Fatal("partial maximum cancellation did not terminate")
	}
	waitNativeStream(b, streams, 2)
	current, e := os.ReadFile(filepath.Join(f.cfg.Volumes[EdgeReplica], "replica.json"))
	must(b, e)
	if sum(current) != beforeHash || f.a.journal.State().HighestGeneration != state.HighestGeneration {
		b.Fatal("cancelled maximum role changed active publication")
	}
	if e = f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		b.Fatal(e)
	}
	if f.a.journal.State().HighestGeneration <= state.HighestGeneration {
		b.Fatal("maximum cancellation retry did not advance G")
	}
	b.Logf("maximum agent publication G=%d rows=99840 completed; slow timeout, partial cancellation and retry observed; local combined process, not native memory acceptance", state.HighestGeneration)
}

func waitNativeStream(tb testing.TB, s *nativeStreams, mode int32) {
	tb.Helper()
	timer := time.NewTimer(testwait.Limit(tb))
	defer timer.Stop()
	for s.ended.Load() != mode {
		select {
		case <-s.changed:
		case e := <-s.failure:
			tb.Fatal(e)
		case <-timer.C:
			tb.Fatalf("native stream phase %d did not observe peer closure (start=%d,end=%d)", mode, s.started.Load(), s.ended.Load())
		}
	}
}
