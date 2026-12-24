package desiredstate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"weak"

	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/testfixtures/publicationfixture"
)

// This is a local preflight, not native cgroup acceptance. Run with -benchtime=1x.
// Each subcase owns its database and creates fewer than 100,000 small synthetic rows
// (publicationfixture.Mailboxes).
func BenchmarkPublicationMaximum(b *testing.B) {
	for _, edges := range []int{1, 64} {
		b.Run(fmt.Sprintf("edges-%d", edges), func(b *testing.B) {
			if os.Getenv("CI") != "" && os.Getenv("NUNTIUS_PUBLICATION_RESOURCE_NATIVE") != "1" {
				b.Fatal("CI publication benchmark requires the native control-budget cgroup")
			}
			if b.N != 1 {
				b.Fatal("bounded fixture requires -benchtime=1x")
			}
			b.StopTimer()
			p, f := publicationMaximumFixture(b, edges)
			size, now := f.DBBytes, f.Now
			ctx := context.Background()
			var renderedEdges atomic.Int64
			// A publication renders at most two objects at a time and keeps none.
			// With 500 mailboxes the memory limit sees neither 64 at once nor 64 kept.
			var rendering atomic.Int64
			var together atomic.Bool
			var mu sync.Mutex
			var objects []weak.Pointer[byte]
			live := 0
			p.project = func(pub *Publication, kind string, server int64, kr *secrets.Keyring, at time.Time) ([]byte, error) {
				defer rendering.Add(-1)
				if rendering.Add(1) > 2 {
					together.Store(true)
				}
				runtime.Gosched() // Lets any further worker in.
				out, err := pub.Bundle(kind, server, kr, at)
				if kind == "edge" && err == nil {
					mu.Lock()
					objects = append(objects, weak.Make(&out[0]))
					mu.Unlock()
					if renderedEdges.Add(1) == int64(edges) {
						runtime.GC()
						mu.Lock()
						for _, o := range objects {
							if o.Value() != nil {
								live++
							}
						}
						mu.Unlock()
					}
				}
				return out, err
			}
			var usageBefore syscall.Rusage
			if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usageBefore); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			start := time.Now()
			wrote, err := p.Publish(ctx, now)
			elapsed := time.Since(start)
			b.StopTimer()
			var usage syscall.Rusage
			if e := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); e != nil {
				b.Fatal(e)
			}
			b.ReportMetric(float64(elapsed.Nanoseconds())/1e6, "publish-ms")
			b.ReportMetric(float64(usage.Maxrss)*1024, "process-peak-RSS-bytes")
			b.ReportMetric(float64(renderedEdges.Load()), "edges-rendered")
			cpu := usage.Utime.Nano() + usage.Stime.Nano() - usageBefore.Utime.Nano() - usageBefore.Stime.Nano()
			b.ReportMetric(float64(cpu)/1e6, "publish-cpu-ms")
			b.Logf("edges=%d rendered=%d live=%d db_bytes=%d elapsed=%s process_peak_RSS_bytes=%d wrote=%v err=%v", edges, renderedEdges.Load(), live, size, elapsed, usage.Maxrss*1024, wrote, err)
			if os.Getenv("NUNTIUS_PUBLICATION_RESOURCE_NATIVE") == "1" {
				reportPublicationCgroup(b, edges)
			}
			if err != nil || !wrote {
				b.Fatalf("maximum candidate failed publication: %v", err)
			}
			if renderedEdges.Load() != int64(edges) {
				b.Fatalf("publication omitted edge projections: got=%d want=%d", renderedEdges.Load(), edges)
			}
			if together.Load() {
				b.Fatal("publication renders more than two objects at a time")
			}
			if live > 2 {
				b.Fatalf("publication keeps rendered objects: %d live at the last one", live)
			}
		})
	}
}

func reportPublicationCgroup(b *testing.B, edges int) {
	b.Helper()
	read := func(name string) string {
		b.Helper()
		raw, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", name))
		if err != nil {
			b.Fatal(err)
		}
		return strings.TrimSpace(string(raw))
	}
	const memoryLimit = 256 << 20
	if debug.SetMemoryLimit(-1) != publicationfixture.ControlGoMemoryLimit {
		b.Fatal("native publication probe requires the Compose control Go memory limit of 128MiB")
	}
	if read("memory.max") != strconv.Itoa(memoryLimit) || read("pids.max") != "128" {
		b.Fatal("native publication probe requires unchanged control memory/pid limits")
	}
	peak, err := strconv.ParseInt(read("memory.peak"), 10, 64)
	if err != nil || peak <= 0 || peak >= memoryLimit {
		b.Fatalf("publication cgroup peak outside budget: bytes=%d err=%v", peak, err)
	}
	for _, line := range strings.Split(read("memory.events"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && (fields[0] == "oom" || fields[0] == "oom_kill") && fields[1] != "0" {
			b.Fatalf("publication cgroup memory failure: %s", line)
		}
	}
	b.ReportMetric(float64(peak), "native-cgroup-peak-bytes")
	b.Logf("native publication edges=%d cgroup_peak_bytes=%d memory_limit=%d go_memory_limit=%d pids_limit=128 oom=0", edges, peak, memoryLimit, debug.SetMemoryLimit(-1))
}

func publicationMaximumFixture(tb testing.TB, edges int) (*Publisher, publicationfixture.Fixture) {
	tb.Helper()
	f := publicationfixture.Maximum(tb, edges)
	return &Publisher{Store: f.Store, Keyring: f.Keyring, Now: func() time.Time { return f.Now }, Mesh: f.Mesh, EdgePrivate: f.EdgePrivate}, f
}
