package agent

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/store"
)

// A real agent makes its joining store active: only the pass in which the store
// gate and Dovecot run the published G does it. The agent then applies the G
// that carries the store's routes.
func TestAgentActivatesItsStore(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.a.cfg.Status[EdgeReplica] = "/edge-status"
	fe := &fakeEdge{dir: f.cfg.Volumes[EdgeReplica], now: f.clock.Now}
	f.a.opt.EdgeStatus = fe.status
	f.a.opt.Banner = func(context.Context, Volume) error { return nil }
	gateName := f.cfg.Name + ".store.nuntius.internal"
	pass := func(what string, want error) {
		t.Helper()
		f.clock.seconds.Add(31)
		if e := f.a.Reconcile(f.ctx); !errors.Is(e, want) || want == nil && e != nil {
			t.Fatalf("%s: %v, want %v", what, e, want)
		}
	}
	want := func(what, state string, routed bool) {
		t.Helper()
		rows, e := f.st.ListStores(f.ctx)
		must(t, e)
		raw, e := os.ReadFile(filepath.Join(f.cfg.Volumes[EdgeGate], "egress.json"))
		must(t, e)
		if len(rows) != 1 || rows[0].State != state || strings.Contains(string(raw), gateName) != routed {
			t.Fatalf("%s: stores %+v and routes %s, want %s and a route: %v", what, rows, raw, state, routed)
		}
	}
	f.provision()
	want("Dovecot has not applied anything", store.StoreJoining, false)
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		f.dc[v].Start()
	}
	fe.load()
	pass("everything up", nil)
	want("everything up", store.StoreActive, false)
	g := f.a.journal.State().HighestGeneration
	f.publish()
	pass("the next G", ErrNotReady)
	fe.load()
	pass("the next G", nil)
	want("the next G", store.StoreActive, true)
	if got := f.a.journal.State().HighestGeneration; got != g+1 {
		t.Fatalf("G %d, want %d", got, g+1)
	}
}

// An active store whose gate address is outside --mesh-net makes the edge
// refuse the publication. The agent names the store and the address, once until
// the cause is gone.
func TestAgentNamesStoreOutsideMesh(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	logs := &logBuffer{}
	f.a.opt.Log = slog.New(slog.NewTextHandler(logs, nil))
	mesh := f.a.cfg.Mesh
	outside := []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}
	must(t, f.st.SetStoreState(f.ctx, f.cfg.Name+".store.nuntius.internal", store.StoreActive))
	line := `level=WARN msg="store gate address outside --mesh-net: this edge takes no update" store=` + f.cfg.Name + `.store.nuntius.internal address=10.8.0.30` + "\n"
	refused := func(times int) {
		t.Helper()
		f.a.cfg.Mesh = outside
		f.publish()
		for range 2 {
			if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrPublication) {
				t.Fatalf("route outside --mesh-net: %v", e)
			}
		}
		if got := logs.count(line); got != times || logs.count("outside --mesh-net") != times {
			t.Fatalf("%d lines, want %d", got, times)
		}
	}
	refused(1)
	f.a.cfg.Mesh = mesh
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	_, e := f.st.CreateGroup(f.ctx, "second-g")
	must(t, e)
	refused(2)
}
