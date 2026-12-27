package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/edgereplica"
)

// Control has the role filter for this server. The agent has no work for that
// bundle yet (pklnx/nuntius#160): edge and store go on over several passes, a
// restart and new generations, and nothing asks for the bundle. (parseRoles leaves
// filter out of the agent's own roles.)
func TestAgentWithRoleFilter(t *testing.T) {
	f := newRoleFixture(t, []string{"control", "edge", "store", "filter"})
	reopen := func() {
		t.Helper()
		cfg, opt := f.a.cfg, f.a.opt
		must(t, f.a.Close())
		var e error
		f.a, e = Open(cfg, opt)
		must(t, e)
	}
	f.provision()
	pass := func(what string) {
		t.Helper()
		if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) || errors.Is(e, ErrRecovery) || errors.Is(e, ErrPublication) {
			t.Fatalf("%s: %v", what, e)
		}
		pub, e := f.p.Current(f.ctx)
		must(t, e)
		s := f.a.journal.State()
		if s.HighestGeneration != pub.Generation || s.PendingGeneration != 0 || slices.ContainsFunc(s.Digests, func(r Receipt) bool { return r.Kind == "filter" }) {
			t.Fatalf("%s: the journal has generation %d of %d, pending %d, digests %v", what, s.HighestGeneration, pub.Generation, s.PendingGeneration, s.Digests)
		}
		raw, e := os.ReadFile(filepath.Join(f.cfg.Volumes[EdgeReplica], "replica.json"))
		must(t, e)
		var env edgereplica.Envelope
		must(t, json.Unmarshal(raw, &env))
		if env.Generation != uint64(pub.Generation) {
			t.Fatalf("%s: the edge has generation %d of %d", what, env.Generation, pub.Generation)
		}
	}
	manifest := func() agentprotocol.Manifest {
		t.Helper()
		raw, e := f.a.transport.small(f.ctx, false, [32]byte{}, nil, "GET", "/agent/v1/manifest", nil, agentprotocol.MaxManifest)
		must(t, e)
		var m agentprotocol.Manifest
		must(t, json.Unmarshal(raw, &m))
		return m
	}
	filter := slices.IndexFunc(manifest().Bundles, func(b agentprotocol.Bundle) bool { return b.Kind == "filter" })
	if filter < 0 {
		t.Fatal("control does not name the bundle filter")
	}
	pass("first pass")
	pass("second pass of the same generation")
	reopen()
	pass("after a restart")
	_, e := f.st.CreateGroup(f.ctx, "acme")
	must(t, e)
	f.publish()
	pass("next generation")
	reopen()
	_, e = f.st.CreateGroup(f.ctx, "other")
	must(t, e)
	f.publish()
	pass("restart and next generation")

	check := func(what string, ok bool, change func(m *agentprotocol.Manifest)) {
		t.Helper()
		m := manifest()
		change(&m)
		raw, e := json.Marshal(m)
		must(t, e)
		got, e := f.a.validateManifest(raw)
		if (e == nil) != ok {
			t.Errorf("%s: %v, want accepted: %v", what, e, ok)
		}
		if e == nil && len(got.Bundles) != 4 {
			t.Errorf("%s: %d bundles stay, want 4", what, len(got.Bundles))
		}
	}
	check("unchanged", true, func(*agentprotocol.Manifest) {})
	check("filter twice", false, func(m *agentprotocol.Manifest) { m.Bundles = append(m.Bundles, m.Bundles[filter]) })
	check("filter without bytes", false, func(m *agentprotocol.Manifest) { m.Bundles[filter].Bytes = 0 })
	check("filter too large", false, func(m *agentprotocol.Manifest) { m.Bundles[filter].Bytes = agentprotocol.MaxRoleResponse + 1 })
	check("filter with a wrong digest", false, func(m *agentprotocol.Manifest) { m.Bundles[filter].SHA256 = strings.Repeat("A", 64) })
	check("another unknown bundle", false, func(m *agentprotocol.Manifest) { m.Bundles[filter].Kind = "groupware" })
}

// An agent of 0.2.0 at this control gets no answer: it keeps every file, and
// control names its server. After the update it goes on.
func TestAgentOfAnOldRelease(t *testing.T) {
	f := newProducerFixture(t)
	f.provision()
	old := snapshotOutputs(t, f.cfg)
	generation := f.a.journal.State().HighestGeneration
	_, e := f.st.CreateGroup(f.ctx, "acme")
	must(t, e)
	f.publish()
	release := f.a.cfg.Release
	set := func(release string) { f.a.cfg.Release, f.a.transport.cfg.Release = release, release }
	set("0.2.0")
	if e := f.a.Reconcile(f.ctx); e == nil || errors.Is(e, ErrRecovery) {
		t.Fatalf("a pass with the old release: %v", e)
	}
	requireOutputs(t, f.cfg, old)
	if got := f.a.journal.State().HighestGeneration; got != generation {
		t.Errorf("generation %d, want still %d", got, generation)
	}
	outdated := func() string {
		t.Helper()
		list, e := f.st.OutdatedServers(f.ctx)
		must(t, e)
		out := ""
		for _, s := range list {
			out += s.Name + " " + s.Release
		}
		return out
	}
	if got, want := outdated(), f.cfg.Name+" 0.2.0"; got != want {
		t.Errorf("servers that need the update: %q, want %q", got, want)
	}
	set(release)
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) || f.a.journal.State().HighestGeneration <= generation {
		t.Errorf("after the update: %v, generation %d", e, f.a.journal.State().HighestGeneration)
	}
	if got := outdated(); got != "" {
		t.Errorf("servers that need the update after it: %q", got)
	}
}
