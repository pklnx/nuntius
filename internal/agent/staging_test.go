package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/gate"
)

func requireEmptyStaging(t testing.TB, f *producerFixture) {
	t.Helper()
	entries, e := os.ReadDir(f.cfg.StagingDir)
	must(t, e)
	if len(entries) != 0 {
		t.Fatal("consumed staging retained after complete publication")
	}
}
func requireJournal(t *testing.T, f *producerFixture, before State) {
	t.Helper()
	a, _ := json.Marshal(before)
	b, _ := json.Marshal(f.a.journal.State())
	if !bytes.Equal(a, b) {
		t.Fatal("staging lifecycle changed durable journal")
	}
}
func restartAgent(t *testing.T, f *producerFixture) {
	t.Helper()
	cfg, opt := f.a.cfg, f.a.opt
	must(t, f.a.Close())
	a, e := Open(cfg, opt)
	must(t, e)
	f.a = a
}

func TestAgentStagingLifetime(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	requireEmptyStaging(t, f)
	old, state := snapshotOutputs(t, f.cfg), f.a.journal.State()
	// A cancelled attempt's partial is retained through Open, then removed only
	// when the next verified manifest starts a fresh candidate.
	must(t, f.a.staging.Write("store.json", []byte("obsolete complete"), 0600))
	must(t, f.a.staging.Write("store-users", []byte("obsolete rendered"), 0600))
	must(t, f.a.staging.Write("edge.json.tmp", []byte("cancelled partial"), 0600))
	restartAgent(t, f)
	raw, e := os.ReadFile(filepath.Join(f.cfg.StagingDir, "edge.json.tmp"))
	must(t, e)
	if string(raw) != "cancelled partial" {
		t.Fatal("restart discarded cancellation evidence")
	}
	var calls atomic.Int32
	var empty, observing atomic.Bool
	observe := f.a.opt.Observe
	f.a.opt.Observe = func(ctx context.Context, path string) (gate.Status, error) {
		observing.Store(true)
		return observe(ctx, path)
	}
	dial := f.a.transport.dial
	f.a.transport.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		calls.Add(1)
		if !observing.Load() {
			entries, e := os.ReadDir(f.cfg.StagingDir)
			if e == nil && len(entries) == 0 {
				empty.Store(true)
			}
		}
		return dial(ctx, network, address)
	}
	if e = f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	// The public TLS answer and its report come first, then the manifest.
	if calls.Load() < 4 || !empty.Load() {
		t.Fatal("obsolete staging overlapped the fresh fetch")
	}
	f.a.opt.Observe = observe
	requireEmptyStaging(t, f)
	requireOutputs(t, f.cfg, old)
	requireJournal(t, f, state)
	// Fresh staging deletion does not authorize an invalid candidate or advance G.
	must(t, f.a.staging.Write("store-users", []byte("obsolete rendered"), 0600))
	f.clock.seconds.Add(int64(24 * time.Hour / time.Second))
	f.publish()
	calls.Store(0)
	f.a.transport.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		// After public TLS (two), the manifest and one bundle.
		if calls.Add(1) >= 5 { // through every gate
			return nil, errors.New("synthetic role fetch refusal")
		}
		return dial(ctx, network, address)
	}
	if e = f.a.Reconcile(f.ctx); e == nil || errors.Is(e, ErrNotReady) {
		t.Fatal("refused fresh candidate accepted", e)
	}
	if _, e = os.Stat(filepath.Join(f.cfg.StagingDir, "store-users")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("obsolete rendered stage survived candidate start", e)
	}
	requireOutputs(t, f.cfg, old)
	requireJournal(t, f, state)
	f.a.transport.dial = dial
	restartAgent(t, f)
	if e = f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	if f.a.journal.State().HighestGeneration <= state.HighestGeneration {
		t.Fatal("restart did not refetch higher publication")
	}
	requireEmptyStaging(t, f)
}

func TestAgentStagingSafety(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"unknown", "symlink", "fifo", "directory", "mode", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			f := newProducerFixture(t)
			f.provision()
			old, state := snapshotOutputs(t, f.cfg), f.a.journal.State()
			sentinel := filepath.Join(f.cfg.StagingDir, "agent.json")
			must(t, os.WriteFile(sentinel, []byte("preserve-before-full-preflight"), 0600))
			bad := filepath.Join(f.cfg.StagingDir, "store-users")
			switch kind {
			case "unknown":
				bad = filepath.Join(f.cfg.StagingDir, "unknown")
				must(t, os.WriteFile(bad, nil, 0600))
			case "symlink":
				must(t, os.Symlink("/dev/null", bad))
			case "fifo":
				must(t, unix.Mkfifo(bad, 0600))
			case "directory":
				must(t, os.Mkdir(bad, 0700))
			case "mode":
				must(t, os.WriteFile(bad, nil, 0644))
				must(t, os.Chmod(bad, 0644))
			case "hardlink":
				must(t, os.Link(sentinel, bad))
			}
			if e := f.a.clearStaging(); !errors.Is(e, ErrRecovery) {
				t.Fatal("unsafe staging cleanup accepted", e)
			}
			raw, e := os.ReadFile(sentinel)
			if e != nil || string(raw) != "preserve-before-full-preflight" {
				t.Fatal("staging cleanup mutated before full preflight")
			}
			requireOutputs(t, f.cfg, old)
			requireJournal(t, f, state)
			must(t, f.a.Close())
			opened, e := Open(f.cfg, f.a.opt)
			if opened != nil {
				_ = opened.Close()
				t.Fatal("unsafe staging reopened")
			}
			if !errors.Is(e, ErrRecovery) {
				t.Fatal("unsafe staging startup did not refuse", e)
			}
		})
	}
}

func TestAgentStagingRemovalFailureRecovery(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"fresh", "after-copy"} {
		t.Run(phase, func(t *testing.T) {
			f := newProducerFixture(t)
			f.provision()
			old, state := snapshotOutputs(t, f.cfg), f.a.journal.State()
			if phase == "fresh" {
				must(t, f.a.staging.Write("store-users", []byte("obsolete"), 0600))
				must(t, os.Chmod(f.cfg.StagingDir, 0500))
			} else {
				f.clock.seconds.Add(int64(24 * time.Hour / time.Second))
				f.publish()
				observe := f.a.opt.Observe
				f.a.opt.Observe = func(ctx context.Context, path string) (gate.Status, error) {
					s, e := observe(ctx, path)
					if e == nil && path == f.cfg.Status[StoreGate] {
						if fault := os.Chmod(f.cfg.StagingDir, 0500); fault != nil {
							return s, fault
						}
					}
					return s, e
				}
			}
			e := f.a.Reconcile(f.ctx)
			must(t, os.Chmod(f.cfg.StagingDir, 0700))
			if !errors.Is(e, ErrRecovery) {
				t.Fatal("staging removal failure did not refuse", e)
			}
			if phase == "fresh" {
				requireOutputs(t, f.cfg, old)
				requireJournal(t, f, state)
			} else {
				held := f.a.journal.State()
				if held.HighestGeneration <= state.HighestGeneration || held.PendingGeneration != held.HighestGeneration || held.Volumes[StoreDovecot].Staged {
					t.Fatal("failed stage retirement claimed complete publication")
				}
				raw, e := os.ReadFile(filepath.Join(f.cfg.Volumes[EdgeReplica], "replica.json"))
				must(t, e)
				if sum(raw) != old[string(EdgeReplica)+"/replica.json"] {
					t.Fatal("retirement failure changed unready replica")
				}
				f.a.opt.Observe = f.waitStatus
			}
			held := f.a.journal.State()
			restartAgent(t, f)
			if e = f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
				t.Fatal(e)
			}
			after := f.a.journal.State()
			if after.HighestGeneration < held.HighestGeneration || after.PendingGeneration != 0 {
				t.Fatal("restart lost pending generation")
			}
			for v, p := range held.Volumes {
				if after.Volumes[v].Reserved < p.Reserved {
					t.Fatal("restart reset component floor")
				}
			}
			requireEmptyStaging(t, f)
		})
	}
}

func TestAgentRetiresInputBeforeDecode(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	old, state := snapshotOutputs(t, f.cfg), f.a.journal.State()
	raw := []byte(`{}`)
	desc := agentprotocol.Bundle{Kind: "store", Bytes: len(raw), SHA256: sum(raw)}
	c := &candidate{manifest: agentManifest(t, f), certificates: map[string][]byte{}}
	must(t, f.a.staging.Write("store.json", raw, 0600))
	must(t, os.Chmod(f.cfg.StagingDir, 0500))
	e := f.a.validateStaged(c, desc)
	must(t, os.Chmod(f.cfg.StagingDir, 0700))
	if !errors.Is(e, ErrRecovery) {
		t.Fatal("store input was decoded before retirement could complete", e)
	}
	if e = f.a.validateStaged(c, desc); !errors.Is(e, ErrPublication) {
		t.Fatal("invalid store body accepted", e)
	}
	if _, e = os.Stat(filepath.Join(f.cfg.StagingDir, "store.json")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("owned non-edge input retained during decode")
	}
	requireOutputs(t, f.cfg, old)
	requireJournal(t, f, state)
}
