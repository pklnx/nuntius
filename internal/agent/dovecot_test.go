package agent

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
)

// Counter-proof rows (plan of pklnx/nuntius#40, part 4a): a reload on a
// data-only G, or a digest that does not leave out set, marker and key, fails
// this test.
func TestApplyReloadByDigest(t *testing.T) {
	f := newApplyFixture(t, StoreDovecot)
	m := storeSet(t)
	f.first(m, dovecotset.Trust{})
	before := f.rec()
	// A data-only G: the same material, nothing to do.
	f.g++
	f.now = f.now.Add(time.Hour)
	must(t, f.run(m, dovecotset.Trust{}))
	if r := f.requireObserved("data-only G"); r.Set != before.Set || r.Marker != before.Marker || f.dc.reloads != 0 || f.status().Code != DovecotApplied {
		t.Fatalf("data-only G changed the set or reloaded: %+v reloads %d", r, f.dc.reloads)
	}
	// New material: one reload, then observed with the previous set kept.
	f.g++
	next := storeSet(t)
	must(t, f.run(next, dovecotset.Trust{}))
	r := f.requireObserved("new material")
	if f.dc.reloads != 1 || r.Set != 2 || r.Previous != 1 || r.PreviousMarker != before.Marker || f.done != 3 {
		t.Fatalf("reload by digest: %+v reloads %d done %d", r, f.dc.reloads, f.done)
	}
	if got := f.sets(); !slices.Equal(got, []string{"1", "2"}) {
		t.Fatalf("sets after the reload: %v", got)
	}
}

// Counter-proof row: counting a reload's OK answer as applied without the
// marker fails this test (and N5 natively).
func TestApplyMarkerRequired(t *testing.T) {
	f := newApplyFixture(t, StoreDovecot)
	f.first(storeSet(t), dovecotset.Trust{})
	f.dc.refuse = true // Reload answers OK, the configuration is refused
	f.g++
	must(t, f.run(storeSet(t), dovecotset.Trust{}))
	if r := f.rec(); r.Set != 1 || r.FailedSet != 2 || f.status().Code != DovecotApplyFailed || f.done != 1 {
		t.Fatalf("a reload without the marker counted as applied: %+v %+v", r, f.status())
	}
}

// Counter-proof row: a rollback by reload (or any second reload) fails this
// test. The pointer is restored byte for byte and Dovecot is not reloaded.
func TestApplyRollbackByPointer(t *testing.T) {
	f := newApplyFixture(t, StoreDovecot)
	f.first(storeSet(t), dovecotset.Trust{})
	before := f.pointer()
	p := f.rec()
	f.dc.refuse = true
	f.g++
	must(t, f.run(storeSet(t), dovecotset.Trust{}))
	r := f.requireObserved("after the rollback")
	if !bytes.Equal(f.pointer(), before) || f.dc.reloads != 1 {
		t.Fatalf("rollback: pointer restored %v, reloads %d", bytes.Equal(f.pointer(), before), f.dc.reloads)
	}
	if r.Set != p.Set || r.Marker != p.Marker || r.Previous != p.Set || r.PreviousMarker != p.Marker || r.FailedSet != 2 || r.FailedMarker == "" || r.SetSHA256 != p.SetSHA256 {
		t.Fatalf("rollback record: %+v, previous %+v", r, p)
	}
	if f.logs.count("the new set was refused") != 1 {
		t.Fatal("rollback not logged at ERROR")
	}
}

// Counter-proof row: a failed digest retried on every pass fails this test.
func TestApplyFailedDigestNotRetried(t *testing.T) {
	f := newApplyFixture(t, StoreDovecot)
	f.first(storeSet(t), dovecotset.Trust{})
	f.dc.refuse = true
	f.g++
	bad := storeSet(t)
	must(t, f.run(bad, dovecotset.Trust{}))
	f.now = f.now.Add(2 * reloadSpacing)
	sets := f.sets()
	must(t, f.run(bad, dovecotset.Trust{}))
	if f.dc.reloads != 1 || !slices.Equal(f.sets(), sets) || f.status().Code != DovecotApplyFailed {
		t.Fatalf("failed digest retried: reloads %d sets %v → %v", f.dc.reloads, sets, f.sets())
	}
	// A new G retries it; an agent restart too.
	f.g++
	f.dc.refuse = false
	must(t, f.run(bad, dovecotset.Trust{}))
	if f.dc.reloads != 2 || f.requireObserved("retry").SetSHA256 == "" {
		t.Fatalf("new G did not retry: %d", f.dc.reloads)
	}
}

// Counter-proof row: normal reloads less than 60 s apart fail this test.
func TestApplyReloadSpacing(t *testing.T) {
	f := newApplyFixture(t, StoreDovecot)
	f.first(storeSet(t), dovecotset.Trust{})
	f.g++
	must(t, f.run(storeSet(t), dovecotset.Trust{}))
	f.requireObserved("first reload")
	f.g++
	newer := storeSet(t)
	f.now = f.now.Add(reloadSpacing - 11*time.Second)
	sets := f.sets()
	must(t, f.run(newer, dovecotset.Trust{}))
	if f.dc.reloads != 1 || f.status().Code != DovecotDeferred || !slices.Equal(f.sets(), sets) {
		t.Fatalf("second reload within 60 s: reloads %d status %+v sets %v", f.dc.reloads, f.status(), f.sets())
	}
	f.now = f.now.Add(11 * time.Second)
	must(t, f.run(newer, dovecotset.Trust{}))
	if f.dc.reloads != 2 {
		t.Fatalf("reload after 60 s: %d", f.dc.reloads)
	}
	f.requireObserved("after the spacing")
}

// Counter-proof row: a Reload timeout treated as a failure without polling
// the marker fails this test.
func TestApplyReloadTimeoutPolls(t *testing.T) {
	f := newApplyFixture(t, StoreDovecot)
	f.first(storeSet(t), dovecotset.Trust{})
	f.dc.reloadErr = dovecotapi.ErrUnavailable // applied, but the answer timed out
	f.g++
	must(t, f.run(storeSet(t), dovecotset.Trust{}))
	if r := f.requireObserved("reload timeout"); r.Set != 2 || r.FailedSet != 0 {
		t.Fatalf("timeout not polled: %+v", r)
	}
}

// Counter-proof rows: pruning the failed set before the next WriteSet (step
// 2 or step 10), or reading the failed marker as unknown, fails this test.
func TestApplyLateAcceptance(t *testing.T) {
	f := newApplyFixture(t, StoreDovecot)
	f.first(storeSet(t), dovecotset.Trust{})
	f.dc.hold = true // the reload is delivered only after the rollback
	f.g++
	late := storeSet(t)
	must(t, f.run(late, dovecotset.Trust{}))
	r := f.requireObserved("rollback")
	if r.FailedSet != 2 || !slices.Contains(f.sets(), "2") {
		t.Fatalf("failed set not kept: %+v %v", r, f.sets())
	}
	f.dc.hold = false
	f.dc.Deliver() // the greeting now shows the failed marker, same S
	must(t, f.run(late, dovecotset.Trust{}))
	r = f.requireObserved("late acceptance")
	if r.Set != 2 || r.FailedSet != 0 || f.done != 2 || f.logs.count("late acceptance") != 1 {
		t.Fatalf("late acceptance not committed forward: %+v done %d", r, f.done)
	}
}

// Counter-proof row: seq = max(existing) + 1 without the failed set reuses a
// number after a crash that pruned the failed set; this test fails then.
func TestApplySeqAboveFailed(t *testing.T) {
	f := newApplyFixture(t, StoreDovecot)
	f.first(storeSet(t), dovecotset.Trust{})
	f.dc.refuse = true
	f.g++
	must(t, f.run(storeSet(t), dovecotset.Trust{}))
	if f.rec().FailedSet != 2 {
		t.Fatalf("no failed set: %+v", f.rec())
	}
	f.dc.refuse = false
	f.g++
	f.now = f.now.Add(2 * reloadSpacing)
	f.crashAt = "pruned" // the failed set is gone, the record still names it
	if err := f.run(storeSet(t), dovecotset.Trust{}); !errors.Is(err, errCrash) {
		t.Fatal(err)
	}
	f.reopen()
	must(t, f.run(storeSet(t), dovecotset.Trust{}))
	if r := f.requireObserved("after the crash"); r.Set != 3 {
		t.Fatalf("set number reused: %+v", r)
	}
}

// Counter-proof row: a deferred normal reload that leaves the pointer ahead
// (no byte-for-byte rollback) fails this test (N5c natively).
func TestApplyDeferredRollsPointerBack(t *testing.T) {
	f := newApplyFixture(t, EdgeDovecot)
	pki := newEdgePKI(t, f.now)
	m, tr := pki.set(t, f.now)
	f.first(m, tr)
	before, p := f.pointer(), f.rec()
	// Anvil restarts between the pointer write (step 4) and step 7.
	f.a.hook = func(v Volume, step string) error {
		if step == PhasePointerWritten {
			f.dc.RestartAnvil()
		}
		return nil
	}
	f.g++
	next, tr := pki.set(t, f.now)
	must(t, f.run(next, tr))
	r := f.requireObserved("deferral")
	if !bytes.Equal(f.pointer(), before) || f.dc.reloads != 0 || r.Set != p.Set || r.FailedSet != 0 || f.status().Code != DovecotDeferred || !slices.Contains(f.sets(), "2") {
		t.Fatalf("deferral did not roll back: %+v reloads %d status %+v sets %v", r, f.dc.reloads, f.status(), f.sets())
	}
	if f.logs.count(causeAnvilRestarted) != 1 || f.status().Healthy {
		t.Fatalf("anvil restart not loud: %+v", f.status())
	}
}

// Counter-proof row: previous_* taken from the pointer instead of the last
// observed configuration fails this test: with nuntius.conf lost while the
// agent runs, a refused reload must still roll back to P.
func TestApplyPreviousIsLastObserved(t *testing.T) {
	f := newApplyFixture(t, StoreDovecot)
	f.first(storeSet(t), dovecotset.Trust{})
	p, before := f.rec(), f.pointer()
	must(t, os.Remove(filepath.Join(f.cfg.Volumes[f.v], "nuntius.conf")))
	f.dc.refuse = true
	f.g++
	must(t, f.run(storeSet(t), dovecotset.Trust{}))
	r := f.requireObserved("rollback after a lost pointer")
	if r.Set != p.Set || r.Previous != p.Set || r.FailedSet != 2 || !bytes.Equal(f.pointer(), before) {
		t.Fatalf("rolled back to %+v, want set %d", r, p.Set)
	}
}

// Counter-proof row: a new key while one is held in memory or on the pointer
// fails this test (N7 natively).
func TestApplyAPIKeyImmutable(t *testing.T) {
	f := newApplyFixture(t, StoreDovecot)
	f.first(storeSet(t), dovecotset.Trust{})
	key := f.dc.key
	// Lost while the agent runs: the key in memory is reused.
	must(t, os.Remove(filepath.Join(f.cfg.Volumes[f.v], "nuntius.conf")))
	f.g++
	m := storeSet(t)
	must(t, f.run(m, dovecotset.Trust{}))
	if f.requireObserved("lost while running"); f.dc.key != key {
		t.Fatal("a new key while one was held in memory")
	}
	// An agent restart reads it back from the pointer.
	f.reopen()
	f.g++
	f.now = f.now.Add(2 * reloadSpacing)
	must(t, f.run(storeSet(t), dovecotset.Trust{}))
	if f.requireObserved("after a restart"); f.dc.key != key {
		t.Fatal("a new key while one was on the pointer")
	}
	// Lost while the agent is down: a new key, 401, loud; a Dovecot restart
	// loads the pointer.
	must(t, os.Remove(filepath.Join(f.cfg.Volumes[f.v], "nuntius.conf")))
	f.reopen()
	f.g++
	f.now = f.now.Add(2 * reloadSpacing)
	m = storeSet(t)
	p := f.rec()
	must(t, f.run(m, dovecotset.Trust{}))
	// Dovecot never loaded T: the pointer goes back to P in the same pass
	// (with the new key), loud and unhealthy.
	if r := f.rec(); r.Phase != PhaseObserved || r.Set != p.Set || f.status().Healthy || f.status().Code != DovecotApplyFailed || f.logs.count("restart store-dovecot Dovecot") != 1 {
		t.Fatalf("401 not loud: %+v %+v", f.rec(), f.status())
	}
	if ptr, err := dovecotset.ParsePointer(dovecotset.Store, f.pointer()); err != nil || ptr.Set != p.Set || ptr.APIKey == key {
		t.Fatalf("pointer after the 401: %+v %v", ptr, err)
	}
	f.dc.Start()
	must(t, f.run(m, dovecotset.Trust{}))
	if f.requireObserved("after the Dovecot restart"); f.dc.key == key {
		t.Fatal("the lost key came back")
	}
	// A pointer with another key than the one held is a foreign write.
	other, err := dovecotset.NewAPIKey()
	must(t, err)
	r := f.rec()
	raw, err := dovecotset.Pointer{Role: dovecotset.Store, Set: r.Set, APIKey: other, Marker: r.Marker}.Render()
	must(t, err)
	path := filepath.Join(f.cfg.Volumes[f.v], "nuntius.conf")
	must(t, os.Chmod(path, 0o640))
	must(t, os.WriteFile(path, raw, 0o440))
	must(t, os.Chmod(path, 0o440))
	if err := f.run(m, dovecotset.Trust{}); !errors.Is(err, ErrRecovery) {
		t.Fatalf("foreign key accepted: %v", err)
	}
}

// TestProbeOutcomes runs the D5 table on a record in pointer_written.
func TestProbeOutcomes(t *testing.T) {
	type expect struct {
		err     error
		phase   string
		reloads int
		target  bool
	}
	for name, tc := range map[string]struct {
		setup func(f *applyFixture)
		want  expect
	}{
		"target-same-start": {func(f *applyFixture) { f.dc.Deliver() }, expect{phase: PhaseObserved, target: true}},
		"target-new-start":  {func(f *applyFixture) { f.dc.Start() }, expect{phase: PhaseObserved, target: true}},
		// Not applied yet: the reload is sent.
		"previous-same-start": {func(*applyFixture) {}, expect{phase: PhaseObserved, reloads: 1, target: true}},
		// A restart loaded the previous pointer, but the disk names the
		// target: reload, never "observed" at the target without it.
		"previous-new-start": {func(f *applyFixture) {
			f.dc.mu.Lock()
			f.dc.start = randomHex16()
			f.dc.mu.Unlock()
			f.dc.hold = false
		}, expect{phase: PhaseObserved, reloads: 1, target: true}},
		// Something else, same S: one reload to the current pointer.
		"other-same-start": {func(f *applyFixture) {
			f.dc.mu.Lock()
			f.dc.marker = randomHex16()
			f.dc.mu.Unlock()
		}, expect{phase: PhaseObserved, reloads: 1, target: true}},
		// And if it stays after that reload: a foreign write.
		"other-same-start-persists": {func(f *applyFixture) {
			f.dc.mu.Lock()
			f.dc.marker = randomHex16()
			f.dc.heldConf = nil // reloads are in order: nothing held may load later
			f.dc.mu.Unlock()
			f.dc.refuse = true
		}, expect{err: ErrRecovery, reloads: 1}},
		"other-new-start": {func(f *applyFixture) {
			f.dc.mu.Lock()
			f.dc.marker, f.dc.start = randomHex16(), randomHex16()
			f.dc.mu.Unlock()
		}, expect{err: ErrRecovery}},
		"starting": {func(f *applyFixture) { f.dc.Stop() }, expect{phase: PhasePointerWritten}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, StoreDovecot)
			f.first(storeSet(t), dovecotset.Trust{})
			// Crash right after the pointer write; the held reload stands
			// for a Dovecot that has not loaded it.
			f.g++
			m := storeSet(t)
			f.crashAt = PhasePointerWritten
			if err := f.run(m, dovecotset.Trust{}); !errors.Is(err, errCrash) {
				t.Fatal(err)
			}
			f.dc.hold = true
			f.dc.mu.Lock()
			f.dc.heldConf = [][]byte{f.pointer()}
			f.dc.mu.Unlock()
			tc.setup(f)
			f.dc.hold = false
			f.reopen()
			reloads := f.dc.reloads
			err := f.run(m, dovecotset.Trust{})
			if !errors.Is(err, tc.want.err) || (tc.want.err == nil && err != nil) {
				t.Fatalf("error %v, want %v", err, tc.want.err)
			}
			if f.dc.reloads-reloads != tc.want.reloads {
				t.Fatalf("reloads %d, want %d", f.dc.reloads-reloads, tc.want.reloads)
			}
			if tc.want.err == nil && f.rec().Phase != tc.want.phase {
				t.Fatalf("phase %s, want %s", f.rec().Phase, tc.want.phase)
			}
			if tc.want.target && f.requireObserved(name).Set != 2 {
				t.Fatalf("not at the target: %+v", f.rec())
			}
		})
	}
}

// TestApplyCrash stops the agent right after every durable step, reopens it
// from disk and finishes the apply. Every pointer on disk names a complete
// set (counter-proof row: the pointer before the set fails here), the target
// is reached with at most one reload per crash, and the done callback (key
// promotion) runs after the marker.
func TestApplyCrash(t *testing.T) {
	steps := []string{"pruned", "set-written", PhaseSetWritten, "pointer-renamed", PhasePointerWritten, PhaseReloadSent, PhaseObserved}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			f := newApplyFixture(t, StoreDovecot)
			f.first(storeSet(t), dovecotset.Trust{})
			f.g++
			m := storeSet(t)
			f.crashAt = step
			if err := f.run(m, dovecotset.Trust{}); !errors.Is(err, errCrash) {
				t.Fatalf("no crash at %s: %v", step, err)
			}
			raw := f.pointer()
			ptr, err := dovecotset.ParsePointer(dovecotset.Store, raw)
			must(t, err)
			if _, err := os.Stat(filepath.Join(f.cfg.Volumes[f.v], "sets", strconv.FormatUint(ptr.Set, 10), "mail-crypt-public.pem")); err != nil {
				t.Fatalf("pointer names an incomplete set after %s", step)
			}
			doneBefore := f.done
			f.reopen()
			must(t, f.run(m, dovecotset.Trust{}))
			r := f.requireObserved("resumed after " + step)
			want := uint64(2)
			if step == "set-written" {
				want = 3 // a set without its journal: the next number is above it
			}
			if r.Set != want || f.dc.reloads > 1 || f.done != doneBefore+1 {
				t.Fatalf("after %s: %+v reloads %d done %d→%d", step, r, f.dc.reloads, doneBefore, f.done)
			}
		})
	}
	// The rollback's own steps.
	for _, step := range []string{"rollback-pointer"} {
		t.Run(step, func(t *testing.T) {
			f := newApplyFixture(t, StoreDovecot)
			f.first(storeSet(t), dovecotset.Trust{})
			p := f.rec()
			f.dc.refuse = true
			f.g++
			m := storeSet(t)
			f.crashAt = step
			if err := f.run(m, dovecotset.Trust{}); !errors.Is(err, errCrash) {
				t.Fatal(err)
			}
			f.reopen()
			must(t, f.run(m, dovecotset.Trust{}))
			// The resumed rollback does not pin the digest (it may have been
			// a deferral); after the restart the set is tried once more and
			// refused again.
			if r := f.requireObserved("after " + step); r.Set != p.Set || r.FailedSet != 3 || f.dc.reloads != 2 || f.status().Code != DovecotApplyFailed {
				t.Fatalf("rollback resume: %+v reloads %d", r, f.dc.reloads)
			}
		})
	}
	// The late acceptance's rename, before its journal, from decide and
	// from the probe; then a refused next G must roll back to the accepted
	// set, never end in ErrRecovery.
	for _, from := range []string{"decide", "probe"} {
		t.Run("commit-forward/"+from, func(t *testing.T) {
			f := newApplyFixture(t, StoreDovecot)
			f.first(storeSet(t), dovecotset.Trust{})
			f.dc.hold = true
			f.g++
			late := storeSet(t)
			must(t, f.run(late, dovecotset.Trust{}))
			if f.rec().FailedSet != 2 {
				t.Fatalf("no failed set: %+v", f.rec())
			}
			f.dc.hold = false
			f.dc.Deliver()
			if from == "probe" {
				// The rollback record is still in pointer_written: resume
				// probes and sees the failed marker.
				r := f.rec()
				r.Phase = PhasePointerWritten
				s := f.a.journal.State()
				s.Dovecot[f.v] = r
				must(t, f.a.journal.Update(s))
			}
			f.crashAt = "commit-forward"
			if err := f.run(late, dovecotset.Trust{}); !errors.Is(err, errCrash) {
				t.Fatal(err)
			}
			f.reopen()
			must(t, f.run(late, dovecotset.Trust{}))
			if r := f.requireObserved("after the commit-forward crash"); r.Set != 2 || r.FailedSet != 0 {
				t.Fatalf("commit forward not finished: %+v", r)
			}
			f.dc.refuse = true
			f.g++
			f.now = f.now.Add(2 * reloadSpacing)
			must(t, f.run(storeSet(t), dovecotset.Trust{}))
			if r := f.requireObserved("refused next G"); r.Set != 2 || r.FailedSet != 3 {
				t.Fatalf("refused next G: %+v", r)
			}
		})
	}
	t.Run("deferral-rollback", func(t *testing.T) {
		f := newApplyFixture(t, EdgeDovecot)
		pki := newEdgePKI(t, f.now)
		m, tr := pki.set(t, f.now)
		f.first(m, tr)
		p := f.rec()
		f.a.hook = func(v Volume, step string) error {
			switch step {
			case PhasePointerWritten:
				f.dc.Open("late@example.test", "192.0.2.7")
				f.dc.mu.Lock()
				f.dc.sessions[0].PID = 7 // an old generation's login process
				f.dc.mu.Unlock()
			case "deferral-rollback":
				return errCrash
			}
			return nil
		}
		f.g++
		next, tr := pki.set(t, f.now)
		if err := f.run(next, tr); !errors.Is(err, errCrash) {
			t.Fatal(err)
		}
		f.reopen()
		f.dc.CloseAll()
		must(t, f.run(next, tr))
		// Resumed to observed at P without a failed set, then applied.
		if r := f.requireObserved("after the deferral crash"); r.Set != 3 || r.Previous != p.Set || f.dc.reloads != 1 {
			t.Fatalf("deferral resume: %+v reloads %d", r, f.dc.reloads)
		}
	})
	testApplyCrashNeed(t)
}

// Counter-proof row: resuming set_written with WriteSet of the same number
// fails here: the pointer already names it, so WriteSet would refuse it.
func TestApplyResumeReadsPointer(t *testing.T) {
	f := newApplyFixture(t, StoreDovecot)
	f.first(storeSet(t), dovecotset.Trust{})
	f.g++
	m := storeSet(t)
	f.crashAt = "pointer-renamed"
	if err := f.run(m, dovecotset.Trust{}); !errors.Is(err, errCrash) {
		t.Fatal(err)
	}
	if f.rec().Phase != PhaseSetWritten {
		t.Fatalf("journal ahead of the crash: %+v", f.rec())
	}
	f.reopen()
	must(t, f.run(m, dovecotset.Trust{}))
	if r := f.requireObserved("resume"); r.Set != 2 || !slices.Equal(f.sets(), []string{"1", "2"}) {
		t.Fatalf("resume rewrote the set: %+v %v", r, f.sets())
	}
}

// classifierFixture is an edge with one loaded set.
func classifierFixture(t *testing.T) (*applyFixture, edgePKI) {
	f := newApplyFixture(t, EdgeDovecot)
	pki := newEdgePKI(t, f.now)
	m, tr := pki.set(t, f.now)
	f.first(m, tr)
	f.loadedEdge, f.loadedTrust = m, tr
	return f, pki
}

func (f *applyFixture) nextEdge(pki edgePKI) error {
	f.g++
	f.now = f.now.Add(2 * reloadSpacing)
	m, tr := pki.set(f.t, f.now)
	return f.run(m, tr)
}

// An old-generation session defers a normal reload; current sessions do not.
func TestBudgetOldSessionDefers(t *testing.T) {
	f, pki := classifierFixture(t)
	f.dc.Open("a@example.test", "192.0.2.1") // current generation
	must(t, f.nextEdge(pki))
	f.requireObserved("current session")
	if f.dc.reloads != 1 {
		t.Fatal("a current session deferred the reload")
	}
	// That session is now old: the next set waits, writing nothing.
	sets := f.sets()
	must(t, f.nextEdge(pki))
	if f.dc.reloads != 1 || f.status().Code != DovecotDeferred || !slices.Equal(f.sets(), sets) {
		t.Fatalf("old session did not defer: %+v", f.status())
	}
	f.dc.CloseAll()
	must(t, f.nextEdge(pki))
	if f.dc.reloads != 2 {
		t.Fatal("the set did not apply after the old session ended")
	}
}

// Counter-proof row: processStatus before who fails this test: a reload
// between the two calls must only over-count (defer), never let an old
// session look current.
func TestClassifierOrderOverCountsOnly(t *testing.T) {
	f, pki := classifierFixture(t)
	f.dc.Open("a@example.test", "192.0.2.1")
	calls := 0
	f.dc.afterCall = func(name string) {
		calls++
		if calls == 1 { // a reload by someone else between the two calls
			f.dc.mu.Lock()
			f.dc.newGeneration()
			f.dc.mu.Unlock()
		}
	}
	sets := f.sets()
	must(t, f.nextEdge(pki))
	// Step 1 defers before any set is written; with the wrong order step 1
	// allows and only step 7's second classification catches it.
	if f.dc.reloads != 0 || f.status().Code != DovecotDeferred || !slices.Equal(f.sets(), sets) {
		t.Fatalf("an old session counted as current: %+v reloads %d sets %v → %v", f.status(), f.dc.reloads, sets, f.sets())
	}
}

// Counter-proofs: an unknown state on a normal reload reloads, or a row
// without an IP counts as known; both fail here.
func TestBudgetUnknownDefersNormal(t *testing.T) {
	for name, setup := range map[string]func(*fakeDovecot){
		"too-large":      func(d *fakeDovecot) { d.whoErr = dovecotapi.ErrTooLarge },
		"who-protocol":   func(d *fakeDovecot) { d.whoErr = dovecotapi.ErrProtocol },
		"proc-protocol":  func(d *fakeDovecot) { d.procErr = dovecotapi.ErrProtocol },
		"bad-username":   func(d *fakeDovecot) { d.Open("Not An Address", "192.0.2.1") },
		"row-without-ip": func(d *fakeDovecot) { d.Open("a@example.test", "") },
	} {
		t.Run(name, func(t *testing.T) {
			f, pki := classifierFixture(t)
			setup(f.dc)
			sets := f.sets()
			must(t, f.nextEdge(pki))
			if f.dc.reloads != 0 || f.status().Code != DovecotDeferred || !f.status().Healthy || !slices.Equal(f.sets(), sets) {
				t.Fatalf("unknown state reloaded: %+v", f.status())
			}
		})
	}
}

// TestBudgetRowWithoutIP is the plan's named row on its own.
func TestBudgetRowWithoutIP(t *testing.T) {
	f, pki := classifierFixture(t)
	f.dc.Open("a@example.test", "")
	f.dc.mu.Lock()
	f.dc.newGeneration() // the row's pid is current: only the missing IP is unknown
	f.dc.sessions[0].PID = f.dc.login[0]
	f.dc.mu.Unlock()
	must(t, f.nextEdge(pki))
	if f.dc.reloads != 0 || f.status().Cause != "session state unknown: a session row without an IP" {
		t.Fatalf("row without an IP treated as known: %+v", f.status())
	}
	// A need reload cannot kick that row: the forced close.
	pki.revoke(t, f.loadedEdge)
	f.needs = pki.needs(t, f.now)
	must(t, f.nextEdge(pki))
	if f.requireObserved("need"); f.dc.stops != 1 || f.dc.reloads != 0 || len(f.dc.kicks) != 0 {
		t.Fatalf("a need with a row without an IP: stops %d reloads %d kicks %v", f.dc.stops, f.dc.reloads, f.dc.kicks)
	}
}

// Counter-proof row: an anvil change ignored on a normal reload fails this
// test (N11 natively).
func TestBudgetAnvilRestart(t *testing.T) {
	f, pki := classifierFixture(t)
	must(t, f.nextEdge(pki)) // journals the anvil baseline under S
	if f.rec().AnvilPID == 0 {
		t.Fatal("no anvil baseline")
	}
	f.dc.RestartAnvil()
	must(t, f.nextEdge(pki))
	if f.dc.reloads != 1 || f.status().Cause != causeAnvilRestarted || f.status().Healthy {
		t.Fatalf("anvil restart ignored: %+v", f.status())
	}
	// A restart (new S) clears it.
	f.dc.Start()
	must(t, f.nextEdge(pki))
	if f.dc.reloads != 2 {
		t.Fatalf("still deferred after a restart: %+v", f.status())
	}
}

// Counter-proof row: an anvil baseline that is not journaled misses an anvil
// restart across an agent restart; this test fails then.
func TestBudgetAnvilBaselineSurvivesRestart(t *testing.T) {
	f, pki := classifierFixture(t)
	must(t, f.nextEdge(pki))
	f.reopen()          // the agent is down…
	f.dc.RestartAnvil() // …while anvil restarts
	must(t, f.nextEdge(pki))
	if f.dc.reloads != 1 || f.status().Cause != causeAnvilRestarted {
		t.Fatalf("anvil restart while the agent was down missed: %+v", f.status())
	}
}

// Counter-proof row: a persistent allowlist refusal treated as transient
// (silent, retried every pass) fails this test.
func TestBudgetPersistentUnknownFailsLoudly(t *testing.T) {
	t.Run("who-refused", func(t *testing.T) {
		f, pki := classifierFixture(t)
		f.dc.whoErr = &dovecotapi.CommandError{Type: "unAuthorized"}
		for range 3 {
			must(t, f.nextEdge(pki))
		}
		if f.dc.reloads != 0 || f.status().Healthy || f.status().Code != DovecotApplyFailed || f.logs.count("who refused by the doveadm API") != 1 {
			t.Fatalf("refusal not loud once: %+v, %d lines", f.status(), f.logs.count("who refused"))
		}
	})
	t.Run("start-probe", func(t *testing.T) {
		// Nothing pending: the probe at start still makes it loud.
		f := newApplyFixture(t, EdgeDovecot)
		pki := newEdgePKI(t, f.now)
		m, tr := pki.set(t, f.now)
		f.first(m, tr)
		f.reopen()
		f.dc.procErr = &dovecotapi.CommandError{Type: "unknownMethod"}
		must(t, f.run(m, tr))
		if f.status().Healthy || f.logs.count("process status refused") != 1 {
			t.Fatalf("start probe silent: %+v", f.status())
		}
	})
	t.Run("clears-on-new-start", func(t *testing.T) {
		f, pki := classifierFixture(t)
		f.dc.whoErr = &dovecotapi.CommandError{Type: "unAuthorized"}
		must(t, f.nextEdge(pki))
		if f.status().Healthy {
			t.Fatal("refusal not loud")
		}
		// Fixed allowlist, Dovecot restarted: a pass with nothing to apply
		// clears the cause.
		f.dc.whoErr = nil
		f.dc.Start()
		must(t, f.run(f.loadedEdge, f.loadedTrust))
		if st := f.status(); !st.Healthy || st.Code != DovecotApplied || st.Cause != "" {
			t.Fatalf("persistent cause kept after a new S: %+v", st)
		}
	})
	t.Run("store-clears-on-new-start", func(t *testing.T) {
		// The refused set is withdrawn (G names the loaded set again): with
		// nothing to apply, the restart alone clears the cause.
		f := newApplyFixture(t, StoreDovecot)
		loaded := storeSet(t)
		f.first(loaded, dovecotset.Trust{})
		f.dc.reloadErr = &dovecotapi.CommandError{Type: "unAuthorized"}
		f.g++
		must(t, f.run(storeSet(t), dovecotset.Trust{}))
		if f.status().Healthy {
			t.Fatal("refusal not loud")
		}
		f.dc.reloadErr = nil
		f.dc.Start()
		f.g++
		must(t, f.run(loaded, dovecotset.Trust{}))
		if r := f.requireObserved("after the restart"); r.Set != 1 || !f.status().Healthy || f.dc.reloads != 1 {
			t.Fatalf("store cause kept: %+v %+v reloads %d", r, f.status(), f.dc.reloads)
		}
	})
	t.Run("transient", func(t *testing.T) {
		f, pki := classifierFixture(t)
		f.dc.whoErr = dovecotapi.ErrUnavailable
		must(t, f.nextEdge(pki))
		if f.status().Code != DovecotPending || f.logs.count("refused") != 0 {
			t.Fatalf("transient error treated as persistent: %+v", f.status())
		}
	})
	t.Run("reload-refused", func(t *testing.T) {
		f := newApplyFixture(t, StoreDovecot)
		f.first(storeSet(t), dovecotset.Trust{})
		f.dc.reloadErr = &dovecotapi.CommandError{Type: "unAuthorized"}
		f.dc.refuse = true
		f.g++
		m := storeSet(t)
		before := f.pointer()
		must(t, f.run(m, dovecotset.Trust{}))
		// Same pass: the pointer is P again, byte for byte.
		if !bytes.Equal(f.pointer(), before) || f.rec().Phase != PhaseObserved {
			t.Fatalf("refused Reload left T as the pointer: %+v", f.rec())
		}
		f.now = f.now.Add(2 * reloadSpacing)
		must(t, f.run(m, dovecotset.Trust{}))
		// The pointer goes back to P without a reload (the deferral
		// rollback): Dovecot never loaded T.
		if f.dc.reloads != 1 || f.requireObserved("reload refused").Set != 1 || f.status().Healthy || f.logs.count("reload refused by the doveadm API (unAuthorized)") != 1 {
			t.Fatalf("reload refusal: %+v %+v reloads %d", f.rec(), f.status(), f.dc.reloads)
		}
	})
}

// The edge done callback (key promotion) runs only once the marker of the
// set holding the key is seen (counter-proof row "key promoted before the
// marker"; TestApplyKeyPromotionAfterMarker adds the identity file).
func TestApplyDoneAfterMarker(t *testing.T) {
	f := newApplyFixture(t, EdgeDovecot)
	pki := newEdgePKI(t, f.now)
	m, tr := pki.set(t, f.now)
	must(t, f.run(m, tr))
	if f.done != 0 {
		t.Fatal("done before Dovecot showed the marker")
	}
	f.dc.Start()
	must(t, f.run(m, tr))
	if f.done != 1 {
		t.Fatal("done not run after the marker")
	}
	f.dc.Open("a@example.test", "192.0.2.1")
	f.dc.mu.Lock()
	f.dc.sessions[0].PID = 3 // old
	f.dc.mu.Unlock()
	if err := f.nextEdge(pki); err != nil || f.done != 1 {
		t.Fatalf("done for a deferred set: %v %d", err, f.done)
	}
}

func TestUsersLineWithoutHome(t *testing.T) {
	got := string(userLine(nil, desiredstate.User{ID: 7, Address: "a@example.test", Quota: 1024}))
	if got != "a@example.test::61143:61143::::userdb_quota_storage_size=1024\n" {
		t.Fatalf("users line %q", got)
	}
}

// Counter-proof row: trust.pem with the store-client anchor (or both) fails
// this test; the store-client anchor only issues the leaf.
func TestEdgeTrustServiceOnly(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	pki := newEdgePKI(t, now)
	m, tr := pki.set(t, now)
	if !bytes.Equal(m.TrustPEM, pemCertificate(pki.service.cert.Raw)) {
		t.Fatal("trust.pem is not the service anchor alone")
	}
	if len(tr.Anchors) != 1 || !tr.Anchors[0].Equal(pki.service.cert) || len(tr.Issuers) != 1 || !tr.Issuers[0].Equal(pki.client.cert) {
		t.Fatalf("trust %+v", tr)
	}
	// Without the store-client anchor the leaf has no issuer.
	leaf := issueTest(t, "edge-dovecot", pki.client, now)
	c := &candidate{edgeLeaf: leaf.cert, edgeKey: leaf.key, trust: []heldTrust{{Name: "service", Anchor: pki.service.cert.Raw}}}
	if err := c.buildEdgeSet(now); !errors.Is(err, ErrPublication) {
		t.Fatal("edge set without the leaf's issuer:", err)
	}
	// A leaf from the service anchor is refused.
	wrong := issueTest(t, "edge-dovecot", pki.service, now)
	c = &candidate{edgeLeaf: wrong.cert, edgeKey: wrong.key, trust: []heldTrust{{Name: "service", Anchor: pki.service.cert.Raw}, {Name: "store-client", Anchor: pki.client.cert.Raw, List: pki.list(t, now)}}}
	if err := c.buildEdgeSet(now); !errors.Is(err, ErrPublication) {
		t.Fatal("leaf from the service anchor accepted:", err)
	}
}

// Counter-proof row: client.pem as leaf then key, or the leaf alone, fails.
func TestEdgeSetMaterial(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	pki := newEdgePKI(t, now)
	leaf := issueTest(t, "edge-dovecot", pki.client, now)
	c := &candidate{edgeLeaf: leaf.cert, edgeKey: leaf.key, trust: []heldTrust{{Name: "service", Anchor: pki.service.cert.Raw}, {Name: "store-client", Anchor: pki.client.cert.Raw, List: pki.list(t, now)}}}
	must(t, c.buildEdgeSet(now))
	key, err := keyPEM(leaf.key)
	must(t, err)
	if !bytes.Equal(c.edgeSet.ClientPEM, append(key, pemCertificate(leaf.cert.Raw)...)) {
		t.Fatal("client.pem is not the PKCS#8 key, then the leaf")
	}
	// The need signals judge against this publication's anchors and list.
	n := c.edgeNeeds
	if n.service == nil || !n.service.Equal(pki.service.cert) || n.issuer == nil || !n.issuer.Equal(pki.client.cert) || n.list == nil || n.list.IsRevoked(leaf.cert.SerialNumber) {
		t.Fatalf("the need input is not the publication's: %+v", n)
	}
	pki.revoke(t, *c.edgeSet)
	c.trust[1].List = pki.list(t, now)
	must(t, c.buildEdgeSet(now))
	if !c.edgeNeeds.list.IsRevoked(leaf.cert.SerialNumber) {
		t.Fatal("the need input does not carry the publication's list")
	}
	// No edge leaf (a store-only server): no edge set.
	c = &candidate{}
	if err := c.buildEdgeSet(now); err != nil || c.edgeSet != nil {
		t.Fatal("edge set without an edge leaf")
	}
}

func pemCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestApplyStoreRestartKeepsS: a store Dovecot restart since the last
// observation is not a new S for the next reload (second review of #71).
// The reload decision journals the S the Reload goes under; a pass with
// nothing to apply journals it too.
// Counter-proof rows: no S refresh in the reload decision fails
// refused/slow-load; none on the no-op path fails no-op.
func TestApplyStoreRestartKeepsS(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		f := newApplyFixture(t, StoreDovecot)
		f.first(storeSet(t), dovecotset.Trust{})
		before := f.pointer()
		f.dc.Start() // a container restart: a new S, the same pointer
		f.dc.refuse = true
		f.g++
		next := storeSet(t)
		must(t, f.run(next, dovecotset.Trust{}))
		r := f.rec()
		if f.status().Code != DovecotApplyFailed || r.FailedSet == 0 || r.Set != 1 || !bytes.Equal(f.pointer(), before) {
			t.Fatalf("a refused set after a store restart: %+v %+v", r, f.status())
		}
		for range 3 { // pinned: no further reload
			f.now = f.now.Add(2 * reloadSpacing)
			must(t, f.run(next, dovecotset.Trust{}))
		}
		if f.dc.reloads != 1 {
			t.Fatalf("the refused set was reloaded %d times", f.dc.reloads)
		}
	})
	t.Run("slow-load", func(t *testing.T) {
		f := newApplyFixture(t, StoreDovecot)
		f.first(storeSet(t), dovecotset.Trust{})
		f.dc.Start()
		f.dc.hold = true
		f.g++
		next := storeSet(t)
		must(t, f.run(next, dovecotset.Trust{}))
		if r := f.rec(); r.FailedSet != 2 || r.Set != 1 {
			t.Fatalf("a load slower than the bound is a refusal under the same S: %+v %+v", r, f.status())
		}
		f.dc.hold = false
		f.dc.Deliver() // the delayed reload loads the refused set
		f.now = f.now.Add(2 * reloadSpacing)
		must(t, f.run(next, dovecotset.Trust{}))
		if r := f.requireObserved("late acceptance"); r.Set != 2 || r.FailedSet != 0 || f.status().Code != DovecotApplied {
			t.Fatalf("late acceptance after a store restart: %+v %+v", r, f.status())
		}
	})
	t.Run("no-op", func(t *testing.T) {
		f := newApplyFixture(t, StoreDovecot)
		m := storeSet(t)
		f.first(m, dovecotset.Trust{})
		f.dc.Start()
		must(t, f.run(m, dovecotset.Trust{}))
		if f.rec().Start != f.dc.start {
			t.Fatalf("a pass with nothing to apply did not journal the new S: %s, Dovecot %s", f.rec().Start, f.dc.start)
		}
	})
}

// TestApplyNoGreetingNoDecision: without a greeting the reload decision
// makes none (pending), even when the API answers; after an anvil restart
// under the same S the guard still holds once the greeting is back.
// Counter-proof row: going on without a greeting fails this test.
func TestApplyNoGreetingNoDecision(t *testing.T) {
	f := newApplyFixture(t, EdgeDovecot)
	pki := newEdgePKI(t, f.now)
	m, tr := pki.set(t, f.now)
	f.first(m, tr)
	must(t, f.run(m, tr)) // journals the anvil baseline
	if f.rec().AnvilPID == 0 {
		t.Fatal("no anvil baseline")
	}
	f.dc.RestartAnvil()
	n := 0
	f.a.opt.Greeting = func(ctx context.Context, v Volume) (dovecotapi.Greeting, error) {
		n++
		if n == 1 { // the reload decision's greeting
			return dovecotapi.Greeting{}, dovecotapi.ErrUnavailable
		}
		return f.dc.Greeting(ctx, v)
	}
	f.g++
	f.now = f.now.Add(time.Hour)
	m2, tr2 := pki.set(t, f.now)
	before := f.pointer()
	must(t, f.run(m2, tr2))
	if f.dc.reloads != 0 || f.status().Code != DovecotPending || !bytes.Equal(f.pointer(), before) {
		t.Fatalf("a decision without a greeting: reloads %d, status %+v", f.dc.reloads, f.status())
	}
	must(t, f.run(m2, tr2))
	if f.dc.reloads != 0 || f.status().Cause != causeAnvilRestarted {
		t.Fatalf("the anvil guard after the greeting came back: reloads %d, status %+v", f.dc.reloads, f.status())
	}
}

// TestApplyFirstNotLoadedPinned: a first apply that was not loaded is
// pinned like a refused set: later passes probe but never reload it; a
// Dovecot restart that loads its pointer is observed.
// Counter-proof row: no pin for a first apply fails this test.
func TestApplyFirstNotLoadedPinned(t *testing.T) {
	f := newApplyFixture(t, StoreDovecot)
	// Dovecot runs without nuntius.conf (no Nuntius greeting) and refuses
	// the first set: the first set was not loaded.
	f.dc.Start()
	f.dc.refuse = true
	m := storeSet(t)
	must(t, f.run(m, dovecotset.Trust{}))
	if f.status().Code != DovecotApplyFailed || f.dc.reloads != 1 {
		t.Fatalf("first apply: %+v %+v reloads %d", f.rec(), f.status(), f.dc.reloads)
	}
	for range 3 {
		f.now = f.now.Add(2 * reloadSpacing)
		must(t, f.run(m, dovecotset.Trust{}))
	}
	if f.dc.reloads != 1 || f.status().Code != DovecotApplyFailed {
		t.Fatalf("a pinned first apply: reloads %d, status %+v", f.dc.reloads, f.status())
	}
	f.dc.refuse = false
	f.dc.Start() // loads the pointer
	must(t, f.run(m, dovecotset.Trust{}))
	if r := f.requireObserved("after the restart"); r.Set != 1 || f.dc.reloads != 1 {
		t.Fatalf("restart after a pinned first apply: %+v reloads %d", r, f.dc.reloads)
	}
}

// TestApplyNewGAfterUnloadedFirst: a first set that was not loaded pins
// only its own digest; a new G writes and reloads its own set instead of
// reloading the old one, and a restart that loaded the old set first still
// lets the new G's set apply (first review of #71, B2).
// Counter-proof rows: pinning the current digest on a resumed first apply
// fails both; resuming the old first apply under a new G fails fresh.
func TestApplyNewGAfterUnloadedFirst(t *testing.T) {
	refusedFirst := func(t *testing.T) *applyFixture {
		f := newApplyFixture(t, StoreDovecot)
		f.dc.Start() // no nuntius.conf: no Nuntius greeting
		f.dc.refuse = true
		must(t, f.run(storeSet(t), dovecotset.Trust{}))
		if f.status().Code != DovecotApplyFailed || f.rec().Set != 1 {
			t.Fatalf("first apply: %+v %+v", f.rec(), f.status())
		}
		return f
	}
	t.Run("fresh", func(t *testing.T) {
		f := refusedFirst(t)
		f.g++
		f.now = f.now.Add(2 * reloadSpacing)
		next := storeSet(t)
		must(t, f.run(next, dovecotset.Trust{})) // still refused: set 2 tried, pinned
		r := f.rec()
		if r.Set != 2 || r.Previous != 0 || f.dc.reloads != 2 || f.status().Code != DovecotApplyFailed {
			t.Fatalf("a new G after an unloaded first apply: %+v reloads %d %+v", r, f.dc.reloads, f.status())
		}
		f.dc.refuse = false
		f.dc.Start() // loads the pointer: set 2
		must(t, f.run(next, dovecotset.Trust{}))
		if r := f.requireObserved("the new G's set"); r.Set != 2 || f.status().Code != DovecotApplied {
			t.Fatalf("after the restart: %+v %+v", r, f.status())
		}
	})
	t.Run("resumed-set-written", func(t *testing.T) {
		// A first apply interrupted after set_written is resumed under a
		// new G and refused: only the attempted digest is pinned, so the
		// new G's set is written in the next pass.
		f := newApplyFixture(t, StoreDovecot)
		f.dc.Start()
		f.dc.refuse = true
		f.crashAt = PhaseSetWritten
		if err := f.run(storeSet(t), dovecotset.Trust{}); !errors.Is(err, errCrash) {
			t.Fatal(err)
		}
		f.crashAt = ""
		f.reopen()
		f.g++
		next := storeSet(t)
		must(t, f.run(next, dovecotset.Trust{})) // resumes and reloads set 1
		f.now = f.now.Add(2 * reloadSpacing)
		f.dc.refuse = false
		must(t, f.run(next, dovecotset.Trust{}))
		if r := f.requireObserved("the new G's set"); r.Set != 2 || f.status().Code != DovecotApplied {
			t.Fatalf("after a resumed first apply: %+v %+v", r, f.status())
		}
	})
	t.Run("old-loaded", func(t *testing.T) {
		f := refusedFirst(t)
		f.dc.refuse = false
		f.dc.Start() // loads set 1 before the new G's pass
		f.g++
		f.now = f.now.Add(2 * reloadSpacing)
		next := storeSet(t)
		must(t, f.run(next, dovecotset.Trust{}))
		if r := f.requireObserved("the new G's set"); r.Set != 2 || r.Previous != 1 || f.status().Code != DovecotApplied {
			t.Fatalf("a new G after the old first set loaded: %+v %+v", r, f.status())
		}
	})
}
