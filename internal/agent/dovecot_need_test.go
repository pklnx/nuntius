package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/edgereplica"
)

// needFixture is an edge with one loaded set and an anvil baseline, whose leaf
// G's list then revokes. The next set is a need reload.
func needFixture(t *testing.T) (*applyFixture, edgePKI) {
	t.Helper()
	f, pki := classifierFixture(t)
	must(t, f.run(f.loadedEdge, f.loadedTrust))
	if f.rec().AnvilPID == 0 {
		t.Fatal("no anvil baseline")
	}
	pki.revoke(t, f.loadedEdge)
	f.needs = pki.needs(t, f.now)
	return f, pki
}

// nextNeed runs a new G with a new edge set, without any time passing.
func (f *applyFixture) nextNeed(pki edgePKI) (dovecotset.Material, dovecotset.Trust, error) {
	f.t.Helper()
	f.g++
	m, tr := pki.set(f.t, f.now)
	return m, tr, f.run(m, tr)
}

func count(calls []string, name string) int {
	n := 0
	for _, c := range calls {
		if c == name {
			n++
		}
	}
	return n
}

// Counter-proof rows: a need reload without the kick, or one that waits for
// the old sessions or the spacing, fails this test.
func TestNeedReloadKicksOld(t *testing.T) {
	f, pki := classifierFixture(t)
	f.dc.Open("old@example.test", "192.0.2.1")
	must(t, f.nextEdge(pki)) // a normal reload: that session is old now
	loaded := f.g
	f.dc.Open("now@example.test", "192.0.2.2")
	vol, err := dovecotset.Open(f.cfg.Volumes[f.v], dovecotset.Edge)
	must(t, err)
	m, err := vol.ReadSet(f.rec().Set)
	must(t, err)
	_ = vol.Close()
	pki.revoke(t, m)
	f.needs = pki.needs(t, f.now)
	from := len(f.dc.Calls())
	_, _, err = f.nextNeed(pki)
	must(t, err)
	// Before the reload, not left to the remnant check after it.
	if calls := f.dc.Calls()[from:]; slices.Index(calls, "proxyKick") < 0 || slices.Index(calls, "proxyKick") > slices.Index(calls, "reload") {
		t.Fatalf("no kick before the reload: %v", calls)
	}
	r := f.requireObserved("need reload")
	if r.Set != 3 || f.dc.reloads != 2 || f.dc.stops != 0 || f.g != loaded+1 || f.status().Code != DovecotApplied {
		t.Fatalf("need reload: %+v reloads %d status %+v", r, f.dc.reloads, f.status())
	}
	if got := f.dc.Users(); !slices.Equal(got, []string{"now@example.test 192.0.2.2"}) {
		t.Fatalf("sessions after the need reload: %v", got)
	}
	if f.logs.count("the loaded leaf is revoked") != 1 {
		t.Fatal("the need was not logged once")
	}
}

// Counter-proof rows: the kick before the pointer names the new set, or not
// right before the snapshot and the Reload, fails this test.
func TestNeedKickPosition(t *testing.T) {
	f, pki := needFixture(t)
	f.dc.OpenOld("old@example.test", "192.0.2.1")
	from := len(f.dc.Calls())
	loaded := f.rec().Marker
	f.dc.afterCall = func(name string) {
		if name != "proxyKick" {
			return
		}
		ptr, err := dovecotset.ParsePointer(dovecotset.Edge, f.pointer())
		if err != nil || ptr.Marker == loaded || f.rec().Phase != PhasePointerWritten {
			t.Errorf("kick with the pointer at %v (%v), phase %s", ptr, err, f.rec().Phase)
		}
	}
	_, _, err := f.nextNeed(pki)
	must(t, err)
	want := []string{
		"who", "processStatus", // step 1
		"who", "processStatus", "proxyKick", "processStatus", "reload", // step 7
		"who", "processStatus", // remnant check
	}
	if got := f.dc.Calls()[from:]; !slices.Equal(got, want) {
		t.Fatalf("calls %v, want %v", got, want)
	}
}

// Counter-proof rows: a remnant check that is dropped fails "kicked-again"
// and "left"; reload_pids that are not journaled, or ignored, fail
// "replaced-generation"; one without a bound never ends "left".
func TestNeedRemnantCheck(t *testing.T) {
	// late opens a session of an old generation after the kick, as a login
	// that was in progress would.
	late := func(f *applyFixture) {
		done := false
		f.dc.afterCall = func(name string) {
			if name == "reload" && !done {
				done = true
				f.dc.OpenOld("late@example.test", "192.0.2.9")
			}
		}
	}
	t.Run("kicked-again", func(t *testing.T) {
		f, pki := needFixture(t)
		late(f)
		_, _, err := f.nextNeed(pki)
		must(t, err)
		f.requireObserved("remnant")
		if len(f.dc.Users()) != 0 || len(f.dc.kicks) != 1 || f.logs.count("are left after the reload") != 0 {
			t.Fatalf("remnant %v, kicks %v", f.dc.Users(), f.dc.kicks)
		}
	})
	t.Run("left", func(t *testing.T) {
		f, pki := needFixture(t)
		late(f)
		f.dc.kickMiss = true
		before := f.now
		_, _, err := f.nextNeed(pki)
		must(t, err)
		f.requireObserved("remnant left")
		if len(f.dc.kicks) != 1 || f.logs.count("are left after the reload") != 1 || f.now.Sub(before) > 2*remnantBound {
			t.Fatalf("a remnant that stays: kicks %v, took %v", f.dc.kicks, f.now.Sub(before))
		}
	})
	t.Run("replaced-generation", func(t *testing.T) {
		// The generation the reload replaced may stay: it is the one old
		// generation of the budget.
		f, pki := needFixture(t)
		f.dc.Open("now@example.test", "192.0.2.2")
		_, _, err := f.nextNeed(pki)
		must(t, err)
		f.requireObserved("need reload")
		if len(f.dc.Users()) != 1 || len(f.dc.kicks) != 0 {
			t.Fatalf("the replaced generation was kicked: %v", f.dc.kicks)
		}
	})
	t.Run("who-over-the-cap", func(t *testing.T) {
		f, pki := needFixture(t)
		f.dc.afterCall = func(name string) {
			if name == "reload" {
				f.dc.whoErr = dovecotapi.ErrTooLarge
			}
		}
		_, _, err := f.nextNeed(pki)
		must(t, err)
		f.requireObserved("remnant check skipped")
		if f.logs.count("could not be checked") != 1 || f.dc.stops != 0 {
			t.Fatal("a skipped remnant check is not logged")
		}
	})
}

// once runs do after the first API call of that name.
func (f *applyFixture) once(name string, do func()) {
	f.dc.afterCall = func(n string) {
		if n == name {
			f.dc.afterCall = nil
			do()
		}
	}
}

// Counter-proof rows: a snapshot after the kicks without anvil, one whose
// error still reloads, or a missing snapshot fails this test: the need reload
// would run with old sessions no kick reached.
func TestNeedAnvilInKickPhase(t *testing.T) {
	refused := &dovecotapi.CommandError{Type: "unAuthorized"}
	setup := func(t *testing.T) (*applyFixture, edgePKI) {
		f, pki := needFixture(t)
		for i := range 5 {
			f.dc.OpenOld(fmt.Sprintf("u%d@example.test", i), fmt.Sprintf("192.0.2.%d", i+1))
		}
		return f, pki
	}
	for name, tc := range map[string]struct {
		after func(*fakeDovecot)
		log   string
	}{
		"restart":  {(*fakeDovecot).RestartAnvil, causeAnvilRestarted},
		"unknown":  {func(d *fakeDovecot) { d.procErr = dovecotapi.ErrProtocol }, "session state unknown after the kicks: process status"},
		"no-anvil": {func(d *fakeDovecot) { d.noAnvil = true }, "session state unknown after the kicks: no anvil process"},
		"refused":  {func(d *fakeDovecot) { d.procErr = refused }, "process status refused by the doveadm API"},
	} {
		t.Run(name, func(t *testing.T) {
			f, pki := setup(t)
			f.once("proxyKick", func() { tc.after(f.dc) })
			_, _, err := f.nextNeed(pki)
			must(t, err)
			r := f.requireObserved(name)
			if f.dc.stops != 1 || f.dc.reloads != 0 || len(f.dc.hidden) != 0 || r.CloseAt == 0 || f.logs.count(tc.log) == 0 {
				t.Fatalf("stops %d reloads %d hidden %v %+v", f.dc.stops, f.dc.reloads, f.dc.hidden, r)
			}
		})
	}
	t.Run("unreachable", func(t *testing.T) {
		// No answer decides nothing: neither a reload nor a stop.
		f, pki := setup(t)
		f.once("proxyKick", func() { f.dc.procErr = dovecotapi.ErrUnavailable })
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		if f.dc.stops != 0 || f.dc.reloads != 0 || f.rec().Phase != PhasePointerWritten || f.status().Healthy {
			t.Fatalf("stops %d reloads %d %+v", f.dc.stops, f.dc.reloads, f.status())
		}
		f.dc.procErr = nil
		f.dc.RestartAnvil()
		must(t, f.run(m, tr))
		if f.requireObserved("next pass"); f.dc.stops != 1 || f.dc.reloads != 0 {
			t.Fatalf("stops %d reloads %d", f.dc.stops, f.dc.reloads)
		}
	})
	t.Run("key", func(t *testing.T) {
		// A 401 refuses stop too: the pointer goes back.
		f, pki := setup(t)
		before := f.pointer()
		f.once("proxyKick", func() { f.dc.procErr = dovecotapi.ErrUnauthorized })
		_, _, err := f.nextNeed(pki)
		must(t, err)
		if f.dc.stops != 0 || f.dc.reloads != 0 || !bytes.Equal(f.pointer(), before) || f.status().Healthy {
			t.Fatalf("stops %d reloads %d %+v", f.dc.stops, f.dc.reloads, f.status())
		}
	})
	t.Run("within-60s", func(t *testing.T) {
		f, pki := needFixture(t)
		f.dc.whoErr = dovecotapi.ErrTooLarge
		m, _, err := f.nextNeed(pki) // the first close
		must(t, err)
		f.dc.whoErr = nil
		at := f.now
		pki.revoke(t, m)
		f.needs = pki.needs(t, f.now)
		f.dc.OpenOld("a@example.test", "192.0.2.1")
		f.dc.OpenOld("b@example.test", "192.0.2.2")
		f.once("proxyKick", f.dc.RestartAnvil)
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		if f.dc.stops != 1 || f.dc.reloads != 0 || f.status().Healthy {
			t.Fatalf("within 60 s: stops %d reloads %d %+v", f.dc.stops, f.dc.reloads, f.status())
		}
		f.now = at.Add(closeSpacing)
		must(t, f.run(m, tr))
		if f.requireObserved("second close"); f.dc.stops != 2 || f.dc.reloads != 0 {
			t.Fatalf("stops %d reloads %d", f.dc.stops, f.dc.reloads)
		}
	})
}

// Counter-proof rows: a remnant check that takes the empty who of another
// anvil for "nothing left", that only logs it, that does not look at anvil
// when who fails, or whose close reuses the marker that is already there,
// fails this test.
func TestNeedAnvilAfterReload(t *testing.T) {
	refused := &dovecotapi.CommandError{Type: "unAuthorized"}
	setup := func(t *testing.T) (*applyFixture, edgePKI) {
		f, pki := needFixture(t)
		f.dc.OpenOld("old@example.test", "192.0.2.1")
		f.dc.Open("now@example.test", "192.0.2.2")
		return f, pki
	}
	for name, after := range map[string]func(*fakeDovecot){
		"restart":            (*fakeDovecot).RestartAnvil,
		"restart, who fails": func(d *fakeDovecot) { d.RestartAnvil(); d.whoErr = dovecotapi.ErrTooLarge },
		"restart, who gone":  func(d *fakeDovecot) { d.RestartAnvil(); d.whoErr = refused },
	} {
		t.Run(name, func(t *testing.T) {
			f, pki := setup(t)
			done := f.done
			loaded := ""
			f.once("reload", func() { after(f.dc); loaded = f.dc.marker })
			m, tr, err := f.nextNeed(pki)
			must(t, err)
			r := f.requireObserved(name)
			if f.dc.stops != 1 || f.dc.reloads != 1 || len(f.dc.hidden) != 0 || r.Set != 2 || r.Marker == loaded || f.dc.marker != r.Marker || f.done != done+1 || f.logs.count(causeAnvilRestarted) != 1+1 {
				t.Fatalf("stops %d reloads %d hidden %v done %d logs %d %+v", f.dc.stops, f.dc.reloads, f.dc.hidden, f.done-done, f.logs.count(causeAnvilRestarted), r)
			}
			f.dc.whoErr = nil
			must(t, f.run(m, tr))
			if !f.status().Healthy || f.rec().AnvilPID != f.dc.anvil || !slices.Equal(f.sets(), []string{"2"}) {
				t.Fatalf("after the close: %+v %+v sets %v", f.status(), f.rec(), f.sets())
			}
		})
	}
	t.Run("within-60s", func(t *testing.T) {
		f, pki := setup(t)
		f.dc.whoErr = dovecotapi.ErrTooLarge
		m, _, err := f.nextNeed(pki) // the first close
		must(t, err)
		f.dc.whoErr = nil
		at := f.now
		pki.revoke(t, m)
		f.needs = pki.needs(t, f.now)
		f.dc.Open("now@example.test", "192.0.2.2")
		f.once("reload", f.dc.RestartAnvil)
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		done := f.done
		for _, d := range []time.Duration{time.Second, closeSpacing - time.Second} {
			if f.dc.stops != 1 || f.rec().Phase != PhaseReloadSent || f.status().Healthy || f.done != done {
				t.Fatalf("within 60 s: stops %d %+v %+v", f.dc.stops, f.rec(), f.status())
			}
			f.now = at.Add(d)
			must(t, f.run(m, tr))
		}
		f.now = at.Add(closeSpacing)
		must(t, f.run(m, tr))
		if f.requireObserved("second close"); f.dc.stops != 2 || f.dc.reloads != 1 || len(f.dc.hidden) != 0 {
			t.Fatalf("stops %d reloads %d", f.dc.stops, f.dc.reloads)
		}
	})
	t.Run("process-protocol", func(t *testing.T) {
		// Anvil cannot be compared until the bound: the same close.
		f, pki := setup(t)
		f.once("reload", func() {
			f.dc.procErr = dovecotapi.ErrProtocol
			f.once("stop", func() { f.dc.procErr = nil })
		})
		_, _, err := f.nextNeed(pki)
		must(t, err)
		if f.requireObserved("unknown"); f.dc.stops != 1 || f.dc.reloads != 1 {
			t.Fatalf("stops %d reloads %d", f.dc.stops, f.dc.reloads)
		}
	})
	t.Run("unreachable", func(t *testing.T) {
		// No answer proves nothing: the check stays open, also for a new agent.
		f, pki := setup(t)
		f.once("reload", func() {
			f.dc.RestartAnvil()
			f.dc.whoErr, f.dc.procErr = dovecotapi.ErrUnavailable, dovecotapi.ErrUnavailable
		})
		done := f.done
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		f.reopen()
		must(t, f.run(m, tr))
		if f.rec().Phase != PhaseReloadSent || f.dc.stops != 0 || f.done != done || f.status().Healthy {
			t.Fatalf("stops %d %+v %+v", f.dc.stops, f.rec(), f.status())
		}
		f.dc.whoErr, f.dc.procErr = nil, nil
		must(t, f.run(m, tr))
		if f.requireObserved("reachable again"); f.dc.stops != 1 || f.dc.reloads != 1 || len(f.dc.hidden) != 0 {
			t.Fatalf("stops %d reloads %d", f.dc.stops, f.dc.reloads)
		}
	})
	t.Run("stop-refused", func(t *testing.T) {
		// The new set is loaded, so the record goes back to the marker the
		// reload showed, and the role stays unhealthy until S changes.
		f, pki := setup(t)
		f.dc.stopErr = refused
		f.once("reload", f.dc.RestartAnvil)
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		for range 3 {
			ptr, err := dovecotset.ParsePointer(dovecotset.Edge, f.pointer())
			must(t, err)
			if r := f.requireObserved("refused"); f.dc.stops != 1 || f.dc.reloads != 1 || r.Set != 2 || ptr.Marker != f.dc.marker || r.Marker != ptr.Marker || f.status().Healthy {
				t.Fatalf("stops %d reloads %d %+v %+v", f.dc.stops, f.dc.reloads, r, f.status())
			}
			must(t, f.run(m, tr))
			f.reopen()
			must(t, f.run(m, tr))
		}
		f.dc.Start()
		must(t, f.run(m, tr))
		if !f.status().Healthy {
			t.Fatalf("a new S: %+v", f.status())
		}
	})
	t.Run("restarted-since", func(t *testing.T) {
		// Dovecot itself restarts before the stop: nothing is left to end.
		f, pki := setup(t)
		f.once("reload", func() {
			f.dc.RestartAnvil()
			f.once("processStatus", f.dc.Start)
		})
		_, _, err := f.nextNeed(pki)
		must(t, err)
		if r := f.requireObserved("restart"); f.dc.stops != 0 || r.Start != f.dc.start {
			t.Fatalf("stops %d %+v", f.dc.stops, r)
		}
	})
}

// A stop refused less than an hour ago holds the close back that an unknown
// state after the next need reload asks for. The set is observed, but not
// silently. Counter-proof row: without the ERROR both cases fail.
func TestNeedUncheckedWhileStopRefused(t *testing.T) {
	const unchecked = "remnants of an old generation could not be checked"
	setup := func(t *testing.T, f *applyFixture, pki edgePKI) (dovecotset.Material, dovecotset.Trust) {
		f.dc.OpenOld("old@example.test", "192.0.2.1")
		f.dc.whoErr, f.dc.stopErr = dovecotapi.ErrTooLarge, &dovecotapi.CommandError{Type: "unAuthorized"}
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		if f.dc.stops != 1 || f.dc.reloads != 0 {
			t.Fatalf("stops %d reloads %d", f.dc.stops, f.dc.reloads)
		}
		f.dc.whoErr = nil
		return m, tr
	}
	t.Run("process-protocol", func(t *testing.T) {
		f, pki := needFixture(t)
		m, tr := setup(t, f, pki)
		f.once("reload", func() { f.dc.procErr = dovecotapi.ErrProtocol })
		must(t, f.run(m, tr))
		if f.requireObserved("unchecked"); f.dc.stops != 1 || f.dc.reloads != 1 || f.logs.count(unchecked) != 1 || f.logs.count("session state unknown after the reload; "+causeCloseRefused) != 1 {
			t.Fatalf("stops %d reloads %d ERRORs %d", f.dc.stops, f.dc.reloads, f.logs.count(unchecked))
		}
		// anvil is compared as soon as processStatus answers again.
		f.dc.procErr = nil
		f.dc.RestartAnvil()
		f.reopen()
		must(t, f.run(m, tr))
		if f.status().Healthy {
			t.Fatalf("the anvil restart is not seen: %+v", f.status())
		}
	})
	t.Run("checked", func(t *testing.T) {
		// The usual end says nothing.
		f, pki := needFixture(t)
		m, tr := setup(t, f, pki)
		must(t, f.run(m, tr))
		if f.requireObserved("checked"); f.dc.reloads != 1 || f.logs.count(unchecked) != 0 {
			t.Fatalf("reloads %d ERRORs %d", f.dc.reloads, f.logs.count(unchecked))
		}
	})
}

// unmarkedNeed is a need reload decided without an S: right after a proven
// close, while no baseline is journaled, the greeting loses the marker between
// the probe and the decision, until the returned function gives it back.
func unmarkedNeed(t *testing.T) (*applyFixture, edgePKI, func()) {
	t.Helper()
	f, pki := needFixture(t)
	f.dc.whoErr = dovecotapi.ErrTooLarge
	m, _, err := f.nextNeed(pki)
	must(t, err)
	f.dc.whoErr = nil
	if r := f.requireObserved("closed"); f.dc.stops != 1 || r.AnvilPID != 0 {
		t.Fatalf("a baseline right after the close: stops %d %+v", f.dc.stops, r)
	}
	f.now = f.now.Add(2 * closeSpacing)
	pki.revoke(t, m)
	f.needs = pki.needs(t, f.now)
	f.dc.OpenOld("old@example.test", "192.0.2.1")
	f.dc.Open("now@example.test", "192.0.2.2")
	greeting := f.a.opt.Greeting
	marked := false
	f.onStep = func(step string) { marked = step == PhasePointerWritten }
	f.a.opt.Greeting = func(ctx context.Context, v Volume) (dovecotapi.Greeting, error) {
		if marked {
			marked = false
			return greeting(ctx, v)
		}
		return dovecotapi.Greeting{}, dovecotapi.ErrProtocol
	}
	return f, pki, func() { f.a.opt.Greeting = greeting }
}

// Counter-proof rows: a baseline of the pid seen after the S appears instead
// of the one seen before fails "restart"; observing a resumed reload that has
// no baseline fails "resumed".
func TestNeedAnvilWithoutStart(t *testing.T) {
	t.Run("restart", func(t *testing.T) {
		f, pki, marked := unmarkedNeed(t)
		f.once("reload", func() { f.dc.RestartAnvil(); marked() })
		_, _, err := f.nextNeed(pki)
		must(t, err)
		if f.requireObserved("closed again"); f.dc.reloads != 1 || f.dc.stops != 2 || len(f.dc.hidden) != 0 {
			t.Fatalf("reloads %d stops %d hidden %v", f.dc.reloads, f.dc.stops, f.dc.hidden)
		}
	})
	t.Run("resumed", func(t *testing.T) {
		// The reload ran, the agent ended before the check: the pid it had
		// seen is lost, and anvil may have restarted since.
		f, pki, _ := unmarkedNeed(t)
		f.once("reload", func() {
			f.dc.RestartAnvil()
			f.a.opt.Wait = func(context.Context, time.Duration) error { return errCrash }
		})
		m, tr, err := f.nextNeed(pki)
		if !errors.Is(err, errCrash) {
			t.Fatal(err)
		}
		f.reopen()
		if r := f.rec(); r.Phase != PhaseReloadSent || r.AnvilPID != 0 {
			t.Fatalf("not sent without a baseline: %+v", r)
		}
		must(t, f.run(m, tr))
		if f.requireObserved("closed again"); f.dc.reloads != 1 || f.dc.stops != 2 || len(f.dc.hidden) != 0 || f.logs.count("no anvil baseline after the reload") != 1 {
			t.Fatalf("reloads %d stops %d hidden %v", f.dc.reloads, f.dc.stops, f.dc.hidden)
		}
	})
}

// Counter-proof rows: a resume that reloads or observes after an anvil
// restart, or that takes the journaled close for a rollback, fails this test.
func TestNeedAnvilResume(t *testing.T) {
	refused := &dovecotapi.CommandError{Type: "unAuthorized"}
	for _, tc := range []struct {
		restart, crash string // restart anvil after this call, crash at this step
		refuse         bool
		reloads, stops int
	}{
		{"proxyKick", "kicked", false, 0, 1},
		{"processStatus", PhaseReloadSent, false, 0, 1}, // after the snapshot
		{"reload", "remnant", false, 1, 1},              // anvil is seen on resume or before
		{"reload", PhaseCloseSent, false, 1, 1},
		{"reload", "close-pointer", false, 1, 1},
		{"reload", "stop-sent", false, 1, 1},
		{"reload", "deferral-rollback", true, 1, 2},
	} {
		t.Run(tc.restart+"/"+tc.crash, func(t *testing.T) {
			f, pki := needFixture(t)
			f.dc.OpenOld("a@example.test", "192.0.2.1")
			f.dc.OpenOld("b@example.test", "192.0.2.2")
			f.dc.Open("now@example.test", "192.0.2.3")
			if tc.refuse {
				f.dc.stopErr = refused
			}
			switch {
			case tc.restart == "processStatus":
				f.once("proxyKick", func() { f.once("processStatus", f.dc.RestartAnvil) })
			case tc.crash == "remnant":
				// A remnant is kicked, anvil restarts, then the crash.
				f.once("reload", func() {
					f.dc.OpenOld("late@example.test", "192.0.2.9")
					f.once("proxyKick", f.dc.RestartAnvil)
				})
			default:
				f.once(tc.restart, f.dc.RestartAnvil)
			}
			f.crashAt = tc.crash
			m, tr, err := f.nextNeed(pki)
			if !errors.Is(err, errCrash) {
				t.Fatal(err)
			}
			f.reopen()
			f.dc.stopErr = nil
			for range 10 {
				must(t, f.run(m, tr))
				f.now = f.now.Add(15 * time.Second)
			}
			if r := f.requireObserved("resumed"); f.dc.reloads != tc.reloads || f.dc.stops != tc.stops || len(f.dc.hidden) != 0 || r.Set != 2 || !f.status().Healthy {
				t.Fatalf("reloads %d stops %d hidden %v %+v %+v", f.dc.reloads, f.dc.stops, f.dc.hidden, r, f.status())
			}
		})
	}
}

// Counter-proof rows: a first probe that is not repeated after an error, or
// that gives up the baseline because who alone fails, fails this test.
func TestAnvilBaselineAfterFailedProbe(t *testing.T) {
	refused := &dovecotapi.CommandError{Type: "unAuthorized"}
	for name, tc := range map[string]struct {
		who, proc error
		at        int // 1: the failed probe has the baseline, 2: the next one
	}{
		"who-protocol":        {dovecotapi.ErrProtocol, nil, 1},
		"who-too-large":       {dovecotapi.ErrTooLarge, nil, 1},
		"who-refused":         {refused, nil, 1},
		"process-protocol":    {nil, dovecotapi.ErrProtocol, 2},
		"process-refused":     {nil, refused, 2},
		"process-unavailable": {nil, dovecotapi.ErrUnavailable, 2},
	} {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, EdgeDovecot)
			pki := newEdgePKI(t, f.now)
			f.loadedEdge, f.loadedTrust = pki.set(t, f.now)
			f.dc.whoErr, f.dc.procErr = tc.who, tc.proc
			f.first(f.loadedEdge, f.loadedTrust) // observed, then probed
			must(t, f.run(f.loadedEdge, f.loadedTrust))
			if got := f.rec().AnvilPID != 0; got != (tc.at == 1) {
				t.Fatalf("baseline after the failed probe: %+v", f.rec())
			}
			f.dc.whoErr, f.dc.procErr = nil, nil
			who := count(f.dc.Calls(), "who")
			must(t, f.run(f.loadedEdge, f.loadedTrust))
			if f.rec().AnvilPID != f.dc.anvil || count(f.dc.Calls(), "who") != who+1 {
				t.Fatalf("not probed again: %+v", f.rec())
			}
			must(t, f.run(f.loadedEdge, f.loadedTrust))
			if count(f.dc.Calls(), "who") != who+1 {
				t.Fatal("probed again although the state is known")
			}
			f.dc.OpenOld("old@example.test", "192.0.2.1")
			f.dc.RestartAnvil()
			pki.revoke(t, f.loadedEdge)
			f.needs = pki.needs(t, f.now)
			_, _, err := f.nextNeed(pki)
			must(t, err)
			if f.dc.reloads != 0 || f.dc.stops != 1 {
				t.Fatalf("the restart was not seen: reloads %d stops %d", f.dc.reloads, f.dc.stops)
			}
		})
	}
}

// TestNormalReloadAnvilRestart: anvil restarts between the decision of a
// normal reload and the reload.
// Counter-proof row: a reload although the last answer shows it.
func TestNormalReloadAnvilRestart(t *testing.T) {
	f, pki := classifierFixture(t)
	must(t, f.run(f.loadedEdge, f.loadedTrust))
	before := f.pointer()
	f.a.hook = func(_ Volume, step string) error {
		if step == PhasePointerWritten {
			f.once("processStatus", f.dc.RestartAnvil)
		}
		return nil
	}
	must(t, f.nextEdge(pki))
	if f.dc.reloads != 0 || f.dc.stops != 0 || !bytes.Equal(f.pointer(), before) || f.status().Healthy || f.status().Cause != causeAnvilRestarted {
		t.Fatalf("reloads %d stops %d %+v", f.dc.reloads, f.dc.stops, f.status())
	}
}

// TestAnvilRestartedSameStart: a Docker restart keeps S and repeats the pids.
// Counter-proof row: a cause that stays although anvil is the baseline's.
func TestAnvilRestartedSameStart(t *testing.T) {
	f, pki := classifierFixture(t)
	must(t, f.run(f.loadedEdge, f.loadedTrust))
	f.dc.RestartAnvil()
	must(t, f.nextEdge(pki))
	if f.dc.reloads != 0 || f.status().Healthy {
		t.Fatalf("not seen: %+v", f.status())
	}
	f.dc.mu.Lock()
	f.dc.returnLocked()
	f.dc.mu.Unlock()
	must(t, f.nextEdge(pki))
	if f.requireObserved("after the restart"); f.dc.reloads != 1 || !f.status().Healthy {
		t.Fatalf("reloads %d %+v", f.dc.reloads, f.status())
	}
}

// TestAnvilBaselineWithoutWho: a set is pending, or held back by the 60 s
// after a reload or a forced close, or pinned after a refusal, while who
// fails under a new S and processStatus answers. Then anvil restarts and who
// works again: the need must see it.
// Counter-proof rows: a baseline that waits for who, for the spacing, for a
// persistent cause or for the end of a pinned set fails this test.
func TestAnvilBaselineWithoutWho(t *testing.T) {
	refused := &dovecotapi.CommandError{Type: "unAuthorized"}
	for _, whoErr := range []error{dovecotapi.ErrTooLarge, dovecotapi.ErrProtocol, dovecotapi.ErrUnavailable, refused} {
		for name, setup := range map[string]func(*testing.T, *applyFixture, edgePKI) (dovecotset.Material, dovecotset.Trust){
			"pending": func(t *testing.T, f *applyFixture, pki edgePKI) (dovecotset.Material, dovecotset.Trust) {
				f.dc.Start()
				f.g++
				return pki.set(t, f.now)
			},
			"spacing": func(t *testing.T, f *applyFixture, pki edgePKI) (dovecotset.Material, dovecotset.Trust) {
				must(t, f.nextEdge(pki))
				f.requireObserved("a normal reload")
				f.dc.Start()
				f.g++
				return pki.set(t, f.now)
			},
			"pinned": func(t *testing.T, f *applyFixture, pki edgePKI) (dovecotset.Material, dovecotset.Trust) {
				f.dc.refuse = true
				f.g++
				f.now = f.now.Add(2 * reloadSpacing)
				m, tr := pki.set(t, f.now)
				must(t, f.run(m, tr))
				if f.status().Code != DovecotApplyFailed {
					t.Fatalf("not pinned: %+v", f.status())
				}
				f.dc.refuse = false
				f.dc.Start()
				return m, tr
			},
			"after-close": func(t *testing.T, f *applyFixture, pki edgePKI) (dovecotset.Material, dovecotset.Trust) {
				pki.revoke(t, f.loadedEdge)
				f.needs = pki.needs(t, f.now)
				f.dc.whoErr = dovecotapi.ErrTooLarge
				m, _, err := f.nextNeed(pki)
				must(t, err)
				f.requireObserved("the first close")
				pki.revoke(t, m) // the next need waits for the 60 s
				f.needs = pki.needs(t, f.now)
				f.g++
				return pki.set(t, f.now)
			},
		} {
			t.Run(fmt.Sprintf("%s/%v", name, whoErr), func(t *testing.T) {
				f, pki := classifierFixture(t)
				must(t, f.run(f.loadedEdge, f.loadedTrust))
				m, tr := setup(t, f, pki)
				f.dc.whoErr = whoErr
				f.dc.Open("victim@example.test", "192.0.2.1")
				stops, reloads := f.dc.stops, f.dc.reloads
				must(t, f.run(m, tr))
				if r := f.rec(); r.Start != f.dc.start || r.AnvilPID != f.dc.anvil || f.dc.stops != stops {
					t.Fatalf("no baseline after processStatus answered: %+v", r)
				}
				f.dc.RestartAnvil()
				f.dc.whoErr = nil
				f.now = f.now.Add(5 * time.Second)
				must(t, f.run(m, tr))
				if f.status().Healthy {
					t.Fatalf("anvil restarted, healthy: %+v", f.status())
				}
				f.reopen() // the journal has it
				if f.needs == nil {
					pki.revoke(t, f.loadedOnVolume())
					f.needs = pki.needs(t, f.now)
				}
				f.now = f.now.Add(closeSpacing)
				f.g++
				m, tr = pki.set(t, f.now)
				for range 3 {
					must(t, f.run(m, tr))
				}
				if f.requireObserved("the need"); f.dc.stops != stops+1 || f.dc.reloads != reloads || len(f.dc.hidden) != 0 || !f.status().Healthy {
					t.Fatalf("stops +%d reloads +%d hidden %v %+v", f.dc.stops-stops, f.dc.reloads-reloads, f.dc.hidden, f.status())
				}
			})
		}
	}
}

// loadedOnVolume reads the observed set.
func (f *applyFixture) loadedOnVolume() dovecotset.Material {
	f.t.Helper()
	vol, err := dovecotset.Open(f.cfg.Volumes[f.v], dovecotRole(f.v))
	must(f.t, err)
	defer func() { _ = vol.Close() }()
	m, err := vol.ReadSet(f.rec().Set)
	must(f.t, err)
	return m
}

func session(user, ip string) dovecotapi.Session {
	s := dovecotapi.Session{Username: user, Service: "imap", PID: 7}
	if ip != "" {
		s.IP = netip.MustParseAddr(ip)
	}
	return s
}

func masks(calls []kickCall) []string {
	var out []string
	for _, c := range calls {
		m := strings.Join(c.users, ",")
		if c.ip.IsValid() {
			m += "@" + c.ip.String()
		}
		out = append(out, m)
	}
	return out
}

// Counter-proof row: a kick by user only fails this test: the same user's
// session from another address survives.
func TestKickPairs(t *testing.T) {
	f, pki := needFixture(t)
	f.dc.OpenOld("a@example.test", "192.0.2.1")
	f.dc.OpenOld("b@example.test", "192.0.2.1")
	f.dc.OpenOld("c@example.test", "192.0.2.2")
	f.dc.Open("a@example.test", "192.0.2.2")
	f.dc.Open("d@example.test", "192.0.2.1")
	_, _, err := f.nextNeed(pki)
	must(t, err)
	if got, want := masks(f.dc.kicks), []string{"a@example.test,b@example.test@192.0.2.1", "c@example.test@192.0.2.2"}; !slices.Equal(got, want) {
		t.Fatalf("masks %v, want %v", got, want)
	}
	if got := f.dc.Users(); !slices.Equal(got, []string{"a@example.test 192.0.2.2", "d@example.test 192.0.2.1"}) {
		t.Fatalf("survivors %v", got)
	}
}

// Counter-proof row: a raw who name in a mask fails this test.
func TestKickNamesGrammar(t *testing.T) {
	names := []string{"*", "a?@example.test", "A@example.test", "a@example.test", "0.0.0.0/1", "a@", "a..b@example.test", probeUser}
	var old []dovecotapi.Session
	for i, n := range names {
		old = append(old, session(n, fmt.Sprintf("192.0.2.%d", i+1)))
	}
	for _, c := range kickCalls(old) {
		for _, u := range c.users {
			if !edgereplica.ValidMailboxAddress(u) {
				t.Fatalf("name %q in a mask", u)
			}
		}
	}
	if got := masks(kickCalls(old)); len(got) != len(names) || got[3] != "a@example.test@192.0.2.4" || got[0] != "@192.0.2.1" {
		t.Fatalf("masks %v", got)
	}
}

// Counter-proof rows: a name outside the grammar that makes the state unknown
// (a forced close), or that is skipped, fails this test.
func TestKickBadNameByIP(t *testing.T) {
	f, pki := needFixture(t)
	f.dc.OpenOld("Not*An*Address", "192.0.2.1")
	f.dc.OpenOld("a@example.test", "192.0.2.1")
	f.dc.OpenOld("b@example.test", "192.0.2.2")
	_, _, err := f.nextNeed(pki)
	must(t, err)
	if got, want := masks(f.dc.kicks), []string{"@192.0.2.1", "b@example.test@192.0.2.2"}; !slices.Equal(got, want) || f.dc.stops != 0 || len(f.dc.Users()) != 0 {
		t.Fatalf("masks %v, want %v; stops %d", got, want, f.dc.stops)
	}
}

// Counter-proof row: Unmap() on who's address, in the calls or on the way to
// the client, fails this test.
func TestKickMasksVerbatim(t *testing.T) {
	got := masks(kickCalls([]dovecotapi.Session{session("a@example.test", "::ffff:192.0.2.1"), session("a@example.test", "192.0.2.1"), session("a@example.test", "2001:db8::1")}))
	want := []string{"a@example.test@192.0.2.1", "a@example.test@::ffff:192.0.2.1", "a@example.test@2001:db8::1"}
	if !slices.Equal(got, want) {
		t.Fatalf("masks %v, want %v", got, want)
	}
	f, pki := needFixture(t)
	f.dc.OpenOld("old@example.test", "::ffff:192.0.2.1")
	_, _, err := f.nextNeed(pki)
	must(t, err)
	if users := f.dc.Users(); len(users) != 0 {
		t.Fatalf("the mapped address was not kicked: %v", users)
	}
}

// Counter-proof rows: no deadline on the kick phase fails "deadline"; pair
// kicks above the address threshold fail "threshold".
func TestKickDeadlineAndThreshold(t *testing.T) {
	t.Run("threshold", func(t *testing.T) {
		var old []dovecotapi.Session
		for i := range kickIPs {
			old = append(old, session(fmt.Sprintf("u%d@example.test", i), fmt.Sprintf("192.0.2.%d", i+1)))
		}
		if got := kickCalls(old); len(got) != kickIPs || !got[0].ip.IsValid() {
			t.Fatalf("%d addresses: %v", kickIPs, masks(got))
		}
		for i := range 81 - kickIPs {
			old = append(old, session(fmt.Sprintf("v%d@example.test", i), fmt.Sprintf("198.51.100.%d", i+1)))
		}
		old = append(old, session("Bad Name", "203.0.113.1"))
		got := kickCalls(old)
		if len(got) != 3 || len(got[0].users) != dovecotapi.MaxKickBatch || len(got[1].users) != 31 || got[0].ip.IsValid() || got[2].ip.String() != "203.0.113.1" || len(got[2].users) != 0 {
			t.Fatalf("above the threshold: %v", masks(got))
		}
	})
	t.Run("batches-per-address", func(t *testing.T) {
		var old []dovecotapi.Session
		for i := range 60 {
			old = append(old, session(fmt.Sprintf("u%d@example.test", i%55), "192.0.2.1"))
		}
		if got := kickCalls(old); len(got) != 2 || len(got[0].users) != 50 || len(got[1].users) != 5 {
			t.Fatalf("masks %v", masks(got))
		}
	})
	t.Run("deadline", func(t *testing.T) {
		f, pki := needFixture(t)
		for i := range 10 {
			f.dc.OpenOld("a@example.test", fmt.Sprintf("192.0.2.%d", i+1))
		}
		slow := true
		f.dc.afterCall = func(name string) {
			switch {
			case name == "proxyKick" && slow:
				f.now = f.now.Add(4 * time.Second)
			case name == "reload":
				slow = false
				if n := len(f.dc.kicks); n != 3 {
					t.Errorf("%d kicks before the reload, want 3 in 10 s", n)
				}
			}
		}
		_, _, err := f.nextNeed(pki)
		must(t, err)
		f.requireObserved("kick deadline")
		if f.logs.count("the kicks did not finish in time") != 1 || len(f.dc.Users()) != 0 {
			t.Fatalf("after the deadline: %v", f.dc.Users())
		}
	})
}

// Counter-proof row: a probe mask that matches sessions (such as "*", or the
// address alone) fails this test.
func TestStartProbeMaskMatchesNothing(t *testing.T) {
	if edgereplica.ValidMailboxAddress(probeUser) || strings.ContainsAny(probeUser, "*?") {
		t.Fatalf("%q can be a user", probeUser)
	}
	f, _ := classifierFixture(t)
	f.dc.Open("a@example.test", "192.0.2.1")
	f.dc.Open("b@example.test", "2001:db8::1")
	must(t, f.run(f.loadedEdge, f.loadedTrust))
	must(t, f.run(f.loadedEdge, f.loadedTrust))
	if n := count(f.dc.Calls(), "probeKick"); n != 1 || count(f.dc.Calls(), "proxyKick") != 0 || len(f.dc.Users()) != 2 {
		t.Fatalf("%d probes, sessions %v, calls %v", n, f.dc.Users(), f.dc.Calls())
	}
	f.dc.Start() // a new S probes again
	must(t, f.run(f.loadedEdge, f.loadedTrust))
	if n := count(f.dc.Calls(), "probeKick"); n != 2 {
		t.Fatalf("%d probes after a new S", n)
	}
}

// requireClosed checks one forced close with its proof and nothing else.
func requireClosed(t *testing.T, f *applyFixture, from int) {
	t.Helper()
	calls := f.dc.Calls()[from:]
	if count(calls, "stop") != 1 || count(calls, "proxyKick") != 0 || count(calls, "reload") != 0 {
		t.Fatalf("not one stop alone: %v", calls)
	}
	r := f.requireObserved("forced close")
	if len(f.dc.sessions)+len(f.dc.hidden) != 0 || r.CloseAt == 0 || f.logs.count("forced close: every session") != 1 {
		t.Fatalf("after the forced close: %+v, sessions %v hidden %v", r, f.dc.sessions, f.dc.hidden)
	}
}

// Counter-proof rows: any of these causes handled by a kick, a reload
// without a kick or a deferral fails this test (N12 natively).
func TestForcedCloseUnknown(t *testing.T) {
	refused := &dovecotapi.CommandError{Type: "unAuthorized"}
	for name, tc := range map[string]struct {
		setup func(*fakeDovecot)
		loud  string
	}{
		"who-too-large":    {func(d *fakeDovecot) { d.whoErr = dovecotapi.ErrTooLarge }, "session state unknown: who"},
		"who-protocol":     {func(d *fakeDovecot) { d.whoErr = dovecotapi.ErrProtocol }, "session state unknown: who"},
		"process-protocol": {func(d *fakeDovecot) { d.procErr = dovecotapi.ErrProtocol }, "session state unknown: process status"},
		"row-without-ip":   {func(d *fakeDovecot) { d.Open("a@example.test", "") }, "session state unknown: a session row without an IP"},
		"anvil-restarted": {func(d *fakeDovecot) {
			d.RestartAnvil()
			d.OpenOld("seen@example.test", "192.0.2.3") // no reason to kick
		}, causeAnvilRestarted},
		"who-refused":     {func(d *fakeDovecot) { d.whoErr = refused }, "who refused by the doveadm API"},
		"process-refused": {func(d *fakeDovecot) { d.procErr = refused }, "process status refused by the doveadm API"},
	} {
		t.Run(name, func(t *testing.T) {
			f, pki := needFixture(t)
			f.dc.OpenOld("old@example.test", "192.0.2.1")
			tc.setup(f.dc)
			from := len(f.dc.Calls())
			_, _, err := f.nextNeed(pki)
			must(t, err)
			requireClosed(t, f, from)
			if f.logs.count(tc.loud) == 0 {
				t.Fatalf("%q not logged", tc.loud)
			}
		})
	}
}

// Counter-proof rows: a refused proxyKick that defers, reloads without a kick
// or passes silently fails this test. Normal reloads go on.
func TestBudgetProxyKickRefused(t *testing.T) {
	refused := &dovecotapi.CommandError{Type: "unAuthorized"}
	const cause = "dovecot: proxyKick refused by the doveadm API"
	t.Run("start-probe", func(t *testing.T) {
		f, pki := classifierFixture(t)
		f.dc.kickErr = refused
		f.reopen()
		must(t, f.run(f.loadedEdge, f.loadedTrust))
		if f.status().Healthy || f.logs.count(cause) != 1 {
			t.Fatalf("start probe silent: %+v", f.status())
		}
		must(t, f.nextEdge(pki)) // a normal reload needs no kick
		if f.dc.reloads != 1 || f.dc.stops != 0 || f.status().Healthy {
			t.Fatalf("normal reload: reloads %d, stops %d, %+v", f.dc.reloads, f.dc.stops, f.status())
		}
	})
	t.Run("known-before", func(t *testing.T) {
		f, pki := classifierFixture(t)
		f.dc.kickErr = refused
		f.reopen()
		must(t, f.run(f.loadedEdge, f.loadedTrust))
		pki.revoke(t, f.loadedEdge)
		f.needs = pki.needs(t, f.now)
		f.dc.OpenOld("old@example.test", "192.0.2.1")
		from := len(f.dc.Calls())
		_, _, err := f.nextNeed(pki)
		must(t, err)
		requireClosed(t, f, from)
	})
	t.Run("at-the-kick", func(t *testing.T) {
		f, pki := needFixture(t)
		f.dc.OpenOld("old@example.test", "192.0.2.1")
		f.dc.kickErr = refused
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		f.requireObserved("forced close after the refused kick")
		if f.dc.stops != 1 || f.dc.reloads != 0 || f.logs.count(cause) != 1 {
			t.Fatalf("stops %d reloads %d", f.dc.stops, f.dc.reloads)
		}
		// Still refused after the restart: the next pass is loud again.
		must(t, f.run(m, tr))
		if f.status().Healthy || f.logs.count(cause) != 2 {
			t.Fatalf("the refusal went quiet: %+v", f.status())
		}
	})
	t.Run("stop-refused-too", func(t *testing.T) {
		f, pki := needFixture(t)
		f.dc.OpenOld("old@example.test", "192.0.2.1")
		f.dc.kickErr, f.dc.stopErr = refused, refused
		before := f.pointer()
		_, _, err := f.nextNeed(pki)
		must(t, err)
		if f.dc.reloads != 0 || !bytes.Equal(f.pointer(), before) || f.status().Healthy {
			t.Fatalf("reload without a kick: %d, %+v", f.dc.reloads, f.status())
		}
	})
}

// Counter-proof rows: a refused stop that passes silently, leaves the new
// pointer in place, reloads, or is retried on every pass or never, fails
// this test (the N12 variant natively).
func TestForcedCloseRefused(t *testing.T) {
	for name, refusal := range map[string]error{"allowlist": &dovecotapi.CommandError{Type: "unAuthorized"}, "key": dovecotapi.ErrUnauthorized} {
		t.Run(name, func(t *testing.T) {
			f, pki := needFixture(t)
			f.dc.OpenOld("old@example.test", "192.0.2.1")
			f.dc.whoErr = dovecotapi.ErrTooLarge
			f.dc.stopErr = refusal
			before, p := f.pointer(), f.rec()
			m, tr, err := f.nextNeed(pki)
			must(t, err)
			r := f.requireObserved("refused stop")
			if !bytes.Equal(f.pointer(), before) || r.Set != p.Set || r.FailedSet != 0 || f.dc.reloads != 0 || f.dc.stops != 1 {
				t.Fatalf("refused stop: %+v reloads %d stops %d", r, f.dc.reloads, f.dc.stops)
			}
			if st := f.status(); st.Healthy || st.Code != DovecotApplyFailed || f.logs.count(causeCloseRefused) != 1 {
				t.Fatalf("refused stop not loud: %+v", st)
			}
			sets := f.sets()
			f.now = f.now.Add(closeRetry - time.Minute)
			must(t, f.run(m, tr))
			if f.dc.stops != 1 || !slices.Equal(f.sets(), sets) || f.status().Healthy || f.status().Cause != causeCloseRefused {
				t.Fatalf("within the hour: stops %d, %+v", f.dc.stops, f.status())
			}
			f.now = f.now.Add(time.Minute)
			must(t, f.run(m, tr))
			if f.dc.stops != 2 {
				t.Fatalf("not tried again after an hour: %d", f.dc.stops)
			}
			// A new S (the allowlist was fixed) retries at once.
			f.dc.Start()
			f.dc.stopErr = nil
			must(t, f.run(m, tr))
			if r := f.requireObserved("after the fix"); f.dc.stops != 3 || r.Set == p.Set || f.dc.reloads != 0 {
				t.Fatalf("not tried again under a new S: stops %d, %+v", f.dc.stops, r)
			}
		})
	}
	t.Run("kick-works-again", func(t *testing.T) {
		// Only the forced close waits: a state that is known again takes
		// the usual kick and reload.
		f, pki := needFixture(t)
		f.dc.OpenOld("old@example.test", "192.0.2.1")
		f.dc.whoErr, f.dc.stopErr = dovecotapi.ErrTooLarge, &dovecotapi.CommandError{Type: "unAuthorized"}
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		f.dc.whoErr = nil
		must(t, f.run(m, tr))
		f.requireObserved("kick and reload")
		if f.dc.stops != 1 || len(f.dc.kicks) != 1 || f.dc.reloads != 1 || !f.status().Healthy {
			t.Fatalf("stops %d kicks %v reloads %d %+v", f.dc.stops, f.dc.kicks, f.dc.reloads, f.status())
		}
	})
}

// Counter-proof rows: a close counted as done without the marker, or a
// baseline that is kept because anvil's pid repeats, fails this test.
func TestForcedCloseProof(t *testing.T) {
	t.Run("baseline-reset", func(t *testing.T) {
		f, pki := needFixture(t)
		s, anvil, done := f.rec().Start, f.rec().AnvilPID, f.done
		f.dc.OpenOld("old@example.test", "192.0.2.1")
		f.dc.RestartAnvil()
		f.dc.outage = 5
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		requireClosed(t, f, 0)
		if r := f.rec(); r.Start == s || r.AnvilPID != 0 || f.done != done+1 || !f.status().Healthy {
			t.Fatalf("after the close: %+v, S was %s, status %+v", r, s, f.status())
		}
		must(t, f.run(m, tr))
		if f.rec().AnvilPID != anvil || !f.status().Healthy {
			t.Fatalf("the repeated anvil pid is not the new baseline: %+v %+v", f.rec(), f.status())
		}
		// Kicks work again: a normal reload goes through.
		f.needs = nil
		must(t, f.nextEdge(pki))
		if f.dc.reloads != 1 {
			t.Fatalf("the anvil guard still holds: %+v", f.status())
		}
	})
	t.Run("no-effect", func(t *testing.T) {
		f, pki := needFixture(t)
		f.dc.whoErr, f.dc.stopLost = dovecotapi.ErrTooLarge, true
		done, before := f.done, f.pointer()
		_, _, err := f.nextNeed(pki)
		must(t, err)
		if r := f.rec(); !bytes.Equal(f.pointer(), before) || r.Phase != PhaseObserved || r.Set != 1 || r.CloseCount != 1 || f.done != done || f.status().Healthy || f.logs.count(causeCloseNoEffect) != 1 {
			t.Fatalf("a stop without effect: %+v %+v", f.rec(), f.status())
		}
	})
	t.Run("other-marker", func(t *testing.T) {
		// Dovecot is back after the outage, but with the previous set: every
		// old session is gone, and a reload is enough for the target.
		f, pki := needFixture(t)
		f.dc.whoErr, f.dc.outage, f.dc.oldReturn = dovecotapi.ErrTooLarge, 5, f.pointer()
		f.once("stop", func() { f.dc.whoErr = nil })
		done := f.done
		_, _, err := f.nextNeed(pki)
		must(t, err)
		if f.requireObserved("reloaded"); f.dc.stops != 1 || f.dc.reloads != 1 || f.done != done+1 || !f.status().Healthy {
			t.Fatalf("stops %d reloads %d %+v", f.dc.stops, f.dc.reloads, f.status())
		}
	})
	t.Run("does-not-return", func(t *testing.T) {
		f, pki := needFixture(t)
		f.dc.whoErr, f.dc.noReturn = dovecotapi.ErrTooLarge, true
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		for range 3 {
			f.now = f.now.Add(2 * closeSpacing)
			must(t, f.run(m, tr))
		}
		if f.dc.stops != 1 || f.rec().Phase != PhaseCloseSent || f.status().Healthy || f.status().Cause != causeCloseLost || f.logs.count("check the restart policy") != 1 {
			t.Fatalf("a Dovecot that stays down: stops %d %+v %+v", f.dc.stops, f.rec(), f.status())
		}
		f.dc.whoErr = nil
		f.dc.Start() // the operator starts it
		must(t, f.run(m, tr))
		if f.requireObserved("back"); !f.status().Healthy {
			t.Fatalf("not healthy again: %+v", f.status())
		}
	})
	t.Run("already-loaded", func(t *testing.T) {
		// The marker is there before the call: no stop.
		f, pki := needFixture(t)
		f.dc.whoErr = dovecotapi.ErrTooLarge
		f.a.hook = func(_ Volume, step string) error {
			if step == PhasePointerWritten {
				f.a.opt.Greeting = func(ctx context.Context, v Volume) (dovecotapi.Greeting, error) {
					if count(f.dc.Calls(), "who") >= 3 && f.dc.stops == 0 {
						f.dc.mu.Lock()
						f.dc.loadConf(f.dc.readConf())
						f.dc.mu.Unlock()
					}
					return f.dc.Greeting(ctx, v)
				}
			}
			return nil
		}
		_, _, err := f.nextNeed(pki)
		must(t, err)
		if f.requireObserved("loaded before the call"); f.dc.stops != 0 {
			t.Fatal("stop sent although the marker was there")
		}
	})
}

// Counter-proof rows: a crash in close_sent that loses the close, or that
// sends more than one extra stop, fails this test.
func TestForcedCloseResume(t *testing.T) {
	for name, tc := range map[string]struct {
		crash  string
		outage int
		stops  int
	}{
		"before-call":   {PhaseCloseSent, 0, 1},
		"after-call":    {"stop-sent", 0, 1},
		"during-outage": {"stop-sent", 4, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f, pki := needFixture(t)
			f.dc.whoErr, f.dc.outage = dovecotapi.ErrTooLarge, tc.outage
			f.crashAt = tc.crash
			first := f.rec().SetSHA256
			m, tr, err := f.nextNeed(pki)
			if !errors.Is(err, errCrash) {
				t.Fatal(err)
			}
			if f.rec().Phase != PhaseCloseSent || f.rec().CloseAt != f.now.Unix() {
				t.Fatalf("not journaled before the call: %+v", f.rec())
			}
			f.reopen()
			for range 10 {
				must(t, f.run(m, tr))
				f.now = f.now.Add(15 * time.Second)
			}
			if r := f.requireObserved(name); r.SetSHA256 == first || f.dc.stops != tc.stops || f.dc.reloads != 0 {
				t.Fatalf("resume: %+v stops %d reloads %d", r, f.dc.stops, f.dc.reloads)
			}
		})
	}
	t.Run("rollback-rename", func(t *testing.T) {
		// A refused stop, the pointer rolled back, no journal yet.
		f, pki := needFixture(t)
		p := f.rec()
		f.dc.whoErr, f.dc.stopErr = dovecotapi.ErrTooLarge, &dovecotapi.CommandError{Type: "unAuthorized"}
		f.crashAt = "deferral-rollback"
		m, tr, err := f.nextNeed(pki)
		if !errors.Is(err, errCrash) {
			t.Fatal(err)
		}
		f.reopen()
		must(t, f.run(m, tr))
		if r := f.requireObserved("after the crash"); r.Set != p.Set {
			t.Fatalf("resumed at %+v", r)
		}
	})
}

// Counter-proof row: a second forced close within 60 s, also across an agent
// restart, fails this test.
func TestForcedCloseRateLimit(t *testing.T) {
	t.Run("next-need", func(t *testing.T) {
		f, pki := needFixture(t)
		f.dc.whoErr = dovecotapi.ErrTooLarge
		m, _, err := f.nextNeed(pki)
		must(t, err)
		f.requireObserved("first close")
		pki.revoke(t, m)
		f.needs = pki.needs(t, f.now)
		f.reopen()
		at := f.now
		sets := f.sets()
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		if f.dc.stops != 1 || !slices.Equal(f.sets(), sets) || f.status().Code != DovecotDeferred || f.status().Healthy {
			t.Fatalf("second close at once: stops %d %+v", f.dc.stops, f.status())
		}
		f.now = at.Add(closeSpacing)
		must(t, f.run(m, tr))
		if f.requireObserved("second close"); f.dc.stops != 2 {
			t.Fatalf("stops %d", f.dc.stops)
		}
	})
	t.Run("after-a-normal-reload", func(t *testing.T) {
		f, pki := needFixture(t)
		f.dc.whoErr = dovecotapi.ErrTooLarge
		_, _, err := f.nextNeed(pki)
		must(t, err)
		f.requireObserved("first close")
		f.reopen() // no reload spacing in memory
		f.dc.whoErr = nil
		m, _, err := f.nextNeed(pki)
		must(t, err)
		f.requireObserved("a normal reload")
		pki.revoke(t, m)
		f.needs = pki.needs(t, f.now)
		f.dc.whoErr = dovecotapi.ErrTooLarge
		_, _, err = f.nextNeed(pki)
		must(t, err)
		if f.dc.stops != 1 || f.dc.reloads != 1 || f.status().Code != DovecotDeferred {
			t.Fatalf("the normal reload lost close_at: stops %d reloads %d %+v", f.dc.stops, f.dc.reloads, f.status())
		}
	})
	t.Run("no-effect", func(t *testing.T) {
		f, pki := needFixture(t)
		f.dc.whoErr, f.dc.stopLost = dovecotapi.ErrTooLarge, true
		at := f.now
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		f.now = at.Add(closeSpacing - time.Second)
		must(t, f.run(m, tr))
		if f.dc.stops != 1 {
			t.Fatalf("stop repeated after %v", closeSpacing-time.Second)
		}
		f.dc.stopLost = false
		f.now = at.Add(closeSpacing)
		must(t, f.run(m, tr))
		if f.requireObserved("second stop"); f.dc.stops != 2 {
			t.Fatalf("stops %d", f.dc.stops)
		}
	})
}

// Counter-proof row: the revoked serial checked against an older G's list
// fails this test.
func TestNeedRevokedLatestList(t *testing.T) {
	f, pki := classifierFixture(t)
	f.needs = pki.needs(t, f.now)
	f.dc.OpenOld("old@example.test", "192.0.2.1")
	m, tr, err := f.nextNeed(pki)
	must(t, err)
	if f.dc.reloads != 0 || f.status().Code != DovecotDeferred {
		t.Fatalf("a renewal without a need did not wait: %+v", f.status())
	}
	pki.revoke(t, f.loadedEdge)
	f.needs = pki.needs(t, f.now) // the next G's list
	must(t, f.run(m, tr))
	if f.requireObserved("revoked in the latest list"); f.dc.reloads != 1 || len(f.dc.Users()) != 0 {
		t.Fatalf("the latest list was not used: %+v", f.status())
	}
}

// Counter-proof row: another threshold than 72 h fails this test.
func TestNeedExpiry(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	pki := newEdgePKI(t, now)
	m, _ := pki.set(t, now)
	leaf, err := lastCertificate(m.ClientPEM)
	must(t, err)
	in := pki.needs(t, now)
	for at, want := range map[time.Time]string{
		leaf.NotAfter.Add(-needExpiry - time.Second): "",
		leaf.NotAfter.Add(-72 * time.Hour):           "the loaded leaf expires within 72 h",
		leaf.NotAfter.Add(time.Hour):                 "the loaded leaf expires within 72 h",
	} {
		if got, err := in.signal(m, at); err != nil || got != want {
			t.Fatalf("%v before the end: %q %v, want %q", leaf.NotAfter.Sub(at), got, err, want)
		}
	}
}

// Counter-proof row: a renewed list, or another serial on it, counted as a
// need fails this test.
func TestNeedListRenewal(t *testing.T) {
	f, pki := classifierFixture(t)
	other, _ := pki.set(t, f.now)
	pki.revoke(t, other)
	f.needs = pki.needs(t, f.now)
	f.dc.OpenOld("old@example.test", "192.0.2.1")
	_, _, err := f.nextNeed(pki)
	must(t, err)
	if f.dc.reloads != 0 || len(f.dc.kicks) != 0 || f.status().Code != DovecotDeferred || f.logs.count("must be replaced") != 0 {
		t.Fatalf("a renewed list is a need: %+v", f.status())
	}
}

// Counter-proof row: an anchor change that is no need fails this test.
// (0.2.0 refuses an anchor change before it gets here.)
func TestNeedAnchorChange(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	pki, other := newEdgePKI(t, now), newEdgePKI(t, now)
	m, _ := pki.set(t, now)
	in, foreign := pki.needs(t, now), other.needs(t, now)
	for want, n := range map[string]needInput{
		"":                                {service: in.service, issuer: in.issuer, list: in.list},
		"the service anchor changed":      {service: foreign.service, issuer: in.issuer, list: in.list},
		"the store-client anchor changed": {service: in.service, issuer: foreign.issuer, list: foreign.list},
	} {
		if got, err := n.signal(m, now); err != nil || got != want {
			t.Fatalf("%q %v, want %q", got, err, want)
		}
	}
}

// TestNeedFromCandidate: the pass judges the need on its own G's list, so a
// revocation in the publication reaches the reload.
// Counter-proof row: dovecotEdgeStep without the candidate's need input fails
// this test.
func TestNeedFromCandidate(t *testing.T) {
	f, pki := classifierFixture(t)
	f.dc.OpenOld("old@example.test", "192.0.2.1")
	pki.revoke(t, f.loadedEdge)
	leaf := issueTest(t, "edge-dovecot", pki.client, f.now)
	f.g++
	c := &candidate{
		manifest: agentprotocol.Manifest{Generation: f.g}, certificates: map[string][]byte{"edge-dovecot": leaf.cert.Raw},
		edgeLeaf: leaf.cert, edgeKey: leaf.key,
		trust: []heldTrust{{Name: "service", Anchor: pki.service.cert.Raw}, {Name: "store-client", Anchor: pki.client.cert.Raw, List: pki.list(t, f.now)}},
	}
	must(t, c.buildEdgeSet(f.now))
	f.a.id = &identity{state: identityState{Keys: []localKey{{Kind: "edge-dovecot", Certificate: leaf.cert.Raw}}}}
	must(t, f.a.dovecotEdgeStep(context.Background(), c))
	if r := f.requireObserved("need reload"); r.Set != 2 || f.dc.reloads != 1 || len(f.dc.Users()) != 0 {
		t.Fatalf("the publication's revocation is no need: %+v, sessions %v", r, f.dc.Users())
	}
}

// TestNeedReloadRefused: a refused Reload or key ends without a forced
// close, because the key that refuses it refuses stop too.
// Counter-proof row: a forced close after a refused reload fails this test.
func TestNeedReloadRefused(t *testing.T) {
	t.Run("reload", func(t *testing.T) {
		f, pki := needFixture(t)
		f.dc.reloadErr, f.dc.refuse = &dovecotapi.CommandError{Type: "unAuthorized"}, true
		before := f.pointer()
		m, tr, err := f.nextNeed(pki)
		must(t, err)
		must(t, f.run(m, tr))
		if f.dc.reloads != 1 || f.dc.stops != 0 || !bytes.Equal(f.pointer(), before) || f.status().Healthy {
			t.Fatalf("reloads %d stops %d %+v", f.dc.reloads, f.dc.stops, f.status())
		}
	})
	t.Run("key", func(t *testing.T) {
		f, pki := needFixture(t)
		f.dc.whoErr = dovecotapi.ErrUnauthorized
		sets := f.sets()
		_, _, err := f.nextNeed(pki)
		must(t, err)
		if !slices.Equal(f.sets(), sets) {
			t.Fatalf("a set was written that nothing can load: %v", f.sets())
		}
		if f.dc.reloads != 0 || f.dc.stops != 0 || f.status().Healthy || f.status().Code != DovecotApplyFailed {
			t.Fatalf("reloads %d stops %d %+v", f.dc.reloads, f.dc.stops, f.status())
		}
	})
}

// TestNeedUnreachableKeepsPointer: a need that cannot be decided after the
// pointer write keeps it, so a restart loads the new set.
// Counter-proof row: a rollback there fails this test.
func TestNeedUnreachableKeepsPointer(t *testing.T) {
	f, pki := needFixture(t)
	f.a.hook = func(_ Volume, step string) error {
		if step == PhasePointerWritten {
			f.dc.whoErr = dovecotapi.ErrUnavailable
		}
		return nil
	}
	m, tr, err := f.nextNeed(pki)
	must(t, err)
	if r := f.rec(); r.Phase != PhasePointerWritten || r.Set != 2 || f.status().Healthy {
		t.Fatalf("%+v %+v", r, f.status())
	}
	f.dc.whoErr = nil
	must(t, f.run(m, tr))
	if f.requireObserved("next pass"); f.dc.reloads != 1 {
		t.Fatalf("reloads %d", f.dc.reloads)
	}
}

// TestMarkerlessGreetingGuard: a greeting without the marker skips the anvil
// guard only while no baseline is journaled (second review of #71, note A).
// Counter-proof row: skipping it with a baseline fails "baseline".
func TestMarkerlessGreetingGuard(t *testing.T) {
	markerless := func(f *applyFixture) {
		f.a.opt.Greeting = func(context.Context, Volume) (dovecotapi.Greeting, error) {
			return dovecotapi.Greeting{}, dovecotapi.ErrProtocol
		}
	}
	for _, need := range []bool{false, true} {
		t.Run(fmt.Sprintf("baseline/need=%v", need), func(t *testing.T) {
			f, pki := needFixture(t)
			if !need {
				f.needs = nil
			}
			f.dc.RestartAnvil()
			markerless(f)
			before := f.pointer()
			_, _, err := f.nextNeed(pki)
			must(t, err)
			if f.dc.reloads != 0 || f.dc.stops != 0 || !bytes.Equal(f.pointer(), before) || f.status().Code != DovecotPending || f.status().Healthy {
				t.Fatalf("a decision without a marker: reloads %d stops %d %+v", f.dc.reloads, f.dc.stops, f.status())
			}
		})
	}
	t.Run("no-baseline", func(t *testing.T) {
		f := newApplyFixture(t, EdgeDovecot)
		pki := newEdgePKI(t, f.now)
		f.dc.Start() // no nuntius.conf: no marker
		m, tr := pki.set(t, f.now)
		must(t, f.run(m, tr))
		if f.requireObserved("first apply"); f.dc.reloads != 1 {
			t.Fatalf("reloads %d", f.dc.reloads)
		}
	})
}

// TestApplyFailedMarkerWithoutPrevious: the failed set of a record without a
// previous one is an unloaded first apply of the agent's, so its marker is
// accepted under any S (N6 of the second review of #71).
// Counter-proof rows: requiring the same S in poll fails "poll"; treating
// the unloaded path's failed marker as unloaded fails "unloaded".
func TestApplyFailedMarkerWithoutPrevious(t *testing.T) {
	start := func(t *testing.T) *applyFixture {
		f := newApplyFixture(t, StoreDovecot)
		f.dc.Start()
		f.dc.hold = true
		must(t, f.run(storeSet(t), dovecotset.Trust{})) // set 1: its reload is held
		if r := f.rec(); r.Set != 1 || r.Phase == PhaseObserved {
			t.Fatalf("set 1: %+v", r)
		}
		f.g++
		f.now = f.now.Add(2 * reloadSpacing)
		return f
	}
	t.Run("poll", func(t *testing.T) {
		f := start(t)
		f.dc.hold, f.dc.refuse = false, true // set 1 is delivered, set 2 refused
		s := f.rec().Start
		must(t, f.run(storeSet(t), dovecotset.Trust{}))
		if r := f.requireObserved("poll"); r.Set != 1 || r.FailedSet != 0 || r.Start == s || f.logs.count("late acceptance") != 1 {
			t.Fatalf("poll: %+v, S was %q", r, s)
		}
	})
	t.Run("unloaded", func(t *testing.T) {
		f := start(t)
		must(t, f.run(storeSet(t), dovecotset.Trust{})) // set 2: held as well
		if r := f.rec(); r.Set != 2 || r.FailedSet != 1 || r.Previous != 0 {
			t.Fatalf("set 2: %+v", r)
		}
		f.dc.mu.Lock()
		f.dc.heldConf = f.dc.heldConf[:1]
		f.dc.mu.Unlock()
		f.dc.Deliver() // only set 1 has loaded
		f.dc.hold = false
		f.g++
		f.now = f.now.Add(2 * reloadSpacing)
		must(t, f.run(storeSet(t), dovecotset.Trust{}))
		if r := f.requireObserved("unloaded"); r.Set != 2 || r.Previous != 1 || f.logs.count("late acceptance") != 1 {
			t.Fatalf("unloaded: %+v", r)
		}
	})
}

// testApplyCrashNeed are the need rows of the crash table (TestApplyCrash).
func testApplyCrashNeed(t *testing.T) {
	// Counter-proof row: a resumed need reload that skips the kick.
	for name, step := range map[string]string{"need-after-kick": "kicked", "need-reload-sent": PhaseReloadSent} {
		t.Run(name, func(t *testing.T) {
			f, pki := needFixture(t)
			f.dc.OpenOld("old@example.test", "192.0.2.1")
			f.crashAt = step
			m, tr, err := f.nextNeed(pki)
			if !errors.Is(err, errCrash) {
				t.Fatal(err)
			}
			if len(f.dc.kicks) != 1 || f.dc.reloads != 0 {
				t.Fatalf("at the crash: kicks %v reloads %d", f.dc.kicks, f.dc.reloads)
			}
			f.reopen()
			f.dc.OpenOld("again@example.test", "192.0.2.3")
			from := len(f.dc.Calls())
			must(t, f.run(m, tr))
			calls := f.dc.Calls()[from:]
			f.requireObserved(name)
			if len(f.dc.kicks) != 2 || len(f.dc.Users()) != 0 || f.dc.reloads != 1 || slices.Index(calls, "proxyKick") > slices.Index(calls, "reload") {
				t.Fatalf("resumed without the kick: %v, sessions %v", calls, f.dc.Users())
			}
		})
	}
	// Counter-proof rows: reload_pids not journaled, or no remnant check on
	// resume.
	t.Run("during-remnant", func(t *testing.T) {
		f, pki := needFixture(t)
		f.dc.Open("now@example.test", "192.0.2.2")
		f.dc.afterCall = func(name string) {
			if name == "reload" {
				f.dc.OpenOld("late@example.test", "192.0.2.9")
			}
		}
		f.crashAt = "remnant"
		m, tr, err := f.nextNeed(pki)
		if !errors.Is(err, errCrash) {
			t.Fatal(err)
		}
		if r := f.rec(); r.Phase != PhaseReloadSent || len(r.ReloadPIDs) == 0 {
			t.Fatalf("at the crash: %+v", r)
		}
		f.reopen()
		f.dc.OpenOld("later@example.test", "192.0.2.9")
		must(t, f.run(m, tr))
		f.requireObserved("during-remnant")
		if got := f.dc.Users(); f.dc.reloads != 1 || !slices.Equal(got, []string{"now@example.test 192.0.2.2"}) {
			t.Fatalf("after the resumed check: %v, reloads %d", got, f.dc.reloads)
		}
	})
}
