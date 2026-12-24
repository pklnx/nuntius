package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
)

// The bound of the forced closes (pklnx/nuntius#44, part A): when a stop may be
// sent, what counts as its proof, and what follows without one. Time is the
// fixture's clock; no test waits.

var errRefused = &dovecotapi.CommandError{Type: "unAuthorized"}

// apiSilent is an API that gives no answer although its socket is there.
func apiSilent(cause error) error {
	return fmt.Errorf("%w: %w", dovecotapi.ErrUnavailable, cause)
}

func (w *reportWorld) dovecotRecord() DovecotProgress {
	return w.a.journal.State().Dovecot[EdgeDovecot]
}

// needClose is one forced close by a need whose sessions are unknown.
func (f *applyFixture) needClose(pki edgePKI) (dovecotset.Material, dovecotset.Trust, error) {
	f.t.Helper()
	pki.revoke(f.t, f.loadedOnVolume())
	f.needs = pki.needs(f.t, f.now)
	f.dc.whoErr = dovecotapi.ErrTooLarge
	m, tr, err := f.nextNeed(pki)
	f.dc.whoErr = nil
	return m, tr, err
}

// quickCloses are the three closes that need only 60 s between them.
func quickCloses(t *testing.T) (*applyFixture, edgePKI) {
	t.Helper()
	f, pki := classifierFixture(t)
	for i := range closeQuick {
		_, _, err := f.needClose(pki)
		must(t, err)
		if f.requireObserved("a quick close"); f.dc.stops != i+1 {
			t.Fatalf("close %d: %d stops, %+v", i+1, f.dc.stops, f.status())
		}
		f.now = f.now.Add(closeSpacing)
	}
	return f, pki
}

// TestClosesBounded: who stays refused and users lose their access all the
// time. The closes come after 0, 1 and 2 minutes, then one per hour, and the
// report names the bound with the time of the next one.
func TestClosesBounded(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	d.whoErr = errRefused
	var stops []time.Duration
	begin := w.now
	d.afterCall = func(name string) {
		if name == "stop" {
			stops = append(stops, w.now.Sub(begin).Truncate(time.Minute))
		}
	}
	for i := 0; w.now.Before(begin.Add(6 * time.Hour)); i++ {
		at := w.now
		w.revoke(i % 4)
		w.serve()
		_ = w.pass()
		step := time.Minute
		if i > 5 {
			step = 10 * time.Minute
		}
		if w.now = at.Add(step); i == 4 {
			next := time.Unix(w.dovecotRecord().CloseAt, 0).Add(closeSlowSpacing).UTC().Format("15:04 UTC")
			if cause := w.a.kickCause(w.a.journal.State().Revocation); cause != "session state unknown: who; forced closes are limited to one per hour, next at "+next && cause != "who refused by the doveadm API; forced closes are limited to one per hour, next at "+next {
				t.Fatalf("cause %q, next at %s", cause, next)
			}
		}
	}
	if len(stops) != 8 || !slices.Equal(stops[:3], []time.Duration{0, time.Minute, 2 * time.Minute}) {
		t.Fatalf("closes after %v", stops)
	}
	for i := 3; i < len(stops); i++ {
		if gap := stops[i] - stops[i-1]; gap < closeSlowSpacing || gap > closeSlowSpacing+10*time.Minute {
			t.Fatalf("closes after %v", stops)
		}
	}
	if n := w.logs.count("dovecot: " + causeCloseSlow); n != 1 {
		t.Fatalf("the hourly step was logged %d times", n)
	}
}

// TestCloseCount: what keeps the count, and what ends it.
func TestCloseCount(t *testing.T) {
	// next is another need; it returns whether edge Dovecot was closed.
	next := func(t *testing.T, f *applyFixture, pki edgePKI) bool {
		t.Helper()
		before := f.dc.stops
		_, _, err := f.needClose(pki)
		must(t, err)
		if closed := f.dc.stops > before; closed || f.status().Code == DovecotDeferred && strings.Contains(f.status().Cause, causeCloseSlow+", next at ") {
			return closed
		}
		t.Fatalf("not closed, and not because of the bound: %+v", f.status())
		return false
	}
	for name, tc := range map[string]struct {
		change func(t *testing.T, f *applyFixture, pki edgePKI)
		closed bool
	}{
		"nothing":           {func(*testing.T, *applyFixture, edgePKI) {}, false},
		"agent restart":     {func(_ *testing.T, f *applyFixture, _ edgePKI) { f.reopen() }, false},
		"almost an hour":    {func(_ *testing.T, f *applyFixture, _ edgePKI) { f.now = f.now.Add(closeSlowSpacing - 2*closeSpacing) }, false},
		"an hour":           {func(_ *testing.T, f *applyFixture, _ edgePKI) { f.now = f.now.Add(closeSlowSpacing) }, true},
		"a new set":         {func(t *testing.T, f *applyFixture, pki edgePKI) { f.needs = nil; must(t, f.nextEdge(pki)) }, false},
		"a foreign restart": {func(_ *testing.T, f *applyFixture, _ edgePKI) { f.dc.Start() }, true},
	} {
		t.Run(name, func(t *testing.T) {
			f, pki := quickCloses(t)
			tc.change(t, f, pki)
			f.now = f.now.Add(time.Second)
			if closed := next(t, f, pki); closed != tc.closed {
				t.Fatalf("closed again: %v, record %+v", closed, f.rec())
			}
		})
	}
	t.Run("the clock set back", func(t *testing.T) {
		// One close more, not three: a time in the future holds nothing back.
		f, pki := quickCloses(t)
		f.now = f.now.Add(-time.Hour)
		if !next(t, f, pki) || next(t, f, pki) {
			t.Fatalf("record %+v", f.rec())
		}
	})
	t.Run("a day", func(t *testing.T) {
		f, pki := quickCloses(t)
		f.now = f.now.Add(closeReset)
		for range closeQuick {
			if !next(t, f, pki) {
				t.Fatalf("the count did not start again: %+v", f.rec())
			}
			f.now = f.now.Add(closeSpacing)
		}
		if next(t, f, pki) {
			t.Fatalf("%d quick closes", closeQuick+1)
		}
	})
}

// TestCloseCountLateReturn: the first new S after a stop belongs to it, however
// late it comes and whichever agent sees it; the second one is a foreign
// restart.
func TestCloseCountLateReturn(t *testing.T) {
	for name, tc := range map[string]struct{ reopen, noEffect bool }{
		"slow":           {},
		"agent restart":  {reopen: true},
		"without effect": {noEffect: true},
	} {
		t.Run(name, func(t *testing.T) {
			f, pki := classifierFixture(t)
			f.dc.noReturn, f.dc.stopLost = !tc.noEffect, tc.noEffect
			m, tr, err := f.needClose(pki)
			must(t, err)
			if tc.reopen {
				f.reopen()
			}
			f.now = f.now.Add(3 * time.Minute)
			f.needs = nil
			f.dc.Start()
			for range 3 {
				must(t, f.run(m, tr))
				f.now = f.now.Add(reloadSpacing)
			}
			if r := f.requireObserved("back"); r.CloseCount != 1 || r.CloseOpen || r.Start != f.dc.start || !f.status().Healthy {
				t.Fatalf("the late return: %+v %+v", r, f.status())
			}
			f.dc.Start()
			f.reopen()
			must(t, f.run(m, tr))
			if r := f.rec(); r.CloseCount != 0 || r.CloseAt == 0 {
				t.Fatalf("a foreign restart: %+v", r)
			}
		})
	}
}

// TestCloseRefusedKeepsCount: a refused stop puts everything back.
func TestCloseRefusedKeepsCount(t *testing.T) {
	f, pki := quickCloses(t)
	f.now = f.now.Add(closeSlowSpacing)
	before := f.rec().CloseLog
	f.dc.stopErr = errRefused
	_, _, err := f.needClose(pki)
	must(t, err)
	if after := f.rec().CloseLog; f.dc.stops != closeQuick+1 || after != before || before.CloseCount != closeQuick {
		t.Fatalf("%d stops, %+v, before %+v", f.dc.stops, after, before)
	}
}

// TestCloseOutcome is the table of what follows a stop, a row per case, with
// the greeting known before the stop.
func TestCloseOutcome(t *testing.T) {
	conf := func(f *applyFixture, marker string) []byte {
		return bytes.ReplaceAll(f.pointer(), []byte(f.rec().Marker), []byte(marker))
	}
	foreign := strings.Repeat("e", 32)
	for name, tc := range map[string]struct {
		setup func(f *applyFixture) // before the stop
		after func(f *applyFixture) // right after it
		err   error
		phase string
		// applied: the new set is loaded in the same pass.
		applied bool
		reloads int
		cause   string
	}{
		"ended, target marker": {phase: PhaseObserved, applied: true},
		"ended, previous marker": {
			setup: func(f *applyFixture) { f.dc.oldReturn = f.pointer() },
			phase: PhaseObserved, applied: true, reloads: 1},
		"ended, no marker": {
			setup: func(f *applyFixture) { f.dc.oldReturn = []byte("none") },
			phase: PhasePointerWritten, cause: "the greeting does not carry the Nuntius marker: restart edge Dovecot"},
		"ended, no greeting": {
			after: func(f *applyFixture) { f.dc.greetErr = dovecotapi.ErrUnavailable },
			phase: PhasePointerWritten, cause: "the greeting does not carry the Nuntius marker: restart edge Dovecot"},
		"ended, unknown marker": {
			setup: func(f *applyFixture) { f.dc.oldReturn = conf(f, foreign) },
			phase: PhasePointerWritten, err: ErrRecovery},
		"not ended, previous marker": {
			setup: func(f *applyFixture) { f.dc.stopLost = true },
			phase: PhaseObserved, cause: causeCloseNoEffect},
		"not ended, target marker": { // an earlier reload loads the pointer
			setup: func(f *applyFixture) { f.dc.stopLost = true },
			after: func(f *applyFixture) { f.dc.loadConf(f.pointer()) },
			phase: PhaseObserved, cause: causeCloseNoEffect},
		"not ended, no marker": {
			setup: func(f *applyFixture) { f.dc.stopLost = true },
			after: func(f *applyFixture) { f.dc.marker = "" },
			phase: PhasePointerWritten, cause: causeCloseNoEffect + "; the greeting does not carry the Nuntius marker: restart edge Dovecot"},
		"not ended, no greeting": {
			setup: func(f *applyFixture) { f.dc.stopLost = true },
			after: func(f *applyFixture) { f.dc.greetErr = dovecotapi.ErrUnavailable },
			phase: PhasePointerWritten, cause: causeCloseNoEffect + "; the greeting does not carry the Nuntius marker: restart edge Dovecot"},
		"not ended, unknown marker": {
			setup: func(f *applyFixture) { f.dc.stopLost = true },
			after: func(f *applyFixture) { f.dc.marker = foreign },
			phase: PhaseCloseSent, err: ErrRecovery},
		"unreachable": {
			setup: func(f *applyFixture) { f.dc.stopLost = true },
			after: func(f *applyFixture) {
				f.dc.greetErr, f.dc.procErr = dovecotapi.ErrUnavailable, apiSilent(context.DeadlineExceeded)
			},
			phase: PhaseCloseSent, cause: causeCloseLost},
	} {
		t.Run(name, func(t *testing.T) {
			f, pki := classifierFixture(t)
			must(t, f.run(f.loadedEdge, f.loadedTrust))
			f.dc.outage = 3
			f.dc.Open("old@example.test", "192.0.2.1")
			if tc.setup != nil {
				tc.setup(f)
			}
			f.once("stop", func() {
				f.dc.whoErr = nil
				if tc.after != nil {
					tc.after(f)
				}
			})
			before, begin := f.pointer(), f.now
			m, tr, err := f.needClose(pki)
			if !errors.Is(err, tc.err) || tc.err == nil && err != nil {
				t.Fatalf("returned %v", err)
			}
			r, st := f.rec(), f.status()
			if r.Phase != tc.phase || f.dc.stops != 1 || f.dc.reloads != tc.reloads || tc.applied != (st.Code == DovecotApplied && f.dc.marker == r.Marker) {
				t.Fatalf("%+v %+v, %d stops, %d reloads", r, st, f.dc.stops, f.dc.reloads)
			}
			if !strings.Contains(st.Cause, tc.cause) || err == nil && st.Healthy != tc.applied {
				t.Fatalf("status %+v", st)
			}
			if took := f.now.Sub(begin); took > closeOutage+closeReturn+time.Second {
				t.Fatalf("the pass took %v", took)
			}
			back := name == "not ended, previous marker" // nobody else knows what is loaded
			if back != bytes.Equal(f.pointer(), before) || strings.HasPrefix(name, "not ended") != (f.logs.count(causeCloseNoEffect) == 1) || strings.HasPrefix(name, "ended") != (f.logs.count("the forced close is done") == 1) {
				t.Fatalf("the pointer went back: %v\n%s", bytes.Equal(f.pointer(), before), f.logs.b.String())
			}
			if name == "not ended, target marker" && (r.Previous != r.Set || r.PreviousMarker != r.Marker) {
				t.Fatalf("closeAgain would not repeat the close: %+v", r)
			}
			if name == "ended, unknown marker" && r.Start != f.dc.start {
				t.Fatalf("the new S is not journaled: %+v", r)
			}
			if err != nil {
				return
			}
			// No other stop follows. Only where the sessions are known again a
			// reload is enough; otherwise the operator starts Dovecot again.
			reloads := tc.reloads
			if name == "not ended, previous marker" {
				reloads++
			}
			must(t, f.run(m, tr))
			if f.dc.stops != 1 || f.dc.reloads != reloads || f.rec().Phase != tc.phase {
				t.Fatalf("the next pass: %+v, %d stops, %d reloads", f.rec(), f.dc.stops, f.dc.reloads)
			}
			f.dc.greetErr, f.dc.procErr = nil, nil
			f.dc.Start()
			f.now = f.now.Add(closeSpacing)
			for range 2 {
				must(t, f.run(m, tr))
			}
			if f.requireObserved("started again"); f.dc.stops != 1 || !f.status().Healthy || f.status().Code != DovecotApplied {
				t.Fatalf("%d stops, %+v", f.dc.stops, f.status())
			}
		})
	}
}

// TestCloseProofIsAnOutage (A1): only a refused or missing API socket shows an
// outage. A full socket, a timeout and a dropped connection do not, with or
// without a greeting, and the old session must not count as ended.
func TestCloseProofIsAnOutage(t *testing.T) {
	for name, cause := range map[string]error{"full": syscall.EAGAIN, "timeout": context.DeadlineExceeded, "dropped": io.ErrUnexpectedEOF} {
		for _, greets := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s greeting=%v", name, greets), func(t *testing.T) {
				w := kickWorld(t)
				d := w.dc[EdgeDovecot]
				d.stopLost, d.kickMiss, d.kickErr = true, true, errRefused
				w.revoke(0)
				w.serve()
				w.a.memory(EdgeDovecot).closeDown = w.now.Add(-time.Hour).Unix() // the outage of an earlier close
				d.afterCall = once("stop", func() {
					if d.procErr = apiSilent(cause); !greets {
						d.greetErr = dovecotapi.ErrUnavailable
					}
				})
				must(t, w.a.kickPass(context.Background()))
				if want := map[bool]string{true: PhaseObserved, false: PhaseCloseSent}[greets]; d.stops != 1 || w.dovecotRecord().Phase != want {
					t.Fatalf("%d stops, %+v", d.stops, w.dovecotRecord())
				}
				d.procErr, d.greetErr = nil, nil
				_ = w.pass()
				if w.record().Pass1Through >= w.g || w.logs.count("the forced close is done") != 0 || w.dovecotRecord().Phase != PhaseObserved || w.logs.count(causeCloseNoEffect) == 0 {
					t.Fatalf("no proof, but done: %+v %+v\n%s", w.record(), w.dovecotRecord(), w.logs.b.String())
				}
				w.wantOpen("nothing ended", "a", "b")
			})
		}
	}
}

// TestCloseAfterOutageWaitsForAPI (A1): the outage was seen, but Dovecot still
// ends: its old login process greets. Only once the API answers again the close
// is judged.
func TestCloseAfterOutageWaitsForAPI(t *testing.T) {
	for _, cause := range []syscall.Errno{syscall.ECONNREFUSED, syscall.ENOENT} {
		t.Run(cause.Error(), func(t *testing.T) {
			f, pki := classifierFixture(t)
			f.dc.stopLost = true
			f.once("stop", func() { f.dc.procErr = apiSilent(cause) })
			m, tr, err := f.needClose(pki)
			must(t, err)
			if r := f.rec(); r.Phase != PhaseCloseSent || f.logs.count("the forced close is done")+f.logs.count(causeCloseNoEffect) != 0 {
				t.Fatalf("judged while the API is gone: %+v", r)
			}
			// The old set is loaded, so only the outage is a proof.
			f.dc.procErr = nil
			must(t, f.run(m, tr))
			if f.logs.count("the forced close is done") != 1 || f.logs.count(causeCloseNoEffect) != 0 || f.dc.stops != 1 {
				t.Fatalf("not done: %+v", f.status())
			}
		})
	}
}

// TestNoEffectFailedSetLoaded is the row "not ended, failed marker": a refused
// reload landed late, so the failed set is loaded, and the stop has no effect.
// The record follows what is loaded.
func TestNoEffectFailedSetLoaded(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	w.now = w.now.Add(reloadSpacing)
	d.CloseAll()
	d.refuse = true
	w.newEdgeSet()
	w.newG()
	_ = w.pass()
	d.Open(at("a"), "192.0.2.1")
	w.revoke(0)
	w.serve()
	r := w.dovecotRecord()
	if r.FailedSet == 0 || r.Phase != PhaseObserved {
		t.Fatalf("no failed set: %+v", r)
	}
	d.marker, d.stopLost, d.kickErr = r.FailedMarker, true, errRefused
	for i := range 4 {
		must(t, w.a.kickPass(context.Background()))
		if now := w.dovecotRecord(); d.stops == 0 || now.Phase != PhaseObserved || now.Set != r.FailedSet || now.Marker != d.marker {
			t.Fatalf("pass %d: %d stops, the record does not name the loaded set: %+v", i, d.stops, now)
		}
		w.now = w.now.Add(closeSpacing)
	}
	w.wantOpen("nothing ended", "a")
}

// TestNeedCloseWithoutEffect: a need reload closes, the stop has no effect, and
// anvil is still the one of the baseline. If an earlier reload loads the new
// set, no need signal is left, but the old session is open: the role stays
// unhealthy, also after an agent restart, and the close is repeated under the
// bound until S changes. If the old set stays loaded, its need signal asks
// again, and kicks that work end it without another close, also when nobody
// knew at first which set was loaded.
func TestNeedCloseWithoutEffect(t *testing.T) {
	for _, name := range []string{"closed again", "restarted by hand", "kicked", "kicked after no greeting"} {
		t.Run(name, func(t *testing.T) {
			f, pki := needFixture(t)
			f.dc.OpenOld("old@example.test", "192.0.2.1")
			f.dc.stopLost = true
			kicked := strings.HasPrefix(name, "kicked")
			f.once("stop", func() {
				if !kicked {
					f.dc.loadConf(f.pointer())
				} else if name != "kicked" {
					f.dc.greetErr = dovecotapi.ErrUnavailable
				}
			})
			m, tr, err := f.needClose(pki)
			must(t, err)
			for i := range 3 {
				if i > 0 {
					must(t, f.run(m, tr))
				}
				if f.dc.stops != 1 || f.status().Healthy || len(f.dc.sessions) == 0 {
					t.Fatalf("pass %d: %d stops, %+v, %d sessions", i, f.dc.stops, f.status(), len(f.dc.sessions))
				}
				f.reopen()
				if kicked {
					break
				}
			}
			stops := 1
			f.dc.stopLost, f.dc.greetErr = false, nil
			switch name {
			case "closed again":
				f.now, stops = f.now.Add(closeSpacing), 2
			case "restarted by hand":
				f.dc.Start()
			}
			for range 2 {
				must(t, f.run(m, tr))
				if r := f.requireObserved(name); f.dc.stops != stops || !f.status().Healthy || r.CloseNeed || len(f.dc.sessions) != 0 {
					t.Fatalf("%d stops, %+v, %+v, %d sessions", f.dc.stops, f.status(), r, len(f.dc.sessions))
				}
				f.now = f.now.Add(2 * closeSlowSpacing)
			}
		})
	}
}

// TestNeedCloseBeforeNewSet: the case above, but a new G with a normal set comes
// before the repeated close. That set would wait for the session the close must
// end; so the close goes first, the role stays unhealthy until then, and the
// set follows.
func TestNeedCloseBeforeNewSet(t *testing.T) {
	f, pki := needFixture(t)
	f.dc.OpenOld("old@example.test", "192.0.2.1")
	f.dc.stopLost = true
	f.once("stop", func() { f.dc.loadConf(f.pointer()) })
	_, _, err := f.needClose(pki)
	must(t, err)
	f.dc.stopLost = false
	m, tr, err := f.nextNeed(pki)
	must(t, err)
	if r := f.requireObserved("within the spacing"); f.dc.stops != 1 || f.status().Healthy || !r.CloseNeed || r.Set != 2 || len(f.dc.sessions) == 0 {
		t.Fatalf("within the spacing: %d stops, %+v, %+v", f.dc.stops, f.status(), r)
	}
	f.now = f.now.Add(closeSpacing)
	must(t, f.run(m, tr))
	if r := f.requireObserved("closed first"); f.dc.stops != 2 || r.CloseNeed || r.Set != 2 || len(f.dc.sessions) != 0 {
		t.Fatalf("closed first: %d stops, %+v, %d sessions", f.dc.stops, r, len(f.dc.sessions))
	}
	f.now = f.now.Add(closeSlowSpacing)
	must(t, f.run(m, tr))
	if r := f.requireObserved("the new set"); f.dc.stops != 2 || r.Set != 3 || !f.status().Healthy {
		t.Fatalf("the new set: %d stops, %+v, %+v", f.dc.stops, r, f.status())
	}
}

// TestNeedCloseKeptWhileRefused: a need close without effect is open and the
// next stop was refused. The kicks of the need reload then work, but anvil
// restarts before the check after it, so nobody knows what is left. The refused
// stop holds that close back; it must stay open and come once stops work.
func TestNeedCloseKeptWhileRefused(t *testing.T) {
	f, pki := needFixture(t)
	f.dc.OpenOld("old@example.test", "192.0.2.1")
	f.dc.stopLost = true
	m, tr, err := f.needClose(pki)
	must(t, err)
	f.now = f.now.Add(closeSpacing)
	f.dc.stopLost, f.dc.stopErr, f.dc.whoErr = false, errRefused, dovecotapi.ErrTooLarge
	must(t, f.run(m, tr))
	if r := f.rec(); f.dc.stops != 2 || !r.CloseNeed {
		t.Fatalf("%d stops, %+v", f.dc.stops, r)
	}
	f.dc.stopErr, f.dc.whoErr = nil, nil
	f.once("reload", func() {
		f.dc.RestartAnvil()
		f.dc.OpenOld("late@example.test", "192.0.2.9")
	})
	f.now = f.now.Add(closeSpacing)
	must(t, f.run(m, tr))
	if r := f.requireObserved("reloaded"); f.dc.reloads != 1 || f.dc.stops != 2 || !r.CloseNeed || !r.CloseOpen || f.status().Healthy || len(f.dc.sessions) == 0 {
		t.Fatalf("reloaded: %d reloads, %d stops, %+v, %+v", f.dc.reloads, f.dc.stops, r, f.status())
	}
	f.now = f.now.Add(closeRetry)
	must(t, f.run(m, tr))
	if r := f.requireObserved("closed"); f.dc.stops != 3 || r.CloseNeed || len(f.dc.sessions) != 0 {
		t.Fatalf("closed: %d stops, %+v, %d sessions", f.dc.stops, r, len(f.dc.sessions))
	}
}

// TestKickCloseKeepsNeed: a close for revoked sessions has no effect either
// while an earlier need close is open under the same S. That one stays open.
func TestKickCloseKeepsNeed(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	w.revoke(0)
	w.serve()
	// Only now: serve runs a pass, and that would repeat the need close itself.
	s := w.a.journal.State()
	r := s.Dovecot[EdgeDovecot]
	r.CloseLog = CloseLog{CloseAt: w.now.Add(-closeSpacing).Unix(), CloseCount: 1, CloseStart: r.Start, CloseOpen: true, CloseNeed: true}
	s.Dovecot[EdgeDovecot] = r
	must(t, w.a.journal.Update(s))
	d.stopLost, d.kickErr = true, errRefused
	if d.stops != 0 {
		t.Fatalf("%d stops before the kicks", d.stops)
	}
	must(t, w.a.kickPass(context.Background()))
	if r := w.dovecotRecord(); d.stops != 1 || !r.CloseOpen || !r.CloseNeed {
		t.Fatalf("%d stops, %+v", d.stops, r)
	}
}

// TestUndoneCloseKeepsFailedSet: a refused set's reload is late. A stop without
// effect in between puts the pointer back and must not forget that set: when it
// loads after all, the next stop without effect commits it forward.
func TestUndoneCloseKeepsFailedSet(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	w.now = w.now.Add(reloadSpacing)
	d.CloseAll()
	d.refuse = true
	w.newEdgeSet()
	w.newG()
	_ = w.pass()
	d.Open(at("a"), "192.0.2.1")
	w.revoke(0)
	w.serve()
	r := w.dovecotRecord()
	d.stopLost, d.kickErr = true, errRefused
	must(t, w.a.kickPass(context.Background()))
	now := w.dovecotRecord()
	if r.FailedSet == 0 || d.stops != 1 || now.Set != r.Set || now.FailedSet != r.FailedSet || now.FailedMarker != r.FailedMarker {
		t.Fatalf("%d stops, the failed set is forgotten: %+v, before %+v", d.stops, now, r)
	}
	d.marker = r.FailedMarker
	w.now = w.now.Add(closeSpacing)
	must(t, w.a.kickPass(context.Background()))
	if now = w.dovecotRecord(); d.stops != 2 || now.Phase != PhaseObserved || now.Set != r.FailedSet {
		t.Fatalf("%d stops, %+v", d.stops, now)
	}
}

// TestNoEffectUnseenSet: without a greeting a stop has no effect or is refused, but the new
// pointer was loaded unseen, by the same S or a new one. When the greeting is
// back, the agent knows that marker, and the revocation is still open.
func TestNoEffectUnseenSet(t *testing.T) {
	for i := range 4 {
		restarted, refused := i%2 == 1, i/2 == 1
		t.Run(fmt.Sprintf("restarted=%v refused=%v", restarted, refused), func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.revoke(0)
			w.serve()
			d.greetErr, d.kickMiss, d.stopLost = dovecotapi.ErrUnavailable, true, true
			must(t, w.a.kickPass(context.Background()))
			w.now = w.now.Add(kickOverdue)
			if refused {
				d.stopErr = errRefused
			}
			d.afterCall = once("stop", func() {
				if restarted {
					d.Start()
				} else {
					d.loadConf(d.readConf())
				}
			})
			must(t, w.a.kickPass(context.Background()))
			if d.stops != 1 || w.logs.count("the forced close is done") != 0 {
				t.Fatalf("%d stops, %+v", d.stops, w.dovecotRecord())
			}
			d.greetErr = nil
			if err := w.pass(); err != nil && !errors.Is(err, ErrNotReady) {
				t.Fatal(err)
			}
			if r := w.dovecotRecord(); r.Phase != PhaseObserved || r.Marker != d.marker || r.Start != d.start {
				t.Fatalf("%+v, loaded %s", r, d.marker)
			}
		})
	}
}

// TestNoReloadAfterUnprovenClose: a close of the loaded set without a greeting
// had no effect or was refused. When the greeting is back with the old marker,
// the same set is loaded: the pointer goes back, without a reload, and the
// revocation is still open.
func TestNoReloadAfterUnprovenClose(t *testing.T) {
	for _, refused := range []bool{false, true} {
		t.Run(fmt.Sprintf("refused=%v", refused), func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.revoke(0)
			w.serve()
			d.greetErr, d.kickMiss, d.stopLost = dovecotapi.ErrUnavailable, true, true
			must(t, w.a.kickPass(context.Background()))
			w.now = w.now.Add(kickOverdue)
			if refused {
				d.stopErr = errRefused
			}
			before := d.readConf()
			must(t, w.a.kickPass(context.Background()))
			if r := w.dovecotRecord(); d.stops != 1 || r.Phase != PhasePointerWritten || r.Set != r.Previous {
				t.Fatalf("%d stops, %+v", d.stops, r)
			}
			d.greetErr, d.refuse, d.kickErr = nil, true, dovecotapi.ErrUnavailable // a reload would not show
			w.now = w.now.Add(2 * time.Minute)
			if err := w.pass(); err != nil && !errors.Is(err, ErrNotReady) {
				t.Fatalf("the pass returned %v; record %+v", err, w.dovecotRecord())
			}
			if r := w.dovecotRecord(); d.reloads != 0 || r.Phase != PhaseObserved || r.Marker != d.marker || !bytes.Equal(d.readConf(), before) {
				t.Fatalf("%d reloads, %+v", d.reloads, r)
			}
			w.wantOpen("nothing ended", "a", "b")
			if w.record().Pass1Through >= w.g {
				t.Fatalf("the revocation is done: %+v", w.record())
			}
		})
	}
}

// TestKicksWithoutGreeting: the API answers, but there is no greeting, or none
// with T and S. Every pass sends the kick again, nothing counts as confirmed,
// and after 5 minutes one close follows. Nothing is closed before, whatever
// else is wrong.
func TestKicksWithoutGreeting(t *testing.T) {
	for name, greeting := range map[string]error{"none": dovecotapi.ErrUnavailable, "no marker": dovecotapi.ErrProtocol} {
		t.Run(name, func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.revoke(0)
			w.serve()
			d.greetErr, d.kickMiss, d.outage = greeting, true, 3
			d.afterCall = once("stop", func() { d.greetErr = nil })
			begin := w.now
			for i := 1; w.now.Before(begin.Add(kickOverdue)); i++ {
				must(t, w.a.kickPass(context.Background()))
				if len(d.kicks) != i || d.stops != 0 || w.record().Pass1Through >= w.g {
					t.Fatalf("pass %d: kicks %v, %d stops, %+v", i, d.kicks, d.stops, w.record())
				}
				w.now = w.now.Add(30 * time.Second)
			}
			must(t, w.a.kickPass(context.Background()))
			if d.stops != 1 || len(d.Users()) != 0 || w.record().KickSet != "" {
				t.Fatalf("%d stops, sessions %v, %+v\n%s", d.stops, d.Users(), w.record(), w.logs.b.String())
			}
			w.now = w.now.Add(kickOverdue)
			_ = w.pass()
			if w.wantDone(name); d.stops != 1 {
				t.Fatalf("%d stops", d.stops)
			}
		})
	}
	t.Run("a starting Dovecot", func(t *testing.T) {
		w := kickWorld(t)
		d := w.dc[EdgeDovecot]
		w.revoke(0)
		w.serve()
		d.greetErr, d.whoErr = dovecotapi.ErrUnavailable, dovecotapi.ErrProtocol
		must(t, w.a.kickPass(context.Background()))
		d.greetErr, d.whoErr = nil, nil
		w.now = w.now.Add(kickOverdue)
		_ = w.pass()
		if w.wantOpen("kicked", "b"); d.stops != 0 {
			t.Fatalf("%d stops", d.stops)
		}
	})
}

// TestBlindTimeStartsAgain: the 5 minutes without a greeting start again after
// a greeting, and when Dovecot had ended in between. A timeout does not show
// that, so the close still comes on time.
func TestBlindTimeStartsAgain(t *testing.T) {
	for _, between := range []string{"a greeting", "ended", "timeout"} {
		t.Run(between, func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.revoke(0)
			w.serve()
			d.kickErr = dovecotapi.ErrUnavailable // nothing is confirmed
			pass := func(greeting, api error) {
				t.Helper()
				d.greetErr, d.procErr, d.whoErr = greeting, api, api
				must(t, w.a.kickPass(context.Background()))
			}
			pass(dovecotapi.ErrUnavailable, nil)
			w.now = w.now.Add(kickOverdue - time.Second)
			switch between {
			case "ended":
				pass(dovecotapi.ErrUnavailable, errSocketGone)
			case "timeout":
				pass(dovecotapi.ErrUnavailable, apiSilent(context.DeadlineExceeded))
			default:
				pass(nil, nil)
			}
			w.now = w.now.Add(time.Second)
			pass(dovecotapi.ErrUnavailable, nil)
			if between == "timeout" {
				if d.stops != 1 {
					t.Fatalf("%d stops after the whole time", d.stops)
				}
				return
			}
			w.now = w.now.Add(kickOverdue - time.Second)
			if pass(dovecotapi.ErrUnavailable, nil); d.stops != 0 {
				t.Fatalf("closed too early: %d stops", d.stops)
			}
			w.now = w.now.Add(time.Second)
			if pass(dovecotapi.ErrUnavailable, nil); d.stops != 1 {
				t.Fatalf("%d stops after the whole time", d.stops)
			}
		})
	}
}

// TestNoCloseAfterConfirmed: a close had no effect, then the kicks worked. No
// other close follows although the first one is still open in the record.
func TestNoCloseAfterConfirmed(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	d.stopLost, d.kickErr = true, errRefused
	w.revoke(0)
	w.serve()
	must(t, w.a.kickPass(context.Background()))
	d.stopLost, d.kickErr = false, nil
	for range 6 {
		_ = w.pass()
		w.now = w.now.Add(kickSpacing)
	}
	if w.wantDone("confirmed"); d.stops != 1 || !w.dovecotRecord().CloseOpen {
		t.Fatalf("%d stops, %+v", d.stops, w.dovecotRecord())
	}
}

// TestUnreachableIsNotClosed: neither a greeting nor an API: no stop, however
// long, and nothing in the record changes.
func TestUnreachableIsNotClosed(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	w.revoke(0)
	w.serve()
	d.greetErr = dovecotapi.ErrUnavailable
	must(t, w.a.kickPass(context.Background())) // the time without a greeting begins
	silent := apiSilent(context.DeadlineExceeded)
	d.whoErr, d.procErr, d.kickErr = silent, silent, silent
	before := w.dovecotRecord()
	for range 5 {
		w.now = w.now.Add(kickOverdue)
		must(t, w.a.kickPass(context.Background()))
	}
	if after := w.dovecotRecord(); d.stops != 0 || fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatalf("%d stops, %+v", d.stops, after)
	}
}

// TestOldStartIsNoProof (A2): there was no greeting at the stop, which had no
// effect. Then the old S shows again, or one that the agent had not seen since a
// restart before the stop: neither ended the session.
func TestOldStartIsNoProof(t *testing.T) {
	for i := range 8 {
		// back is the call after which the greeting is there again.
		unseen, back := i%2 == 1, []string{"proxyKick", "decision", "stop", "later"}[i/2]
		t.Run(fmt.Sprintf("unseen=%v back=%s", unseen, back), func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.revoke(0)
			w.serve()
			if unseen { // the record keeps the S from before
				d.Start()
				d.Open(at("a"), "192.0.2.1")
				d.Open(at("b"), "192.0.2.2")
			}
			d.greetErr, d.kickMiss, d.stopLost = dovecotapi.ErrUnavailable, true, true
			must(t, w.a.kickPass(context.Background()))
			w.now = w.now.Add(kickOverdue)
			d.afterCall = once(back, func() { d.greetErr = nil })
			if back == "decision" { // the last call before it
				d.afterCall = once("proxyKick", func() {
					d.afterCall = once("processStatus", func() { d.greetErr = nil })
				})
			}
			must(t, w.a.kickPass(context.Background()))
			r, stops := w.dovecotRecord(), 1
			if i < 4 {
				stops = 0 // the next pass decides with the greeting
			}
			phase := PhaseObserved
			if back == "later" { // nobody knows what is loaded
				phase = PhasePointerWritten
			}
			if d.stops != stops || r.Phase != phase || r.CloseStart != "" || r.Start == "" {
				t.Fatalf("%d stops, %+v", d.stops, r)
			}
			if noEffect := strings.HasPrefix(w.a.kicks.cause, causeCloseNoEffect); noEffect != (stops == 1) {
				t.Fatalf("cause %q", w.a.kicks.cause)
			}
			d.greetErr, d.kickErr = nil, dovecotapi.ErrUnavailable // kicks cannot confirm it
			for range 3 {
				must(t, w.a.kickPass(context.Background()))
				if w.record().Pass1Through >= w.g || w.logs.count("the forced close is done") != 0 {
					t.Fatalf("the old S ended the revocation: %+v", w.record())
				}
				w.now = w.now.Add(5 * time.Second)
			}
			w.wantOpen("nothing ended", "a", "b")
		})
	}
}

// TestNoGreetingWhileSetChangeOpen (A3): the greeting goes away while a change
// of the set is open. The Dovecot step waits for it, so after 5 minutes the kick
// pass closes. Without an effect the set that was loaded unseen is no proof.
func TestNoGreetingWhileSetChangeOpen(t *testing.T) {
	for _, phase := range []string{PhasePointerWritten, PhaseReloadSent} {
		for _, noEffect := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s noEffect=%v", phase, noEffect), func(t *testing.T) {
				w := kickWorld(t)
				d := w.dc[EdgeDovecot]
				w.now = w.now.Add(reloadSpacing)
				w.newEdgeSet()
				w.revoke(0)
				w.newG()
				w.crash("edge-dovecot/" + phase)
				w.crashed = ""
				w.edge.load()
				if got := w.dovecotRecord().Phase; got != phase {
					t.Fatalf("phase %s", got)
				}
				d.greetErr, d.kickMiss, d.stopLost = dovecotapi.ErrUnavailable, true, noEffect
				d.outage = 3
				d.afterCall = once("stop", func() {
					d.greetErr = nil
					if noEffect { // the pointer's set was loaded before
						d.loadConf(d.readConf())
					}
				})
				for begin := w.now; w.now.Before(begin.Add(kickOverdue - time.Second)); w.now = w.now.Add(time.Minute) {
					_ = w.pass()
				}
				if d.stops != 0 || w.dovecotRecord().Phase != phase || len(d.kicks) == 0 {
					t.Fatalf("%d stops, kicks %v, %+v", d.stops, d.kicks, w.dovecotRecord())
				}
				_ = w.pass()
				r := w.dovecotRecord()
				if d.stops != 1 || r.Phase != PhaseObserved || r.Marker != d.marker {
					t.Fatalf("%d stops, %+v\n%s", d.stops, r, w.logs.b.String())
				}
				if noEffect {
					if w.logs.count("the forced close is done") != 0 || w.logs.count(causeCloseNoEffect) == 0 {
						t.Fatal("a set loaded unseen is taken as the proof")
					}
					w.wantOpen("nothing ended", "a", "b")
					return
				}
				d.kickMiss = false
				w.wantOpen("closed")
				w.wantDone("closed")
			})
		}
	}
	for _, phase := range []string{PhasePointerWritten, PhaseReloadSent} {
		t.Run(phase+" the old set is still loaded", func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.now = w.now.Add(reloadSpacing)
			d.hold = true
			w.newEdgeSet()
			w.revoke(0)
			w.newG()
			w.crash("edge-dovecot/" + phase)
			w.crashed = ""
			w.edge.load()
			old := d.marker
			d.greetErr, d.kickMiss, d.stopLost = dovecotapi.ErrUnavailable, true, true
			must(t, w.a.kickPass(context.Background()))
			w.now = w.now.Add(kickOverdue)
			d.afterCall = once("stop", func() { d.greetErr = nil })
			must(t, w.a.kickPass(context.Background()))
			if r := w.dovecotRecord(); d.stops != 1 || r.Phase != PhaseObserved || r.Marker != old || d.marker != old {
				t.Fatalf("%d stops, %+v, loaded %s", d.stops, r, d.marker)
			}
			w.wantOpen("nothing ended", "a", "b")
		})
	}
	t.Run("the first set", func(t *testing.T) {
		// Nothing was loaded before: there is nothing to close.
		w := kickWorld(t)
		d := w.dc[EdgeDovecot]
		w.revoke(0)
		w.serve()
		s := w.a.journal.State()
		r := s.Dovecot[EdgeDovecot]
		r.Phase, r.Previous, r.PreviousMarker = PhasePointerWritten, 0, ""
		s.Dovecot[EdgeDovecot] = r
		must(t, w.a.journal.Update(s))
		d.greetErr = dovecotapi.ErrUnavailable
		for range 3 {
			must(t, w.a.kickPass(context.Background()))
			w.now = w.now.Add(kickOverdue)
		}
		if d.stops != 0 || w.a.kicks.cause != causeKickBlind {
			t.Fatalf("%d stops, cause %q", d.stops, w.a.kicks.cause)
		}
	})
}

// TestNoEffectKeepsKicking: a stop without effect leaves close_sent within the
// bounds, the pointer goes back, and another user's kick runs at once. The next
// stop waits for its time.
func TestNoEffectKeepsKicking(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	d.stopLost = true
	d.Open("*", "192.0.2.3")
	w.revoke(0)
	w.serve()
	before, begin := d.readConf(), w.now
	must(t, w.a.kickPass(context.Background()))
	if took := w.now.Sub(begin); d.stops != 1 || took > closeOutage+closeReturn || !bytes.Equal(d.readConf(), before) || w.dovecotRecord().Phase != PhaseObserved {
		t.Fatalf("after %v: %d stops, %+v", took, d.stops, w.dovecotRecord())
	}
	w.revoke(1)
	w.serve()
	must(t, w.a.kickPass(context.Background()))
	if got := d.Users(); d.stops != 1 || len(got) != 1 || !strings.HasPrefix(got[0], "* ") {
		t.Fatalf("%d stops, sessions %v", d.stops, got)
	}
	d.stopLost = false
	w.now = w.now.Add(closeSpacing)
	_ = w.pass()
	if d.stops != 2 || len(d.Users()) != 0 {
		t.Fatalf("%d stops, sessions %v", d.stops, d.Users())
	}
	w.wantDone("the second close")
}
