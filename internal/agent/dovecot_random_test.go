package agent

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
)

// TestApplyRandomInterleavings runs random sequences of agent passes
// against the fake Dovecot with no foreign write: crashes at every hook,
// agent and Dovecot restarts, refused and held reloads with late delivery,
// anvil restarts, sessions, new G and time. Invariants: never ErrRecovery;
// the edge key promotion (onDone) only while Dovecot shows the wanted set;
// at most three sets; once Dovecot is healthy and restarted, the wanted set
// is observed and applied. The seeds are fixed (second review of #71);
// NUNTIUS_APPLY_SEEDS raises their number per role. Half the seeds start
// with an unobserved first apply: before that every sequence began with an
// observed first set, so no record ever lacked a previous set and B2 of
// #71 (a new G after an unloaded first apply) was out of reach. The fake
// handles reloads in order: a held reload finishes before a later one. On
// the edge the loaded leaf is also revoked at random, so needs, kicks and
// forced closes interleave with all of it, and anvil may restart after any
// API call. Three more invariants: no need reload while sessions are open
// that an observable anvil restart hid from the kicks; a need reload is not
// observed with such sessions either, unless stop is refused; and forced
// closes keep to their bound (closeBound). A restart is observable when processStatus
// was answered both under the current S before it and since. A pass that asked
// who while processStatus would have answered counts as answered, asked or not:
// a missing baseline is no excuse, the agent had to take it then.
func TestApplyRandomInterleavings(t *testing.T) {
	seeds := uint64(100)
	if testing.Short() {
		seeds = 20
	}
	if s := os.Getenv("NUNTIUS_APPLY_SEEDS"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		must(t, err)
		seeds = n
	}
	for _, v := range []Volume{StoreDovecot, EdgeDovecot} {
		for seed := uint64(1); seed <= seeds; seed++ {
			if msg := randomInterleaving(t, v, seed); msg != "" {
				t.Errorf("%s seed %d: %s", v, seed, msg)
			}
		}
	}
}

// closeBound are the forced closes since the last restart the agent did not cause.
type closeBound []time.Time

// add tells whether another close may come now: the first three at
// least 60 s apart, every later one an hour, again after a day without one.
func (c *closeBound) add(now time.Time) bool {
	if n := len(*c); n > 0 && now.Sub((*c)[n-1]) >= closeReset {
		*c = nil
	}
	least, n := time.Duration(0), len(*c)
	if n > 0 {
		least = closeSpacing
	}
	if n >= closeQuick {
		least = closeSlowSpacing
	}
	ok := n == 0 || now.Sub((*c)[n-1]) >= least-time.Second
	*c = append(*c, now)
	return ok
}

// loadedNeed is the need signal of a set on the volume.
func (f *applyFixture) loadedNeed(set uint64) (string, error) {
	if set == 0 {
		return "", nil
	}
	vol, err := dovecotset.Open(f.cfg.Volumes[f.v], dovecotRole(f.v))
	if err != nil {
		return "", err
	}
	defer func() { _ = vol.Close() }()
	m, err := vol.ReadSet(set)
	if err != nil {
		return "", err
	}
	return f.needs.signal(m, f.now)
}

// randomInterleaving runs one sequence; it returns the broken invariant.
func randomInterleaving(t *testing.T, v Volume, seed uint64) string {
	hooks := []string{"pruned", "set-written", PhaseSetWritten, "pointer-renamed", PhasePointerWritten, PhaseReloadSent, "rollback-pointer", "deferral-rollback", "commit-forward", PhaseObserved, "kicked", "remnant", PhaseCloseSent, "close-pointer", "stop-sent"}
	r := rand.New(rand.NewPCG(seed, 7))
	f := newApplyFixture(t, v)
	var pki edgePKI
	if v == EdgeDovecot {
		pki = newEdgePKI(t, f.now)
	}
	newSet := func() (dovecotset.Material, dovecotset.Trust) {
		if v == EdgeDovecot {
			return pki.set(t, f.now)
		}
		return storeSet(t), dovecotset.Trust{}
	}
	m, tr := newSet()
	var trace []string
	// Half the seeds start like f.first (Dovecot after the first pointer,
	// so the first set is observed and every later record has a previous
	// set); the other half start Dovecot first without nuntius.conf, so the
	// first apply may be refused or held and stay unobserved (B2 of #71).
	firstUnloaded := r.IntN(2) == 0
	if !firstUnloaded {
		f.first(m, tr)
	} else {
		f.dc.Start()
		f.dc.refuse, f.dc.hold = r.IntN(2) == 0, r.IntN(3) == 0
		trace = append(trace, fmt.Sprintf("start-first refuse=%v hold=%v", f.dc.refuse, f.dc.hold))
	}
	refused := &dovecotapi.CommandError{Type: "unAuthorized"}
	if v == EdgeDovecot {
		f.needs = pki.needs(t, f.now)
	}
	broken := ""
	var closes closeBound
	start := func() { closes = nil; f.dc.Start() }
	hidden := func() int {
		f.dc.mu.Lock()
		defer f.dc.mu.Unlock()
		return len(f.dc.hidden)
	}
	seen := false      // processStatus was answered since the hiding restart
	var needSet uint64 // the set of the last need reload, until it is observed
	restartAnvil := func() {
		f.dc.mu.Lock()
		known := f.dc.anvilListed
		f.dc.mu.Unlock()
		if hidden() == 0 {
			seen = false
		}
		f.dc.RestartAnvil()
		trace = append(trace, fmt.Sprintf("anvil known=%v", known))
		if !known {
			// processStatus has not answered since this S began, and no
			// pass skipped it: the restart cannot be seen, whatever the
			// agent does.
			f.dc.mu.Lock()
			f.dc.hidden = nil
			f.dc.mu.Unlock()
		}
	}
	anvilIn := 0 // anvil restarts after this many more API calls
	f.onStep = func(step string) {
		if step != PhaseObserved {
			return
		}
		if needSet != 0 && f.rec().Set == needSet && seen && hidden() > 0 && f.a.memory(v).closeRefusedAt.IsZero() {
			broken = "a need reload observed with sessions no kick reached"
		}
		needSet = 0
	}
	f.dc.afterCall = func(name string) {
		if name == "processStatus" && f.dc.procErr == nil && hidden() > 0 {
			seen = true
		}
		defer func() {
			if anvilIn > 0 {
				if anvilIn--; anvilIn == 0 {
					restartAnvil()
				}
			}
		}()
		switch {
		case name == "stop" && f.dc.stopErr == nil: // a refused stop closes nothing
			if !closes.add(f.now) {
				broken = fmt.Sprintf("too many forced closes: %v", closes)
			}
		case name == "reload" && f.needs != nil:
			prev := f.rec().Previous
			need, err := f.loadedNeed(prev)
			if err == nil && need != "" {
				needSet = f.rec().Set
				if seen && hidden() > 0 {
					broken = "a need reload with sessions no kick reaches"
				}
			}
		}
	}
	digest := func(mm dovecotset.Material, key string) string {
		d, err := dovecotset.Digest(mm, dovecotset.Pointer{Role: dovecotRole(v), Set: 1, APIKey: key, Marker: zeroMarker})
		must(t, err)
		return d
	}
	// loaded is the digest of the set whose marker Dovecot shows, if the
	// pointer names it.
	loaded := func() string {
		vol, err := dovecotset.Open(f.cfg.Volumes[v], dovecotRole(v))
		must(t, err)
		defer func() { _ = vol.Close() }()
		ptr, err := vol.ReadPointer()
		if err != nil || ptr.Marker != f.dc.marker {
			return "not the pointer"
		}
		mm, err := vol.ReadSet(ptr.Set)
		if err != nil {
			return "unreadable"
		}
		return digest(mm, ptr.APIKey)
	}
	fail := func(format string, a ...any) string {
		return fmt.Sprintf(format+"; trace %v; record %+v; status %+v", append(a, trace, f.rec(), f.status())...)
	}
	pass := func() string {
		done := f.done
		err := f.run(m, tr)
		switch {
		case errors.Is(err, errCrash):
			trace = append(trace, "crash")
			f.reopen()
			return ""
		case err != nil:
			return fail("pass: %v", err)
		}
		f.dc.mu.Lock()
		f.dc.anvilListed = f.dc.anvilListed || f.dc.whoAsked
		f.dc.mu.Unlock()
		if f.done != done {
			if want := digest(m, f.a.memory(v).key); loaded() != want {
				return fail("onDone while Dovecot shows another set")
			}
		}
		if broken != "" {
			return fail("%s", broken)
		}
		if len(f.sets()) > 3 {
			return fail("sets %v", f.sets())
		}
		return ""
	}
	flood := 0 // passes until the flood of who rows takes anvil down
	for range 40 {
		if flood > 0 {
			if flood--; flood == 0 {
				f.dc.whoErr = nil
				restartAnvil()
			}
		}
		switch r.IntN(21) {
		case 0, 1:
			m, tr = newSet()
			f.g++
			trace = append(trace, "newG")
		case 2:
			f.dc.refuse = !f.dc.refuse
			trace = append(trace, fmt.Sprintf("refuse=%v", f.dc.refuse))
		case 3:
			f.dc.heldConf = nil
			start()
			trace = append(trace, "restart")
		case 4:
			f.dc.hold = !f.dc.hold
			trace = append(trace, fmt.Sprintf("hold=%v", f.dc.hold))
		case 5:
			f.dc.Deliver()
			trace = append(trace, "deliver")
		case 6:
			f.crashAt = hooks[r.IntN(len(hooks))]
			trace = append(trace, "crashAt="+f.crashAt)
		case 7:
			f.now = f.now.Add(reloadSpacing + time.Second)
			trace = append(trace, "+61s")
		case 8:
			if v == EdgeDovecot && f.dc.up {
				f.dc.Open("a@example.org", "192.0.2.1")
				trace = append(trace, "open")
			}
		case 9:
			f.dc.CloseAll()
			trace = append(trace, "closeall")
		case 10:
			if v == EdgeDovecot && r.IntN(3) == 0 {
				restartAnvil()
			}
		case 11:
			f.reopen()
			trace = append(trace, "agent-restart")
		case 12:
			if r.IntN(2) == 0 {
				f.dc.Stop()
				trace = append(trace, "stop")
			}
		case 13:
			f.now = f.now.Add(5 * time.Second)
		case 14, 15:
			if v == EdgeDovecot {
				pki.revoke(t, m)
				f.needs = pki.needs(t, f.now)
				m, tr = newSet()
				f.g++
				trace = append(trace, "revoke+newG")
			}
		case 16:
			errs := []error{nil, dovecotapi.ErrTooLarge, dovecotapi.ErrProtocol, refused, dovecotapi.ErrUnavailable}
			f.dc.whoErr = errs[r.IntN(len(errs))]
			f.dc.kickErr = []error{nil, nil, refused, dovecotapi.ErrProtocol}[r.IntN(4)]
			f.dc.procErr = []error{nil, nil, nil, refused, dovecotapi.ErrProtocol, dovecotapi.ErrUnavailable}[r.IntN(6)]
			trace = append(trace, fmt.Sprintf("who=%v kick=%v process=%v", f.dc.whoErr, f.dc.kickErr, f.dc.procErr))
		case 17:
			f.dc.stopErr = []error{nil, nil, refused}[r.IntN(3)]
			f.dc.stopLost, f.dc.noReturn, f.dc.outage = r.IntN(4) == 0, r.IntN(4) == 0, r.IntN(3)
			trace = append(trace, fmt.Sprintf("stop=%v lost=%v noReturn=%v outage=%d", f.dc.stopErr, f.dc.stopLost, f.dc.noReturn, f.dc.outage))
		case 18:
			if v == EdgeDovecot {
				anvilIn = 1 + r.IntN(10)
				trace = append(trace, fmt.Sprintf("anvil in %d calls", anvilIn))
			}
		case 19:
			// Forged rows: who is above its limit until anvil runs out of
			// memory and restarts (measured in the first review of #89).
			if v == EdgeDovecot {
				if r.IntN(2) == 0 {
					f.dc.heldConf = nil
					start()
				}
				f.dc.Open("b@example.org", "192.0.2.2")
				f.dc.whoErr, flood = dovecotapi.ErrTooLarge, 1+r.IntN(3)
				trace = append(trace, fmt.Sprintf("flood for %d passes", flood))
			}
		case 20:
			f.now = f.now.Add(closeSlowSpacing / 2)
			f.dc.newS = r.IntN(2) == 0
			trace = append(trace, fmt.Sprintf("+30min newS=%v", f.dc.newS))
		}
		if msg := pass(); msg != "" {
			return msg
		}
	}
	// Quiesce: a healthy Dovecot, restarted once (anvil and persistent
	// causes clear), the agent restarted (pins clear), time passing.
	f.dc.refuse, f.dc.hold, f.crashAt = false, false, ""
	f.dc.whoErr, f.dc.kickErr, f.dc.stopErr, f.dc.stopLost, f.dc.noReturn, f.dc.outage = nil, nil, nil, false, false, 0
	f.dc.procErr, anvilIn = nil, 0
	f.dc.heldConf = nil
	f.dc.CloseAll()
	start()
	f.reopen()
	trace = append(trace, "quiesce")
	for range 6 {
		f.now = f.now.Add(reloadSpacing + time.Second)
		if msg := pass(); msg != "" {
			return msg
		}
	}
	rec := f.rec()
	if rec.Phase != PhaseObserved || rec.SetSHA256 != digest(m, f.a.memory(v).key) || f.dc.marker != rec.Marker || f.status().Code != DovecotApplied {
		return fail("no convergence")
	}
	return ""
}
