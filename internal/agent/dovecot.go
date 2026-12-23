package agent

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/edgereplica"
)

// Apply of the agent's Dovecot sets (plan of pklnx/nuntius#40, designs 3 to 9
// and 14). One record per Dovecot volume in the journal carries
// the apply across restarts; a pass never waits on Dovecot for data: a
// deferred, failed or pending apply only sets the volume's status. Only a
// foreign write into the agent's own volume or journal (an API key or marker
// the agent did not write) stops the pass with ErrRecovery.
//
// A reload is a normal one unless a need signal holds for the loaded set (its
// leaf is revoked or about to expire, or an anchor changed). dovecot_need.go
// has the need reloads: the pair kicks right before the reload, the remnant
// check after it, and the forced close when the old generation cannot be
// identified or kicked.

// DovecotAPI is the part of the doveadm HTTP API the apply uses.
type DovecotAPI interface {
	Who(context.Context) ([]dovecotapi.Session, error)
	ProcessStatus(context.Context, []string) ([]dovecotapi.Process, error)
	// ProxyKick ends the users' sessions from ip; without users every
	// session from ip, with the zero ip every session of the users.
	ProxyKick(ctx context.Context, users []string, ip netip.Addr) (int, error)
	Reload(context.Context) error
	// Stop ends the edge's Dovecot; its container's restart policy starts
	// it again. An error other than a refusal says nothing.
	Stop(context.Context) error
}

// Apply timing (plan, design 4).
const (
	reloadSpacing = 60 * time.Second
	markerPoll    = 250 * time.Millisecond
	markerBound   = 10 * time.Second
)

// Dovecot status codes for part 5's reports.
const (
	DovecotApplied      = "applied"
	DovecotPending      = "pending"
	DovecotDeferred     = "deferred"
	DovecotApplyFailed  = "apply_failed"
	DovecotNotObserved  = "not_configured"
	loginServiceIMAP    = "imap-login"
	loginServicePOP3    = "pop3-login"
	anvilService        = "anvil"
	causeAnvilRestarted = "anvil restarted: restart edge Dovecot to restore kicks"
)

// DovecotStatus is the in-memory outcome of the last apply step of one volume
// (part 5 reports it). Healthy is false for every persistent cause until the
// cause clears.
type DovecotStatus struct {
	Code    string
	Healthy bool
	Cause   string
	Digest  string
	Target  int64
}

// dovecotMemory is what the agent keeps per volume between passes, never on
// disk: the API key it holds (design 9), the time of the last reload (60 s
// spacing), a digest whose apply failed (not retried for the same G), and a
// persistent unknown cause with the S it was seen under.
type dovecotMemory struct {
	key         string
	lastReload  time.Time
	failed      string
	failedG     int64
	persistent  string
	persistentS string
	// persistentKind says what the persistent cause blocks.
	persistentKind persistentKind
	probedS        string
	anvilS         string
	// need is the last need signal logged.
	need string
	// closeRefusedAt and closeRefusedS: a refused stop is tried again after
	// an hour or under a new S.
	closeRefusedAt time.Time
	closeRefusedS  string
	// closeLost is the close_at whose missing return was logged.
	closeLost int64
	status    DovecotStatus
}

// persistentKind is what a persistent cause blocks.
type persistentKind int

const (
	// kindReload: the API refuses the reload or the key. No reload, and no
	// forced close: a key that is not loaded refuses stop too.
	kindReload persistentKind = iota
	// kindState: who or processStatus is refused. No normal reload; a need
	// reload is a forced close.
	kindState
	// kindKick: proxyKick is refused. Normal reloads need no kick; a need
	// reload is a forced close.
	kindKick
)

func dovecotRole(v Volume) dovecotset.Role {
	if v == EdgeDovecot {
		return dovecotset.Edge
	}
	return dovecotset.Store
}

func (a *Agent) log() *slog.Logger {
	if a.opt.Log != nil {
		return a.opt.Log
	}
	return slog.New(slog.DiscardHandler)
}

func (a *Agent) memory(v Volume) *dovecotMemory {
	if a.dovecot == nil {
		a.dovecot = map[Volume]*dovecotMemory{}
	}
	if a.dovecot[v] == nil {
		a.dovecot[v] = &dovecotMemory{}
	}
	return a.dovecot[v]
}

// DovecotStatus returns the last apply outcome of a Dovecot volume.
func (a *Agent) DovecotStatus(v Volume) DovecotStatus { return a.memory(v).status }

// step runs an unexported crash hook (nil in production): a test returns an
// error to stop the agent right after the named durable step.
func (a *Agent) step(v Volume, name string) error {
	if a.hook != nil {
		return a.hook(v, name)
	}
	return nil
}

func (a *Agent) dovecotAPI(v Volume, key string) (DovecotAPI, error) {
	if a.opt.DovecotAPI != nil {
		return a.opt.DovecotAPI(v, key)
	}
	socket := a.cfg.DovecotAPI[v]
	if socket == "" {
		socket = "/run/nuntius/" + string(v) + "-api/doveadm.sock"
	}
	role := dovecotapi.Edge
	if v == StoreDovecot {
		role = dovecotapi.Store
	}
	return dovecotapi.New(socket, key, role)
}

// greeting probes the role's private plain IMAP listener. Without a
// configured address there is never a greeting: nothing is observed.
func (a *Agent) greeting(ctx context.Context, v Volume) (dovecotapi.Greeting, error) {
	if a.opt.Greeting != nil {
		return a.opt.Greeting(ctx, v)
	}
	addr, ok := a.cfg.DovecotIMAP[v]
	if !ok {
		return dovecotapi.Greeting{}, dovecotapi.ErrUnavailable
	}
	return dovecotapi.ProbeGreeting(ctx, func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", netip.AddrPortFrom(addr, 143).String())
	})
}

func (a *Agent) wait(ctx context.Context, d time.Duration) error {
	if a.opt.Wait != nil {
		return a.opt.Wait(ctx, d)
	}
	return waitContext(ctx, d)
}

// apply is one pass's apply of one volume.
type apply struct {
	a      *Agent
	v      Volume
	role   dovecotset.Role
	vol    *dovecotset.Volume
	api    DovecotAPI
	mem    *dovecotMemory
	rec    DovecotProgress
	has    bool
	want   string
	g      int64
	onDone func() error
	// doneRun: onDone ran in this pass (a resume and the no-op check of
	// the same pass call done twice).
	doneRun bool
	// refused: this pass's poll saw the refusal (rollback, not a resume).
	refused bool
	// unloaded: the record is a first apply of another digest that was
	// never loaded; decide applies afresh, with no previous set.
	unloaded bool
	// needs is what the need signals are judged against (nil: the store).
	needs *needInput
}

func (p *apply) set(code, cause string, healthy bool) {
	p.mem.status = DovecotStatus{Code: code, Cause: cause, Healthy: healthy, Digest: p.want, Target: p.g}
}

func (p *apply) save() error {
	s := p.a.journal.State()
	s.Dovecot[p.v] = p.rec
	if p.a.journal.Update(s) != nil {
		return ErrRecovery
	}
	p.has = true
	return nil
}

func (p *apply) pointer() (dovecotset.Pointer, bool, error) {
	ptr, err := p.vol.ReadPointer()
	if errors.Is(err, fs.ErrNotExist) {
		return dovecotset.Pointer{}, false, nil
	}
	if err != nil {
		return dovecotset.Pointer{}, false, ErrRecovery
	}
	if ptr.APIKey != p.mem.key {
		// The key is immutable per volume (design 9): another key on disk is a
		// foreign write.
		return dovecotset.Pointer{}, false, ErrRecovery
	}
	return ptr, true, nil
}

func (p *apply) writePointer(set uint64, marker string) error {
	if p.vol.WritePointer(dovecotset.Pointer{Role: p.role, Set: set, APIKey: p.mem.key, Marker: marker}) != nil {
		return ErrRecovery
	}
	return nil
}

func (p *apply) setDigest(set uint64) (string, error) {
	m, err := p.vol.ReadSet(set)
	if err != nil {
		return "", ErrRecovery
	}
	d, err := dovecotset.Digest(m, dovecotset.Pointer{Role: p.role, Set: 1, APIKey: p.mem.key, Marker: zeroMarker})
	if err != nil {
		return "", ErrRecovery
	}
	return d, nil
}

var zeroMarker = strings.Repeat("0", 32)

// dovecotStep applies one role's material for G (design 4). onDone runs once
// the record is observed for exactly this material (the edge key promotion of
// design 8); it is idempotent, so a crash before it repeats it.
func (a *Agent) dovecotStep(ctx context.Context, v Volume, m dovecotset.Material, t dovecotset.Trust, needs *needInput, g int64, onDone func() error) error {
	role := dovecotRole(v)
	if dovecotset.MigrateFlat(a.cfg.Volumes[v], role) != nil {
		return ErrRecovery
	}
	vol, err := dovecotset.Open(a.cfg.Volumes[v], role)
	if err != nil {
		return ErrRecovery
	}
	defer func() { _ = vol.Close() }()
	mem := a.memory(v)
	// Design 9: the key on the pointer, else the one in memory, else a new
	// one. A pointer with another key than the one held is a foreign write.
	raw, err := vol.ReadPointer()
	switch {
	case err == nil:
		if mem.key != "" && mem.key != raw.APIKey {
			return ErrRecovery
		}
		mem.key = raw.APIKey
	case errors.Is(err, fs.ErrNotExist):
		if mem.key == "" {
			if mem.key, err = dovecotset.NewAPIKey(); err != nil {
				return ErrRecovery
			}
		}
	default:
		return ErrRecovery
	}
	api, err := a.dovecotAPI(v, mem.key)
	if err != nil {
		return ErrRecovery
	}
	want, err := dovecotset.Digest(m, dovecotset.Pointer{Role: role, Set: 1, APIKey: mem.key, Marker: zeroMarker})
	if err != nil {
		return ErrPublication
	}
	rec, has := a.journal.State().Dovecot[v]
	p := &apply{a: a, v: v, role: role, vol: vol, api: api, mem: mem, rec: rec, has: has, want: want, g: g, onDone: onDone, needs: needs}
	if has && (rec.Phase == PhasePointerWritten || rec.Phase == PhaseReloadSent) && rec.Previous == 0 && rec.SetSHA256 != want {
		// A first apply of another digest (an earlier G) that was not
		// observed: probe it once; unless Dovecot shows it, the new
		// material is a fresh first apply, not a reload of the old set.
		gr, gerr := a.greeting(ctx, v)
		switch p.classify(gr, gerr) {
		case outTarget:
			if err := p.observed(gr, gr.Start != p.rec.Start); err != nil {
				return err
			}
		case outFailed:
			// An earlier unloaded first set of the agent's, loaded late.
			if err := p.commitForward(ctx); err != nil {
				return err
			}
		default:
			p.unloaded = true
		}
		return p.decide(ctx, m, t)
	}
	if has && rec.Phase != PhaseObserved && rec.Previous == 0 && rec.SetSHA256 == want && mem.failed == want && mem.failedG == g {
		// A first apply that was not loaded is pinned like a refused set:
		// no reload until G changes or the agent restarts. Its pointer
		// stays, so a Dovecot restart may load it: only the probe runs.
		return p.pinnedFirst(ctx)
	}
	if has && rec.Phase != PhaseObserved {
		if err := p.resume(ctx); err != nil || p.rec.Phase != PhaseObserved {
			return err
		}
	}
	return p.decide(ctx, m, t)
}

// decide runs with no record or an observed one: nothing to do, a deferral,
// or a new apply (design 4, steps 1 to 5).
func (p *apply) decide(ctx context.Context, m dovecotset.Material, t dovecotset.Trust) error {
	ptr, hasPtr, err := p.pointer()
	if err != nil {
		return err
	}
	if p.has && p.rec.FailedSet != 0 && hasPtr && ptr.Set == p.rec.FailedSet && ptr.Marker == p.rec.FailedMarker {
		// A late acceptance's rename without its journal (a crash after the
		// rename in this function or in probe): finish the commit forward.
		if err := p.commitForward(ctx); err != nil {
			return err
		}
		if ptr, hasPtr, err = p.pointer(); err != nil {
			return err
		}
	}
	loaded := !p.unloaded && p.has && hasPtr && ptr.Set == p.rec.Set && ptr.Marker == p.rec.Marker
	if loaded && p.rec.FailedSet != 0 {
		// Late acceptance (design 5): a reload delivered after the rollback
		// loaded the rolled-back set; the pointer moves forward to it. With
		// no previous set (the failed set is an unloaded first apply) an
		// observed record cannot get here: Dovecot handles reloads in
		// order, so the reload of the failed set ended before the marker of
		// the later set was observed, and a restart drops held reloads and
		// loads the pointer. The new-S error is therefore only for a record
		// with a previous set.
		g, gerr := p.a.greeting(ctx, p.v)
		if p.classify(g, gerr) == outFailed {
			if p.rec.Previous != 0 && (gerr != nil || g.Start != p.rec.Start) {
				p.a.log().Error("dovecot: a restart loaded the rolled-back set while the pointer names another", "volume", p.v)
				return ErrRecovery
			}
			if err := p.commitForward(ctx); err != nil {
				return err
			}
			loaded = true
		}
	}
	need := ""
	if loaded {
		if need, err = p.needSignal(p.rec.Set); err != nil {
			return err
		}
	}
	if loaded && p.rec.SetSHA256 == p.want {
		// Design 3: the digest equals the observed record, no action. A probe
		// of the persistent causes keeps a misconfiguration loud.
		if err := p.done(); err != nil {
			return err
		}
		return p.probePersistent(ctx)
	}
	if p.mem.failed == p.want && p.mem.failedG == p.g {
		p.set(DovecotApplyFailed, "the set's last apply was refused; waiting for a new G or an agent restart", false)
		return nil
	}
	// Step 1. Only with a loaded configuration is there anything to
	// protect; a first apply or a lost pointer writes at once and step 7
	// classifies again before any reload. A need reload does not wait for
	// old sessions or the spacing; it writes nothing only while no reload
	// and no forced close could follow.
	switch {
	case need != "":
		if d, err := p.needDecision(ctx); err != nil || d.act == actWait || d.act == actRefused {
			return err
		}
	case loaded:
		if ok, err := p.allowed(ctx); err != nil || !ok {
			return err
		}
	}
	// Step 2: the next number is above everything ever written here.
	have, err := p.vol.Sets()
	if err != nil {
		return ErrRecovery
	}
	seq := max(ptr.Set, p.rec.FailedSet)
	if len(have) > 0 {
		seq = max(seq, slices.Max(have))
	}
	seq++
	if seq > dovecotset.MaxSet {
		return ErrRecovery
	}
	// The previous configuration is the last one observed, never just the
	// pointer (R1): with no observed record a pointer the agent wrote is
	// the only candidate.
	var prev uint64
	var prevMarker string
	var failed uint64
	var failedMarker string
	keep := []uint64{}
	switch {
	case p.has && p.rec.Phase == PhaseObserved:
		prev, prevMarker = p.rec.Set, p.rec.Marker
		keep = append(keep, p.rec.Set)
	case hasPtr && !p.unloaded:
		prev, prevMarker = ptr.Set, ptr.Marker
	case p.unloaded && hasPtr && ptr.Set == p.rec.Set && ptr.Marker == p.rec.Marker:
		// The unloaded first set stays as the failed set: a reload of it
		// still held by Dovecot may load it late (commit forward).
		failed, failedMarker = ptr.Set, ptr.Marker
	}
	// Prune every set but the pointer's and the observed one; a failed set
	// goes now, so its marker becomes unknown.
	if p.vol.Prune(keep...) != nil {
		return ErrRecovery
	}
	if err := p.a.step(p.v, "pruned"); err != nil {
		return err
	}
	marker, err := dovecotset.NewMarker()
	if err != nil {
		return ErrRecovery
	}
	if err := p.vol.WriteSet(seq, m, t); err != nil {
		if errors.Is(err, dovecotset.ErrInvalid) {
			return ErrPublication
		}
		return ErrRecovery
	}
	if err := p.a.step(p.v, "set-written"); err != nil {
		return err
	}
	// Step 3.
	p.rec = DovecotProgress{Target: p.g, Set: seq, SetSHA256: p.want, Marker: marker, Start: p.rec.Start, Previous: prev, PreviousMarker: prevMarker, FailedSet: failed, FailedMarker: failedMarker, AnvilPID: p.rec.AnvilPID, CloseAt: p.rec.CloseAt, Phase: PhaseSetWritten}
	if err := p.save(); err != nil {
		return err
	}
	if err := p.a.step(p.v, PhaseSetWritten); err != nil {
		return err
	}
	return p.commit(ctx)
}

// commit is steps 4 to 10 from set_written on.
func (p *apply) commit(ctx context.Context) error {
	if err := p.writePointer(p.rec.Set, p.rec.Marker); err != nil {
		return err
	}
	if err := p.a.step(p.v, "pointer-renamed"); err != nil {
		return err
	}
	p.rec.Phase = PhasePointerWritten
	if err := p.save(); err != nil {
		return err
	}
	if err := p.a.step(p.v, PhasePointerWritten); err != nil {
		return err
	}
	return p.probe(ctx, false)
}

// resume finishes an interrupted record (crash table). It reads the pointer
// first: the durable step that came last may be a rename without its journal.
func (p *apply) resume(ctx context.Context) error {
	ptr, hasPtr, err := p.pointer()
	if err != nil {
		return err
	}
	target := hasPtr && ptr.Set == p.rec.Set && ptr.Marker == p.rec.Marker
	switch p.rec.Phase {
	case PhaseSetWritten:
		if target {
			p.rec.Phase = PhasePointerWritten
			if err := p.save(); err != nil {
				return err
			}
			return p.probe(ctx, false)
		}
		return p.commit(ctx)
	case PhasePointerWritten, PhaseReloadSent:
		switch {
		case target:
		case hasPtr && p.rec.Previous != 0 && p.rec.Set != p.rec.Previous && ptr.Set == p.rec.Previous && ptr.Marker == p.rec.PreviousMarker:
			// A rollback rename without its journal. After a sent reload it
			// was the refused-configuration rollback (failed set kept); before
			// it, the deferral rollback (observed at P).
			if p.rec.Phase == PhaseReloadSent {
				return p.rolledBack(ctx)
			}
			return p.deferredBack()
		case hasPtr && p.rec.FailedSet != 0 && ptr.Set == p.rec.FailedSet && ptr.Marker == p.rec.FailedMarker:
			// A late acceptance's rename without its journal.
			return p.commitForward(ctx)
		default:
			// The pointer was lost or replaced by the agent's own earlier
			// write: name the target again.
			if err := p.writePointer(p.rec.Set, p.rec.Marker); err != nil {
				return err
			}
		}
		return p.probe(ctx, false)
	case PhaseCloseSent:
		if !target {
			if hasPtr && p.rec.Set != p.rec.Previous && ptr.Set == p.rec.Previous && ptr.Marker == p.rec.PreviousMarker {
				// The rollback of a refused stop without its journal. For
				// a close after the reload (closeLoaded) it is the rename
				// that did not happen yet, and the close goes on.
				return p.deferredBack()
			}
			if err := p.writePointer(p.rec.Set, p.rec.Marker); err != nil {
				return err
			}
		}
		return p.resumeClose(ctx)
	}
	return ErrRecovery
}

// pinnedFirst probes a pinned first apply without reloading.
func (p *apply) pinnedFirst(ctx context.Context) error {
	g, err := p.a.greeting(ctx, p.v)
	if p.classify(g, err) == outTarget {
		return p.observed(g, g.Start != p.rec.Start)
	}
	p.set(DovecotApplyFailed, "the first set was not loaded; waiting for a new G or an agent restart", false)
	return nil
}

// outcome classifies one greeting against the record (design 5).
type outcome int

const (
	outNone outcome = iota
	outTarget
	outPrevious
	outFailed
	outOther
)

func (p *apply) classify(g dovecotapi.Greeting, err error) outcome {
	switch {
	case errors.Is(err, dovecotapi.ErrProtocol):
		// A greeting without the Nuntius marker (a configuration without
		// nuntius.conf) is a marker the agent did not expect.
		return outOther
	case err != nil:
		return outNone
	case g.Marker == p.rec.Marker:
		return outTarget
	case p.rec.Previous != 0 && g.Marker == p.rec.PreviousMarker:
		return outPrevious
	case p.rec.FailedSet != 0 && g.Marker == p.rec.FailedMarker:
		return outFailed
	}
	return outOther
}

// probe is step 6 and the resume of pointer_written and reload_sent: the D5
// table decides. reloaded marks the second probe after the one reload an
// unknown marker gets.
func (p *apply) probe(ctx context.Context, reloaded bool) error {
	g, err := p.a.greeting(ctx, p.v)
	o := p.classify(g, err)
	same := err == nil && g.Start == p.rec.Start || errors.Is(err, dovecotapi.ErrProtocol)
	switch o {
	case outNone:
		p.set(DovecotPending, "Dovecot is starting or unreachable", false)
		return nil
	case outTarget:
		return p.loadedTarget(ctx, g)
	case outPrevious:
		// Same S: not applied yet. New S: a restart loaded the previous
		// pointer, but the disk now names the target, so reload.
		return p.reload(ctx, reloaded)
	case outFailed:
		if same || p.rec.Previous == 0 {
			// With no previous set the failed set is an earlier first
			// apply of the agent's, whatever S loaded it.
			return p.commitForward(ctx)
		}
		ptr, hasPtr, err := p.pointer()
		if err != nil {
			return err
		}
		if hasPtr && ptr.Marker == p.rec.FailedMarker {
			return p.commitForward(ctx)
		}
		p.a.log().Error("dovecot: a restart loaded the rolled-back set while the pointer names another", "volume", p.v)
		return ErrRecovery
	}
	if !same || reloaded {
		p.a.log().Error("dovecot: a configuration the agent did not write is loaded", "volume", p.v)
		return ErrRecovery
	}
	// Other marker, same S: reload once to the current pointer.
	return p.reload(ctx, true)
}

// reload is steps 7 and 8. Dovecot still runs the previous set here, so the
// need signals are judged on that one.
func (p *apply) reload(ctx context.Context, unknown bool) error {
	need, err := p.needSignal(p.rec.Previous)
	if err != nil {
		return err
	}
	if need == "" {
		ok, err := p.allowed(ctx)
		if err != nil {
			return err
		}
		if !ok {
			return p.deferralRollback()
		}
		p.rec.ReloadPIDs = p.loginPIDs(ctx)
	} else {
		d, err := p.needDecision(ctx)
		if err != nil {
			return err
		}
		if d.act == actKick {
			if d, err = p.kickOld(ctx, d); err != nil {
				return err
			}
		}
		if d.act == actKick {
			d = p.snapshot(ctx, d)
		}
		switch d.act {
		case actWait:
			// The pointer keeps naming the new set: a restart loads it,
			// and the next pass decides again.
			return nil
		case actRefused:
			return p.deferralRollback()
		case actClose:
			return p.forcedClose(ctx, d)
		}
	}
	p.rec.Phase = PhaseReloadSent
	if err := p.save(); err != nil {
		return err
	}
	if err := p.a.step(p.v, PhaseReloadSent); err != nil {
		return err
	}
	p.mem.lastReload = p.a.now()
	err = p.api.Reload(ctx)
	var ce *dovecotapi.CommandError
	if errors.As(err, &ce) || errors.Is(err, dovecotapi.ErrUnauthorized) {
		start := ""
		if g, gerr := p.a.greeting(ctx, p.v); gerr == nil {
			start = g.Start
		}
		p.persistent(kindReload, "reload refused by the doveadm API ("+errText(err)+"): restart "+string(p.v)+" Dovecot or fix its allowlist", start)
		// Dovecot never loaded T: the pointer goes back to P in this pass,
		// without a reload, as for a deferral.
		return p.deferralRollback()
	}
	// A timeout or a protocol error still polls: only the marker decides.
	return p.poll(ctx, unknown)
}

func errText(err error) string {
	var ce *dovecotapi.CommandError
	if errors.As(err, &ce) {
		return ce.Type
	}
	if errors.Is(err, dovecotapi.ErrUnauthorized) {
		return "the key is not loaded"
	}
	return "error"
}

// poll is step 8: the marker every 250 ms for up to 10 s.
func (p *apply) poll(ctx context.Context, unknown bool) error {
	deadline := p.a.now().Add(markerBound)
	var last outcome
	var g dovecotapi.Greeting
	var err error
	for {
		g, err = p.a.greeting(ctx, p.v)
		last = p.classify(g, err)
		if last == outTarget {
			return p.loadedTarget(ctx, g)
		}
		if last == outFailed && (p.rec.Previous == 0 || err == nil && g.Start == p.rec.Start) {
			return p.commitForward(ctx)
		}
		if !p.a.now().Before(deadline) {
			break
		}
		if e := p.a.wait(ctx, markerPoll); e != nil {
			return e
		}
	}
	sameS := err == nil && g.Start == p.rec.Start
	switch {
	case last == outPrevious && sameS:
		// Refused: Dovecot stays on the old generation (design 5).
		return p.rollback(ctx)
	case p.rec.Previous == 0 && last != outNone:
		// A first apply has no previous set: the pointer stays. Only the
		// attempted digest is pinned (a resumed attempt of an earlier G
		// pins nothing for the current one).
		if p.rec.SetSHA256 == p.want {
			p.mem.failed, p.mem.failedG = p.want, p.g
		}
		p.a.log().Error("dovecot: the first set was not loaded", "volume", p.v)
		p.set(DovecotApplyFailed, "the first set was not loaded", false)
		return nil
	case last == outOther && unknown && (sameS || errors.Is(err, dovecotapi.ErrProtocol)):
		p.a.log().Error("dovecot: an unknown configuration stays loaded after a reload", "volume", p.v)
		return ErrRecovery
	}
	p.set(DovecotPending, "no marker within the bound; the next pass probes again", false)
	return nil
}

// rollback writes nuntius.conf byte for byte as before and does not reload: a
// refused reload left Dovecot on the old generation (design 5).
func (p *apply) rollback(ctx context.Context) error {
	if err := p.writePointer(p.rec.Previous, p.rec.PreviousMarker); err != nil {
		return err
	}
	if err := p.a.step(p.v, "rollback-pointer"); err != nil {
		return err
	}
	p.refused = true
	return p.rolledBack(ctx)
}

// rolledBack journals the rollback record: target = previous, failed = the
// attempt, then probes for the previous marker.
func (p *apply) rolledBack(ctx context.Context) error {
	d, err := p.setDigest(p.rec.Previous)
	if err != nil {
		return err
	}
	attempt := p.rec.SetSHA256
	p.rec.FailedSet, p.rec.FailedMarker = p.rec.Set, p.rec.Marker
	p.rec.Set, p.rec.Marker, p.rec.SetSHA256 = p.rec.Previous, p.rec.PreviousMarker, d
	p.rec.ReloadPIDs = nil
	p.rec.Phase = PhasePointerWritten
	if err := p.save(); err != nil {
		return err
	}
	if p.refused && attempt == p.want {
		// Only a refusal seen by this pass's poll pins the digest; a resumed
		// rollback may have been a deferral (design 4, crash table).
		p.mem.failed, p.mem.failedG = p.want, p.g
	}
	p.a.log().Error("dovecot: the new set was refused; the previous configuration stays", "volume", p.v)
	g, gerr := p.a.greeting(ctx, p.v)
	if p.classify(g, gerr) == outTarget {
		if err := p.observed(g, g.Start != p.rec.Start); err != nil {
			return err
		}
	}
	p.set(DovecotApplyFailed, "the new set was refused; the previous configuration stays", false)
	return nil
}

// deferralRollback writes the previous nuntius.conf byte for byte without a
// reload: the reload is not allowed now, or the API refused it.
func (p *apply) deferralRollback() error {
	if p.rec.Previous == 0 || p.rec.Marker == p.rec.PreviousMarker {
		return nil // a first apply has nothing to roll back to
	}
	if err := p.writePointer(p.rec.Previous, p.rec.PreviousMarker); err != nil {
		return err
	}
	if err := p.a.step(p.v, "deferral-rollback"); err != nil {
		return err
	}
	return p.deferredBack()
}

// deferredBack journals a deferral rollback: observed at P, no failed set.
func (p *apply) deferredBack() error {
	d, err := p.setDigest(p.rec.Previous)
	if err != nil {
		return err
	}
	p.rec.Set, p.rec.Marker, p.rec.SetSHA256 = p.rec.Previous, p.rec.PreviousMarker, d
	p.rec.FailedSet, p.rec.FailedMarker = 0, ""
	p.rec.ReloadPIDs = nil
	p.rec.Phase = PhaseObserved
	if err := p.save(); err != nil {
		return err
	}
	if p.mem.status.Code != DovecotDeferred && p.mem.persistent == "" {
		p.set(DovecotDeferred, "the reload is no longer allowed", p.mem.status.Healthy)
	}
	return nil
}

// commitForward is the late acceptance of a rolled-back set: Dovecot loaded
// it after all, so the pointer moves forward to it.
func (p *apply) commitForward(ctx context.Context) error {
	set, marker := p.rec.FailedSet, p.rec.FailedMarker
	if err := p.writePointer(set, marker); err != nil {
		return err
	}
	if err := p.a.step(p.v, "commit-forward"); err != nil {
		return err
	}
	d, err := p.setDigest(set)
	if err != nil {
		return err
	}
	p.rec.Set, p.rec.Marker, p.rec.SetSHA256 = set, marker, d
	p.rec.FailedSet, p.rec.FailedMarker = 0, ""
	if d == p.mem.failed {
		p.mem.failed = ""
	}
	p.a.log().Warn("dovecot: late acceptance of the rolled-back set", "volume", p.v)
	g, gerr := p.a.greeting(ctx, p.v)
	return p.observed(g, gerr == nil && g.Start != p.rec.Start)
}

// observed is step 10.
func (p *apply) observed(g dovecotapi.Greeting, newStart bool) error {
	if newStart {
		// A restart: every old generation is gone; the anvil baseline starts
		// again under the new S.
		p.rec.Start, p.rec.AnvilPID = g.Start, 0
	}
	p.rec.ReloadPIDs = nil
	p.rec.Phase = PhaseObserved
	if err := p.save(); err != nil {
		return err
	}
	if err := p.a.step(p.v, PhaseObserved); err != nil {
		return err
	}
	keep := []uint64{p.rec.Previous}
	if p.rec.FailedSet != 0 {
		keep = append(keep, p.rec.FailedSet)
	}
	if p.vol.Prune(keep...) != nil {
		return ErrRecovery
	}
	return p.done()
}

// done reports an observed record; for exactly this material it runs onDone
// (the edge key promotion, design 8).
func (p *apply) done() error {
	if p.rec.SetSHA256 != p.want {
		p.set(DovecotPending, "a previous configuration is loaded", p.mem.persistent == "")
		return nil
	}
	if p.onDone != nil && !p.doneRun {
		if err := p.onDone(); err != nil {
			return err
		}
		p.doneRun = true
	}
	cause := p.mem.persistent
	if cause == "" && p.mem.anvilS != "" && p.mem.anvilS == p.rec.Start {
		cause = causeAnvilRestarted // it holds until S changes
	}
	p.set(DovecotApplied, cause, cause == "")
	return nil
}

// persistent records a persistent unknown cause (design 6): logged at ERROR
// when it appears, unhealthy until it clears.
func (p *apply) persistent(kind persistentKind, cause, start string) {
	if p.mem.persistent != cause {
		p.a.log().Error("dovecot: "+cause, "volume", p.v)
	}
	p.mem.persistent, p.mem.persistentS, p.mem.persistentKind = cause, start, kind
	p.set(DovecotApplyFailed, cause, false)
}

// sessionState is the classifier's result (design 6).
type sessionState struct {
	known bool
	// noIP: a row cannot be kicked, so a need reload cannot either. A row
	// whose name fails the grammar still can, by its IP alone.
	noIP  bool
	old   []dovecotapi.Session
	anvil int
	cause string
}

// classifySessions calls who (separate connections), then processStatus
// for the login services and anvil. A session whose login pid is not a
// current login pid is old. This order can only over-count: a reload between
// the two calls makes a current session look old, never the reverse.
func (p *apply) classifySessions(ctx context.Context) (sessionState, error) {
	sessions, err := p.api.Who(ctx)
	if err != nil {
		return sessionState{cause: "who"}, err
	}
	logins, anvil, cause, err := p.processes(ctx)
	if err != nil {
		return sessionState{cause: cause}, err
	}
	st := sessionState{known: true, anvil: anvil}
	for _, s := range sessions {
		switch {
		case !s.IP.IsValid():
			st.known, st.noIP, st.cause = false, true, "a session row without an IP"
		case !edgereplica.ValidMailboxAddress(s.Username):
			st.known = false
			if !st.noIP {
				st.cause = "a session username outside the address grammar"
			}
		}
		if !slices.Contains(logins, s.PID) {
			st.old = append(st.old, s)
		}
	}
	return st, nil
}

// processes returns the login pids and anvil's pid, or what is unknown.
func (p *apply) processes(ctx context.Context) (logins []int, anvil int, cause string, err error) {
	procs, err := p.api.ProcessStatus(ctx, []string{loginServiceIMAP, loginServicePOP3, anvilService})
	if err != nil {
		return nil, 0, "process status", err
	}
	for _, pr := range procs {
		switch {
		case pr.Service != anvilService:
			logins = append(logins, pr.PID)
		case anvil != 0:
			return nil, 0, "two anvil processes", dovecotapi.ErrProtocol
		default:
			anvil = pr.PID
		}
	}
	if anvil == 0 {
		return nil, 0, "no anvil process", dovecotapi.ErrProtocol
	}
	slices.Sort(logins)
	return logins, anvil, "", nil
}

// refusal reports whether err is a persistent refusal of the API: the
// allowlist (unknownMethod, unAuthorized) or a key that is not loaded.
func refusal(err error) bool {
	var ce *dovecotapi.CommandError
	return errors.Is(err, dovecotapi.ErrUnauthorized) || (errors.As(err, &ce) && (ce.Type == "unknownMethod" || ce.Type == "unAuthorized"))
}

// allowed is the normal-reload decision of steps 1 and 7: the 60 s spacing,
// no persistent cause and, on the edge, a known state with anvil intact and
// no old-generation session (design 6). The store has no kick command and no
// budget. It journals the anvil baseline under the current S.
func (p *apply) allowed(ctx context.Context) (bool, error) {
	if last := p.mem.lastReload; !last.IsZero() && p.a.now().Sub(last) < reloadSpacing {
		p.set(DovecotDeferred, "normal reloads are at least 60 s apart", p.mem.persistent == "")
		return false, nil
	}
	start, ok := p.currentStart(ctx)
	if !ok {
		return false, nil
	}
	if p.mem.persistent != "" && p.mem.persistentKind != kindKick {
		p.set(DovecotApplyFailed, p.mem.persistent, false)
		return false, nil
	}
	if p.v == StoreDovecot {
		// The store has no anvil baseline: S is refreshed here, so the
		// marker poll after the Reload judges against the S it was sent
		// under (a restart since the last observation is not a new S).
		if err := p.refreshStart(start); err != nil {
			return false, err
		}
		return true, nil
	}
	st, err := p.classifySessions(ctx)
	switch {
	case refusal(err):
		p.stateRefused(st.cause, err, start)
		return false, nil
	case errors.Is(err, dovecotapi.ErrUnavailable):
		p.set(DovecotPending, "doveadm API unreachable", p.mem.persistent == "")
		return false, nil
	case err != nil:
		p.a.log().Warn("dovecot: the session state is unknown; the normal reload waits", "volume", p.v, "cause", st.cause)
		p.set(DovecotDeferred, "session state unknown: "+st.cause, p.mem.persistent == "")
		return false, nil //nolint:nilerr // an unknown state defers the normal reload; it is a state, not an error of the pass.
	}
	// Without an S (no Nuntius greeting: no set of ours is loaded, so no
	// kick of ours can be lost) a Dovecot restart and an anvil restart
	// look alike; the anvil guard needs an S.
	if start == "" {
		p.mem.anvilS = ""
	} else if err := p.anvilBaseline(start, st.anvil); err != nil {
		return false, err
	}
	if start != "" && p.mem.anvilS == start {
		p.set(DovecotDeferred, causeAnvilRestarted, false)
		return false, nil
	}
	if !st.known {
		p.a.log().Warn("dovecot: the session state is unknown; the normal reload waits", "volume", p.v, "cause", st.cause)
		p.set(DovecotDeferred, "session state unknown: "+st.cause, p.mem.persistent == "")
		return false, nil
	}
	if len(st.old) > 0 {
		p.set(DovecotDeferred, "an old-generation session is still open", p.mem.persistent == "")
		return false, nil
	}
	return true, nil
}

// currentStart is the S the decision is made under; a new one clears a
// persistent cause, which is then probed again. No greeting, no decision: the
// S the reload is judged against, the anvil baseline and the persistent causes
// all need it. A greeting without the Nuntius marker is an answer with no S
// only while the record holds no anvil baseline (before a first apply, or on
// an upgraded volume). With a baseline, a set of the agent's was loaded: the
// anvil guard would be skipped just when it matters, so there is no decision
// (second review of #71, note A).
func (p *apply) currentStart(ctx context.Context) (string, bool) {
	g, err := p.a.greeting(ctx, p.v)
	if errors.Is(err, dovecotapi.ErrProtocol) && p.rec.AnvilPID != 0 {
		p.a.log().Warn("dovecot: the greeting does not carry the Nuntius marker; no reload is decided", "volume", p.v)
		p.set(DovecotPending, "the greeting does not carry the Nuntius marker: restart "+string(p.v)+" Dovecot", false)
		return "", false
	}
	if err != nil && !errors.Is(err, dovecotapi.ErrProtocol) {
		p.set(DovecotPending, "Dovecot is starting or unreachable", p.mem.persistent == "")
		return "", false
	}
	if p.mem.persistent != "" && g.Start != p.mem.persistentS {
		p.mem.persistent, p.mem.probedS = "", ""
	}
	return g.Start, true
}

// stateRefused records a refused who or processStatus. A 401 refuses every
// command, so it blocks like a refused reload.
func (p *apply) stateRefused(command string, err error, start string) {
	if errors.Is(err, dovecotapi.ErrUnauthorized) {
		p.persistent(kindReload, command+" refused by the doveadm API ("+errText(err)+"): no reload until "+string(p.v)+" Dovecot restarts", start)
		return
	}
	p.persistent(kindState, command+" refused by the doveadm API ("+errText(err)+"): normal reloads wait and a need reload is a forced close until it is allowed", start)
}

// refreshStart journals the store's current S (the edge's goes with its
// anvil baseline).
func (p *apply) refreshStart(start string) error {
	if !p.has || p.rec.Start == start {
		return nil
	}
	p.rec.Start = start
	return p.save()
}

// anvilBaseline compares anvil's pid with the one journaled under the same S
// (design 6): a change means anvil restarted and lost its table. The cause
// holds until S changes; it is journaled, so an agent restart still sees it.
func (p *apply) anvilBaseline(start string, anvil int) error {
	if !p.has {
		return nil
	}
	switch {
	case p.rec.Start == start && p.rec.AnvilPID != 0 && p.rec.AnvilPID != anvil:
		p.anvilRestarted(start)
	case p.rec.Start != start || p.rec.AnvilPID == 0:
		p.rec.Start, p.rec.AnvilPID = start, anvil
		p.mem.anvilS = ""
		return p.save()
	}
	return nil
}

// anvilRestarted records the cause under S; it is logged when it appears.
func (p *apply) anvilRestarted(start string) {
	if start == "" || p.mem.anvilS != start {
		p.a.log().Error("dovecot: "+causeAnvilRestarted, "volume", p.v)
	}
	p.mem.anvilS = start
}

// loginPIDs takes the current login pids right before a normal reload (design
// 4, step 7), for a need that appears before the reload is observed. The
// store has none. An anvil restart since allowed hides sessions of the current
// generation only, the one that may stay; the next decision sees it.
func (p *apply) loginPIDs(ctx context.Context) []int {
	if p.v == StoreDovecot {
		return nil
	}
	pids, _, _, err := p.processes(ctx)
	if err != nil {
		return nil // the snapshot serves the remnant check only
	}
	return pids[:min(len(pids), MaxReloadPIDs)]
}

// probePersistent probes who, processStatus and proxyKick once at start and
// after every new S (design 6), so an allowlist refusal is loud even when no
// reload is pending. Until the session state is known once, every pass probes
// again: the anvil baseline must not stay unset under an S without notice.
// reload and stop cannot be probed without running them,
// and the store's allowlist has only reload; on both roles a new S clears a
// persistent cause until it reappears.
func (p *apply) probePersistent(ctx context.Context) error {
	g, err := p.a.greeting(ctx, p.v)
	if err != nil {
		return nil //nolint:nilerr // no greeting: nothing to probe now; the next pass probes again.
	}
	if p.mem.persistent != "" && g.Start != p.mem.persistentS {
		// A new S (a restart or a fixed allowlist): the cause is probed
		// again; until it reappears the loaded set counts as applied.
		p.mem.persistent, p.mem.persistentS = "", ""
		p.set(DovecotApplied, "", true)
	}
	if p.v == StoreDovecot {
		return p.refreshStart(g.Start)
	}
	if g.Start == p.mem.probedS {
		return nil
	}
	p.mem.probedS = g.Start
	st, err := p.classifySessions(ctx)
	anvil := st.anvil
	if err != nil {
		p.mem.probedS = ""
		// The baseline needs anvil's pid only. Without it here, an anvil
		// restart while who fails would go unseen.
		_, anvil, _, _ = p.processes(ctx)
	}
	if anvil != 0 {
		if err := p.anvilBaseline(g.Start, anvil); err != nil {
			return err
		}
		if err := p.done(); err != nil {
			return err
		}
	}
	if refusal(err) {
		p.stateRefused(st.cause, err, g.Start)
		return nil
	}
	if err != nil && !errors.Is(err, dovecotapi.ErrUnavailable) {
		p.a.log().Warn("dovecot: the session state is unknown; the next pass probes again", "volume", p.v, "cause", st.cause)
	}
	// The mask matches nothing: a name the address grammar cannot produce,
	// from an address no client has.
	_, kerr := p.api.ProxyKick(ctx, []string{probeUser}, netip.IPv4Unspecified())
	switch {
	case refusal(kerr):
		p.kickRefused(kerr, g.Start)
	case errors.Is(kerr, dovecotapi.ErrUnavailable):
		p.mem.probedS = "" // no answer: the next pass probes again
	}
	return nil
}
