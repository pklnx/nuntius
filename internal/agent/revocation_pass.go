package agent

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/edgereplica"
)

// The kick pass (pklnx/nuntius#42): it ends the sessions of the users in the
// kick set. Every entry is kicked twice: once nuntius-edge serves the change
// (pass 1), and again kickSpacing later (pass 2), for a login that was accepted
// before the change and reached its store after pass 1. Only the affected
// users' sessions end. If the agent cannot confirm that, edge Dovecot is closed
// (docs/development/agent.md, "The kick pass").

const (
	// loginProxyTimeout is login_proxy_timeout in
	// deploy/edge/dovecot/dovecot.conf: how long a login may take to reach
	// its store. A test compares the two.
	loginProxyTimeout = 30 * time.Second
	// kickSpacing is the time D between the passes: an accepted login is
	// connected or given up before it ends.
	kickSpacing = 2*loginProxyTimeout + 5*time.Second
	// kickOverdue is how long a pass that is due may stay unconfirmed before
	// the edge is reported unhealthy.
	kickOverdue = 5 * time.Minute

	causeKickName    = "a session username outside the address grammar"
	causeKickKey     = "the doveadm API refuses the agent's key: revoked sessions stay open"
	causeKickClose   = "the forced close for revoked sessions is not proven"
	causeKickOverdue = "revoked sessions could not be ended for 5 minutes"
)

// kickMemory is what the kick pass keeps between passes, never on disk.
type kickMemory struct {
	// answered are the kicks Dovecot answered in a pass that was not
	// confirmed: only the others are sent again. The key has the user, the G
	// of the change and the pass, so a newer change of the same user is
	// another kick.
	answered map[dueKick]bool
	// since is when the time of the closing group up to G closing began. It
	// is on the monotonic clock; an agent restart starts it again.
	closing int64
	since   time.Time
	// cause is why the last pass could not be confirmed, if that is reported
	// at once. It stays until a pass is confirmed.
	cause string
}

// dueKick is one entry for one user in one of the two passes.
type dueKick struct {
	kick
	second bool
}

// kickResult is how a kick pass ended.
type kickResult int

const (
	// kicksRetry: something gave no answer; the next pass tries again.
	kicksRetry kickResult = iota
	// kicksBlocked: as kicksRetry, but the edge is unhealthy at once.
	kicksBlocked
	// kicksConfirmed: every due kick was answered.
	kicksConfirmed
	// kicksClosed: edge Dovecot restarted, so every session ended.
	kicksClosed
)

// openKicks opens the edge's Dovecot for a kick pass. It has no candidate: the
// loaded set is the wanted one, and nothing is applied. ok is false while there
// is no record or no key of this agent; the Dovecot step comes first then.
func (a *Agent) openKicks() (p *apply, ok bool, err error) {
	if _, has := a.journal.State().Dovecot[EdgeDovecot]; !has {
		return nil, false, nil
	}
	if p, err = a.openDovecot(EdgeDovecot); err != nil {
		return nil, false, err
	}
	p.want, p.g = p.rec.SetSHA256, p.rec.Target
	if p.mem.key != "" {
		if p.api, err = a.dovecotAPI(EdgeDovecot, p.mem.key); err == nil {
			return p, true, nil
		}
		err = ErrRecovery
	}
	_ = p.vol.Close()
	return nil, false, err
}

// kickPass runs at the start of a Reconcile, before anything that needs
// control, and again after the volumes are written. It first finishes a forced
// close. It returns only errors that end the Reconcile; everything else is in
// the report of the edge.
func (a *Agent) kickPass(ctx context.Context) error {
	closed, e := a.finishClose(ctx)
	if e != nil {
		return e
	}
	s := a.journal.State()
	if s.Revocation == nil {
		return nil
	}
	disk, set, e := a.kickSet(&s)
	if e != nil {
		return e
	}
	r := s.Revocation
	if len(set) == 0 {
		a.kicks = kickMemory{}
		return nil
	}
	now := a.now()
	if closed {
		// Every entry whose pass 1 ran is older than the close.
		r.closed(0)
	}
	// A clock that was set back must not hold a pass or the report back.
	r.ClosingSince, r.WaitingSince = min(r.ClosingSince, now.Unix()), min(r.WaitingSince, now.Unix())
	if e := a.saveGroups(s, set, disk); e != nil {
		return e
	}
	if age := now.Sub(a.kicks.since); a.kicks.closing != r.ClosingThrough || age < 0 {
		a.kicks.closing, a.kicks.since = r.ClosingThrough, now
	}
	second := r.ClosingThrough > r.DoneThrough && now.Sub(a.kicks.since) >= kickSpacing
	served := int64(0)
	if slices.ContainsFunc(set, func(k kick) bool { return r.group(k.generation()) == kicksWaiting }) {
		served = a.servedGeneration(ctx, r)
	}
	// due is what the pass owes for one entry, if anything.
	due := func(k kick) (dueKick, bool) {
		switch r.group(k.generation()) {
		case kicksClosing:
			return dueKick{k, true}, second
		case kicksWaiting:
			return dueKick{k, false}, k.generation() <= served
		}
		return dueKick{}, false
	}
	first := slices.ContainsFunc(set, func(k kick) bool { d, ok := due(k); return ok && !d.second })
	if !first && !second {
		return nil
	}
	result, e := a.endSessions(ctx, set, due)
	if e != nil {
		return e
	}
	s = a.journal.State() // the Dovecot record may have changed
	r = s.Revocation
	switch result {
	case kicksRetry, kicksBlocked:
		if first && r.WaitingSince == 0 {
			r.WaitingSince = now.Unix()
		}
		return a.saveGroups(s, set, disk)
	case kicksClosed:
		r.closed(served)
	case kicksConfirmed:
		now = a.now()
		if second {
			r.DoneThrough, r.ClosingSince = r.ClosingThrough, 0
		}
		if first {
			r.Pass1Through, r.WaitingSince = served, 0
		}
		if r.DoneThrough == r.ClosingThrough && r.Pass1Through > r.ClosingThrough {
			r.ClosingThrough, r.ClosingSince = r.Pass1Through, now.Unix()
			a.kicks.closing, a.kicks.since = r.ClosingThrough, now
		}
	}
	a.kicks.answered, a.kicks.cause = nil, ""
	return a.saveGroups(s, set, disk)
}

// closed is a proven forced close: no session and no login in progress is left
// of the time before it. That ends both passes of every entry whose G
// nuntius-edge had served by then.
func (r *Revocation) closed(served int64) {
	if served > 0 {
		r.WaitingSince = 0
	}
	r.Pass1Through = max(r.Pass1Through, served)
	r.ClosingThrough, r.DoneThrough, r.ClosingSince = r.Pass1Through, r.Pass1Through, 0
}

// finishClose finishes a forced close that an earlier pass or agent began. It
// needs nothing from control.
func (a *Agent) finishClose(ctx context.Context) (closed bool, err error) {
	if a.journal.State().Dovecot[EdgeDovecot].Phase != PhaseCloseSent {
		return false, nil
	}
	p, ok, err := a.openKicks()
	if err != nil || !ok {
		return false, err
	}
	defer func() { _ = p.vol.Close() }()
	err = p.resume(ctx)
	return p.ended, err
}

// kickSet reads the set the journal names. A lost one is replaced in the same
// pass by an entry for every user, with the G up to which the lost entries can
// go: this does not wait for the next generation.
func (a *Agent) kickSet(s *State) (disk string, set []kick, err error) {
	r := s.Revocation
	volume := ""
	if r.open() {
		if volume, err = a.replicaOnVolume(); err != nil {
			return "", nil, err
		}
	}
	disk, set, ok, err := a.heldKicks(r, volume)
	if err != nil || ok {
		return disk, set, err
	}
	a.log().Error(kickSetLostText)
	r.reset()
	set = []kick{newKick(everyUser, r.TargetGeneration)}
	raw := encodeKicks(set)
	r.KickSet = sum(raw)
	if err := a.saveKicks(*s, raw, disk); err != nil {
		return "", nil, err
	}
	return r.KickSet, set, nil
}

// replicaOnVolume is the digest of the replica file, "" without one.
func (a *Agent) replicaOnVolume() (string, error) {
	d, e := a.outputDir(EdgeReplica)
	if e != nil {
		return "", ErrRecovery
	}
	defer func() { _ = d.Close() }()
	raw, present, e := readOwn(d, "replica.json", edgereplica.MaxBytes, 0o400)
	if e != nil || !present {
		return "", e
	}
	return sum(raw), nil
}

// saveGroups journals the group values if they changed. Once every entry is
// done, the same update drops the set, and its file goes after it.
func (a *Agent) saveGroups(s State, set []kick, disk string) error {
	r := s.Revocation
	if !r.open() && !slices.ContainsFunc(set, func(k kick) bool { return r.group(k.generation()) != kicksDone }) {
		r.KickSet, r.WaitingSince = "", 0
		return a.saveKicks(s, nil, disk)
	}
	if *r == *a.journal.State().Revocation {
		return nil
	}
	if a.journal.Update(s) != nil {
		return ErrRecovery
	}
	return a.step(EdgeReplica, "kicks-passed")
}

// servedGeneration is the G nuntius-edge serves, 0 if it does not say or its
// answer cannot be true. It is judged against the record, not the reported row,
// which may be older than the file on the volume.
func (a *Agent) servedGeneration(ctx context.Context, r *Revocation) int64 {
	now := a.now()
	st, e := a.edgeStatus(ctx)
	if e != nil || st.AppliedGeneration == nil || !validEdgeStatus(st, Floor{Written: r.TargetGeneration, SHA256: r.Target}, true, r.TargetGeneration, now) {
		return 0
	}
	return int64(*st.AppliedGeneration) // #nosec G115 -- validEdgeStatus bounds it.
}

// endSessions kicks every session whose user is due, then judges. Nothing that
// is wrong with one name or with anvil keeps the others from being kicked.
func (a *Agent) endSessions(ctx context.Context, set []kick, due func(kick) (dueKick, bool)) (kickResult, error) {
	p, ok, err := a.openKicks()
	if err != nil || !ok {
		return kicksRetry, err
	}
	defer func() { _ = p.vol.Close() }()
	// This pass reports through the edge component. The status of the Dovecot
	// step changes only with a forced close, which is part of that step.
	status := p.mem.status
	defer func() {
		if p.rec.Phase != PhaseCloseSent && !p.ended {
			p.mem.status = status
		}
	}()
	if p.rec.Phase == PhaseCloseSent {
		a.blockKicks(causeKickClose)
		return kicksBlocked, nil
	}
	start, ok := p.currentStart(ctx)
	if !ok {
		return kicksRetry, nil
	}
	before, err := p.anvilNow(ctx, start)
	if err != nil {
		return kicksRetry, err
	}
	sessions, whoErr := p.api.Who(ctx)
	users, unknown := a.dueUsers(sessions, set, due)
	names := make([]string, 0, len(users))
	for name := range users {
		names = append(names, name)
	}
	slices.Sort(names)
	var calls []kickCall
	for batch := range slices.Chunk(names, dovecotapi.MaxKickBatch) {
		calls = append(calls, kickCall{users: batch})
	}
	kickErr, kicked := error(nil), 0
	for i, r := range p.sendKicks(ctx, calls, a.now().Add(kickBound)) {
		if r.err != nil {
			kickErr = errors.Join(kickErr, r.err)
			continue
		}
		kicked += r.kicked
		for _, name := range calls[i].users {
			for _, d := range users[name] {
				if a.kicks.answered == nil {
					a.kicks.answered = map[dueKick]bool{}
				}
				a.kicks.answered[d] = true
			}
		}
	}
	if len(names) > 0 {
		a.log().Info("revocation: kicked the sessions of users whose access changed", "users", len(names), "calls", len(calls), "kicked", kicked)
	}
	if err := a.step(EdgeDovecot, "revocation-kicked"); err != nil {
		return kicksRetry, err
	}
	after, err := p.anvilNow(ctx, start)
	if err != nil {
		return kicksRetry, err
	}
	return a.judgeKicks(ctx, p, start, kickEvidence{before: before, after: after, who: whoErr, kick: kickErr, unknown: unknown})
}

// dueUsers finds the sessions' users among the due entries, without the kicks
// already answered. unknown tells that a name is outside the address grammar;
// such a name is never sent.
func (a *Agent) dueUsers(sessions []dovecotapi.Session, set []kick, due func(kick) (dueKick, bool)) (users map[string][]dueKick, unknown bool) {
	users = map[string][]dueKick{}
	seen := map[string]bool{}
	for _, session := range sessions {
		name := session.Username
		if seen[name] {
			continue
		}
		seen[name] = true
		if !edgereplica.ValidMailboxAddress(name) {
			unknown = true
			continue
		}
		key := edgereplica.UserKeyOf(name)
		for _, entry := range []edgereplica.UserKey{everyUser, key} {
			i, _ := slices.BinarySearchFunc(set, newKick(entry, 0), compareKicks)
			for ; i < len(set) && set[i].user() == entry; i++ {
				d, ok := due(set[i])
				d.kick = newKick(key, set[i].generation())
				if ok && !a.kicks.answered[d] {
					users[name] = append(users[name], d)
				}
			}
		}
	}
	return users, unknown
}

// kickEvidence is what a pass saw: anvil before and after the kicks, and the
// errors of who and of the kicks.
type kickEvidence struct {
	before, after procState
	who, kick     error
	unknown       bool
}

// judgeKicks decides whether the kicks are confirmed. They are if everything
// was answered, every name was valid and anvil is the one of the baseline.
// Otherwise the pass is repeated, or edge Dovecot is closed.
func (a *Agent) judgeKicks(ctx context.Context, p *apply, start string, seen kickEvidence) (kickResult, error) {
	answers := []struct {
		what string
		err  error
	}{{"who", seen.who}, {"process status", seen.before.err}, {"process status", seen.after.err}, {"proxyKick", seen.kick}}
	cause, open := "", false
	for _, answer := range answers {
		switch {
		case answer.err == nil:
		case errors.Is(answer.err, dovecotapi.ErrUnauthorized):
			// Every command is refused, stop too.
			a.blockKicks(causeKickKey)
			return kicksBlocked, nil
		case refusal(answer.err):
			if cause == "" {
				cause = answer.what + " refused by the doveadm API"
			}
		case errors.Is(answer.err, dovecotapi.ErrUnavailable) || answer.what == "proxyKick":
			open = true // not answered: the next pass sends it again
		case cause == "":
			cause = "session state unknown: " + answer.what
		}
	}
	restarted := seen.before.restarted || seen.after.restarted
	if cause == "" && seen.unknown {
		cause = causeKickName
	}
	if p.rec.Phase != PhaseObserved {
		// Another change of the set is open: only the Dovecot step may
		// change the record, so there is no close now.
		if cause != "" {
			a.blockKicks(cause)
			return kicksBlocked, nil
		}
		if restarted {
			a.kicks.answered = nil
			return kicksRetry, nil
		}
	}
	if cause == "" && restarted {
		cause = causeAnvilRestarted
	}
	switch {
	case errors.Is(seen.after.err, dovecotapi.ErrUnavailable):
		return kicksRetry, nil // a stop could not be sent either
	case cause != "":
		return a.closeForKicks(ctx, p, start, cause)
	case open:
		return kicksRetry, nil
	}
	return kicksConfirmed, nil
}

// closeForKicks is the forced close of an observed set because a kick cannot be
// confirmed. The restart of edge Dovecot ends every session.
func (a *Agent) closeForKicks(ctx context.Context, p *apply, start, cause string) (kickResult, error) {
	d := p.closeGate(decision{act: actClose, start: start, cause: cause})
	if d.act == actClose {
		if p.rec.Start != start {
			// An earlier restart must not count as the proof of this close.
			p.rec.Start, p.rec.AnvilPID = start, 0
		}
		if err := p.closeLoaded(ctx, d); err != nil {
			return kicksRetry, err
		}
		if p.ended {
			return kicksClosed, nil
		}
		if p.rec.Phase == PhaseCloseSent {
			cause = causeKickClose
		} else if p.mem.status.Cause == causeCloseRefused {
			d.act = actRefused
		} else {
			return kicksRetry, nil // Dovecot is starting or unreachable: no stop was sent
		}
	}
	if d.act == actRefused {
		cause = causeCloseRefused
	}
	a.blockKicks(cause)
	return kicksBlocked, nil
}

// blockKicks records why revoked sessions may still be open. The answered
// kicks no longer count: anvil's table may have been lost.
func (a *Agent) blockKicks(cause string) {
	if a.kicks.cause != cause {
		a.log().Error("revocation: the kicks could not be confirmed", "cause", cause)
	}
	a.kicks.answered, a.kicks.cause = nil, cause
}

// anvilNow asks for anvil's pid and compares it with the baseline. For an
// observed record that is the Dovecot step's own comparison. While another
// change of the set is open, the record stays as it is, and a new S counts as a
// restart too.
func (p *apply) anvilNow(ctx context.Context, start string) (procState, error) {
	if p.rec.Phase == PhaseObserved {
		return p.processes(ctx, start)
	}
	st := p.askProcesses(ctx)
	st.restarted = st.err == nil && (start != p.rec.Start || st.anvil != p.rec.AnvilPID)
	return st, nil
}

// kickCause is why the edge is unhealthy because of revoked sessions, or "".
// The times are journaled, so an agent restart does not start them again.
func (a *Agent) kickCause(r *Revocation) string {
	if r == nil || r.KickSet == "" {
		return ""
	}
	if a.kicks.cause != "" {
		return a.kicks.cause
	}
	late := func(since int64, limit time.Duration) bool {
		return since > 0 && a.now().Sub(time.Unix(since, 0)) >= limit
	}
	if late(r.WaitingSince, kickOverdue) || late(r.ClosingSince, kickSpacing+kickOverdue) {
		return causeKickOverdue
	}
	return ""
}

// openDovecot opens a Dovecot volume with its record. The API key is the one on
// the pointer, else the one in memory (design 9). A pointer with another key
// than the one held is a foreign write.
func (a *Agent) openDovecot(v Volume) (*apply, error) {
	vol, err := dovecotset.Open(a.cfg.Volumes[v], dovecotRole(v))
	if err != nil {
		return nil, ErrRecovery
	}
	mem := a.memory(v)
	raw, err := vol.ReadPointer()
	if err == nil && (mem.key == "" || mem.key == raw.APIKey) {
		mem.key = raw.APIKey
	} else if !errors.Is(err, fs.ErrNotExist) {
		_ = vol.Close()
		return nil, ErrRecovery
	}
	rec, has := a.journal.State().Dovecot[v]
	return &apply{a: a, v: v, role: dovecotRole(v), vol: vol, mem: mem, rec: rec, has: has}, nil
}
