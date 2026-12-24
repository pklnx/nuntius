package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/pki"
)

// Need-driven reloads of the edge (plan of pklnx/nuntius#40, designs 4, 6 and
// 7, with its amendment for the forced close). At most one old generation may
// stay after a reload. A normal reload waits for it to drain; a need reload
// kicks its sessions right before the reload. When the old generation cannot
// be identified or kicked, the agent ends edge Dovecot with doveadm stop, and
// the restart loads the new set (maintainer, Q3 (c)). It never reloads
// without a kick and never kicks everything.

const (
	// needExpiry is how long before its end a loaded leaf is a need.
	needExpiry = 72 * time.Hour
	// kickBound bounds the kick phase, and kickIPs is the number of distinct
	// addresses above which it kicks by username only (bounded calls).
	kickBound = 10 * time.Second
	kickIPs   = 20
	// remnantBound bounds the check after a need reload.
	remnantBound = 10 * time.Second
	// The first closeQuick forced closes are at least closeSpacing apart,
	// every later one closeSlowSpacing, whatever the cause. The count starts
	// again after closeReset without one, or when edge Dovecot restarts
	// without the agent's doing (seeStart).
	closeQuick       = 3
	closeSpacing     = 60 * time.Second
	closeSlowSpacing = time.Hour
	closeReset       = 24 * time.Hour
	// closeOutage is how long the outage may take to show, closeReturn how
	// long Dovecot may take to come back after it, closePoll the poll
	// between.
	closeOutage = 10 * time.Second
	closeReturn = 60 * time.Second
	closePoll   = 100 * time.Millisecond
	// closeRetry is how long a refused stop waits under the same S.
	closeRetry = time.Hour
	// probeUser names nobody: the address grammar needs an "@".
	probeUser = "nuntius-probe"

	causeCloseRefused  = "forced close refused: stop not allowed"
	causeCloseLost     = "edge Dovecot did not return after the forced close: check the restart policy"
	causeCloseNoEffect = "the forced close had no effect: old sessions may still be open"
	causeCloseSlow     = "forced closes are limited to one per hour"

	// needPublic and needFirst only load a certificate (onlyLoads): they end when
	// the new set is loaded, whatever old sessions are left then.
	needPublic = "the loaded public certificate ends within 72 h and a newer one waits"
	needFirst  = "no public certificate is loaded and one waits"
)

func onlyLoads(need string) bool { return need == needPublic || need == needFirst }

// needInput is what the latest accepted G says about the edge's trust: the
// service anchor, the store-client anchor and its revocation list. server is the
// public certificate the edge holds, nil without one.
type needInput struct {
	service, issuer *x509.Certificate
	list            *pki.CRL
	server          *x509.Certificate
}

// signal returns the need signal that holds for the loaded edge set (design
// 7), or "". A list without the loaded serial, a new key or a changed
// template is none.
func (n *needInput) signal(loaded dovecotset.Material, now time.Time) (string, error) {
	leaf, err := lastCertificate(loaded.ClientPEM)
	if err != nil {
		return "", err
	}
	anchor, err := lastCertificate(loaded.TrustPEM)
	if err != nil {
		return "", err
	}
	issued := leaf.CheckSignatureFrom(n.issuer) == nil
	switch {
	case !bytes.Equal(anchor.Raw, n.service.Raw):
		return "the service anchor changed", nil
	case !issued:
		return "the store-client anchor changed", nil
	case n.list != nil && n.list.IsRevoked(leaf.SerialNumber):
		return "the loaded leaf is revoked", nil
	case !leaf.NotAfter.After(now.Add(needExpiry)):
		return "the loaded leaf expires within 72 h", nil
	}
	// The maintainer's 72-hour rule (pklnx/nuntius#101). Only a certificate that
	// ends later and is good now is worth a session, so the need is over once it
	// is loaded.
	if n.server == nil || now.Before(n.server.NotBefore) || !now.Before(n.server.NotAfter) {
		return "", nil
	}
	// Without a certificate nobody can log in from outside, so an open session,
	// which can only be from before the last one was dropped or from inside, does
	// not hold the first one back (pklnx/nuntius#5).
	if len(loaded.ServerPEM) == 0 {
		return needFirst, nil
	}
	public, err := firstCertificate(loaded.ServerPEM)
	if err != nil {
		return "", err
	}
	if n.server.NotAfter.After(public.NotAfter) && endsSoon(public, now) {
		return needPublic, nil
	}
	return "", nil
}

// endsSoon: the certificate has ended or ends within 72 h.
func endsSoon(c *x509.Certificate, now time.Time) bool { return !c.NotAfter.After(now.Add(needExpiry)) }

func lastCertificate(raw []byte) (*x509.Certificate, error) {
	certs := certificateBlocks(raw)
	if len(certs) == 0 {
		return nil, ErrRecovery
	}
	return parseCertificate(certs[len(certs)-1])
}

func firstCertificate(raw []byte) (*x509.Certificate, error) {
	certs := certificateBlocks(raw)
	if len(certs) == 0 {
		return nil, ErrRecovery
	}
	return parseCertificate(certs[0])
}

func parseCertificate(der []byte) (*x509.Certificate, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, ErrRecovery
	}
	return c, nil
}

// certificateBlocks are the DER bytes of the certificates in raw, in order.
func certificateBlocks(raw []byte) (out [][]byte) {
	for b, rest := pem.Decode(raw); b != nil; b, rest = pem.Decode(rest) {
		if b.Type == "CERTIFICATE" {
			out = append(out, b.Bytes)
		}
	}
	return out
}

// needSignal judges the set Dovecot has loaded; 0 is none. A signal is logged
// when it first holds.
func (p *apply) needSignal(set uint64) (string, error) {
	if p.needs == nil || set == 0 {
		return "", nil
	}
	m, err := p.vol.ReadSet(set)
	if err != nil {
		return "", ErrRecovery
	}
	need, err := p.needs.signal(m, p.a.now())
	if err != nil {
		return "", err
	}
	if need != "" && need != p.mem.need {
		p.a.log().Warn("dovecot: the loaded set must be replaced; its next reload does not wait for old sessions", "volume", p.v, "need", need)
	}
	p.mem.need = need
	return need, nil
}

// action is what a need reload does next.
type action int

const (
	// actWait: nothing now; the next pass decides again.
	actWait action = iota
	// actRefused: the API refuses what the reload needs; the pointer goes
	// back to the loaded set.
	actRefused
	// actKick: kick the old sessions, then reload.
	actKick
	// actClose: the forced close.
	actClose
	// actObserve: the remnant check is done.
	actObserve
)

type decision struct {
	act   action
	state sessionState
	start string
	cause string
	kicks bool // a forced close for revoked sessions, not for a need reload
}

// needDecision is the need reload's decision of steps 1 and 7 (design 6 as
// amended). Old sessions and the reload spacing do not hold it back.
func (p *apply) needDecision(ctx context.Context) (decision, error) {
	start, ok := p.currentStart(ctx)
	if !ok {
		return decision{}, nil
	}
	st, err := p.classifySessions(ctx, start)
	if err != nil {
		return decision{}, err
	}
	if p.mem.persistent != "" && p.mem.persistentKind == kindReload {
		p.set(DovecotApplyFailed, p.mem.persistent, false)
		return decision{act: actRefused}, nil
	}
	d := decision{act: actKick, state: st, start: start}
	switch {
	case refusal(st.err):
		p.stateRefused(st.cause, st.err, start)
		if errors.Is(st.err, dovecotapi.ErrUnauthorized) {
			return decision{act: actRefused}, nil
		}
		d.act, d.cause = actClose, p.mem.persistent
	case errors.Is(st.err, dovecotapi.ErrUnavailable):
		p.set(DovecotPending, "doveadm API unreachable", false)
		return decision{}, nil
	case st.restarted:
		// Kicks go through anvil's table, which the restart emptied.
		d.act, d.cause = actClose, causeAnvilRestarted
	case st.err != nil || st.noIP:
		d.act, d.cause = actClose, "session state unknown: "+st.cause
	case p.mem.persistent != "" && p.mem.persistentKind == kindKick && (!onlyLoads(p.mem.need) || len(st.old) > 0):
		// The public certificate alone asks for no close while nothing has to be
		// kicked: a plain reload loads it.
		d.act, d.cause = actClose, p.mem.persistent
	}
	return p.closeGate(d), nil
}

// closeGate holds a forced close back: after a refused stop until S changes or
// an hour has passed, and by the bound of the closes. In the hourly step the
// cause names the time of the next try.
func (p *apply) closeGate(d decision) decision {
	if d.act != actClose {
		return d
	}
	if at := p.mem.closeRefusedAt; !at.IsZero() && (d.start == "" || d.start == p.mem.closeRefusedS) && p.a.now().Sub(at) < closeRetry {
		p.set(DovecotApplyFailed, causeCloseRefused, false)
		d.act = actRefused
	} else if p.rec.CloseCount >= closeQuick && p.closedWithin(closeSlowSpacing) {
		next := time.Unix(p.rec.CloseAt, 0).Add(closeSlowSpacing).UTC().Format("15:04 UTC")
		d.act, d.cause = actWait, d.cause+"; "+causeCloseSlow+", next at "+next
		p.set(DovecotDeferred, d.cause, false)
	} else if p.closedWithin(closeSpacing) {
		p.set(DovecotDeferred, "forced closes are at least 60 s apart", false)
		d.act = actWait
	}
	return d
}

// closedWithin tells whether the last forced close is less than d ago. A
// close in the future is a clock that was set back, not a recent close.
func (p *apply) closedWithin(d time.Duration) bool {
	age := p.a.now().Sub(time.Unix(p.rec.CloseAt, 0))
	return p.rec.CloseAt != 0 && age >= 0 && age < d
}

// kickOld kicks the old sessions of a decision. A refused proxyKick turns it
// into a forced close.
func (p *apply) kickOld(ctx context.Context, d decision) (decision, error) {
	if len(d.state.old) == 0 {
		return d, nil
	}
	err := p.kick(ctx, d.state.old, p.a.now().Add(kickBound))
	if e := p.a.step(p.v, "kicked"); e != nil {
		return d, e
	}
	switch {
	case errors.Is(err, dovecotapi.ErrUnauthorized):
		p.kickRefused(err, d.start)
		d.act = actRefused
	case err != nil:
		p.kickRefused(err, d.start)
		d.act, d.cause = actClose, p.mem.persistent
		d = p.closeGate(d)
	}
	return d, nil
}

// snapshot runs after the kicks, right before the reload: it takes the login
// pids of the generation the reload replaces and looks at anvil again. An
// anvil that restarted during the kicks had an empty table for the rest of
// them, so the reload would keep sessions nobody can see; a snapshot that
// cannot tell counts the same. An unreachable API is no answer: as in
// needDecision the next pass decides again, and no stop could be sent either.
func (p *apply) snapshot(ctx context.Context, d decision) (decision, error) {
	st, err := p.processes(ctx, d.start)
	if err != nil {
		return d, err
	}
	switch {
	case refusal(st.err):
		p.stateRefused(st.cause, st.err, d.start)
		d.act, d.cause = actClose, p.mem.persistent
		if errors.Is(st.err, dovecotapi.ErrUnauthorized) {
			d.act = actRefused
		}
	case errors.Is(st.err, dovecotapi.ErrUnavailable):
		p.set(DovecotPending, "doveadm API unreachable", false)
		d.act = actWait
	case st.err != nil:
		d.act, d.cause = actClose, "session state unknown after the kicks: "+st.cause
	case st.restarted:
		d.act, d.cause = actClose, causeAnvilRestarted
	}
	p.rec.ReloadPIDs = st.logins[:min(len(st.logins), MaxReloadPIDs)]
	return p.closeGate(d), nil
}

func (p *apply) kickRefused(err error, start string) {
	if errors.Is(err, dovecotapi.ErrUnauthorized) {
		p.stateRefused("proxyKick", err, start)
		return
	}
	p.persistent(kindKick, "proxyKick refused by the doveadm API ("+errText(err)+"): a need reload is a forced close until it is allowed", start)
}

// kick ends the given sessions until the deadline. Only a refusal is an
// error: after any other failure, or at the deadline, the caller goes on and
// the remnant check catches what is left.
func (p *apply) kick(ctx context.Context, old []dovecotapi.Session, deadline time.Time) error {
	calls := kickCalls(old)
	kicked := 0
	for _, r := range p.sendKicks(ctx, calls, deadline) {
		if refusal(r.err) {
			return r.err
		}
		kicked += r.kicked
	}
	p.a.log().Info("dovecot: kicked old sessions", "volume", p.v, "sessions", len(old), "calls", len(calls), "kicked", kicked)
	return nil
}

// kickAnswer is the answer of one proxyKick.
type kickAnswer struct {
	kicked int
	err    error
}

// errNotSent stands for a kick the deadline or an earlier refusal held back.
var errNotSent = errors.New("the kick was not sent")

// sendKicks sends the calls until the deadline or the first refusal, and
// returns the answer of every call.
func (p *apply) sendKicks(ctx context.Context, calls []kickCall, deadline time.Time) []kickAnswer {
	ctx, cancel := context.WithTimeout(ctx, max(0, deadline.Sub(p.a.now())))
	defer cancel()
	out := make([]kickAnswer, len(calls))
	for i := range out {
		out[i].err = errNotSent
	}
	for i, c := range calls {
		if !p.a.now().Before(deadline) {
			p.a.log().Warn("dovecot: the kicks did not finish in time", "volume", p.v, "calls", len(calls), "left", len(calls)-i)
			break
		}
		n, err := p.api.ProxyKick(ctx, c.users, c.ip)
		out[i] = kickAnswer{n, err}
		if refusal(err) {
			break
		}
		if err != nil {
			p.a.log().Warn("dovecot: a kick failed", "volume", p.v, "error", err)
		}
	}
	return out
}

// kickCall is one proxyKick: users from ip, all of ip, or users from anywhere.
type kickCall struct {
	users []string
	ip    netip.Addr
}

// kickCalls builds the calls for the old sessions: one mask of (users, IP) per
// address, so the users' sessions from other addresses survive. Every name is
// checked against the address grammar first; an address with a name outside
// it is kicked alone. Above kickIPs addresses the names go without addresses.
func kickCalls(old []dovecotapi.Session) []kickCall {
	byIP := map[netip.Addr][]string{}
	alone := map[netip.Addr]bool{}
	var ips []netip.Addr
	var all []string
	for _, s := range old {
		if !s.IP.IsValid() {
			continue
		}
		if _, ok := byIP[s.IP]; !ok {
			byIP[s.IP] = nil
			ips = append(ips, s.IP)
		}
		if !edgereplica.ValidMailboxAddress(s.Username) {
			alone[s.IP] = true
			continue
		}
		byIP[s.IP] = append(byIP[s.IP], s.Username)
		all = append(all, s.Username)
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	var out []kickCall
	batches := func(users []string, ip netip.Addr) {
		slices.Sort(users)
		for b := range slices.Chunk(slices.Compact(users), dovecotapi.MaxKickBatch) {
			out = append(out, kickCall{b, ip})
		}
	}
	if len(ips) > kickIPs {
		batches(all, netip.Addr{})
	}
	for _, ip := range ips {
		switch {
		case alone[ip]:
			out = append(out, kickCall{ip: ip})
		case len(ips) <= kickIPs:
			batches(byIP[ip], ip)
		}
	}
	return out
}

// loadedTarget is the target's marker seen: after a need reload under the same
// S the remnant check runs before the record is observed.
func (p *apply) loadedTarget(ctx context.Context, g dovecotapi.Greeting) error {
	newStart := g.Start != p.rec.Start
	if p.rec.Phase == PhaseReloadSent && !newStart && p.rec.Set != p.rec.Previous {
		need, err := p.needSignal(p.rec.Previous)
		if err != nil {
			return err
		}
		if need != "" && !onlyLoads(need) {
			d, err := p.remnants(ctx)
			switch {
			case err != nil || d.act == actWait:
				// Not observed: the next pass checks again.
				return err
			case d.act == actClose:
				return p.closeLoaded(ctx, d)
			}
			if d.act == actObserve {
				p.rec.CloseNeed = false // the kicks and the reload did what an earlier close did not
			}
		}
	}
	return p.observed(g, newStart)
}

// remnants is step 9: a session whose login pid is neither one of the
// generation the reload replaced (reload_pids) nor a current one was missed
// by the kick. It is kicked once more; what is left at the bound is logged.
// who proves nothing unless anvil is the one of the baseline: another one has
// lost its table, so the check ends in a forced close (Q3 (c)). So does an
// anvil that cannot be compared until the bound; if the API is unreachable, the
// record is not observed and the next pass checks again. When only who fails,
// the kicks before the reload still count (snapshot): that is logged.
func (p *apply) remnants(ctx context.Context) (decision, error) {
	lost := decision{act: actClose, start: p.rec.Start, cause: causeAnvilRestarted + " (seen after the reload)"}
	// unknown closes too. While a refused stop holds the close back, the set is
	// observed with nothing else to show for the missing check (an anvil
	// restart logs its own ERROR and is unhealthy), so that is logged.
	unknown := func(cause string, err error) decision {
		lost.cause = cause
		d := p.closeGate(lost)
		if d.act == actRefused {
			p.a.log().Error(remnantsUnchecked, "volume", p.v, "cause", cause+"; "+causeCloseRefused, "error", err)
		}
		return d
	}
	if p.rec.AnvilPID == 0 && p.unmarkedAnvil == 0 {
		// Decided without an S and resumed: no baseline to compare with.
		return unknown("no anvil baseline after the reload", nil), nil
	}
	deadline := p.a.now().Add(remnantBound)
	kicked := false
	for {
		st, err := p.classifySessions(ctx, p.rec.Start)
		if err != nil {
			return decision{}, err
		}
		if st.restarted {
			return p.closeGate(lost), nil
		}
		left := slices.DeleteFunc(st.old, func(s dovecotapi.Session) bool { return slices.Contains(p.rec.ReloadPIDs, s.PID) })
		if st.err == nil && len(left) == 0 {
			return decision{act: actObserve}, nil
		}
		if st.err == nil && !kicked {
			kicked = true
			if kerr := p.kick(ctx, left, deadline); kerr != nil {
				p.a.log().Error("dovecot: the remnant kick was refused", "volume", p.v, "error", kerr)
			}
			if e := p.a.step(p.v, "remnant"); e != nil {
				return decision{}, e
			}
		}
		if refusal(st.err) || !p.a.now().Before(deadline) {
			switch {
			case errors.Is(st.procErr, dovecotapi.ErrUnavailable):
				p.set(DovecotPending, "doveadm API unreachable: the check after the reload is open", false)
				return decision{}, nil
			case st.procErr != nil:
				return unknown("session state unknown after the reload", st.procErr), nil //nolint:nilerr // an API failure is part of the state, not an error of the pass.
			case st.err != nil:
				p.a.log().Error(remnantsUnchecked, "volume", p.v, "cause", st.cause, "error", st.err)
			default:
				p.a.log().Error("dovecot: sessions of an old generation are left after the reload", "volume", p.v, "sessions", len(left))
			}
			return decision{act: actObserve}, nil
		}
		if e := p.a.wait(ctx, markerPoll); e != nil {
			return decision{}, e
		}
	}
}

const remnantsUnchecked = "dovecot: remnants of an old generation could not be checked"

// closeLoaded is the forced close of a set that is loaded already. Its marker
// is there and proves nothing, so the pointer names the same set with a new
// marker, and the loaded one is the previous.
func (p *apply) closeLoaded(ctx context.Context, d decision) error {
	g, err := p.a.greeting(ctx, p.v)
	if p.classify(g, err) == outTarget && d.start != "" && g.Start != d.start {
		p.ended = true // a restart since the decision: every session is gone
		return p.observed(g, true)
	}
	marker, err := dovecotset.NewMarker()
	if err != nil {
		return ErrRecovery
	}
	p.rec.Previous, p.rec.PreviousMarker, p.rec.Marker = p.rec.Set, p.rec.Marker, marker
	return p.forcedClose(ctx, d)
}

// closeAgain repeats a forced close without effect once its set is loaded, also
// one that never ran because the agent ended before the stop. No need signal is
// left for it, so nothing else would. The close of a need reload is repeated
// until S changes; one for revoked sessions only while anvil is not the one of
// the baseline, because the kick pass repeats it itself. Until then the role is
// unhealthy.
func (p *apply) closeAgain(ctx context.Context) error {
	d := decision{act: actClose, start: p.rec.Start, cause: causeAnvilRestarted}
	switch {
	case !p.rec.CloseOpen:
		return nil
	case p.rec.Marker == p.rec.PreviousMarker && p.mem.anvilS != "" && p.mem.anvilS == p.rec.Start:
		d.kicks = !p.rec.CloseNeed
	case p.rec.CloseNeed:
		d.cause = causeCloseNoEffect
	default:
		return nil
	}
	d = p.closeGate(d)
	if d.act != actClose {
		return nil
	}
	return p.closeLoaded(ctx, d)
}

// forcedClose ends edge Dovecot with doveadm stop. The pointer already names
// the target, so the container's restart loads it: the restart is the reload.
// The record says close_sent before the call, and the agent sends no reload in
// close_sent. No stop goes to a Dovecot that gives neither a greeting nor an
// answer of its API.
func (p *apply) forcedClose(ctx context.Context, d decision) error {
	g, gerr := p.a.greeting(ctx, p.v)
	o := p.classify(g, gerr)
	up := true
	if o == outNone && d.start == "" {
		up, _ = p.apiState(ctx)
	}
	switch {
	case !up, o == outNone && d.start != "", gerr == nil && d.start == "":
		// Unreachable, or the greeting went or came since the decision: the
		// next pass decides again.
		p.set(DovecotPending, "Dovecot is starting or unreachable", false)
		return nil
	case o == outTarget:
		return p.loadedTarget(ctx, g)
	}
	p.seeStart(g.Start)
	last, now := p.rec.CloseLog, p.a.now()
	count := last.CloseCount
	if now.Sub(time.Unix(last.CloseAt, 0)) >= closeReset {
		count = 0
	}
	p.rec.CloseLog = CloseLog{CloseAt: now.Unix(), CloseCount: count + 1, CloseStart: g.Start, CloseOpen: true, CloseNeed: last.CloseNeed || !d.kicks && !onlyLoads(p.mem.need)}
	p.rec.Phase, p.rec.ReloadPIDs = PhaseCloseSent, nil
	if err := p.save(); err != nil {
		return err
	}
	if err := p.a.step(p.v, PhaseCloseSent); err != nil {
		return err
	}
	if p.rec.Set == p.rec.Previous {
		// closeLoaded: the journal knows the new marker first, so a crash
		// in between resumes the close.
		if err := p.writePointer(p.rec.Set, p.rec.Marker); err != nil {
			return err
		}
		if err := p.a.step(p.v, "close-pointer"); err != nil {
			return err
		}
	}
	p.a.log().Error("dovecot: forced close: every session of the edge ends and its Dovecot restarts", "volume", p.v, "cause", d.cause)
	err := p.api.Stop(ctx)
	if refusal(err) {
		return p.closeRefused(d, last, err)
	}
	if p.rec.CloseCount == closeQuick {
		p.a.log().Error("dovecot: "+causeCloseSlow, "volume", p.v)
	}
	// A dropped connection, a timeout and an answer all count as sent.
	if err := p.a.step(p.v, "stop-sent"); err != nil {
		return err
	}
	return p.awaitClose(ctx)
}

// closeRefused puts the pointer and the count back: a refused stop is none.
func (p *apply) closeRefused(d decision, last CloseLog, err error) error {
	p.mem.closeRefusedAt, p.mem.closeRefusedS = p.a.now(), d.start
	p.a.log().Error("dovecot: "+causeCloseRefused, "volume", p.v, "error", errText(err), "cause", d.cause)
	seen := p.rec.CloseStart != ""
	p.rec.CloseLog = last
	if err := p.undoClose(seen); err != nil {
		return err
	}
	p.set(DovecotApplyFailed, causeCloseRefused, false)
	return nil
}

// undoClose rolls the pointer back without a reload: a reload without a kick
// is not allowed, so the loaded set stays. Without a greeting (seen is false)
// nobody knows which one that is: an earlier reload or a restart may have loaded
// the target unseen. Then the record keeps both markers and the probe decides
// once there is a greeting; until then it neither reloads nor stops.
func (p *apply) undoClose(seen bool) error {
	if !seen || p.rec.Marker == p.rec.PreviousMarker {
		p.rec.Phase = PhasePointerWritten
		return p.save()
	}
	return p.deferralRollback()
}

// awaitClose polls until the forced close is judged, at most until Dovecot is
// overdue.
func (p *apply) awaitClose(ctx context.Context) error {
	for {
		if judged, err := p.judgeClose(ctx); err != nil || judged {
			return err
		}
		if !p.closedWithin(closeOutage + closeReturn) {
			p.closeLost()
			return nil
		}
		if err := p.a.wait(ctx, closePoll); err != nil {
			return err
		}
	}
}

// resumeClose judges a forced close that an earlier pass or agent began. It
// never sends the stop again: that is a new forced close under the bound.
func (p *apply) resumeClose(ctx context.Context) error {
	if judged, err := p.judgeClose(ctx); err != nil || judged {
		return err
	}
	if p.closedWithin(closeOutage + closeReturn) {
		p.set(DovecotPending, "waiting for edge Dovecot after the forced close", false)
	} else {
		p.closeLost()
	}
	return nil
}

// judgeClose decides what a stop did; false means that it is too early. All
// sessions from before the stop are gone if S is another one than right before
// it (every start makes its own, nuntius-dovecot-start), or if the API socket
// was refused or gone since: Dovecot's master holds it. No login process can
// answer the greeting or reach the socket. No greeting, a timeout, a full
// socket and the target's marker under the same S prove nothing: an earlier
// reload may have loaded the pointer.
func (p *apply) judgeClose(ctx context.Context) (bool, error) {
	// The API first: after an outage its answer comes from the new Dovecot,
	// and then so does the greeting.
	up, gone := p.apiState(ctx)
	if gone {
		p.mem.closeDown = p.rec.CloseAt
	}
	down := p.mem.closeDown == p.rec.CloseAt
	g, gerr := p.a.greeting(ctx, p.v)
	o := p.classify(g, gerr)
	restarted := gerr == nil && p.rec.CloseStart != "" && g.Start != p.rec.CloseStart
	switch {
	case !restarted && !up && (down || o == outNone):
		return false, nil // unreachable, or still ending
	case restarted || down:
		if o == outNone && p.closedWithin(closeOutage+closeReturn) {
			return false, nil // starting
		}
		return true, p.closed(ctx, g, gerr)
	case p.closedWithin(closeOutage):
		return false, nil
	}
	return true, p.closeFailed(ctx, g, gerr)
}

// apiState tells whether the doveadm API answers at all, a refusal included,
// and whether its socket is refused or gone. It judges no sessions, and until
// the close is judged no decision uses anvil's pid, so the answer is not
// compared.
func (p *apply) apiState(ctx context.Context) (up, gone bool) {
	_, err := p.api.ProcessStatus(ctx, []string{anvilService})
	return !errors.Is(err, dovecotapi.ErrUnavailable), socketGone(err)
}

// socketGone reports whether Dovecot does not hold its API socket: then it has
// ended. No other missing answer shows that, a timeout or a full socket least.
func socketGone(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT)
}

func (p *apply) closeLost() {
	if p.mem.closeLost != p.rec.CloseAt {
		p.a.log().Error("dovecot: "+causeCloseLost, "volume", p.v)
	}
	p.mem.closeLost = p.rec.CloseAt
	p.set(DovecotApplyFailed, causeCloseLost, false)
}

// closed is a proven forced close, whatever Dovecot shows now. Every session
// and every process is gone, so the baseline starts again even when the pids
// repeat; the persistent causes are probed again. Another marker than the target's is then
// the probe's matter.
func (p *apply) closed(ctx context.Context, g dovecotapi.Greeting, gerr error) error {
	p.a.log().Warn("dovecot: the forced close is done: every session from before it has ended", "volume", p.v)
	p.ended = true
	p.mem.persistent, p.mem.persistentS, p.mem.probedS, p.mem.anvilS = "", "", "", ""
	p.mem.closeRefusedAt, p.mem.closeRefusedS = time.Time{}, ""
	p.mem.lastReload = p.a.now()
	o := p.classify(g, gerr)
	p.seeStart(g.Start)
	if gerr == nil {
		p.rec.CloseOpen, p.rec.CloseNeed = false, false // also if S repeats
	}
	if o == outTarget {
		return p.observed(g, true)
	}
	p.rec.AnvilPID, p.unmarkedAnvil = 0, 0
	p.rec.Phase = PhasePointerWritten
	if err := p.save(); err != nil {
		return err
	}
	switch {
	case gerr != nil:
		p.set(DovecotPending, p.noMarker(), false)
		return nil //nolint:nilerr // a missing marker is a state, not an error of the pass.
	case o == outOther:
		return p.foreign()
	}
	return p.probe(ctx)
}

// closeFailed is a stop without proof: the old sessions may be open. The
// pointer goes back as after a refused stop, and the next stop waits for its
// time.
func (p *apply) closeFailed(ctx context.Context, g dovecotapi.Greeting, gerr error) error {
	p.noEffect = true
	cause := causeCloseNoEffect
	if gerr != nil {
		cause += "; " + p.noMarker()
	}
	p.a.log().Error("dovecot: "+cause, "volume", p.v)
	var err error
	switch o := p.classify(g, gerr); {
	case o == outTarget:
		// The set is loaded all the same: by an earlier reload, or unseen while
		// there was no greeting. It has no previous one to go back to, which
		// is also how closeAgain knows a close without effect.
		p.rec.Previous, p.rec.PreviousMarker = p.rec.Set, p.rec.Marker
		err = p.observed(g, g.Start != p.rec.Start)
	case o == outFailed:
		err = p.commitForward(ctx)
	case o == outOther && gerr == nil:
		return p.foreign()
	default:
		err = p.undoClose(gerr == nil)
	}
	if err != nil {
		return err
	}
	p.set(DovecotApplyFailed, cause, false)
	return nil
}
