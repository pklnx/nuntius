package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/edge"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
)

// Options injects time and local fixture transports, never wire-selected targets.
type Options struct {
	Now     func() time.Time
	Wait    func(context.Context, time.Duration) error
	Jitter  func() time.Duration
	Dial    func(context.Context, string, string) (net.Conn, error)
	Observe func(context.Context, string) (gate.Status, error)
	// EdgeStatus replaces the reader of nuntius-edge's status socket, Banner
	// the SMTP (Postfix) or IMAP (a Dovecot volume) banner probe.
	EdgeStatus func(context.Context, string) (edge.Status, error)
	Banner     func(context.Context, Volume) error
	Result     func(error)
	// DovecotAPI and Greeting replace the doveadm socket client and the LMTP
	// greeting probe of a Dovecot volume (local fixtures only).
	DovecotAPI func(Volume, string) (DovecotAPI, error)
	Greeting   func(context.Context, Volume) (dovecotapi.Greeting, error)
	// LMTP replaces the connection to the edge's Dovecot for released mail.
	LMTP func(context.Context) (net.Conn, error)
	// Log receives the apply's WARN and ERROR lines; nil discards them.
	Log *slog.Logger
}

// Agent owns all handles and reconciles sequentially. Only Run or one caller of
// Reconcile may operate an instance; Open takes exclusive durable writer locks.
type Agent struct {
	cfg       Config
	opt       Options
	id        *identity
	journal   *Journal
	staging   *privatefile.Dir
	transport *transport
	now       func() time.Time
	reconcile sync.Mutex
	dovecot   map[Volume]*dovecotMemory
	// reports is what control last accepted per role; edgeWarned keeps a
	// contradicting nuntius-edge from being logged on every pass.
	reports    map[string]*roleMemory
	edgeWarned bool
	// routeWarned is the last logged reason for refusing the edge's routes.
	routeWarned string
	// unconfigured says what the operator must set before the agent can join;
	// until then every pass only waits. noticed is the last logged notice.
	unconfigured, noticed string
	// passed is when the last pass ended (health.go).
	passed atomic.Pointer[time.Time]
	// send posts one report; tests replace it to lose requests and answers.
	send func(context.Context, agentprotocol.StatusRequest) error
	// pendingSeen holds, per key kind, the digest of a pending key whose leaf
	// a validated publication carried: its CSR is not posted again until the
	// agent restarts (pklnx/nuntius#40, design 8).
	pendingSeen map[string]string
	// postfixFiles is the compiled file list of the Postfix volume; tests
	// put a fixture list here.
	postfixFiles []postfixFile
	postfix      postfixMemory
	tls          tlsMemory
	kicks        kickMemory
	// filterOffered: the last manifest had the filter's bundle. filterWarned are
	// the last logged causes of the filter and of the way to it, and askAgain is
	// when a certificate for them is asked for again after a failure.
	filterOffered bool
	filterWarned  map[string]string
	askAgain      map[string]time.Time
	// bansWarned is the last logged cause that stops the exchange of bans.
	bansWarned string
	mailStatus mailStatusMemory
	refused    refusedMemory
	lmtpTimes  *lmtpTimes // nil in production
	// hook is the unexported crash hook of the writers, the Dovecot apply and
	// the report; nil in production.
	hook func(Volume, string) error
}

// Open locks the private identity and staging volumes and recovers durable state.
func Open(cfg Config, opt Options) (*Agent, error) {
	if e := cfg.checkPlaces(); e != nil {
		return nil, e
	}
	if e := cfg.checkOldVolumes(); e != nil {
		return nil, e
	}
	id, e := openIdentity(cfg.IdentityDir)
	if e != nil {
		return nil, e
	}
	log := opt.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	cfg, wait, e := id.settle(cfg, log)
	if e != nil {
		_ = id.dir.Close()
		return nil, e
	}
	a := &Agent{cfg: cfg, opt: opt, id: id, now: opt.Now, unconfigured: wait, postfixFiles: postfixFiles}
	if a.now == nil {
		a.now = time.Now
	}
	stage, e := privatefile.Open(cfg.StagingDir)
	if e != nil {
		_ = id.dir.Close()
		return nil, ErrRecovery
	}
	a.staging = stage
	if stage.Lock() != nil || a.checkStaging() != nil {
		_ = a.Close()
		return nil, ErrRecovery
	}
	a.transport = &transport{cfg: cfg, id: id, now: a.now, dial: opt.Dial}
	a.send = a.postStatus
	a.passEnded()
	if id.state.ServerID > 0 {
		if e = a.openJournal(); e != nil {
			_ = a.Close()
			return nil, e
		}
	}
	return a, nil
}
func (a *Agent) openJournal() error {
	j, e := OpenJournal(a.cfg.JournalDir, a.id.state.DeploymentID, a.id.state.ServerID)
	if e != nil {
		return e
	}
	a.journal = j
	if e = a.openPublicTLS(); e != nil {
		return e
	}
	receipts, e := trustReceipts(a.id.state.Trust)
	if e != nil {
		return e
	}
	if j.trustRegressed(receipts) {
		return j.rejectRollback()
	}
	s := j.State()
	s.Trust = receipts
	return j.Update(s)
}

// Close releases all private directory handles and single-writer locks.
func (a *Agent) Close() error {
	var errs []error
	if a.journal != nil {
		errs = append(errs, a.journal.Close())
	}
	if a.staging != nil {
		errs = append(errs, a.staging.Close())
	}
	if a.id != nil {
		errs = append(errs, a.id.dir.Close())
	}
	return errors.Join(errs...)
}

// Run retries bounded temporary failures. Ambiguous join and durable recovery
// failures stop; no automatic rejoin (the operator removes the agent's private
// volumes and gives it a new token), reset, or generation relabel exists.
func (a *Agent) Run(ctx context.Context) error {
	delay := 5 * time.Second
	for {
		err := a.Reconcile(ctx)
		a.passEnded()
		if a.opt.Result != nil {
			a.opt.Result(err)
		}
		if ctx.Err() != nil {
			return nil //nolint:nilerr // cancellation cleanly stops the daemon.
		}
		if errors.Is(err, ErrRecovery) || errors.Is(err, ErrJoinUnknown) {
			return err
		}
		if err == nil || errors.Is(err, ErrNotReady) {
			delay = 5 * time.Second
		} else {
			delay = min(delay*2, 60*time.Second)
		}
		wait := a.opt.Wait
		if wait == nil {
			wait = waitContext
		}
		jitter := time.Duration(rand.IntN(501)) * time.Millisecond // #nosec G404 -- non-security polling jitter.
		if a.opt.Jitter != nil {
			jitter = max(0, min(a.opt.Jitter(), 500*time.Millisecond))
		}
		if wait(ctx, min(delay+jitter, 60*time.Second)) != nil {
			return nil //nolint:nilerr // cancellation cleanly stops the daemon.
		}
	}
}
func waitContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Reconcile stages the complete exact manifest before any consumer write. A
// refused/mixed candidate leaves all active volumes unchanged.
func (a *Agent) Reconcile(ctx context.Context) (err error) {
	if !a.reconcile.TryLock() {
		return ErrNotReady
	}
	defer a.reconcile.Unlock()
	if a.id.state.ServerID == 0 {
		if a.unconfigured != "" {
			a.notice(slog.LevelWarn, a.unconfigured)
			return ErrNotReady
		}
		if e := a.transport.bootstrap(ctx); e != nil {
			switch {
			case errors.Is(e, ErrNotReady):
				a.notice(slog.LevelWarn, "not enrolled: give this server its token with \"nuntius agent token\"")
			case errors.Is(e, errTransport):
				a.notice(slog.LevelWarn, "not enrolled: control cannot be reached through this server's gate, or it is not the one of the token; the agent tries again")
			}
			return e
		}
		if e := a.openJournal(); e != nil {
			return e
		}
		a.log().Info("enrolled", "server_id", a.id.state.ServerID)
	}
	// After everything else, whatever the pass came to, and without a word in it. The
	// release of refused mail comes last: it can take minutes.
	defer func() {
		if !errors.Is(err, ErrRecovery) {
			a.refusedPass(ctx)
		}
	}()
	defer a.mailStatusPass(ctx)
	// Before anything that needs control: revoked sessions end without it.
	if e := a.kickPass(ctx); e != nil {
		return e
	}
	// Next to it, because an attack does not wait either. It changes nothing for
	// the rest of the pass, whatever happens.
	a.bansPass(ctx)
	// Before everything that needs a publication: a challenge has a deadline,
	// and it also ends without control.
	if e := a.publicTLSPass(ctx); e != nil {
		return e
	}
	e := a.publicationPass(ctx)
	if errors.Is(e, ErrControlRollback) {
		// Still the end of this agent; the next start goes on.
		e = errors.Join(e, a.heldCertificateStep(ctx))
	}
	return e
}

// publicationPass is the part of a pass that needs control's publication.
func (a *Agent) publicationPass(ctx context.Context) error {
	a.expiredNotice()
	if e := a.recoverExpired(ctx); e != nil {
		return e
	}
	if e := a.ensureCertificates(ctx); e != nil {
		return e
	}
	raw, e := a.manifest(ctx)
	if e != nil {
		return e
	}
	manifest, e := a.validateManifest(raw)
	if e != nil {
		return e
	}
	if e = a.clearStaging(); e != nil {
		return e
	}
	for _, b := range manifest.Bundles {
		if b.Kind == agentprotocol.KindFilter {
			continue // later and apart: it holds up no other role (filterStep)
		}
		if e = a.transport.fetch(ctx, b, manifest.Generation, a.staging); e != nil {
			return e
		}
	}
	return a.applyStaged(ctx, manifest)
}

// expiredNotice names an expired agent certificate. Control's gate refuses it,
// so the agent cannot renew it; it goes on trying, because the clock may be
// wrong.
func (a *Agent) expiredNotice() {
	k := a.id.key("agent")
	if k == nil {
		return
	}
	leaf, e := x509.ParseCertificate(k.Certificate)
	if e == nil && a.now().After(leaf.NotAfter) {
		a.notice(slog.LevelError, fmt.Sprintf("this server's certificate expired at %s by this server's clock, and control refuses it: if the clock is right, see \"Rejoin a server\" in docs/operations/agent.md", leaf.NotAfter.UTC().Format(time.RFC3339)))
	}
}

func (a *Agent) manifest(ctx context.Context) ([]byte, error) {
	return a.transport.small(ctx, false, [32]byte{}, nil, "GET", "/agent/v1/manifest", nil, agentprotocol.MaxManifest)
}

func (a *Agent) applyStaged(ctx context.Context, manifest agentprotocol.Manifest) error {
	c := &candidate{manifest: manifest, certificates: map[string][]byte{}, public: a.tls.record.Certificate}
	var e error
	// Reopen each pinned staging file, rehash, and use the producer/consumer
	// validators. Only small certificates, trust and routes survive each pass.
	for _, b := range manifest.Bundles {
		if b.Kind == agentprotocol.KindFilter {
			continue
		}
		if e = a.validateStaged(c, b); e != nil {
			return e
		}
	}
	if e = a.buildEgress(c); e != nil {
		return e
	}
	a.notice(slog.LevelInfo, "")
	if e = c.buildEdgeSet(a.now()); e != nil {
		return e
	}
	if e = a.buildPostfixSet(c); e != nil {
		return e
	}
	return a.applyCandidate(ctx, c)
}

// applyCandidate writes a validated candidate and reports. A gate that is not
// observed (ErrNotReady) and a failed Postfix write are reported too; every
// other error ends the pass without a report.
func (a *Agent) applyCandidate(ctx context.Context, c *candidate) error {
	c.observed = map[Volume]bool{}
	if e := a.preflightOutputs(); e != nil {
		return e
	}
	// Taken before the staged files retire.
	c.storeFiles = nil
	for _, f := range renderedFiles {
		if c.storeSet == nil || f.volume != StoreDovecot || f.obsolete {
			continue
		}
		staged, _, e := a.staging.Digest(f.stage, 8<<20, 0600)
		if e != nil {
			return ErrRecovery
		}
		c.storeFiles = append(c.storeFiles, staged)
	}
	if e := a.write(ctx, c); e != nil && !errors.Is(e, ErrNotReady) {
		return e
	}
	if e := a.filterStep(ctx, c); e != nil {
		return e
	}
	// Again, because nuntius-edge may serve the new replica by now.
	if e := a.kickPass(ctx); e != nil {
		return e
	}
	return a.report(ctx, c)
}

// write brings every output to the candidate's G.
func (a *Agent) write(ctx context.Context, c *candidate) error {
	manifest := c.manifest
	var e error
	s := a.journal.State()
	if s.HighestGeneration == manifest.Generation && s.PendingGeneration == 0 {
		if e = a.clearStaging(); e != nil {
			return e
		}
		if digests := noted(s, manifest); !slices.Equal(digests, s.Digests) {
			s.Digests = digests
			if e = a.journal.Update(s); e != nil {
				return e
			}
		}
		// Both gates are observed before the pass goes on, so the report
		// has this pass's answer of each.
		var stuck error
		if c.gateBundle != nil {
			stuck = a.observeGate(ctx, c, StoreGate, s.Volumes[StoreGate].Reserved)
		}
		if c.routes != nil {
			stuck = errors.Join(stuck, a.observeGate(ctx, c, EdgeGate, s.Volumes[EdgeGate].Reserved))
		}
		// A deferred set must apply later: same-G passes re-run the Dovecot
		// steps (pklnx/nuntius#40, design 1). Data is already written.
		if stuck == nil {
			if e = a.dovecotSteps(ctx, c); e != nil {
				return e
			}
		}
		// The Postfix step repeats a failed write and repairs its volume;
		// it needs no gate.
		if e = a.postfixStep(c); e != nil {
			return e
		}
		return stuck
	}
	digests := noted(s, manifest)
	if s.HighestGeneration != manifest.Generation {
		for v, p := range s.Volumes {
			p.Staged = false
			p.Applied = false
			s.Volumes[v] = p
		}
	}
	s.HighestGeneration = manifest.Generation
	s.PendingGeneration = manifest.Generation
	s.NonemptyHistory = s.NonemptyHistory || c.nonempty
	s.Digests = digests
	trust, e := trustReceipts(c.trust)
	if e != nil {
		return e
	}
	s.Trust = trust
	s.Certificates = []Receipt{}
	for _, kind := range keyKinds {
		if cert := c.certificates[kind]; len(cert) > 0 {
			s.Certificates = append(s.Certificates, Receipt{Kind: kind, SHA256: sum(cert)})
		}
	}
	s.ErrorCode = "gate_not_ready"
	if e = a.journal.Update(s); e != nil {
		return e
	}
	// Journal first: a failed identity fsync cannot lower signed-list history.
	a.id.state.Trust = c.trust
	if c.storeID > 0 {
		a.id.state.StoreID = c.storeID
	}
	if e = a.id.save(); e != nil {
		return e
	}
	if e = a.publish(ctx, c); errors.Is(e, ErrNotReady) {
		// A stuck gate holds G back, not the Postfix volume.
		if e := a.postfixStep(c); e != nil {
			return e
		}
	}
	if e != nil {
		return e
	}
	s = a.journal.State()
	s.PendingGeneration = 0
	s.ErrorCode = "waiting"
	return a.journal.Update(s)
}
func (a *Agent) validateStaged(c *candidate, b agentprotocol.Bundle) error {
	raw, e := readStage(a.staging, b.Kind)
	if e != nil {
		return ErrPublication
	}
	// Read owns the bytes. Non-edge input has no later file consumer; release
	// its inode before decoding/rendering allocates the next representation.
	if b.Kind != "edge" {
		name, ok := stageName(b.Kind)
		if !ok || a.retireStage(name) != nil {
			return ErrRecovery
		}
	}
	return a.validateRole(c, b, raw)
}
func (a *Agent) recoverExpired(ctx context.Context) error {
	for _, tr := range a.id.state.Trust {
		_, l, e := parseTrust(tr, time.Time{})
		if e != nil {
			return e
		}
		if !a.now().Before(l.NextUpdate) {
			return a.transport.recoverLists(ctx, a.journal)
		}
	}
	return nil
}
func (a *Agent) ensureCertificates(ctx context.Context) error {
	kinds := []string{"agent"}
	if slices.Contains(a.cfg.Roles, "store") {
		kinds = append(kinds, "store-gate")
	}
	if slices.Contains(a.cfg.Roles, "edge") {
		// edge-gate last: without it only mail to the filter waits.
		kinds = append(kinds, "edge-dovecot", agentprotocol.KindEdgeGate)
	}
	if a.filterOffered && slices.Contains(a.cfg.Roles, roleFilter) {
		// filter-client last: without it only the copies of refused mail wait.
		kinds = append(kinds, string(FilterGate), filterClient)
	}
	for _, kind := range kinds {
		if a.now().Before(a.askAgain[kind]) {
			continue
		}
		k := a.id.key(kind)
		if k != nil && len(k.Pending) == 0 && len(k.Certificate) > 0 {
			leaf, e := x509.ParseCertificate(k.Certificate)
			if e != nil {
				return ErrRecovery
			}
			// "server roles --remove filter" revokes the filter gate's certificates
			// alone. When the role is back, the old ones are of no use.
			if !pki.NeedsRenewal(leaf, a.now()) && (kind != string(FilterGate) && kind != filterClient || !a.id.revoked(leaf)) {
				continue
			}
		}
		if k != nil && len(k.Pending) > 0 && a.pendingSeen[kind] == sum(k.Pending) {
			// A validated publication already carried this key's leaf: no
			// new CSR POST until the agent restarts (design 8).
			continue
		}
		var e error
		k, e = a.id.prepareKey(kind)
		if e != nil {
			return e
		}
		purpose, role := kind, kind
		switch kind {
		case "store-gate":
			purpose, role = "gate", "store"
		case agentprotocol.KindEdgeGate:
			purpose = "edge"
		case string(FilterGate):
			purpose, role = "gate", roleFilter
		case filterClient:
			purpose, role = string(pki.PurposeFilter), roleFilter
		}
		raw, e := json.Marshal(agentprotocol.CertificateRequest{Version: 1, Purpose: purpose, Role: role, CSR: base64.StdEncoding.EncodeToString(k.CSR)})
		if e != nil {
			return ErrPublication
		}
		response, e := a.transport.small(ctx, false, [32]byte{}, nil, "POST", "/agent/v1/certificates", raw, agentprotocol.MaxSmallResponse)
		if e != nil && (kind == agentprotocol.KindEdgeGate || kind == string(FilterGate) || kind == filterClient) {
			a.laterCertificate(kind, e)
			continue
		}
		if errors.Is(e, errForbidden) && kind != "agent" {
			return a.certificateRefused(ctx, role, e)
		}
		if e != nil {
			return e
		}
		var r agentprotocol.CertificateResponse
		if desiredstate.DecodeJSON(response, &r) != nil || r.Version != 1 || r.DeploymentID != a.id.state.DeploymentID || r.ServerID != a.id.state.ServerID || r.Purpose != purpose || r.Role != role {
			return ErrPublication
		}
		der, e := decodeDER(r.LeafDER, 4096)
		if e != nil {
			return e
		}
		leaf, e := x509.ParseCertificate(der)
		if e != nil {
			return ErrPublication
		}
		key, e := parseKey(k.Pending)
		if e != nil || !key.PublicKey.Equal(leaf.PublicKey) || r.SPKISHA256 != sum(leaf.RawSubjectPublicKeyInfo) {
			return ErrPublication
		}
		a.warnFilter(slog.LevelInfo, "certificate "+kind, "")
		// This response is never installed. The exact matching certificate must
		// arrive in a validated role publication before the pending key is used.
	}
	return nil
}
func (a *Agent) preflightOutputs() error {
	for _, v := range a.cfg.requiredVolumes() {
		if v == FilterGate || v == FilterData {
			continue // a fault there holds up no other role (filterStep)
		}
		if v == Postfix {
			if e := a.preflightPostfix(); e != nil {
				return e
			}
			continue
		}
		if v == StoreGate || v == EdgeGate {
			d, e := privatefile.Open(a.cfg.Volumes[v])
			if e != nil {
				return ErrRecovery
			}
			name := "bundle.pem"
			if v == EdgeGate {
				name = "egress.json"
			}
			e = d.CheckNames([]string{name, name + ".tmp", "generation", "generation.tmp", "publication.pending", "publication.pending.tmp"})
			if e == nil {
				if _, readErr := gatebundle.ReadCounter(d); errors.Is(readErr, fs.ErrNotExist) {
					// Wiped only if a write reached it: a first write that
					// failed (read-only) leaves a reservation and retries.
					if p := a.journal.State().Volumes[v]; p.Reserved > 0 && p.Published {
						e = ErrRecovery
					}
				} else if readErr != nil {
					e = ErrRecovery
				}
			}
			_ = d.Close()
			if e != nil {
				return ErrRecovery
			}
			continue
		}
		if v == StoreDovecot || v == EdgeDovecot {
			// The flat files of earlier builds migrate; the volume then holds
			// only dovecotset's closed root names (design 11).
			role := dovecotRole(v)
			if dovecotset.MigrateFlat(a.cfg.Volumes[v], role) != nil {
				return ErrRecovery
			}
			vol, e := dovecotset.Open(a.cfg.Volumes[v], role)
			if e != nil {
				return ErrRecovery
			}
			_ = vol.Close()
			if v == EdgeDovecot {
				continue
			}
		}
		d, e := a.outputDir(v)
		if e != nil {
			return e
		}
		names := []string{}
		mode := fs.FileMode(0440)
		if v == EdgeReplica {
			names = []string{"replica.json", "replica.json.tmp", "identity.json", "identity.json.tmp"}
			mode = 0400
		} else {
			for _, f := range renderedFiles {
				if f.volume == v && !f.obsolete {
					names = append(names, f.name, f.name+".tmp")
				}
			}
		}
		if v != StoreDovecot {
			// The store volume's closed name set is dovecotset's (above).
			e = d.CheckNames(names)
		}
		if e == nil {
			for _, n := range names {
				if e = d.Check(n, mode); errors.Is(e, fs.ErrNotExist) {
					e = nil
				}
				if e != nil {
					break
				}
			}
		}
		_ = d.Close()
		if e != nil {
			return ErrRecovery
		}
	}
	return nil
}
func (a *Agent) outputDir(v Volume) (*privatefile.Dir, error) {
	if v == StoreDovecot || v == EdgeDovecot {
		return privatefile.OpenDovecot(a.cfg.Volumes[v])
	}
	return privatefile.Open(a.cfg.Volumes[v])
}

// publish writes one changed G (pklnx/nuntius#40, design 1). Data never waits
// for a Dovecot set: a deferred, failed or pending Dovecot step only sets that
// volume's status, and only ErrRecovery (a foreign write) stops the pass. The
// same holds for a failed write of the Postfix volume, which comes last.
func (a *Agent) publish(ctx context.Context, c *candidate) error {
	if c.gateBundle != nil {
		if e := a.publishGate(ctx, c, StoreGate); e != nil {
			return e
		}
		// The store-gate key moves after the gate observed its bundle, before
		// the Dovecot step.
		if e := a.promoteKey("store-gate", c.certificates["store-gate"]); e != nil {
			return e
		}
		if e := a.publishStoreData(); e != nil {
			return e
		}
		if e := a.dovecotStoreStep(ctx, c); e != nil {
			return e
		}
	}
	if c.routes != nil {
		if e := a.publishGate(ctx, c, EdgeGate); e != nil {
			return e
		}
		// Also while no filter needs it, so that it is renewed.
		if cert := c.certificates[agentprotocol.KindEdgeGate]; cert != nil {
			if e := a.promoteKey(agentprotocol.KindEdgeGate, cert); e != nil {
				return e
			}
		}
		// The replica comes before the edge Dovecot step when G's service
		// anchor is the loaded set's trust.pem (always in 0.2.0: an anchor
		// change is refused), else right after it.
		match, e := a.edgeAnchorsMatch(c)
		if e != nil {
			return e
		}
		if match {
			if e := a.publishReplica(c); e != nil {
				return e
			}
		}
		if e := a.dovecotEdgeStep(ctx, c); e != nil {
			return e
		}
		if !match {
			if e := a.publishReplica(c); e != nil {
				return e
			}
		}
	}
	if e := a.postfixStep(c); e != nil {
		return e
	}
	return a.promoteKey("agent", c.certificates["agent"])
}

// dovecotSteps re-runs both Dovecot steps on a same-G pass.
func (a *Agent) dovecotSteps(ctx context.Context, c *candidate) error {
	if c.gateBundle != nil {
		if e := a.dovecotStoreStep(ctx, c); e != nil {
			return e
		}
	}
	if c.routes != nil {
		return a.dovecotEdgeStep(ctx, c)
	}
	return nil
}

func (a *Agent) dovecotStoreStep(ctx context.Context, c *candidate) error {
	if c.storeSet == nil {
		return ErrPublication
	}
	return a.dovecotStep(ctx, StoreDovecot, *c.storeSet, dovecotset.Trust{Now: a.now()}, nil, c.manifest.Generation, nil)
}

// dovecotEdgeStep applies the edge set; the edge-dovecot key moves from
// pending to current only once the marker of a set holding it is observed
// (design 8). The need signals are judged against this G's trust.
func (a *Agent) dovecotEdgeStep(ctx context.Context, c *candidate) error {
	if c.edgeSet == nil {
		return ErrPublication
	}
	return a.dovecotStep(ctx, EdgeDovecot, *c.edgeSet, c.edgeTrust, &c.edgeNeeds, c.manifest.Generation, func() error {
		return a.promoteKey("edge-dovecot", c.certificates["edge-dovecot"])
	})
}

// edgeAnchorsMatch reports whether G's service anchor is the loaded edge
// set's trust.pem, or no set is loaded.
func (a *Agent) edgeAnchorsMatch(c *candidate) (bool, error) {
	rec, ok := a.journal.State().Dovecot[EdgeDovecot]
	if !ok || c.edgeSet == nil {
		return true, nil
	}
	if dovecotset.MigrateFlat(a.cfg.Volumes[EdgeDovecot], dovecotset.Edge) != nil {
		return false, ErrRecovery
	}
	vol, e := dovecotset.Open(a.cfg.Volumes[EdgeDovecot], dovecotset.Edge)
	if e != nil {
		return false, ErrRecovery
	}
	defer func() { _ = vol.Close() }()
	loaded, e := vol.ReadSet(rec.Set)
	if e != nil {
		return false, ErrRecovery
	}
	want, e := c.edgeSet.Canonical(c.edgeTrust)
	if e != nil {
		return false, ErrPublication
	}
	return bytes.Equal(bytes.TrimSpace(loaded.TrustPEM), bytes.TrimSpace(want.TrustPEM)), nil
}

// observeGate compares the gate's status with the candidate and number n.
func (a *Agent) observeGate(ctx context.Context, c *candidate, v Volume, n uint64) error {
	want, role := c.routeDigest, gate.RoleEdge
	if v == StoreGate {
		want, role = c.materialDigest, gate.RoleStore
	}
	e := a.observe(ctx, v, role, n, want)
	c.observed[v] = e == nil
	return e
}

func (a *Agent) publishGate(ctx context.Context, c *candidate, v Volume) error {
	s := a.journal.State()
	p := s.Volumes[v]
	// An already written target is checked before any retry. A different G always
	// reserves a new N; restarting the same target can finish its observation.
	if p.Staged {
		if e := a.observeGate(ctx, c, v, p.Reserved); e == nil {
			p.Applied = true
			s.Volumes[v] = p
			return a.journal.Update(s)
		}
	}
	reserve := func(n uint64) error { return a.journal.Reserve(v, n) }
	var n uint64
	var e error
	if v == StoreGate {
		n, e = gatebundle.WriteWithFloorState(a.cfg.Volumes[v], c.gateBundle, p.Reserved, p.Published, c.manifest.Generation, reserve)
	} else {
		n, e = gatebundle.PublishWithFloorState(a.cfg.Volumes[v], "egress.json", c.routes, p.Reserved, p.Published, c.manifest.Generation, reserve)
	}
	if e != nil {
		return ErrRecovery
	}
	if e = a.step(v, "gate-written"); e != nil {
		return e
	}
	s = a.journal.State()
	s.Volumes[v] = Progress{Reserved: n, Staged: true, Published: true}
	if a.journal.Update(s) != nil {
		return ErrRecovery
	}
	if e = a.observeGate(ctx, c, v, n); e != nil {
		return e
	}
	s = a.journal.State()
	p = s.Volumes[v]
	p.Applied = true
	s.Volumes[v] = p
	return a.journal.Update(s)
}

// publishStoreData writes the store's users and master files, each only when
// its bytes changed (pklnx/nuntius#40, design 10). A rewrite raises the mtime
// to max(now, previous + 1 s) on the temporary file, so Dovecot's passwd-file
// rereads also an equal-size rewrite within the same second.
func (a *Agent) publishStoreData() error {
	if e := a.reserveWritten(StoreDovecot); e != nil {
		return e
	}
	d, e := a.outputDir(StoreDovecot)
	if e != nil {
		return ErrRecovery
	}
	defer func() { _ = d.Close() }()
	for _, f := range renderedFiles {
		if f.volume != StoreDovecot || f.obsolete {
			continue
		}
		staged, _, e := a.staging.Digest(f.stage, 8<<20, 0600)
		if e != nil {
			return ErrRecovery
		}
		current, mtime, e := d.Digest(f.name, 8<<20, 0440)
		switch {
		case e == nil && current == staged:
			// Unchanged bytes are not rewritten.
		case e == nil || errors.Is(e, fs.ErrNotExist):
			at := a.now()
			if e == nil && at.Before(mtime.Add(time.Second)) {
				at = mtime.Add(time.Second) // max(now, previous + 1 s)
			}
			if d.CopyFromAt(f.name, a.staging, f.stage, 8<<20, 0600, 0440, at) != nil {
				return ErrRecovery
			}
		default:
			return ErrRecovery
		}
		if e := a.retireStage(f.stage); e != nil {
			return e
		}
		if e := a.step(StoreDovecot, "data-written"); e != nil {
			return e
		}
	}
	return a.finishWritten(StoreDovecot)
}
func (a *Agent) reserveWritten(v Volume) error {
	s := a.journal.State()
	p := s.Volumes[v]
	n, e := gatebundle.NextGeneration(p.Reserved, p.Reserved, s.HighestGeneration)
	if e != nil {
		return ErrRecovery
	}
	if a.journal.Reserve(v, n) != nil {
		return ErrRecovery
	}
	return nil
}
func (a *Agent) finishWritten(v Volume) error {
	s := a.journal.State()
	p := s.Volumes[v]
	p.Staged, p.Published = true, true
	s.Volumes[v] = p
	if v == EdgeReplica {
		// The same update ends the write: from now on only the new replica is
		// the baseline, and a missing or older file is a lost one.
		if s.Revocation == nil {
			return ErrRecovery
		}
		s.Revocation.Baseline, s.Revocation.PreviousKickSet = s.Revocation.Target, ""
	}
	return a.journal.Update(s)
}

// publishReplica writes G's replica once. While G stays pending (a crash or a
// failure after this step), a retry finds the staged write and the same bytes
// on the volume and changes neither the file nor its counter. The bytes on the
// volume must have the manifest's digest, because the report names it. The
// users whose sessions the change ends are durable before the file changes.
func (a *Agent) publishReplica(c *candidate) error {
	want := c.bundleSHA256("edge")
	d, e := a.outputDir(EdgeReplica)
	if e != nil {
		return ErrRecovery
	}
	defer func() { _ = d.Close() }()
	id, _ := json.Marshal(struct {
		Deployment string `json:"deployment_id"`
		Server     int64  `json:"edge_server_id"`
	}{a.id.state.DeploymentID, a.id.state.ServerID})
	old, e := d.Read("identity.json", 4096, 0400)
	if e == nil && bytes.Equal(old, id) && a.journal.State().Volumes[EdgeReplica].Staged {
		staged, _, stageErr := a.staging.Digest("edge.json", 8<<20, 0600)
		if stageErr != nil {
			return ErrRecovery
		}
		if current, _, readErr := d.Digest("replica.json", 8<<20, 0400); readErr == nil && current == staged && hex.EncodeToString(current[:]) == want {
			return a.retireStage("edge.json")
		}
	}
	if recordErr := a.recordRevocations(d, c, want); recordErr != nil {
		return recordErr
	}
	if reserveErr := a.reserveWritten(EdgeReplica); reserveErr != nil {
		return reserveErr
	}
	if e := a.step(EdgeReplica, "reserved"); e != nil {
		return e
	}
	if errors.Is(e, fs.ErrNotExist) {
		if d.Write("identity.json", id, 0400) != nil {
			return ErrRecovery
		}
	} else if e != nil || !bytes.Equal(old, id) {
		return ErrRecovery
	}
	if d.CopyFrom("replica.json", a.staging, "edge.json", 8<<20, 0600, 0400) != nil {
		return ErrRecovery
	}
	if written, _, e := d.Digest("replica.json", 8<<20, 0400); e != nil || hex.EncodeToString(written[:]) != want {
		return ErrRecovery
	}
	if e := a.step(EdgeReplica, "renamed"); e != nil {
		return e
	}
	if e := a.retireStage("edge.json"); e != nil {
		return e
	}
	return a.finishWritten(EdgeReplica)
}
func (a *Agent) promoteKey(kind string, certificate []byte) error {
	k := a.id.key(kind)
	if k == nil || len(certificate) == 0 {
		return ErrRecovery
	}
	leaf, e := x509.ParseCertificate(certificate)
	if e != nil {
		return ErrRecovery
	}
	changed := !bytes.Equal(k.Certificate, certificate)
	if len(k.Pending) > 0 {
		key, e := parseKey(k.Pending)
		if e != nil {
			return e
		}
		if key.PublicKey.Equal(leaf.PublicKey) {
			k.Current, k.Pending, k.CSR = k.Pending, nil, nil
			changed = true
		}
	}
	if !changed {
		return nil
	}
	k.Certificate = certificate
	return a.id.save()
}
