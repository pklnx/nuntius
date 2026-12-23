package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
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
	Result  func(error)
	// DovecotAPI and Greeting replace the doveadm socket client and the IMAP
	// greeting probe of a Dovecot volume (local fixtures only).
	DovecotAPI func(Volume, string) (DovecotAPI, error)
	Greeting   func(context.Context, Volume) (dovecotapi.Greeting, error)
	// Log receives the apply's WARN and ERROR lines; nil discards them.
	Log *slog.Logger
}

// Agent owns all handles and reconciles sequentially. Only Run or one caller of
// Reconcile may operate an instance; Open takes exclusive durable writer locks.
type Agent struct {
	cfg        Config
	opt        Options
	id         *identity
	journal    *Journal
	staging    *privatefile.Dir
	transport  *transport
	now        func() time.Time
	lastReport time.Time
	reconcile  sync.Mutex
	dovecot    map[Volume]*dovecotMemory
	// pendingSeen holds, per key kind, the digest of a pending key whose leaf
	// a validated publication carried: its CSR is not posted again until the
	// agent restarts (pklnx/nuntius#40, design 8).
	pendingSeen map[string]string
	// postfixFiles is the compiled file list of the Postfix volume; tests
	// put a fixture list here.
	postfixFiles []postfixFile
	postfix      postfixMemory
	// hook is the unexported crash hook of the Dovecot apply and the Postfix
	// writer; nil in production.
	hook func(Volume, string) error
}

// Open locks the private identity and staging volumes and recovers durable state.
func Open(cfg Config, opt Options) (*Agent, error) {
	if cfg.Check() != nil {
		return nil, ErrConfig
	}
	id, e := openIdentity(cfg)
	if e != nil {
		return nil, e
	}
	a := &Agent{cfg: cfg, opt: opt, id: id, now: opt.Now, postfixFiles: postfixFiles}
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
// failures stop; no automatic rejoin, reset, or generation relabel exists.
func (a *Agent) Run(ctx context.Context) error {
	delay := 5 * time.Second
	for {
		err := a.Reconcile(ctx)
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
func (a *Agent) Reconcile(ctx context.Context) error {
	if !a.reconcile.TryLock() {
		return ErrNotReady
	}
	defer a.reconcile.Unlock()
	if a.id.state.ServerID == 0 {
		if e := a.transport.bootstrap(ctx); e != nil {
			return e
		}
		if e := a.openJournal(); e != nil {
			return e
		}
	}
	if e := a.recoverExpired(ctx); e != nil {
		return e
	}
	if e := a.ensureCertificates(ctx); e != nil {
		return e
	}
	raw, e := a.transport.small(ctx, false, [32]byte{}, nil, "GET", "/agent/v1/manifest", nil, agentprotocol.MaxManifest)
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
		if e = a.transport.fetch(ctx, b, manifest.Generation, a.staging); e != nil {
			return e
		}
	}
	return a.applyStaged(ctx, manifest)
}

func (a *Agent) applyStaged(ctx context.Context, manifest agentprotocol.Manifest) error {
	c := &candidate{manifest: manifest, certificates: map[string][]byte{}}
	var e error
	// Reopen each pinned staging file, rehash, and use the producer/consumer
	// validators. Only small certificates, trust and routes survive each pass.
	for _, b := range manifest.Bundles {
		if e = a.validateStaged(c, b); e != nil {
			return e
		}
	}
	if e = c.buildEdgeSet(a.now()); e != nil {
		return e
	}
	if e = a.buildPostfixSet(c); e != nil {
		return e
	}
	if e = a.preflightOutputs(); e != nil {
		return e
	}
	s := a.journal.State()
	if s.HighestGeneration == manifest.Generation && s.PendingGeneration == 0 {
		if e = a.clearStaging(); e != nil {
			return e
		}
		if c.gateBundle != nil {
			if e = a.observe(ctx, StoreGate, gate.RoleStore, s.Volumes[StoreGate].Reserved, c.materialDigest); e != nil {
				return e
			}
		}
		if c.routes != nil {
			if e = a.observe(ctx, EdgeGate, gate.RoleEdge, s.Volumes[EdgeGate].Reserved, c.routeDigest); e != nil {
				return e
			}
		}
		// A deferred set must apply later: same-G passes re-run the Dovecot
		// steps (pklnx/nuntius#40, design 1). Data is already written. The
		// Postfix step repeats a failed write and repairs its volume.
		if e = a.dovecotSteps(ctx, c); e != nil {
			return e
		}
		if c.routes != nil {
			if e = a.postfixStep(c); e != nil {
				return e
			}
		}
		if a.lastReport.IsZero() || a.now().Sub(a.lastReport) >= 30*time.Second {
			if e = a.report(ctx, c); e != nil {
				return e
			}
			a.lastReport = a.now()
		}
		return ErrNotReady
	}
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
	s.Digests = []Receipt{}
	for _, b := range manifest.Bundles {
		s.Digests = append(s.Digests, Receipt{b.Kind, b.SHA256})
	}
	trust, e := trustReceipts(c.trust)
	if e != nil {
		return e
	}
	s.Trust = trust
	s.Certificates = []Receipt{}
	for _, kind := range []string{"agent", "edge-dovecot", "store-gate"} {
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
	if e = a.publish(ctx, c); e != nil {
		return e
	}
	s = a.journal.State()
	s.PendingGeneration = 0
	s.ErrorCode = "waiting"
	if e = a.journal.Update(s); e != nil {
		return e
	}
	// A completed changed publication is reported immediately; only repeated
	// observations of the same complete G use the thirty-second interval.
	a.lastReport = time.Time{}
	if a.lastReport.IsZero() || a.now().Sub(a.lastReport) >= 30*time.Second {
		if e = a.report(ctx, c); e != nil {
			return e
		}
		a.lastReport = a.now()
	}
	// Part 5 supplies actual Dovecot/edge apply and full service readiness.
	return ErrNotReady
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
		kinds = append(kinds, "edge-dovecot")
	}
	for _, kind := range kinds {
		k := a.id.key(kind)
		if k != nil && len(k.Pending) == 0 && len(k.Certificate) > 0 {
			leaf, e := x509.ParseCertificate(k.Certificate)
			if e != nil {
				return ErrRecovery
			}
			if !pki.NeedsRenewal(leaf, a.now()) {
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
		if kind == "store-gate" {
			purpose, role = "gate", "store"
		}
		raw, e := json.Marshal(agentprotocol.CertificateRequest{Version: 1, Purpose: purpose, Role: role, CSR: base64.StdEncoding.EncodeToString(k.CSR)})
		if e != nil {
			return ErrPublication
		}
		response, e := a.transport.small(ctx, false, [32]byte{}, nil, "POST", "/agent/v1/certificates", raw, agentprotocol.MaxSmallResponse)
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
		// This response is never installed. The exact matching certificate must
		// arrive in a validated role publication before the pending key is used.
	}
	return nil
}
func (a *Agent) preflightOutputs() error {
	for _, v := range a.cfg.requiredVolumes() {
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
		// The replica comes before the edge Dovecot step when G's service
		// anchor is the loaded set's trust.pem (always in 0.2.0: an anchor
		// change is refused), else right after it.
		match, e := a.edgeAnchorsMatch(c)
		if e != nil {
			return e
		}
		if match {
			if e := a.publishReplica(); e != nil {
				return e
			}
		}
		if e := a.dovecotEdgeStep(ctx, c); e != nil {
			return e
		}
		if !match {
			if e := a.publishReplica(); e != nil {
				return e
			}
		}
		if e := a.postfixStep(c); e != nil {
			return e
		}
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

func (a *Agent) publishGate(ctx context.Context, c *candidate, v Volume) error {
	s := a.journal.State()
	p := s.Volumes[v]
	want := c.routeDigest
	role := gate.RoleEdge
	if v == StoreGate {
		want = c.materialDigest
		role = gate.RoleStore
	}
	// An already written target is checked before any retry. A different G always
	// reserves a new N; restarting the same target can finish its observation.
	if p.Staged {
		if e := a.observe(ctx, v, role, p.Reserved, want); e == nil {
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
	s = a.journal.State()
	s.Volumes[v] = Progress{Reserved: n, Staged: true, Published: true}
	if a.journal.Update(s) != nil {
		return ErrRecovery
	}
	if e = a.observe(ctx, v, role, n, want); e != nil {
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
	return a.journal.Update(s)
}

// publishReplica writes G's replica once. While G stays pending (a crash or a
// failure after this step), a retry finds the staged write and the same bytes
// on the volume and changes neither the file nor its counter.
func (a *Agent) publishReplica() error {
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
		if current, _, readErr := d.Digest("replica.json", 8<<20, 0400); readErr == nil && current == staged {
			return a.retireStage("edge.json")
		}
	}
	if reserveErr := a.reserveWritten(EdgeReplica); reserveErr != nil {
		return reserveErr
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
func (a *Agent) report(ctx context.Context, c *candidate) error {
	s := a.journal.State()
	for _, b := range c.manifest.Bundles {
		var components []agentprotocol.Component
		if b.Kind == "agent" {
			g := c.manifest.Generation
			components = []agentprotocol.Component{{Name: "agent", Written: g, Applied: &g, Counter: uint64(g), SHA256: b.SHA256, Healthy: false}} // #nosec G115 -- manifest validates positive signed G.
		}
		var v Volume
		if b.Kind == "edge" {
			v = EdgeGate
		}
		if b.Kind == "store" {
			v = StoreGate
		}
		if v != "" {
			p := s.Volumes[v]
			if p.Applied {
				g := c.manifest.Generation
				hash := c.routeDigest
				if v == StoreGate {
					hash = c.materialDigest
				}
				components = []agentprotocol.Component{{Name: string(v), Written: g, Applied: &g, Counter: p.Reserved, SHA256: hash, Healthy: true}}
			}
		}
		if len(components) == 0 {
			continue
		}
		req := agentprotocol.StatusRequest{Version: 1, Generation: c.manifest.Generation, RoleDigest: agentprotocol.RoleDigest{Kind: b.Kind, SHA256: b.SHA256}, Components: components, Healthy: false, ErrorCode: "configuration_incomplete"}
		if agentprotocol.ValidateStatus(req) != nil {
			return ErrPublication
		}
		raw, _ := json.Marshal(req)
		response, e := a.transport.small(ctx, false, [32]byte{}, nil, http.MethodPost, "/agent/v1/status", raw, agentprotocol.MaxRequest)
		if e != nil {
			return e
		}
		var result agentprotocol.StatusResponse
		if desiredstate.DecodeJSON(response, &result) != nil || result.Version != 1 || result.AcceptedGeneration != c.manifest.Generation || result.DesiredGeneration < c.manifest.Generation {
			return ErrPublication
		}
	}
	return nil
}
