package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/pklnx/nuntius/internal/acmeresponder"
	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/privatefile"
	"github.com/pklnx/nuntius/internal/publictls"
)

// Public TLS on an edge (pklnx/nuntius#6, part 4: pklnx/nuntius#100). Every pass
// asks control what to do, keeps the accepted answer in one private file, brings
// the responder's volume in line with it and reports. It is independent of G,
// and nothing here keeps the rest of the pass from running: only a damaged file
// or journal is ErrRecovery. The steps of Dovecot and Postfix take the certificate
// from the record (pklnx/nuntius#101).

const (
	// publicTLSFile holds the last accepted answer in the journal directory.
	publicTLSFile = "public-tls.json"
	// maxPublicTLSFile holds publictls.MaxCombined bytes of PEM, encoded.
	maxPublicTLSFile = 64 << 10
	// publicTLSTimeout bounds each of the two requests of a pass, so that they
	// do not hold up the core work for long.
	publicTLSTimeout = 5 * time.Second
	// publicTLSHook names this part in the crash hook; it is no volume.
	publicTLSHook Volume = "public-tls"
)

// errTLSRollback refuses an answer that is older than the last accepted one, or
// that says something else under the same T.
var errTLSRollback = errors.New("public TLS answer is behind the last accepted one")

// tlsRecord is publicTLSFile: the last accepted answer and the certificate the
// edge holds. It says nothing about a challenge, so it cannot hide one: after a
// start the agent asks for the whole answer.
type tlsRecord struct {
	Version      int    `json:"version"`
	DeploymentID string `json:"deployment_id"`
	ServerID     int64  `json:"server_id"`
	// Sequence, ContentID and State are the answer's; ContentID is empty before
	// the first one.
	Sequence  int64  `json:"tls_sequence"`
	ContentID string `json:"content_id"`
	State     string `json:"state"`
	// Certificate is the one to serve, whatever State is: only a drop newer than
	// CertificateSequence, the T of the last answer that gave it, takes it away.
	Certificate         *publictls.Active `json:"certificate"`
	CertificateSequence int64             `json:"certificate_sequence"`
	// Replaced are the certificates before it, the newest first. A service can
	// still have one of them loaded, and the report names its version.
	Replaced []replacedCertificate `json:"replaced,omitempty"`
}

type replacedCertificate struct {
	Version int    `json:"certificate_version"`
	SHA256  string `json:"sha256"`
}

// maxReplaced bounds tlsRecord.Replaced.
const maxReplaced = 8

// version is the certificate version of a leaf, nil if the edge does not know it.
func (r tlsRecord) version(leaf []byte) *int64 {
	known := r.Replaced
	if c := r.Certificate; c != nil {
		known = append([]replacedCertificate{{c.CertificateVersion, c.Fingerprint}}, known...)
	}
	for _, c := range known {
		if c.SHA256 == sum(leaf) {
			v := int64(c.Version)
			return &v
		}
	}
	return nil
}

// replace changes the certificate and remembers the one before. A restored control
// gives numbers again: what the edge knows under the new number or a higher one is
// of the time that was lost, and is forgotten, so that a version names one
// certificate only. A service that still has it then reports none.
func (r *tlsRecord) replace(c *publictls.Active) {
	if old := r.Certificate; old != nil && (c == nil || c.Fingerprint != old.Fingerprint) {
		before := slices.DeleteFunc(slices.Clone(r.Replaced), func(o replacedCertificate) bool { return o.SHA256 == old.Fingerprint })
		r.Replaced = append([]replacedCertificate{{old.CertificateVersion, old.Fingerprint}}, before[:min(len(before), maxReplaced-1)]...)
	}
	if c != nil {
		r.Replaced = slices.DeleteFunc(slices.Clone(r.Replaced), func(o replacedCertificate) bool { return o.Version >= c.CertificateVersion })
	}
	r.Certificate = c
}

// expired judges the leaf's end by the edge's clock.
func expired(c *publictls.Active, now time.Time) bool {
	end, e := time.Parse(time.RFC3339, c.NotAfter)
	return e == nil && !now.Before(end)
}

// valid has no clock: a wrong one must not make the file "damaged".
func (r tlsRecord) valid(deployment string, server int64) bool {
	states := []string{publictls.StateCertificate, publictls.StateNone, publictls.StateNotAssigned, publictls.StateDropped}
	if r.Version != 1 || r.DeploymentID != deployment || r.ServerID != server || r.Sequence < 0 || !digest(r.ContentID) || !slices.Contains(states, r.State) {
		return false
	}
	if r.CertificateSequence < 0 || r.CertificateSequence > r.Sequence || (r.Certificate == nil) != (r.CertificateSequence == 0) {
		return false
	}
	if r.State == publictls.StateCertificate && r.CertificateSequence != r.Sequence {
		return false
	}
	if len(r.Replaced) > maxReplaced || slices.ContainsFunc(r.Replaced, func(c replacedCertificate) bool { return c.Version < 1 || !digest(c.SHA256) }) {
		return false
	}
	return r.Certificate == nil || r.Certificate.Check() == nil
}

// next is the record after the answer e. The edge refuses no certificate because
// of its dates, with one exception: an expired one, which only a restored
// database can still name, does not replace one that is not.
func (r tlsRecord) next(e publictls.Envelope, now time.Time) (tlsRecord, error) {
	if e.Sequence < r.Sequence || r.ContentID != "" && e.Sequence == r.Sequence && e.ContentID != r.ContentID {
		return r, errTLSRollback
	}
	r.Sequence, r.ContentID, r.State = e.Sequence, e.ContentID, e.State
	switch {
	case e.State == publictls.StateCertificate:
		if r.CertificateSequence = e.Sequence; r.Certificate == nil || expired(r.Certificate, now) || !expired(e.Active, now) {
			r.replace(e.Active)
		}
	case e.State == publictls.StateDropped && e.DroppedSequence > r.CertificateSequence:
		r.replace(nil)
		r.CertificateSequence = 0
	}
	return r, nil
}

// tlsMemory is the state of this part between two passes.
type tlsMemory struct {
	record tlsRecord
	// etag names the last answer accepted since the start, "" before it.
	etag string
	// challenge is that answer's; before the first one, what the volume holds.
	challenge *publictls.Challenge
	// report and reportedAt are the last report that control took.
	report     []byte
	reportedAt time.Time
	// warned keeps a repeated failure from being logged on every pass.
	warned map[string]string
	// get and send are control's two routes; tests replace them.
	get  func(ctx context.Context, etag string) ([]byte, error)
	send func(ctx context.Context, report []byte) error
}

// openPublicTLS reads the file and, until control answers, takes the challenge
// from the responder's volume.
func (a *Agent) openPublicTLS() error {
	if a.tls.get == nil {
		a.tls.get, a.tls.send = a.transport.publicTLS, a.transport.publicTLSStatus
	}
	held := a.journal.State()
	a.tls.record = tlsRecord{Version: 1, DeploymentID: held.DeploymentID, ServerID: held.ServerID}
	raw, e := a.journal.dir.Read(publicTLSFile, maxPublicTLSFile, 0o600)
	if e == nil {
		var r tlsRecord
		if json.Unmarshal(raw, &r) != nil {
			return ErrRecovery
		}
		if canonical, _ := json.Marshal(r); !bytes.Equal(raw, canonical) || !r.valid(held.DeploymentID, held.ServerID) {
			return ErrRecovery
		}
		a.tls.record = r
	} else if !errors.Is(e, fs.ErrNotExist) {
		return ErrRecovery
	}
	if d, e := privatefile.Open(a.cfg.Volumes[EdgeACME]); e == nil {
		defer func() { _ = d.Close() }()
		if raw, e := d.Read(publictls.ChallengeFile, publictls.MaxChallengeFile, 0o400); e == nil {
			// A refused file is no challenge, and the first pass removes it.
			a.tls.challenge, _, _ = publictls.DecodeChallenge(raw)
		}
	}
	return nil
}

// publicTLSPass does this part's work of one pass.
func (a *Agent) publicTLSPass(ctx context.Context) error {
	if !slices.Contains(a.cfg.Roles, "edge") {
		return nil
	}
	state, conflict, e := a.fetchPublicTLS(ctx)
	if e != nil {
		return e
	}
	a.warnDates()
	challenge, e := a.challengeStep(ctx)
	if e != nil {
		return e
	}
	a.reportPublicTLS(ctx, state, conflict, challenge)
	return nil
}

// tlsWarn logs a cause in fixed text when it changes; "" ends it.
func (a *Agent) tlsWarn(subject, cause string) {
	if a.tls.warned == nil {
		a.tls.warned = map[string]string{}
	}
	if a.tls.warned[subject] == cause {
		return
	}
	a.tls.warned[subject] = cause
	if cause != "" {
		a.log().Warn("public TLS: "+cause, "subject", subject)
	}
}

// warnDates logs a certificate whose dates are wrong by the edge's clock. It is
// served all the same: a wrong clock must not take TLS away.
func (a *Agent) warnDates() {
	c, cause := a.tls.record.Certificate, ""
	if c != nil {
		if start, e := time.Parse(time.RFC3339, c.NotBefore); e == nil && a.now().Before(start) {
			cause = "the certificate is not valid yet by this server's clock"
		} else if expired(c, a.now()) {
			cause = "the certificate has expired by this server's clock"
		}
	}
	a.tlsWarn("certificate", cause)
}

// fetchPublicTLS asks control and takes the answer. Without a usable one the
// state is "unknown", and the edge goes on with the last accepted answer.
func (a *Agent) fetchPublicTLS(ctx context.Context) (state, conflict string, _ error) {
	m := &a.tls
	ctx, cancel := context.WithTimeout(ctx, publicTLSTimeout)
	defer cancel()
	raw, e := m.get(ctx, m.etag)
	if !errors.Is(e, errUnchanged) {
		cause := ""
		var answer publictls.Envelope
		if e != nil {
			cause = "control gives no answer; the last one stays"
		} else if answer, e = publictls.Decode(raw); e != nil || answer.DeploymentID != m.record.DeploymentID || answer.ServerID != m.record.ServerID {
			// Decode also refuses a challenge for a name that is not configured.
			cause = "control's answer is refused; the last one stays"
		}
		if cause != "" {
			a.tlsWarn("answer", cause)
			return agentprotocol.TLSUnknown, "", nil
		}
		next, e := m.record.next(answer, a.now())
		if e != nil {
			a.tlsWarn("answer", "control's answer is older than the accepted one or contradicts it (control_rollback); the last one stays")
			return agentprotocol.TLSUnknown, agentprotocol.TLSRollback, nil
		}
		cause = ""
		if next.State == publictls.StateCertificate && next.Certificate.Fingerprint != answer.Active.Fingerprint {
			cause = "control names a certificate that has expired by this server's clock; the one in use stays"
		}
		a.tlsWarn("expired answer", cause)
		// The file comes before any volume. A failed write is no recovery case:
		// either file is an accepted answer, and the next pass asks again.
		if held := m.record.Certificate; next.Sequence != m.record.Sequence || next.ContentID != m.record.ContentID || held != nil && next.Certificate != nil && held.Fingerprint != next.Certificate.Fingerprint {
			b, _ := json.Marshal(next)
			if len(b) > maxPublicTLSFile || a.journal.dir.Write(publicTLSFile, b, 0o600) != nil {
				a.tlsWarn("answer", "the accepted answer cannot be stored; the last one stays")
				return agentprotocol.TLSUnknown, "", nil
			}
			a.log().Info("public TLS: a new answer is accepted", "state", next.State, "tls_sequence", next.Sequence, "holds_certificate", next.Certificate != nil)
			if e := a.step(publicTLSHook, "stored"); e != nil {
				return "", "", e
			}
		}
		m.record, m.challenge = next, answer.Challenge
		m.etag = `"` + strconv.FormatInt(next.Sequence, 10) + "-" + next.ContentID + `"`
	}
	a.tlsWarn("answer", "")
	if m.record.Certificate != nil && m.record.State != publictls.StateCertificate {
		return m.record.State, agentprotocol.TLSCertificateKept, nil
	}
	return m.record.State, "", nil
}

// challengeStep brings the responder's volume in line with the challenge and
// says how far the responder is.
func (a *Agent) challengeStep(ctx context.Context) (string, error) {
	c := a.tls.challenge
	if c == nil {
		a.tlsWarn("challenge", "")
		return agentprotocol.TLSChallengeNone, a.writeChallenge(nil)
	}
	var file []byte
	state, cause := agentprotocol.TLSChallengeWaiting, ""
	if expires, e := time.Parse(time.RFC3339, c.Expires); e != nil || !a.now().Before(expires) {
		state, cause = agentprotocol.TLSChallengeExpired, "the challenge has expired by this server's clock"
	} else if file, e = publictls.EncodeChallenge(c); e != nil {
		file, cause = nil, "the challenge is refused"
	}
	a.tlsWarn("challenge", cause)
	if e := a.writeChallenge(file); e != nil || file == nil {
		return state, e
	}
	return a.responderState(ctx, c), nil
}

// writeChallenge makes the volume hold exactly file, nil for no challenge. The
// responder looks at the file only when generation changes, so every change of
// the file raises it, a removal too. The number is reserved in the journal first
// and is never used twice, also after a wiped volume. After a crash in between,
// generation is not the reserved number, and the next pass does all of it again.
// A volume that is missing, unsafe or not writable is only logged.
func (a *Agent) writeChallenge(file []byte) error {
	reserved := a.journal.State().Volumes[EdgeACME].Reserved
	d, e := privatefile.Open(a.cfg.Volumes[EdgeACME])
	if e != nil {
		if file != nil || reserved > 0 {
			a.tlsWarn("volume", "the responder's volume is missing or unsafe")
		}
		return nil
	}
	defer func() { _ = d.Close() }()
	safe := d.CheckNames([]string{publictls.ChallengeFile, publictls.ChallengeFile + ".tmp", gatebundle.GenerationFile, gatebundle.GenerationFile + ".tmp"}) == nil
	generation, e := gatebundle.ReadCounter(d)
	safe = safe && (e == nil || errors.Is(e, fs.ErrNotExist))
	held, e := d.Read(publictls.ChallengeFile, publictls.MaxChallengeFile, 0o400)
	present := e == nil
	safe = safe && (present || errors.Is(e, fs.ErrNotExist))
	if safe && generation == reserved && present == (file != nil) && bytes.Equal(held, file) {
		a.tlsWarn("volume", "")
		return nil
	}
	n, e := gatebundle.NextGeneration(generation, reserved, 1)
	if !safe || e != nil {
		a.tlsWarn("volume", "the responder's volume is missing or unsafe")
		return nil
	}
	if a.journal.Reserve(EdgeACME, n) != nil {
		return ErrRecovery
	}
	if e := a.step(EdgeACME, "reserved"); e != nil {
		return e
	}
	failed := d.Lock()
	switch {
	case failed != nil:
	case file != nil:
		failed = d.Write(publictls.ChallengeFile, file, 0o400)
	case present:
		failed = d.Remove(publictls.ChallengeFile, 0o400)
	}
	if failed == nil {
		if e := a.step(EdgeACME, "file"); e != nil {
			return e
		}
		failed = d.Write(gatebundle.GenerationFile, []byte(strconv.FormatUint(n, 10)+"\n"), 0o444)
	}
	if failed != nil {
		a.tlsWarn("volume", "the responder's volume cannot be written; every pass tries again")
		return nil
	}
	a.tlsWarn("volume", "")
	return a.step(EdgeACME, "generation")
}

// responderState asks the responder about the challenge c. Its answer is
// untrusted: size and form are bounded by the reader, an answer that cannot be
// true counts as "waiting", and nothing of it is stored or logged. A false
// "ready" can only make a validation of this edge fail.
func (a *Agent) responderState(ctx context.Context, c *publictls.Challenge) string {
	var s acmeresponder.Status
	path, ok := a.cfg.Status[EdgeACME]
	if !ok || readStatus(ctx, path, gate.MaxStatusBytes, &s) != nil {
		a.tlsWarn("responder", "a challenge waits, and no responder answers")
		return agentprotocol.TLSChallengeNoResponder
	}
	codes := []string{"", acmeresponder.RefusalWaiting, acmeresponder.RefusalChallenge, acmeresponder.RefusalExpired, acmeresponder.RefusalNotListening, acmeresponder.RefusalStopped}
	if s.Schema != acmeresponder.StatusSchema || !slices.Contains(codes, s.RefusalCode) || s.Listening != (s.RefusalCode == "") {
		a.tlsWarn("responder", "the responder's status cannot be true")
		return agentprotocol.TLSChallengeWaiting
	}
	a.tlsWarn("responder", "")
	switch same := s.Epoch == c.Epoch && s.ChallengeID == c.ID() && s.ExpiresAt == c.Expires; {
	case same && s.Listening:
		return agentprotocol.TLSChallengeReady
	case same && s.RefusalCode == acmeresponder.RefusalExpired:
		return agentprotocol.TLSChallengeExpired
	}
	return agentprotocol.TLSChallengeWaiting
}

// reportPublicTLS reports at once when something changed, otherwise every 30
// seconds. A lost report is sent again by the next pass. The report comes before
// the steps of the pass, so a version that changes is reported by the next one.
func (a *Agent) reportPublicTLS(ctx context.Context, state, conflict, challenge string) {
	m := &a.tls
	r := agentprotocol.TLSStatusRequest{Version: 1, TLSSequence: m.record.Sequence, State: state, Conflict: conflict, Challenge: challenge}
	r.PostfixVersion, r.DovecotVersion = a.publicVersions()
	if m.record.ContentID != "" {
		r.ContentID = &m.record.ContentID
	}
	if challenge != agentprotocol.TLSChallengeNone {
		id := m.challenge.ID()
		r.ChallengeEpoch, r.ChallengeID = &m.challenge.Epoch, &id
	}
	b, _ := json.Marshal(r)
	// A clock that was set back makes the report due, not late.
	if age := a.now().Sub(m.reportedAt); bytes.Equal(b, m.report) && age >= 0 && age < reportInterval {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, publicTLSTimeout)
	defer cancel()
	if m.send(ctx, b) == nil {
		m.report, m.reportedAt = b, a.now()
	}
}

// publicVersions reads which certificate each service has, from its volume and the
// journal: Dovecot the one of the set whose marker was observed, Postfix the one
// of the last complete write, which its watcher reloads. A set or write that is
// under way, and a certificate the edge does not know, give nil.
func (a *Agent) publicVersions() (postfix, dovecot *int64) {
	s := a.journal.State()
	version := func(raw []byte) *int64 {
		c, e := firstCertificate(raw)
		if e != nil {
			return nil
		}
		return a.tls.record.version(c.Raw)
	}
	if s.Volumes[Postfix].Staged {
		if d, e := privatefile.Open(a.cfg.Volumes[Postfix]); e == nil {
			if raw, e := d.Read(postfixTLSFile, publictls.MaxCombined, 0o400); e == nil {
				postfix = version(raw)
			}
			_ = d.Close()
		}
	}
	if p := s.Dovecot[EdgeDovecot]; p.Phase == PhaseObserved {
		if vol, e := dovecotset.Open(a.cfg.Volumes[EdgeDovecot], dovecotset.Edge); e == nil {
			if m, e := vol.ReadSet(p.Set); e == nil {
				dovecot = version(m.ServerPEM)
			}
			_ = vol.Close()
		}
	}
	return postfix, dovecot
}

// publicTLS gets control's answer, or errUnchanged if etag still names it.
func (t *transport) publicTLS(ctx context.Context, etag string) ([]byte, error) {
	r, done, e := t.request(ctx, false, [32]byte{}, nil, http.MethodGet, "/agent/v1/tls", nil, etag)
	if e != nil {
		return nil, e
	}
	defer done()
	defer func() { _ = r.Body.Close() }()
	return readBody(r, publictls.MaxResponse)
}

func (t *transport) publicTLSStatus(ctx context.Context, report []byte) error {
	b, e := t.small(ctx, false, [32]byte{}, nil, http.MethodPost, "/agent/v1/tls-status", report, agentprotocol.MaxSmallResponse)
	if e != nil {
		return e
	}
	var r agentprotocol.TLSStatusResponse
	if desiredstate.DecodeJSON(b, &r) != nil || r.Version != 1 {
		return ErrPublication
	}
	return nil
}
