// Package agent implements private-gate reconciliation and durable publication.
// Service activation remains a separate consumer responsibility.
package agent

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"sync"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
)

// MaxJournal bounds the on-disk journal in bytes.
const MaxJournal = 64 << 10

// ErrRecovery requires explicit recovery; callers must not reset durable floors.
var ErrRecovery = errors.New("agent journal recovery required")

// Volume is a compiled publication destination, never an input path.
type Volume string

// Supported local destination volumes.
const (
	StoreGate    Volume = "store-gate"
	EdgeGate     Volume = "edge-gate"
	EdgeReplica  Volume = "edge-replica"
	EdgeDovecot  Volume = "edge-dovecot"
	StoreDovecot Volume = "store-dovecot"
	Postfix      Volume = "postfix"
	EdgeACME     Volume = "edge-acme"
	Unbound      Volume = "unbound"
	FilterGate   Volume = "filter-gate"
	// FilterData has no counter: its file is compared, not counted.
	FilterData Volume = "filter-data"
)

var volumes = []Volume{StoreGate, EdgeGate, EdgeReplica, EdgeDovecot, StoreDovecot, Postfix, EdgeACME, Unbound, FilterGate}

// Receipt contains identity/digests only, never response bodies or secret bytes.
type Receipt struct {
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
}

// TrustReceipt pins the accepted anchor and signed-list high-water.
type TrustReceipt struct {
	Anchor       string `json:"anchor"`
	AnchorSHA256 string `json:"anchor_sha256"`
	ListSHA256   string `json:"list_sha256"`
	Number       int64  `json:"number"`
}

// Progress records a reserved counter and observed component steps.
type Progress struct {
	Reserved uint64 `json:"reserved"`
	Staged   bool   `json:"staged"`
	Applied  bool   `json:"applied"`
	// Published: a write reached this volume once. Only then does a missing
	// generation file mean a wiped volume; a reservation whose first write
	// failed (a read-only volume) retries.
	Published bool `json:"published,omitempty"`
}

// JournalVersion is the journal schema. Version 1 is upgraded once on open;
// an older image refuses a version 2 journal, so the upgrade blocks an image
// downgrade (plan of pklnx/nuntius#2, design 6, N12).
const JournalVersion = 2

// Dovecot apply phases of one Dovecot volume (plan, design 6).
const (
	PhaseSetWritten     = "set_written"
	PhasePointerWritten = "pointer_written"
	PhaseReloadSent     = "reload_sent"
	PhaseCloseSent      = "close_sent"
	PhaseObserved       = "observed"
)

// MaxReloadPIDs bounds the login pid snapshot journaled with reload_sent.
const MaxReloadPIDs = 32

// DovecotProgress is the apply record of one Dovecot volume (plan of
// pklnx/nuntius#40, design 4): the target G; the set the pointer names (or is
// about to name) with its digest and marker T; the previous configuration,
// always the last one observed loaded (the rollback target); the set and
// marker of a rolled-back attempt, kept for late acceptance until the next
// set write; the last seen per-start token S and the anvil pid seen under it;
// the login pids taken right before the reload; the forced closes; and the
// phase.
type DovecotProgress struct {
	Target         int64  `json:"target_generation"`
	Set            uint64 `json:"set"`
	SetSHA256      string `json:"set_sha256"`
	Marker         string `json:"marker"`
	Start          string `json:"start"`
	Previous       uint64 `json:"previous_set"`
	PreviousMarker string `json:"previous_marker"`
	FailedSet      uint64 `json:"failed_set"`
	FailedMarker   string `json:"failed_marker"`
	AnvilPID       int    `json:"anvil_pid"`
	ReloadPIDs     []int  `json:"reload_pids,omitempty"`
	CloseLog
	Phase string `json:"phase"`
}

// CloseLog is what the bound of the forced closes needs (pklnx/nuntius#44). It
// is journaled before each stop, goes back if the stop is refused, and every
// new apply keeps it.
type CloseLog struct {
	// CloseAt is the time of the last stop, in Unix seconds.
	CloseAt int64 `json:"close_at,omitempty"`
	// CloseCount is the number of stops since the last reset.
	CloseCount int `json:"close_count,omitempty"`
	// CloseStart is the S read right before the last stop, "" without one.
	CloseStart string `json:"close_start,omitempty"`
	// CloseOpen: no new S was seen since the last stop. The first one belongs
	// to that stop, every other one is a foreign restart.
	CloseOpen bool `json:"close_open,omitempty"`
	// CloseNeed: the open stop is one of a need reload, and the set it was for
	// may be loaded without it. No need signal is left then, so closeAgain
	// repeats the stop.
	CloseNeed bool `json:"close_need,omitempty"`
}

// Floor is the last journaled report row of one component, so reports stay
// monotone across restarts (plan, design 10). Applied 0 is null (watchers).
// It is journaled before a report carries it: a row control never saw does no
// harm, but an accepted row whose answer was lost must not be forgotten
// (pklnx/nuntius#41, M1).
type Floor struct {
	Written int64  `json:"written_generation"`
	Applied int64  `json:"applied_generation"`
	Counter uint64 `json:"counter"`
	SHA256  string `json:"sha256"`
}

// next is the row that follows f once the evidence says row. Nothing goes
// down, and a counter keeps its digest, as control's Observe demands: another
// digest under a counter that is not higher takes f's counter + 1. So a changed
// digest rule never leaves a row the journal refuses on every pass.
func (f Floor) next(row Floor) Floor {
	row.Written = max(f.Written, row.Written)
	row.Applied = max(f.Applied, row.Applied)
	if row.SHA256 == f.SHA256 {
		row.Counter = max(f.Counter, row.Counter)
	} else {
		row.Counter = max(f.Counter+1, row.Counter)
	}
	return row
}

// Revocation is the fixed-size revocation record (pklnx/nuntius#42). The two
// replica digests are equal unless a write of the replica is open; the baseline
// is "" on a first run, and unknownDigest if it was lost. The kick set's
// digests are "" without a set; the previous one is kept only while the write
// is open. The three G values divide the set's entries into groups
// (Revocation.group). Times are Unix seconds, 0 if not set.
type Revocation struct {
	Baseline         string `json:"baseline_sha256"`
	Target           string `json:"target_sha256"`
	TargetGeneration int64  `json:"target_generation"`
	KickSet          string `json:"kicks_sha256"`
	PreviousKickSet  string `json:"previous_kicks_sha256"`
	// Pass1Through: pass 1 is done for every entry up to this G.
	Pass1Through int64 `json:"pass1_through"`
	// ClosingThrough and ClosingSince: the group that waits for pass 2, and
	// when its time began.
	ClosingThrough int64 `json:"closing_through"`
	ClosingSince   int64 `json:"closing_since"`
	// DoneThrough: both passes are done up to this G.
	DoneThrough int64 `json:"done_through"`
	// WaitingSince: since when pass 1 is possible but not done.
	WaitingSince int64 `json:"waiting_since"`
}

// open reports whether a write of the replica has begun and not ended.
func (r Revocation) open() bool { return r.Baseline != r.Target }

func validRevocation(r Revocation, highest int64) bool {
	optional := func(d string) bool { return d == "" || digest(d) }
	return optional(r.Baseline) && digest(r.Target) && optional(r.KickSet) && optional(r.PreviousKickSet) &&
		(r.PreviousKickSet == "" || r.open()) &&
		r.TargetGeneration >= 1 && r.TargetGeneration <= highest &&
		0 <= r.DoneThrough && r.DoneThrough <= r.ClosingThrough && r.ClosingThrough <= r.Pass1Through && r.Pass1Through <= r.TargetGeneration &&
		r.ClosingSince >= 0 && (r.ClosingSince > 0) == (r.ClosingThrough > r.DoneThrough) && r.WaitingSince >= 0
}

// State is the fixed v2 journal. Generations are logical signed-int64 values;
// Progress.Reserved is an independent 19-digit local writer counter.
type State struct {
	Version           int                        `json:"version"`
	DeploymentID      string                     `json:"deployment_id"`
	ServerID          int64                      `json:"server_id"`
	HighestGeneration int64                      `json:"highest_generation"`
	Digests           []Receipt                  `json:"digests"`
	NonemptyHistory   bool                       `json:"nonempty_history"`
	PendingGeneration int64                      `json:"pending_generation"`
	Volumes           map[Volume]Progress        `json:"volumes"`
	Trust             []TrustReceipt             `json:"trust"`
	Certificates      []Receipt                  `json:"certificates"`
	ErrorCode         string                     `json:"error_code"`
	Dovecot           map[Volume]DovecotProgress `json:"dovecot"`
	Floors            map[string]Floor           `json:"floors"`
	Revocation        *Revocation                `json:"revocation,omitempty"`
}

// stateV1 is the version 1 journal, read only to upgrade it.
type stateV1 struct {
	Version           int                 `json:"version"`
	DeploymentID      string              `json:"deployment_id"`
	ServerID          int64               `json:"server_id"`
	HighestGeneration int64               `json:"highest_generation"`
	Digests           []Receipt           `json:"digests"`
	NonemptyHistory   bool                `json:"nonempty_history"`
	PendingGeneration int64               `json:"pending_generation"`
	Volumes           map[Volume]Progress `json:"volumes"`
	Trust             []TrustReceipt      `json:"trust"`
	Certificates      []Receipt           `json:"certificates"`
	ErrorCode         string              `json:"error_code"`
}

// journalNames is the closed name set of the journal directory: the journal,
// its initialization marker, the kick set and the last public TLS answer, each
// with its temporary name. Anything else refuses recovery. The session snapshot names
// of pklnx/nuntius#39 are gone: the login pids live in the apply record
// (pklnx/nuntius#40, design 14).
var journalNames = []string{
	"journal.json", "journal.json.tmp", "initialized", "initialized.tmp",
	kickSetFile, kickSetFile + ".tmp", publicTLSFile, publicTLSFile + ".tmp",
}

// Journal owns one locked identity directory and a durable state snapshot.
type Journal struct {
	mu     sync.Mutex
	dir    *privatefile.Dir
	state  State
	failed bool
}

// OpenJournal initializes only a pristine identity directory. A durable marker
// prevents a missing journal from silently discarding an existing high-water.
// The directory is locked until Close; a second agent refuses immediately.
func OpenJournal(dir string, deploymentID string, serverID int64) (*Journal, error) {
	d, err := privatefile.Open(dir)
	if err != nil {
		return nil, ErrRecovery
	}
	ok := false
	defer func() {
		if !ok {
			_ = d.Close()
		}
	}()
	if d.Lock() != nil {
		return nil, ErrRecovery
	}
	if d.CheckNames(journalNames) != nil {
		return nil, ErrRecovery
	}
	j := &Journal{dir: d}
	raw, err := d.Read("journal.json", MaxJournal, 0o600)
	if errors.Is(err, fs.ErrNotExist) {
		if e := d.Check("initialized", 0o600); !errors.Is(e, fs.ErrNotExist) {
			return nil, ErrRecovery
		}
		if e := d.Check("journal.json.tmp", 0o600); !errors.Is(e, fs.ErrNotExist) {
			return nil, ErrRecovery
		}
		j.state = State{Version: JournalVersion, DeploymentID: deploymentID, ServerID: serverID, Digests: []Receipt{}, Volumes: map[Volume]Progress{}, Trust: []TrustReceipt{}, Certificates: []Receipt{}, Dovecot: map[Volume]DovecotProgress{}, Floors: map[string]Floor{}}
		if validate(j.state) != nil {
			return nil, ErrRecovery
		}
		if d.Write("initialized", nil, 0o600) != nil {
			return nil, ErrRecovery
		}
		if j.save(j.state) != nil {
			return nil, ErrRecovery
		}
	} else if err != nil {
		return nil, ErrRecovery
	} else {
		state, upgraded, e := decodeJournal(raw)
		if e != nil || state.DeploymentID != deploymentID || state.ServerID != serverID || d.Check("initialized", 0o600) != nil {
			return nil, ErrRecovery
		}
		j.state = state
		// The one-way upgrade is durable before anything else runs.
		if upgraded && j.save(j.state) != nil {
			return nil, ErrRecovery
		}
	}
	ok = true
	return j, nil
}

// decodeJournal accepts exactly the canonical bytes of a valid version 1 or
// version 2 journal. Internally generated canonical JSON makes unknown,
// duplicate, missing, null and trailing members unambiguously invalid,
// including nested ones. Version 1 is upgraded: the new members start empty.
// The bool reports a state changed on decode, saved before anything runs.
func decodeJournal(raw []byte) (State, bool, error) {
	var head struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(raw, &head) != nil {
		return State{}, false, ErrRecovery
	}
	switch head.Version {
	case 1:
		var o stateV1
		if json.Unmarshal(raw, &o) != nil || o.Version != 1 {
			return State{}, false, ErrRecovery
		}
		if canonical, _ := json.Marshal(o); !bytes.Equal(raw, canonical) {
			return State{}, false, ErrRecovery
		}
		s := State{Version: JournalVersion, DeploymentID: o.DeploymentID, ServerID: o.ServerID, HighestGeneration: o.HighestGeneration, Digests: o.Digests, NonemptyHistory: o.NonemptyHistory, PendingGeneration: o.PendingGeneration, Volumes: o.Volumes, Trust: o.Trust, Certificates: o.Certificates, ErrorCode: o.ErrorCode, Dovecot: map[Volume]DovecotProgress{}, Floors: map[string]Floor{}}
		// Version 1 did not record publication: every reserved volume
		// counts as published, so wipe detection stays.
		for v, p := range s.Volumes {
			p.Published = true
			s.Volumes[v] = p
		}
		if validate(s) != nil {
			return State{}, false, ErrRecovery
		}
		return s, true, nil
	case JournalVersion:
		var s State
		if json.Unmarshal(raw, &s) != nil {
			return State{}, false, ErrRecovery
		}
		if canonical, _ := json.Marshal(s); !bytes.Equal(raw, canonical) {
			return State{}, false, ErrRecovery
		}
		// A v2 journal written before `published` existed (a development
		// build of main) has staged volumes without it: a staged volume
		// had a completed write, so it counts as published. The default is
		// saved once on open.
		defaulted := false
		for v, p := range s.Volumes {
			if p.Staged && !p.Published {
				p.Published = true
				s.Volumes[v] = p
				defaulted = true
			}
		}
		// The same for an open forced close written before it was counted.
		for v, p := range s.Dovecot {
			if p.Phase == PhaseCloseSent && !p.CloseOpen {
				p.CloseCount, p.CloseOpen = max(p.CloseCount, 1), true
				s.Dovecot[v] = p
				defaulted = true
			}
		}
		if validate(s) != nil {
			return State{}, false, ErrRecovery
		}
		return s, defaulted, nil
	}
	return State{}, false, ErrRecovery
}

// Close releases the single-writer lock and directory handle.
func (j *Journal) Close() error { return j.dir.Close() }
func clone(s State) State {
	b, _ := json.Marshal(s)
	var out State
	_ = json.Unmarshal(b, &out)
	return out
}

// State returns a detached copy of the last durable snapshot.
func (j *Journal) State() State {
	j.mu.Lock()
	defer j.mu.Unlock()
	return clone(j.state)
}
func (j *Journal) save(s State) error {
	if j.failed || validate(s) != nil {
		return ErrRecovery
	}
	b, err := json.Marshal(s)
	if err != nil || len(b) > MaxJournal {
		return ErrRecovery
	}
	// A failed fsync can be ambiguous. This instance refuses all subsequent
	// operations; restart must read durable state before another reservation.
	if j.dir.Write("journal.json", b, 0o600) != nil {
		j.failed = true
		return ErrRecovery
	}
	j.state = clone(s)
	return nil
}

// Update persists validated progress, refusing identity, generation, digest,
// nonempty-history, local-counter and same-anchor signed-list rollback.
func (j *Journal) Update(s State) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	o := j.state
	if s.DeploymentID != o.DeploymentID || s.ServerID != o.ServerID || s.HighestGeneration < o.HighestGeneration || (o.NonemptyHistory && !s.NonemptyHistory) {
		return ErrRecovery
	}
	if s.HighestGeneration == o.HighestGeneration && !sameDigests(o.Digests, s.Digests) {
		return ErrRecovery
	}
	for v, p := range o.Volumes {
		if s.Volumes[v].Reserved < p.Reserved || (p.Published && !s.Volumes[v].Published) {
			return ErrRecovery
		}
	}
	// Floors, Dovecot apply records and the revocation record, once written,
	// are never dropped: their absence means "never reported" or "baseline
	// lost" to a restart (plan, designs 6, 9 and 10).
	if o.Revocation != nil && (s.Revocation == nil || s.Revocation.TargetGeneration < o.Revocation.TargetGeneration) {
		return ErrRecovery
	}
	for v := range o.Dovecot {
		if _, ok := s.Dovecot[v]; !ok {
			return ErrRecovery
		}
	}
	for k, f := range o.Floors {
		n, ok := s.Floors[k]
		if !ok || f.next(n) != n {
			return ErrRecovery
		}
	}
	for _, held := range o.Trust {
		i := slices.IndexFunc(s.Trust, func(t TrustReceipt) bool { return t.Anchor == held.Anchor })
		if i < 0 {
			return ErrRecovery
		}
		n := s.Trust[i]
		if n.AnchorSHA256 != held.AnchorSHA256 || n.Number < held.Number || (n.Number == held.Number && n.ListSHA256 != held.ListSHA256) {
			return ErrRecovery
		}
	}
	return j.save(s)
}

// Reserve is suitable as gatebundle.WriteWithFloor's callback. It is durable
// before returning, and refuses reuse even if a prior publication failed.
func (j *Journal) Reserve(volume Volume, counter uint64) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := clone(j.state)
	p := s.Volumes[volume]
	if !slices.Contains(volumes, volume) || counter <= p.Reserved || counter > gatebundle.MaxGeneration {
		return ErrRecovery
	}
	p.Reserved, p.Staged, p.Applied = counter, false, false
	s.Volumes[volume] = p
	return j.save(s)
}

func digest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && s == hex.EncodeToString(b)
}
func receipts(rs []Receipt, kinds []string) bool {
	seen := map[string]bool{}
	if rs == nil || len(rs) > len(kinds) {
		return false
	}
	for _, r := range rs {
		if !slices.Contains(kinds, r.Kind) || seen[r.Kind] || !digest(r.SHA256) {
			return false
		}
		seen[r.Kind] = true
	}
	return true
}
func validate(s State) error {
	if s.Version != JournalVersion || !deploymentID(s.DeploymentID) || s.ServerID < 1 || s.HighestGeneration < 0 || s.PendingGeneration < 0 || (s.PendingGeneration != 0 && s.PendingGeneration < s.HighestGeneration) || s.Volumes == nil || len(s.Volumes) > len(volumes) || s.Trust == nil || len(s.Trust) > 4 {
		return ErrRecovery
	}
	if !receipts(s.Digests, agentprotocol.Kinds(pki.Roles)) || !receipts(s.Certificates, keyKinds) {
		return ErrRecovery
	}
	for v, p := range s.Volumes {
		if !slices.Contains(volumes, v) || p.Reserved == 0 || p.Reserved > gatebundle.MaxGeneration || (p.Applied && (!p.Staged || v == Postfix || v == Unbound)) || (p.Staged && !p.Published) {
			return ErrRecovery
		}
	}
	seen := map[string]bool{}
	for _, t := range s.Trust {
		if !slices.Contains([]string{"service", "agent", "store-client", "groupware-client"}, t.Anchor) || seen[t.Anchor] || !digest(t.AnchorSHA256) || !digest(t.ListSHA256) || t.Number < 1 {
			return ErrRecovery
		}
		seen[t.Anchor] = true
	}
	if !slices.Contains([]string{"", "waiting", "control_rollback", "publication_refused", "gate_not_ready", "join_outcome_unknown", "reload_failed"}, s.ErrorCode) {
		return ErrRecovery
	}
	return validateV2(s)
}

// floorNames is the report vocabulary of agentprotocol.ValidateStatus, as
// "<role digest kind>/<component>".
var floorNames = []string{
	"agent/agent", "agent/tls", "edge/edge", "edge/edge-gate", "edge/postfix", "edge/unbound",
	"edge-dovecot/dovecot", "edge-dovecot/tls", "store/store-gate", "store/dovecot", "store/tls", "store/unbound", filterFloor,
}

func hexToken(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 16 && hex.EncodeToString(b) == s
}

// validateV2 checks the members version 2 adds.
func validateV2(s State) error {
	if s.Dovecot == nil || s.Floors == nil || len(s.Floors) > len(floorNames) {
		return ErrRecovery
	}
	for v, p := range s.Dovecot {
		if (v != EdgeDovecot && v != StoreDovecot) || validDovecot(p, s.HighestGeneration) != nil {
			return ErrRecovery
		}
	}
	for k, f := range s.Floors {
		watcher := strings.HasSuffix(k, "/postfix") || strings.HasSuffix(k, "/unbound")
		if !slices.Contains(floorNames, k) || f.Written < 1 || f.Written > s.HighestGeneration || f.Applied < 0 || f.Applied > f.Written || watcher != (f.Applied == 0) || f.Counter < 1 || f.Counter > agentprotocol.MaxCounter || !digest(f.SHA256) {
			return ErrRecovery
		}
	}
	if s.Revocation != nil && !validRevocation(*s.Revocation, s.HighestGeneration) {
		return ErrRecovery
	}
	return nil
}

// validDovecot checks one apply record. The previous and failed sets come
// with their markers or not at all; a rollback record names the previous set
// as its target, so Previous may equal Set, while a failed set never does.
func validDovecot(p DovecotProgress, highest int64) error {
	phase := slices.Contains([]string{PhaseSetWritten, PhasePointerWritten, PhaseReloadSent, PhaseCloseSent, PhaseObserved}, p.Phase)
	marker := func(set uint64, m string) bool {
		return set <= dovecotset.MaxSet && (set == 0) == (m == "") && (m == "" || hexToken(m))
	}
	if !phase || p.Target < 1 || p.Target > highest || p.Set < 1 || p.Set > dovecotset.MaxSet || !digest(p.SetSHA256) || !hexToken(p.Marker) || (p.Start != "" && !hexToken(p.Start)) {
		return ErrRecovery
	}
	if !marker(p.Previous, p.PreviousMarker) || !marker(p.FailedSet, p.FailedMarker) || (p.FailedSet != 0 && p.FailedSet == p.Set) || p.AnvilPID < 0 || len(p.ReloadPIDs) > MaxReloadPIDs {
		return ErrRecovery
	}
	// A forced close replaces a loaded configuration: it has a previous one.
	if p.CloseAt < 0 || p.CloseCount < 0 || (p.CloseStart != "" && !hexToken(p.CloseStart)) || (p.CloseAt == 0 && p.CloseLog != (CloseLog{})) || (p.CloseNeed && !p.CloseOpen) {
		return ErrRecovery
	}
	if p.Phase == PhaseCloseSent && (p.CloseCount == 0 || !p.CloseOpen || p.Previous == 0) {
		return ErrRecovery
	}
	for _, pid := range p.ReloadPIDs {
		if pid < 1 {
			return ErrRecovery
		}
	}
	return nil
}

func deploymentID(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 16 && hex.EncodeToString(b) == s
}
