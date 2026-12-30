package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/edge"
)

// Reports (pklnx/nuntius#41, design 3 and 4). Every component has one function
// that turns evidence into a row; Floor.next makes the rows monotone, and they
// are journaled before a report carries them: control may have accepted a
// report whose answer was lost.

// reportInterval spaces reports of a role whose rows do not change.
const reportInterval = 30 * time.Second

// reportHook names the report in the crash hook; it is no volume.
const reportHook Volume = "report"

// expectedComponents is what a healthy role reports.
var expectedComponents = map[string][]string{
	"agent":        {"agent"},
	"edge":         {"edge-gate", "edge", "postfix"},
	"edge-dovecot": {"dovecot"},
	"store":        {"store-gate", "dovecot"},
	// edge-gate has no report of its own: the edge's names the gate.
	agentprotocol.KindFilter: {string(FilterGate)},
}

// component is one report row in the making.
type component struct {
	name string
	// row is the evidence of this pass, then the journaled row; Written 0:
	// there is none yet, and the component is left out.
	row Floor
	// cause says why the component is not healthy, in fixed text; "" if the
	// evidence shows nothing wrong. probe then asks the running service, only
	// when a report is due.
	cause string
	probe func() string
	// failed makes the role's error code apply_failed.
	failed bool
}

func (c component) watcher() bool { return c.name == "postfix" }

// roleMemory is the last report control accepted for a role, and the last
// health logged.
type roleMemory struct {
	at         time.Time
	generation int64
	rows       []Floor
	healthy    bool
	logged     string
}

// roleHealth is the one rule for a role's health: every expected component is
// there and healthy and shows this G, applied too except for a watcher. It
// names the first component that does not, and why.
func roleHealth(kind string, g int64, components []component) (name, cause, code string) {
	for _, want := range expectedComponents[kind] {
		i := slices.IndexFunc(components, func(c component) bool { return c.name == want })
		why := ""
		switch {
		case components[i].cause != "":
			why = components[i].cause
		case components[i].row.Written != g:
			why = "it does not have the current generation yet"
		case !components[i].watcher() && components[i].row.Applied != g:
			why = "it has not applied the current generation yet"
		}
		if why != "" && cause == "" {
			name, cause, code = want, why, "not_ready"
		}
		if why != "" && components[i].failed {
			code = "apply_failed"
		}
	}
	return name, cause, code
}

// report journals the changed rows, then sends each role's report: at once if
// a row or G changed since the last accepted report, otherwise every 30
// seconds. That is at most one report per role and pass, whatever a consumer
// answers; a change of health alone waits for the interval. It returns nil
// only if every role is healthy.
func (a *Agent) report(ctx context.Context, c *candidate) error {
	roles, e := a.collect(ctx, c)
	if e != nil {
		return e
	}
	if a.reports == nil {
		a.reports = map[string]*roleMemory{}
	}
	g, healthy := c.manifest.Generation, true
	var failed error
	for _, b := range c.manifest.Bundles {
		if len(roles[b.Kind]) == 0 {
			continue // nothing of this bundle is reported here
		}
		mem := a.reports[b.Kind]
		if mem == nil {
			mem = &roleMemory{}
			a.reports[b.Kind] = mem
		}
		components := roles[b.Kind]
		rows := make([]Floor, len(components))
		for i := range components {
			rows[i] = components[i].row
		}
		// A clock that was set back makes the report due, not late.
		age := a.now().Sub(mem.at)
		if mem.generation == g && slices.Equal(rows, mem.rows) && age >= 0 && age < reportInterval {
			_, cause, _ := roleHealth(b.Kind, g, components)
			healthy = healthy && mem.healthy && cause == ""
			continue
		}
		for i := range components {
			if components[i].cause == "" && components[i].probe != nil {
				components[i].cause = components[i].probe()
			}
		}
		name, cause, code := roleHealth(b.Kind, g, components)
		a.logHealth(mem, b.Kind, name, cause)
		healthy = healthy && cause == ""
		req := agentprotocol.StatusRequest{Version: 1, Generation: g, RoleDigest: agentprotocol.RoleDigest{Kind: b.Kind, SHA256: b.SHA256}, Healthy: cause == "", ErrorCode: code}
		for _, p := range components {
			if p.row.Written == 0 {
				continue
			}
			row := agentprotocol.Component{Name: p.name, Written: p.row.Written, Counter: p.row.Counter, SHA256: p.row.SHA256, Healthy: p.cause == ""}
			if !p.watcher() {
				applied := p.row.Applied
				row.Applied = &applied
			}
			req.Components = append(req.Components, row)
		}
		if len(req.Components) > 0 {
			// One refused role does not keep the others from reporting.
			if e := a.send(ctx, req); e != nil {
				failed = errors.Join(failed, e)
				continue
			}
			if e := a.step(reportHook, "sent"); e != nil {
				return e
			}
		}
		mem.at, mem.generation, mem.rows, mem.healthy = a.now(), g, rows, cause == ""
	}
	if failed != nil {
		return failed
	}
	if !healthy {
		return ErrNotReady
	}
	return nil
}

// logHealth logs a role's health when it changes, in fixed text only.
func (a *Agent) logHealth(mem *roleMemory, kind, name, cause string) {
	state := "healthy"
	if cause != "" {
		state = name + ": " + cause
	}
	if state == mem.logged {
		return
	}
	mem.logged = state
	if cause == "" {
		a.log().Info("report: the role is healthy", "role", kind)
		return
	}
	a.log().Warn("report: the role is not healthy", "role", kind, "component", name, "cause", cause)
}

// postStatus sends one report to control.
func (a *Agent) postStatus(ctx context.Context, req agentprotocol.StatusRequest) error {
	if agentprotocol.ValidateStatus(req) != nil {
		return ErrPublication
	}
	raw, _ := json.Marshal(req)
	response, e := a.transport.small(ctx, false, [32]byte{}, nil, http.MethodPost, "/agent/v1/status", raw, agentprotocol.MaxRequest)
	if e != nil {
		return e
	}
	var result agentprotocol.StatusResponse
	if desiredstate.DecodeJSON(response, &result) != nil || result.Version != 1 || result.AcceptedGeneration != req.Generation || result.DesiredGeneration < req.Generation {
		return ErrPublication
	}
	return nil
}

// collect reads the evidence of every role, journals the rows it changes and
// returns the components with their journaled rows.
func (a *Agent) collect(ctx context.Context, c *candidate) (map[string][]component, error) {
	s := a.journal.State()
	roles := map[string][]component{}
	changed := false
	for _, b := range c.manifest.Bundles {
		var list []component
		switch b.Kind {
		case "agent":
			list = []component{a.agentRow(c, s)}
		case "edge":
			list = []component{gateRow(c, s, EdgeGate, c.routeDigest), a.edgeRow(ctx, c, s), a.postfixRow(ctx, s)}
		case "edge-dovecot":
			list = []component{a.dovecotRow(ctx, c, s, EdgeDovecot, b.Kind)}
		case "store":
			list = []component{gateRow(c, s, StoreGate, c.materialDigest), a.dovecotRow(ctx, c, s, StoreDovecot, b.Kind)}
		case agentprotocol.KindFilter:
			if slices.Contains(a.cfg.Roles, roleFilter) {
				list = []component{filterRow(c, s)}
			}
		}
		for i := range list {
			key := b.Kind + "/" + list[i].name
			floor, held := s.Floors[key]
			row := list[i].row
			// Without an applied generation the protocol has no row for
			// anything but a watcher: left out until there is one.
			if row.Written > 0 && (row.Applied > 0 || list[i].watcher()) {
				floor, held = floor.next(row), true
			}
			if held && s.Floors[key] != floor {
				s.Floors[key], changed = floor, true
			}
			list[i].row = floor
			if !held && list[i].cause == "" {
				list[i].cause = "it has not applied anything yet"
			}
		}
		roles[b.Kind] = list
	}
	if !changed {
		return roles, nil
	}
	if a.journal.Update(s) != nil {
		return nil, ErrRecovery
	}
	return roles, a.step(reportHook, "rows-journaled")
}

func (a *Agent) agentRow(c *candidate, s State) component {
	g := c.manifest.Generation
	out := component{name: "agent", row: Floor{Written: g, Applied: g, Counter: uint64(g), SHA256: c.bundleSHA256("agent")}} // #nosec G115 -- manifest validates positive signed G.
	k := a.id.key("agent")
	if s.PendingGeneration != 0 || k == nil || !slices.Equal(k.Certificate, c.certificates["agent"]) {
		out.cause = "the publication is not complete"
	}
	return out
}

// gateRow: a write counts once it is staged for this G, and as applied once
// the gate was observed with it.
func gateRow(c *candidate, s State, v Volume, sha string) component {
	out, g := component{name: string(v)}, c.manifest.Generation
	if p := s.Volumes[v]; p.Staged {
		out.row = Floor{Written: g, Applied: s.Floors[gateKind(v)+"/"+string(v)].Applied, Counter: p.Reserved, SHA256: sha}
		if p.Applied {
			out.row.Applied = g
		}
	}
	if !c.observed[v] {
		out.cause = "the gate does not show the written files"
	}
	return out
}

func gateKind(v Volume) string {
	if v == EdgeGate {
		return "edge"
	}
	return "store"
}

// edgeRow: written, counter and digest come from the agent's own write;
// nuntius-edge can only raise applied, up to written. Sessions of revoked users
// that could not be ended make the edge unhealthy too.
func (a *Agent) edgeRow(ctx context.Context, c *candidate, s State) (out component) {
	staged := s.Volumes[EdgeReplica].Staged
	out = component{name: "edge", row: s.Floors["edge/edge"]}
	if staged {
		out.row = Floor{Written: c.manifest.Generation, Applied: out.row.Applied, Counter: s.Volumes[EdgeReplica].Reserved, SHA256: c.bundleSHA256("edge")}
	}
	defer func() {
		if cause := a.kickCause(s.Revocation); cause != "" {
			out.failed = true
			if out.cause == "" {
				out.cause = cause
			}
		}
	}()
	now := a.now() // before the request: the answer cannot be older
	st, e := a.edgeStatus(ctx)
	if e != nil {
		out.cause = "the status socket gives no answer"
		return out
	}
	if !validEdgeStatus(st, out.row, staged, s.HighestGeneration, now) {
		out.cause = "its status contradicts itself or the written replica"
		if !a.edgeWarned {
			a.edgeWarned = true
			a.log().Warn("report: the status of nuntius-edge contradicts itself or the written replica; it is ignored")
		}
		return out
	}
	a.edgeWarned = false
	applied := int64(0)
	if st.AppliedGeneration != nil {
		applied = int64(*st.AppliedGeneration) // #nosec G115 -- validEdgeStatus bounds it.
	}
	if applied <= out.row.Written {
		out.row.Applied = max(out.row.Applied, applied)
	}
	switch {
	case st.RefusalCode == edge.RefusalCandidateRefused || st.RefusalCode == edge.RefusalIdentityRefused:
		out.cause, out.failed = "nuntius-edge refused the replica or its identity", true
	case !staged:
		out.cause = "the replica of the current generation is not written yet"
	case applied != out.row.Written:
		out.cause = "it has not applied the current generation yet"
	case !st.Ready:
		out.cause = "nuntius-edge is not ready"
	}
	want := out.row.SHA256
	out.probe = func() string {
		d, e := a.outputDir(EdgeReplica)
		if e != nil {
			return "the replica volume cannot be read"
		}
		defer func() { _ = d.Close() }()
		if disk, _, e := d.Digest("replica.json", 8<<20, 0o400); e != nil || hex.EncodeToString(disk[:]) != want {
			return "the replica on the volume is not the written one"
		}
		return ""
	}
	return out
}

// postfixRow: the Postfix step journaled the row with its finished write. After
// a failed write the held row goes out unhealthy.
func (a *Agent) postfixRow(ctx context.Context, s State) component {
	out := component{name: "postfix", row: s.Floors[postfixFloor]}
	if !a.postfix.complete {
		out.cause = "the volume is not written"
	}
	out.probe = func() string {
		if a.banner(ctx, Postfix) != nil {
			return "Postfix does not greet on its private address"
		}
		return ""
	}
	return out
}

// dovecotDisk is what a Dovecot volume holds: the marker and digest of the set
// the pointer names, the store's users and master, and the digest the report
// carries.
type dovecotDisk struct {
	marker, set, digest string
	files               [][32]byte
	// server is the public certificate of the edge's set, nil without one.
	server []byte
}

// readDovecot reads a Dovecot volume. The edge's reported digest is the set's;
// the store's covers users and master too, which change without a new set.
func (a *Agent) readDovecot(v Volume) (dovecotDisk, error) {
	var out dovecotDisk
	vol, e := dovecotset.Open(a.cfg.Volumes[v], dovecotRole(v))
	if e != nil {
		return out, e
	}
	defer func() { _ = vol.Close() }()
	ptr, e := vol.ReadPointer()
	if e != nil {
		return out, e
	}
	m, e := vol.ReadSet(ptr.Set)
	if e != nil {
		return out, e
	}
	if out.set, e = dovecotset.Digest(m, ptr); e != nil {
		return out, e
	}
	out.marker, out.digest, out.server = ptr.Marker, out.set, m.ServerPEM
	if v == EdgeDovecot {
		return out, nil
	}
	d, e := a.outputDir(v)
	if e != nil {
		return out, e
	}
	defer func() { _ = d.Close() }()
	h := sha256.New()
	h.Write([]byte("nuntius-store-dovecot-v1\n" + out.set + "\n"))
	for _, f := range renderedFiles {
		if f.volume != StoreDovecot || f.obsolete {
			continue
		}
		file, _, e := d.Digest(f.name, 8<<20, 0o440)
		if e != nil {
			return out, e
		}
		h.Write(file[:])
		out.files = append(out.files, file)
	}
	out.digest = hex.EncodeToString(h.Sum(nil))
	return out, nil
}

// dovecotRow: written is G once the data files on the volume are G's and the
// pointer names G's set. Applied and health need the same evidence, a greeting read for this
// report with the marker on the volume: the last apply step says nothing about
// a Dovecot that stopped since. A deferred or rolled-back set keeps written,
// and the digest describes what is on disk. If the row already says G but the
// volume holds something else (another set wanted at the same G, a file changed
// from outside), written and applied cannot go back: the component is unhealthy.
// The public certificate does not belong to G, so a set that differs only in
// server.pem is G's; publicWaits says when that makes the component unhealthy.
func (a *Agent) dovecotRow(ctx context.Context, c *candidate, s State, v Volume, kind string) component {
	out, g := component{name: "dovecot"}, c.manifest.Generation
	floor := s.Floors[kind+"/dovecot"]
	status := a.DovecotStatus(v)
	out.failed = status.Code == DovecotApplyFailed
	material := c.edgeSet
	if v == StoreDovecot {
		material = c.storeSet
		if !s.Volumes[v].Staged {
			out.cause = "users and master of the current generation are not written yet"
			return out
		}
	}
	disk, e := a.readDovecot(v)
	if errors.Is(e, fs.ErrNotExist) {
		out.cause = "no complete set is on the volume"
		return out
	}
	if e != nil || material == nil {
		out.cause = "the volume cannot be read"
		return out
	}
	core := *material
	core.ServerPEM = disk.server
	want, e := dovecotset.Digest(core, dovecotset.Pointer{Role: dovecotRole(v), Set: 1, APIKey: zeroMarker + zeroMarker, Marker: zeroMarker})
	if e != nil {
		out.cause = "the volume cannot be read"
		return out
	}
	shown := sync.OnceValue(func() bool {
		greeting, e := a.greeting(ctx, v)
		return e == nil && greeting.Marker == disk.marker
	})
	out.row = Floor{Written: floor.Written, Applied: floor.Applied, Counter: 1, SHA256: disk.digest}
	switch {
	case disk.set == want && slices.Equal(disk.files, c.storeFilesOf(v)):
		out.row.Written = g
		if floor.Applied < g && shown() {
			out.row.Applied = g
		}
		out.cause = a.publicWaits(v, material.ServerPEM, disk.server)
	case floor.Written == g:
		out.cause = "the volume does not hold the files of the current generation"
	}
	out.probe = func() string {
		switch {
		case !shown():
			return "Dovecot does not show the set on the volume"
		case !status.Healthy:
			return "the last apply step was not healthy"
		case a.banner(ctx, v) != nil:
			return "IMAP does not greet on the private address"
		}
		return ""
	}
	return out
}

// publicWaits looks at a set on the volume that has another public certificate
// than the one the edge holds: the normal reload waits for old sessions, or the
// set was refused. That may take long and is no fault while the loaded certificate
// is good, so it gives a cause only when that one ends soon, or there is none and
// the TLS ports offer no login.
func (a *Agent) publicWaits(v Volume, want, loaded []byte) (cause string) {
	mem, logged := a.memory(v), ""
	switch {
	case bytes.Equal(want, loaded):
	case len(want) == 0:
		logged = "the public certificate was taken away; it leaves Dovecot with the next reload, which waits for old sessions"
	default:
		logged = causePublicWaits
		if c, e := firstCertificate(loaded); e != nil || endsSoon(c, a.now()) {
			cause = causePublicWaits
		}
	}
	if logged != "" && logged != mem.publicWaits {
		a.log().Info("dovecot: "+logged, "volume", v)
	}
	mem.publicWaits = logged
	return cause
}

const causePublicWaits = "a new public certificate waits for old sessions"
