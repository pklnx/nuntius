package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
)

// The role filter and the edge gate's way to it (pklnx/nuntius#160). The filter
// comes last in every pass, and no fault of it or of the way to it holds up another
// role: mail then waits in Postfix, while logins and delivery go on.

const (
	roleFilter = "filter"
	// filterClient is the key of the filter gate's client certificate for control, which
	// carries the copies of refused mail (pklnx/nuntius#167).
	filterClient = "filter-client"
	filterFloor  = agentprotocol.KindFilter + "/" + string(FilterGate)
	// filterFile is what rspamd's configuration will be made of. It holds the
	// private DKIM keys.
	filterFile = "filter.json"
	// certificateWait is how long the agent waits after control did not issue a
	// certificate for the filter or the way to it.
	certificateWait = time.Minute
)

// filterGroup is rspamd's group in its image, which reads filter-data. A variable
// only for the test, which cannot make files of any group.
var filterGroup = 11333

// filterData is filter.json: the bundle of the filter without its certificates.
type filterData struct {
	Version         int                              `json:"version"`
	MailName        string                           `json:"mail_name"`
	Domains         []desiredstate.FilterDomain      `json:"domains"`
	AliasDomains    []desiredstate.FilterAliasDomain `json:"alias_domains"`
	DKIMKeys        []desiredstate.DKIMKey           `json:"dkim_keys"`
	ExternalAliases []desiredstate.ExternalAlias     `json:"external_aliases"`
	TrustedSenders  []desiredstate.TrustedSender     `json:"trusted_senders"`
}

func withoutFilter(roles []string) []string {
	return slices.DeleteFunc(slices.Clone(roles), func(r string) bool { return r == roleFilter })
}

// noted is what the journal keeps of a manifest: every bundle, also that of a role
// filter which this server does not have. Control may leave that one out and bring
// it again at the same generation, so a held digest of it stays.
func noted(s State, m agentprotocol.Manifest) []Receipt {
	out := make([]Receipt, 0, len(m.Bundles)+1)
	for _, b := range m.Bundles {
		out = append(out, Receipt{b.Kind, b.SHA256})
	}
	isFilter := func(r Receipt) bool { return r.Kind == agentprotocol.KindFilter }
	if i := slices.IndexFunc(s.Digests, isFilter); i >= 0 && s.HighestGeneration == m.Generation && !slices.ContainsFunc(out, isFilter) {
		out = append(out, s.Digests[i])
	}
	return out
}

// sameDigests tells whether next can follow held at one generation: only a digest
// of the filter may be new.
func sameDigests(held, next []Receipt) bool {
	if len(next) == len(held)+1 && next[len(held)].Kind == agentprotocol.KindFilter && !slices.ContainsFunc(held, func(r Receipt) bool { return r.Kind == agentprotocol.KindFilter }) {
		next = next[:len(held)]
	}
	return slices.Equal(held, next)
}

// warnFilter logs a cause of topic when it changes; "" ends it.
func (a *Agent) warnFilter(level slog.Level, topic, cause string) {
	if a.filterWarned == nil {
		a.filterWarned = map[string]string{}
	}
	if a.filterWarned[topic] == cause {
		return
	}
	a.filterWarned[topic] = cause
	if cause != "" {
		a.log().Log(context.Background(), level, cause)
	}
}

// filterRole notes whether control has a bundle for the filter, and names both
// sides when only one has the role. The other roles go on.
func (a *Agent) filterRole(offered bool) {
	a.filterOffered = offered
	own, cause := slices.Contains(a.cfg.Roles, roleFilter), ""
	switch {
	case own && !offered:
		cause = `COMPOSE_PROFILES has the role filter, but control sends no bundle for it: give this server the role with "server roles --add filter", or see control's log`
	case !own && offered:
		cause = `control has the role filter for this server, but COMPOSE_PROFILES has not: add it there, or take it away with "server roles --remove filter"`
	}
	a.warnFilter(slog.LevelWarn, "role", cause)
}

// laterCertificate: control did not issue a certificate that only mail to the
// filter needs. The pass goes on, and the agent asks again later.
func (a *Agent) laterCertificate(kind string, e error) {
	if a.askAgain == nil {
		a.askAgain = map[string]time.Time{}
	}
	a.askAgain[kind] = a.now().Add(certificateWait)
	cause := "control did not answer the request for the certificate of " + kind
	switch {
	case errors.Is(e, errForbidden):
		cause = "control refuses the certificate of " + kind
	case errors.Is(e, errCertificateLimit):
		cause = fmt.Sprintf("control issues no certificate of %s now: this server has got %d within ten days, see \"Too many certificates\" in docs/operations/agent.md", kind, pki.MaxNewCertificates)
	}
	what := "mail waits"
	if kind == filterClient {
		what = "refused mail leaves no copy"
	}
	a.warnFilter(slog.LevelWarn, "certificate "+kind, cause+"; "+what+" until there is one, and the agent asks again")
}

func decodeGateClient(pem []byte) (*gate.Bundle, error) {
	b, e := gatebundle.DecodeClient(pem)
	if e != nil {
		return nil, e
	}
	return &gate.Bundle{Chain: b.Chain, Key: b.Key, Anchors: b.Anchors, Lists: b.Lists}, nil
}

// acceptEdgeGate takes the edge gate's certificate for the filter. Control may not
// have issued it yet, or still have the one of an older key: the edge then goes on
// without a filter.
func (a *Agent) acceptEdgeGate(c *candidate, p desiredstate.TLSPayload) {
	leaf, key, e := a.matchCertificate(agentprotocol.KindEdgeGate, p.Certificates)
	if e != nil {
		return
	}
	c.certificates[agentprotocol.KindEdgeGate] = leaf.Raw
	if b, e := makeBundle(leaf, key, p.Trust); e == nil {
		c.edgeGate = b
	}
}

// buildEgress renders egress.json once every role is validated. A filter part that
// cannot be built is left out: the routes to the stores do not depend on it.
func (a *Agent) buildEgress(c *candidate) error {
	if !slices.Contains(a.cfg.Roles, "edge") {
		return nil
	}
	part, cause := a.egressFilter(c)
	var e error
	if part != nil {
		if c.routes, c.routeDigest, e = renderRoutes(c.stores, part, a.cfg.Mesh); e != nil {
			part, cause = nil, "the edge gate's way to the filter cannot be written; mail waits"
		}
	}
	if part == nil {
		c.edgeGate = nil
		c.routes, c.routeDigest, e = renderRoutes(c.stores, nil, a.cfg.Mesh)
	}
	a.warnFilter(slog.LevelWarn, "way", cause)
	return e
}

// egressFilter is the filter part of this candidate, nil with a cause when mail has
// no way to a filter. A gate outside the mesh is left out and named.
func (a *Agent) egressFilter(c *candidate) (*egressFilter, string) {
	out, outside := &egressFilter{}, ""
	for _, f := range c.filters {
		address := f.GateIPv4
		if address == nil {
			address = f.GateIPv6
		}
		if address == nil {
			continue
		}
		ip, e := netip.ParseAddr(*address)
		if e != nil || !inNetworks(ip, a.cfg.Mesh) {
			outside += " " + f.GateName + " (" + *address + ")"
			continue
		}
		out.Gates = append(out.Gates, egressGate{f.GateName, netip.AddrPortFrom(ip, gate.PortFilter).String()})
	}
	if outside != "" {
		outside = "filter gates with an address outside --mesh-net are left out:" + outside
	}
	a.warnFilter(slog.LevelWarn, "outside", outside)
	switch {
	case len(out.Gates) == 0:
		return nil, "" // control's "server list" names a missing filter
	case c.edgeGate == nil:
		return nil, "there is no certificate of the edge gate for the filter yet; mail waits"
	}
	pem, e := gatebundle.EncodeClient(c.edgeGate)
	if e != nil {
		return nil, "the certificate of the edge gate for the filter is refused; mail waits"
	}
	out.Bundle = string(pem)
	return out, ""
}

// filterStep fetches the filter's bundle and writes both of its volumes, after every
// other role. Only a failure of the agent's own state is an error; everything else
// makes the filter unhealthy and is tried again in the next pass.
func (a *Agent) filterStep(ctx context.Context, c *candidate) error {
	if !slices.Contains(a.cfg.Roles, roleFilter) {
		a.removeFilterData()
		return nil
	}
	i := slices.IndexFunc(c.manifest.Bundles, func(b agentprotocol.Bundle) bool { return b.Kind == agentprotocol.KindFilter })
	if i < 0 {
		return nil
	}
	e := a.applyFilter(ctx, c, c.manifest.Bundles[i])
	var waits filterWaits
	if errors.As(e, &waits) {
		c.filterCause = string(waits)
		return nil
	}
	return e
}

// filterWaits says why the filter cannot take mail yet. Only the filter waits; any
// other error ends the pass.
type filterWaits string

func (f filterWaits) Error() string { return string(f) }

func (a *Agent) applyFilter(ctx context.Context, c *candidate, b agentprotocol.Bundle) error {
	if a.transport.fetch(ctx, b, c.manifest.Generation, a.staging) != nil {
		if e := a.clearStaging(); e != nil {
			return e
		}
		return filterWaits("its bundle cannot be fetched")
	}
	raw, e := readStage(a.staging, b.Kind)
	if name, _ := stageName(b.Kind); a.retireStage(name) != nil {
		return ErrRecovery
	}
	if e != nil {
		return filterWaits("its bundle is refused")
	}
	p, e := a.acceptFilter(c, b, raw)
	if e != nil {
		return e
	}
	if a.writeFilterData(p) != nil {
		return filterWaits("the volume filter-data cannot be written")
	}
	leaf, key, e := a.matchCertificate(string(FilterGate), ofPurpose(p, pki.PurposeGate))
	if e != nil {
		// Control has none for a key that it certified before: that one was revoked
		// since, or never stored. Without this the agent would not ask again.
		delete(a.pendingSeen, string(FilterGate))
		if refused := a.filterWarned["certificate "+string(FilterGate)]; refused != "" {
			return filterWaits(refused)
		}
		return filterWaits("there is no certificate for its gate yet")
	}
	if c.filter, e = makeBundle(leaf, key, p.Trust); e != nil {
		return filterWaits("the certificate for its gate is refused")
	}
	a.acceptFilterClient(c, p)
	return a.publishFilterGate(ctx, c)
}

func ofPurpose(p desiredstate.FilterPayload, purpose pki.Purpose) []desiredstate.Certificate {
	return slices.DeleteFunc(slices.Clone(p.Certificates), func(c desiredstate.Certificate) bool { return c.Purpose != string(purpose) })
}

// acceptFilterClient takes the filter gate's client certificate for control. Without it
// the gate takes no copies of refused mail; mail goes on.
func (a *Agent) acceptFilterClient(c *candidate, p desiredstate.FilterPayload) {
	leaf, key, e := a.matchCertificate(filterClient, ofPurpose(p, pki.PurposeFilter))
	if e != nil {
		delete(a.pendingSeen, filterClient) // as for the gate's own
	} else if b, e := makeBundle(leaf, key, p.Trust); e == nil {
		if _, e := gatebundle.EncodeClient(b); e == nil {
			c.filterClient = b
		}
	}
	cause := ""
	if c.filterClient == nil {
		cause = "refused mail leaves no copy: no certificate for the quarantine"
	}
	a.warnFilter(slog.LevelWarn, "quarantine", cause)
}

// acceptFilter checks the filter's bundle: the bytes that the manifest names, for
// this server's gate, with the lists that the agent accepted.
func (a *Agent) acceptFilter(c *candidate, b agentprotocol.Bundle, raw []byte) (desiredstate.FilterPayload, error) {
	if len(raw) != b.Bytes || sum(raw) != b.SHA256 {
		return desiredstate.FilterPayload{}, filterWaits("its bundle is refused")
	}
	p, e := desiredstate.DecodeFilter(raw, a.id.state.DeploymentID, a.id.state.ServerID, c.manifest.Generation, a.now())
	if name, nameErr := pki.GateName(a.cfg.Name, roleFilter); e != nil || nameErr != nil || p.GateName != name || !c.trusts(p.Trust) {
		return desiredstate.FilterPayload{}, filterWaits("its bundle is refused")
	}
	return p, nil
}

// trusts tells whether the candidate has exactly these anchors and lists: the
// agent's own bundle brought the same ones, and they were judged there.
func (c *candidate) trusts(trust []desiredstate.Trust) bool {
	for _, t := range trust {
		ad, e := decodeDER(t.AnchorDER, 4096)
		if e != nil {
			return false
		}
		ld, e := decodeDER(t.CRLDER, 32768)
		if e != nil || !slices.ContainsFunc(c.trust, func(h heldTrust) bool {
			return h.Name == t.Anchor && slices.Equal(h.Anchor, ad) && slices.Equal(h.List, ld)
		}) {
			return false
		}
	}
	return len(trust) > 0
}

// writeFilterData writes filter.json when its bytes change.
func (a *Agent) writeFilterData(p desiredstate.FilterPayload) error {
	raw, e := json.Marshal(filterData{1, p.MailName, p.Domains, p.AliasDomains, p.DKIMKeys, p.ExternalAliases, p.TrustedSenders})
	if e != nil {
		return e
	}
	d, e := privatefile.OpenGroup(a.cfg.Volumes[FilterData], filterGroup)
	if e != nil {
		return e
	}
	defer func() { _ = d.Close() }()
	if held, _, e := d.Digest(filterFile, desiredstate.MaxFilterBytes, 0o440); e == nil && held == sha256.Sum256(raw) {
		return nil
	}
	return d.Write(filterFile, raw, 0o440)
}

// removeFilterData takes filter.json with the private DKIM keys away once this server's
// own setting has no filter. A manifest without the bundle is no reason: control leaves it
// out after a fault too, and the filter then keeps its last data.
func (a *Agent) removeFilterData() {
	cause := ""
	if _, e := os.Lstat(filepath.Join(a.cfg.Volumes[FilterData], filterFile)); e == nil {
		d, e := privatefile.OpenGroup(a.cfg.Volumes[FilterData], filterGroup)
		if e == nil {
			e = d.Remove(filterFile, 0o440)
			_ = d.Close()
		}
		if e != nil {
			cause = "this server has no filter any more, but filter.json with the DKIM keys cannot be removed from the volume filter-data"
		}
	}
	a.warnFilter(slog.LevelError, "data", cause)
}

// publishFilterGate writes the gate's bundle once for each generation and looks at
// what the gate shows. The volume may be new while the journal knows an older one:
// the role went, and its volumes with it. The journal's counter then goes on.
func (a *Agent) publishFilterGate(ctx context.Context, c *candidate) error {
	p := a.journal.State().Volumes[FilterGate]
	written, e := gatebundle.ReadGeneration(a.cfg.Volumes[FilterGate])
	missing := errors.Is(e, fs.ErrNotExist)
	if !p.Staged || missing || e == nil && written != p.Reserved {
		var journalError error
		n, e := gatebundle.WriteFilterWithFloorState(a.cfg.Volumes[FilterGate], c.filter, c.filterClient, p.Reserved, p.Published && !missing, c.manifest.Generation, func(n uint64) error {
			journalError = a.journal.Reserve(FilterGate, n)
			return journalError
		})
		if journalError != nil {
			return ErrRecovery
		}
		if e != nil {
			return filterWaits("the volume filter-gate-pki cannot be written")
		}
		s := a.journal.State()
		p = Progress{Reserved: n, Staged: true, Published: true}
		s.Volumes[FilterGate] = p
		if a.journal.Update(s) != nil {
			return ErrRecovery
		}
	}
	// Not only once the gate shows it: a gate that is down must not keep the agent
	// from renewing the certificate.
	if e := a.promoteKey(string(FilterGate), c.filter.Leaf().Raw); e != nil {
		return e
	}
	if c.filterClient != nil {
		if e := a.promoteKey(filterClient, c.filterClient.Leaf().Raw); e != nil {
			return e
		}
	}
	observe := a.opt.Observe
	if observe == nil {
		observe = readGateStatus
	}
	st, e := observe(ctx, a.cfg.Status[FilterGate])
	if e != nil || st.Schema != 1 || st.Role != gate.RoleFilter || st.AppliedGeneration == nil || *st.AppliedGeneration != p.Reserved || st.MaterialSHA256 != materialDigest(c.filter) {
		return filterWaits("the gate does not show the written files")
	}
	if !p.Applied {
		s := a.journal.State()
		p.Applied = true
		s.Volumes[FilterGate] = p
		if a.journal.Update(s) != nil {
			return ErrRecovery
		}
	}
	switch {
	case st.Mail != gate.MailReady:
		return filterWaits("the filter has not refused the test virus")
	case !st.Ready:
		return filterWaits("the gate is not ready")
	}
	return nil
}

// filterRow is the report of the filter gate: written and applied as for the other
// gates, healthy only while the filter refuses the test virus. The gate's own words
// are not passed on.
func filterRow(c *candidate, s State) component {
	out, g := component{name: string(FilterGate), cause: c.filterCause}, c.manifest.Generation
	if p := s.Volumes[FilterGate]; p.Staged && c.filter != nil {
		out.row = Floor{Written: g, Applied: s.Floors[filterFloor].Applied, Counter: p.Reserved, SHA256: materialDigest(c.filter)}
		if p.Applied {
			out.row.Applied = g
		}
	}
	return out
}
