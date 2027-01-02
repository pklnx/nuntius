package agent

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
)

// Config contains operator-owned paths and local private gate addresses only.
// Bundle data can never supply a path or network endpoint.
type Config struct {
	// Name and Roles are what the operator asks for (NUNTIUS_SERVER_NAME,
	// COMPOSE_PROFILES). Open replaces them by the ones that apply: after a
	// join was sent, the stored identity decides (enrol.go).
	Name  string
	Roles []string
	// UnknownRoles are entries of the role list that are no template profile.
	UnknownRoles []string
	// Gates is the private address of each role's own gate. Those of the roles
	// that apply are dialed, in the order of agentRoles.
	Gates                                          map[string]netip.Addr
	Private                                        []netip.Prefix
	Mesh                                           []netip.Prefix
	EdgeGateIP                                     string
	IdentityDir, JournalDir, StagingDir, TokenFile string
	Volumes                                        map[Volume]string
	Status                                         map[Volume]string
	Release                                        string
	// QueueDir is where the edge's Postfix puts its numbers of waiting mail; empty:
	// the agent says nothing about mail.
	QueueDir string
	// RspamdStatusDir and ClamdStatusDir are where the filter's services put their
	// numbers for `nuntius status`; empty: the agent does not look.
	RspamdStatusDir, ClamdStatusDir string
	// DovecotAPI is the doveadm HTTP API socket of each Dovecot volume's
	// service; DovecotIMAP its private address: LMTP (port 24) for the greeting
	// probe, IMAP (port 143) for the banner probe. Without one the agent writes sets and the
	// pointer but never observes a marker, so nothing is applied (pklnx/nuntius#40,
	// design 12).
	DovecotAPI  map[Volume]string
	DovecotIMAP map[Volume]netip.Addr
	// PostfixSMTP is the edge Postfix's private SMTP address (port 25) for the
	// banner probe. A missing address, like a missing Status[EdgeReplica], means "unhealthy".
	PostfixSMTP netip.Addr
	// HealthListen is the loopback address of /healthz.
	HealthListen string
}

// DefaultHealthListen is where /healthz listens.
const DefaultHealthListen = "127.0.0.1:8084"

// ErrConfig refuses an unsafe operator configuration.
var ErrConfig = errors.New("invalid agent configuration")

// ErrNotReady means provisioning or service activation is incomplete.
var ErrNotReady = errors.New("agent not ready")

// ErrPublication refuses an invalid or mixed candidate.
var ErrPublication = errors.New("agent publication refused")

// ErrJoinUnknown requires explicit recovery after ambiguous redemption.
var ErrJoinUnknown = errors.New("join_outcome_unknown")

// ParseFlags deliberately accepts no token value in argv or the environment.
func ParseFlags(args []string, release string) (Config, error) {
	f := flag.NewFlagSet("agent", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var c Config
	c.Release = release
	c.Volumes = map[Volume]string{}
	c.Status = map[Volume]string{}
	c.DovecotAPI = map[Volume]string{}
	c.DovecotIMAP = map[Volume]netip.Addr{}
	f.StringVar(&c.Name, "name", "", "local server name")
	roles := f.String("roles", "", "the server's profiles; control, edge, store and filter count, acme, front and groupware are ignored; empty: the agent waits")
	gates := f.String("gates", "", "private IP literal of each role's own gate, as role=address,...; those of the roles that apply are used")
	private := f.String("private-net", "", "local role private CIDRs")
	mesh := f.String("mesh-net", "", "store mesh CIDRs for route validation only")
	f.StringVar(&c.EdgeGateIP, "edge-gate-ipv4", "", "pinned edge private IPv4")
	f.StringVar(&c.IdentityDir, "identity-dir", "/var/lib/nuntius/agent-identity", "private identity directory")
	f.StringVar(&c.JournalDir, "journal-dir", "/var/lib/nuntius/agent-journal", "private journal directory")
	f.StringVar(&c.StagingDir, "staging-dir", "/var/lib/nuntius/agent-staging", "private staging directory")
	f.StringVar(&c.TokenFile, "token-file", "", "private token file; never a token value")
	f.StringVar(&c.HealthListen, "health-listen", DefaultHealthListen, "loopback address of /healthz")
	paths := map[Volume]*string{}
	status := map[Volume]*string{}
	for _, v := range []Volume{StoreGate, EdgeGate, EdgeReplica, EdgeDovecot, Postfix, EdgeACME, StoreDovecot, FilterGate, FilterData} {
		paths[v] = f.String(string(v)+"-dir", "/var/lib/nuntius/"+string(v), "fixed role output directory")
	}
	for _, v := range []Volume{StoreGate, EdgeGate, FilterGate} {
		status[v] = f.String(string(v)+"-status-dir", "/var/lib/nuntius/"+string(v)+"-status", "private gate status directory")
	}
	status[EdgeReplica] = f.String("edge-replica-status-dir", "/run/nuntius-edge-status", "private nuntius-edge status directory")
	status[EdgeACME] = f.String("edge-acme-status-dir", "/run/nuntius-acme-status", "private ACME responder status directory")
	f.StringVar(&c.QueueDir, "edge-queue-dir", "/run/nuntius-queue", "directory with the numbers of the edge Postfix's waiting mail")
	f.StringVar(&c.RspamdStatusDir, "filter-rspamd-status-dir", "/run/nuntius-rspamd-status", "directory with the numbers of filter-rspamd")
	f.StringVar(&c.ClamdStatusDir, "filter-clamd-status-dir", "/run/nuntius-clamd-status", "directory with what filter-clamd says about its signatures")
	smtp := f.String("edge-postfix-smtp", "", "private IP literal of the edge Postfix's SMTP listener (port 25)")
	api := map[Volume]*string{}
	imap := map[Volume]*string{}
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		api[v] = f.String(string(v)+"-api", "/run/nuntius/"+string(v)+"-api/doveadm.sock", "doveadm HTTP API socket of the role's Dovecot")
		imap[v] = f.String(string(v)+"-imap", "", "private IP literal of the role's Dovecot plain IMAP listener (port 143)")
	}
	if err := f.Parse(args); err != nil {
		return c, err
	}
	if f.NArg() != 0 {
		return c, ErrConfig
	}
	c.Roles, c.UnknownRoles = parseRoles(*roles)
	c.Gates = map[string]netip.Addr{}
	for _, entry := range strings.Split(*gates, ",") {
		role, raw, ok := strings.Cut(entry, "=")
		a, e := netip.ParseAddr(raw)
		if _, twice := c.Gates[role]; !ok || twice || e != nil {
			return c, ErrConfig
		}
		c.Gates[role] = a
	}
	for _, entry := range []struct {
		raw string
		out *[]netip.Prefix
	}{{*private, &c.Private}, {*mesh, &c.Mesh}} {
		if entry.raw == "" {
			continue
		}
		for _, s := range strings.Split(entry.raw, ",") {
			p, e := netip.ParsePrefix(s)
			if e != nil || p != p.Masked() {
				return c, ErrConfig
			}
			*entry.out = append(*entry.out, p)
		}
	}
	for v, p := range paths {
		c.Volumes[v] = *p
	}
	for v, p := range status {
		c.Status[v] = *p
	}
	for v, p := range api {
		c.DovecotAPI[v] = *p
		if *imap[v] != "" {
			a, e := netip.ParseAddr(*imap[v])
			if e != nil || a.String() != *imap[v] {
				return c, ErrConfig
			}
			c.DovecotIMAP[v] = a
		}
	}
	if *smtp != "" {
		a, e := netip.ParseAddr(*smtp)
		if e != nil || a.String() != *smtp {
			return c, ErrConfig
		}
		c.PostfixSMTP = a
	}
	return c, c.checkPlaces()
}

// agentRoles are the roles with work for the agent, in the order the agent
// always uses: another order in COMPOSE_PROFILES is no change.
var agentRoles = []string{"control", "edge", "store", roleFilter}

// parseRoles reads the list of Compose profiles. The other roles of the
// template have no work here; a name that is none of them is returned apart.
func parseRoles(list string) (roles, unknown []string) {
	roles = []string{}
	for _, r := range strings.Split(list, ",") {
		switch r = strings.TrimSpace(r); {
		case slices.Contains(agentRoles, r):
			roles = append(roles, r)
		case r != "" && r != "acme" && r != "front" && !slices.Contains(pki.Roles, r):
			unknown = append(unknown, r)
		}
	}
	return sortRoles(roles), unknown
}

// sortRoles returns roles in the agent's order, each once.
func sortRoles(roles []string) []string {
	out := slices.Clone(roles)
	slices.SortStableFunc(out, func(a, b string) int { return slices.Index(agentRoles, a) - slices.Index(agentRoles, b) })
	return slices.Compact(out)
}

func inNetworks(a netip.Addr, nets []netip.Prefix) bool {
	for _, p := range nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
func validPath(s string) bool { return filepath.IsAbs(s) && filepath.Clean(s) == s && s != "/" }

// Check refuses an unsafe configuration for the roles that apply.
func (c Config) Check() error {
	if join.CheckServerSpec(c.Name, c.Roles) != nil {
		return ErrConfig
	}
	for _, r := range c.Roles {
		if _, ok := c.Gates[r]; !ok || !slices.Contains(agentRoles, r) {
			return ErrConfig
		}
	}
	if slices.Contains(c.Roles, "edge") {
		a, e := netip.ParseAddr(c.EdgeGateIP)
		if e != nil || !a.Is4() || !inNetworks(a, c.Private) || a.String() != c.EdgeGateIP {
			return ErrConfig
		}
	}
	for _, v := range c.requiredVolumes() {
		if c.Volumes[v] == "" || (v == StoreGate || v == EdgeGate || v == FilterGate) && c.Status[v] == "" {
			return ErrConfig
		}
	}
	return c.checkPlaces()
}

// checkPlaces is the part of Check that no role changes: it refuses
// public/direct-mesh gates, wildcard networks and overlapping roots.
func (c Config) checkPlaces() error {
	if len(agentprotocol.Compatible(c.Release)) == 0 || len(c.Gates) == 0 || len(c.Private) == 0 || len(c.Private) > 6 || len(c.Mesh) > 2 {
		return ErrConfig
	}
	for _, p := range append(slices.Clone(c.Private), c.Mesh...) {
		if !p.IsValid() || p != p.Masked() || !p.Addr().IsPrivate() || p.Bits() == 0 {
			return ErrConfig
		}
	}
	for r, a := range c.Gates {
		if !slices.Contains(agentRoles, r) || !a.IsPrivate() || a.Is4In6() || a.Zone() != "" || !inNetworks(a, c.Private) || inNetworks(a, c.Mesh) {
			return ErrConfig
		}
	}
	for v, a := range c.DovecotIMAP {
		if (v != EdgeDovecot && v != StoreDovecot) || !c.privateProbe(a) {
			return ErrConfig
		}
	}
	if c.PostfixSMTP != (netip.Addr{}) && !c.privateProbe(c.PostfixSMTP) {
		return ErrConfig
	}
	for _, p := range c.DovecotAPI {
		if !validPath(p) || len(p) > 107 {
			return ErrConfig
		}
	}
	paths := []string{c.IdentityDir, c.JournalDir, c.StagingDir}
	for _, p := range []string{c.QueueDir, c.RspamdStatusDir, c.ClamdStatusDir} {
		if p != "" {
			paths = append(paths, p)
		}
	}
	for _, dirs := range []map[Volume]string{c.Volumes, c.Status} {
		for _, p := range dirs {
			paths = append(paths, p)
		}
	}
	for i, p := range paths {
		if !validPath(p) {
			return ErrConfig
		}
		for _, other := range paths[:i] {
			if p == other || strings.HasPrefix(p, other+"/") || strings.HasPrefix(other, p+"/") {
				return ErrConfig
			}
		}
	}
	if c.TokenFile != "" && !validPath(c.TokenFile) {
		return ErrConfig
	}
	return nil
}

// oldVmail is the group of the Dovecot volumes in test versions before 0.2.0.
// A variable only for the test, which cannot make files of any group.
var oldVmail uint32 = 1000

// ErrOldVolume is a Dovecot volume of that group: from such a version, or from a
// restore that lost the owners. The agent stops before it changes anything.
var ErrOldVolume = errors.New("this volume is from a test version before 0.2.0, or a restore has lost its owner: delete nothing and read \"Volumes that belong to 1000\" in docs/operations/agent.md")

// checkOldVolumes names such a volume at the start. Otherwise the agent would
// stop only at its first write, with the message of a damaged journal.
func (c Config) checkOldVolumes() error {
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		info, e := os.Lstat(c.Volumes[v])
		if e != nil {
			continue // Not mounted, or judged where it is opened.
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Gid == oldVmail {
			return fmt.Errorf("volume %s has group %d: %w", v, oldVmail, ErrOldVolume)
		}
	}
	return nil
}

// privateProbe accepts only an address of this server's private role networks.
func (c Config) privateProbe(a netip.Addr) bool {
	return a.IsPrivate() && !a.Is4In6() && a.Zone() == "" && inNetworks(a, c.Private) && !inNetworks(a, c.Mesh)
}
func (c Config) requiredVolumes() []Volume {
	var v []Volume
	if slices.Contains(c.Roles, "edge") {
		v = append(v, EdgeGate, EdgeReplica, EdgeDovecot, Postfix)
	}
	if slices.Contains(c.Roles, "store") {
		v = append(v, StoreGate, StoreDovecot)
	}
	if slices.Contains(c.Roles, roleFilter) {
		v = append(v, FilterGate, FilterData)
	}
	return v
}
