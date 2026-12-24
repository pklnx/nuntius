package agent

import (
	"errors"
	"flag"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/join"
)

// Config contains operator-owned paths and local private gate addresses only.
// Bundle data can never supply a path or network endpoint.
type Config struct {
	Name                                           string
	Roles                                          []string
	Gates                                          []netip.Addr
	Private                                        []netip.Prefix
	Mesh                                           []netip.Prefix
	EdgeGateIP                                     string
	IdentityDir, JournalDir, StagingDir, TokenFile string
	Volumes                                        map[Volume]string
	Status                                         map[Volume]string
	Release                                        string
	// DovecotAPI is the doveadm HTTP API socket of each Dovecot volume's
	// service; DovecotIMAP its private plain IMAP address (port 143) for the
	// greeting probe. Without an IMAP address the agent writes sets and the
	// pointer but never observes a marker, so nothing is applied (pklnx/nuntius#40,
	// design 12).
	DovecotAPI  map[Volume]string
	DovecotIMAP map[Volume]netip.Addr
	// PostfixSMTP is the edge Postfix's private SMTP address (port 25) for the
	// banner probe. The LMTP probe uses DovecotIMAP with port 24. A missing
	// address, like a missing Status[EdgeReplica], means "unhealthy".
	PostfixSMTP netip.Addr
}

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
	roles := f.String("roles", "", "enabled control,edge,store roles")
	gates := f.String("gates", "", "local role gate private IP literals")
	private := f.String("private-net", "", "local role private CIDRs")
	mesh := f.String("mesh-net", "", "store mesh CIDRs for route validation only")
	f.StringVar(&c.EdgeGateIP, "edge-gate-ipv4", "", "pinned edge private IPv4")
	f.StringVar(&c.IdentityDir, "identity-dir", "/var/lib/nuntius/agent-identity", "private identity directory")
	f.StringVar(&c.JournalDir, "journal-dir", "/var/lib/nuntius/agent-journal", "private journal directory")
	f.StringVar(&c.StagingDir, "staging-dir", "/var/lib/nuntius/agent-staging", "private staging directory")
	f.StringVar(&c.TokenFile, "token-file", "", "private token file; never a token value")
	paths := map[Volume]*string{}
	status := map[Volume]*string{}
	for _, v := range []Volume{StoreGate, EdgeGate, EdgeReplica, EdgeDovecot, Postfix, EdgeACME, StoreDovecot} {
		paths[v] = f.String(string(v)+"-dir", "/var/lib/nuntius/"+string(v), "fixed role output directory")
	}
	for _, v := range []Volume{StoreGate, EdgeGate} {
		status[v] = f.String(string(v)+"-status-dir", "/var/lib/nuntius/"+string(v)+"-status", "private gate status directory")
	}
	status[EdgeReplica] = f.String("edge-replica-status-dir", "/run/nuntius-edge-status", "private nuntius-edge status directory")
	status[EdgeACME] = f.String("edge-acme-status-dir", "/run/nuntius-acme-status", "private ACME responder status directory")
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
	c.Roles = strings.Split(*roles, ",")
	for _, s := range strings.Split(*gates, ",") {
		a, e := netip.ParseAddr(s)
		if e != nil {
			return c, ErrConfig
		}
		c.Gates = append(c.Gates, a)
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
	return c, c.Check()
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

// Check refuses public/direct-mesh gates, wildcard networks and overlapping roots.
func (c Config) Check() error {
	if join.CheckServerSpec(c.Name, c.Roles) != nil || len(agentprotocol.Compatible(c.Release)) == 0 || len(c.Gates) == 0 || len(c.Gates) > 3 || len(c.Private) == 0 || len(c.Private) > 6 || len(c.Mesh) > 2 {
		return ErrConfig
	}
	for _, r := range c.Roles {
		if !slices.Contains([]string{"control", "edge", "store"}, r) {
			return ErrConfig
		}
	}
	for _, p := range append(slices.Clone(c.Private), c.Mesh...) {
		if !p.IsValid() || p != p.Masked() || !p.Addr().IsPrivate() || p.Bits() == 0 {
			return ErrConfig
		}
	}
	for i, a := range c.Gates {
		if !a.IsPrivate() || a.Is4In6() || a.Zone() != "" || !inNetworks(a, c.Private) || inNetworks(a, c.Mesh) || slices.Contains(c.Gates[:i], a) {
			return ErrConfig
		}
	}
	if slices.Contains(c.Roles, "edge") {
		a, e := netip.ParseAddr(c.EdgeGateIP)
		if e != nil || !a.Is4() || !inNetworks(a, c.Private) || a.String() != c.EdgeGateIP {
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
	paths := []string{c.IdentityDir, c.JournalDir, c.StagingDir}
	for _, v := range c.requiredVolumes() {
		if v == EdgeDovecot || v == StoreDovecot {
			if p, ok := c.DovecotAPI[v]; ok && (!validPath(p) || len(p) > 107) {
				return ErrConfig
			}
		}
		paths = append(paths, c.Volumes[v])
		if v == StoreGate || v == EdgeGate {
			paths = append(paths, c.Status[v])
		}
		if p, ok := c.Status[v]; ok && v == EdgeReplica {
			paths = append(paths, p)
		}
	}
	if slices.Contains(c.Roles, "edge") {
		// Not among the required volumes: without them only the ACME challenges
		// fail, and the agent says so.
		for _, dirs := range []map[Volume]string{c.Volumes, c.Status} {
			if p, ok := dirs[EdgeACME]; ok {
				paths = append(paths, p)
			}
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
	return v
}
