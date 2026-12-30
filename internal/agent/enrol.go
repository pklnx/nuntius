package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
)

// enrolled reports that a join was sent. Its answer may be lost, so this is
// not the same as a known server id.
func (i *identity) enrolled() bool { return i.state.JoinSent || i.state.ServerID > 0 }

// settle decides the name, roles and edge address that apply. Until a join was
// sent the operator's configuration decides, and the identity follows it. After
// that the stored identity decides: a changed name or role list is ignored, so
// that the agent goes on bringing revocations. Only the role filter still comes and
// goes with the list, because it can move to another server. With another edge address
// nothing could work, so it is refused. A non-empty wait says what is missing
// before the agent can join.
func (i *identity) settle(c Config, log *slog.Logger) (_ Config, wait string, _ error) {
	c.Roles = sortRoles(c.Roles)
	if len(c.UnknownRoles) > 0 {
		log.Warn(fmt.Sprintf("COMPOSE_PROFILES names profiles the template does not have: %q", c.UnknownRoles))
	}
	if !i.enrolled() {
		switch {
		case c.Name == "":
			return c, "not enrolled: set NUNTIUS_SERVER_NAME", nil
		case !pki.ValidServerName(c.Name):
			return c, fmt.Sprintf("not enrolled: NUNTIUS_SERVER_NAME %q must be a lowercase DNS label of 1-63 characters", c.Name), nil
		case len(c.Roles) == 0:
			return c, "not enrolled: set COMPOSE_PROFILES to at least one of control, edge, store and filter", nil
		}
		if e := c.Check(); e != nil {
			return c, "", e
		}
		s := &i.state
		if s.Name == c.Name && slices.Equal(s.Roles, c.Roles) && s.EdgeIP == c.EdgeGateIP {
			return c, "", nil
		}
		s.Name, s.Roles, s.EdgeIP = c.Name, slices.Clone(c.Roles), c.EdgeGateIP
		log.Info("this server's name and roles", "name", s.Name, "roles", roleList(s.Roles), "edge_gate_ipv4", s.EdgeIP)
		return c, "", i.save()
	}
	if c.Name != i.state.Name {
		log.Error(fmt.Sprintf("NUNTIUS_SERVER_NAME is %q, this server is enrolled as %s: the change is ignored", c.Name, i.state.Name))
	}
	stored := sortRoles(i.state.Roles)
	asked, enrolled := withoutFilter(c.Roles), withoutFilter(stored)
	// An empty list is a missing .env, not a change: it takes no role.
	if !slices.Equal(asked, enrolled) || len(c.Roles) == 0 {
		log.Error(fmt.Sprintf("COMPOSE_PROFILES gives the roles %s, this server is enrolled with %s: the change is ignored", roleList(asked), roleList(enrolled)))
	}
	roles := enrolled
	if slices.Contains(c.Roles, roleFilter) || len(c.Roles) == 0 && slices.Contains(stored, roleFilter) || len(enrolled) == 0 {
		roles = append(roles, roleFilter)
	}
	c.Roles, c.Name = roles, i.state.Name
	if !slices.Equal(roles, stored) {
		i.state.Roles = slices.Clone(roles)
		log.Info("the role filter came or went with COMPOSE_PROFILES", "roles", roleList(roles))
		if e := i.save(); e != nil {
			return c, "", e
		}
	}
	if slices.Contains(c.Roles, "edge") && c.EdgeGateIP != i.state.EdgeIP {
		return c, "", fmt.Errorf("%w: the edge gate's address is %s now, but this server is enrolled with %s: set NUNTIUS_SUBNET4 back", ErrConfig, c.EdgeGateIP, i.state.EdgeIP)
	}
	return c, "", c.Check()
}

func roleList(roles []string) string {
	if len(roles) == 0 {
		return "none"
	}
	return strings.Join(roles, ",")
}

// notice logs what keeps the agent from its first or next publication, once
// until it changes; "" ends it.
func (a *Agent) notice(level slog.Level, cause string) {
	if a.noticed == cause {
		return
	}
	a.noticed = cause
	if cause != "" {
		a.log().Log(context.Background(), level, cause)
	}
}

// errRoles: control sends the bundles of other roles; the notice names them.
var errRoles = fmt.Errorf("%w: other roles", ErrPublication)

const rolesMustMatch = `the roles in "server add" and COMPOSE_PROFILES must be the same`

// kindsDiffer compares the bundles of a manifest with this server's roles and
// names both sides. The role control has no bundle of its own, so a difference
// only there is not seen; it changes nothing for the agent. The role filter does
// not count here (filterRole).
func (a *Agent) kindsDiffer(m agentprotocol.Manifest) bool {
	kinds := make([]string, 0, len(m.Bundles))
	for _, b := range m.Bundles {
		if b.Kind != agentprotocol.KindFilter {
			kinds = append(kinds, b.Kind)
		}
	}
	if slices.Equal(kinds, agentprotocol.Kinds(withoutFilter(a.cfg.Roles))) {
		return false
	}
	for _, sent := range [][]string{{}, {"edge"}, {"store"}, {"edge", "store"}} {
		if slices.Equal(kinds, agentprotocol.Kinds(sent)) {
			own := slices.DeleteFunc(withoutFilter(a.cfg.Roles), func(r string) bool { return r == "control" })
			a.notice(slog.LevelError, fmt.Sprintf("control sends bundles for the roles %s, but this server has %s: %s", roleList(sent), roleList(own), rolesMustMatch))
		}
	}
	return true
}

// certificateRefused explains why control refused a role's certificate. That
// request comes before the manifest, so with fewer roles on control the pass
// would end here without a cause. The manifest names control's roles; control
// cannot render it before "server configure".
func (a *Agent) certificateRefused(ctx context.Context, role string, refused error) error {
	raw, e := a.manifest(ctx)
	if errors.Is(e, errForbidden) {
		return refused // not only this role: control refuses the server
	}
	if e == nil {
		if _, e = a.validateManifest(raw); errors.Is(e, ErrRecovery) || errors.Is(e, errRoles) {
			return e
		}
	}
	a.notice(slog.LevelError, fmt.Sprintf("control refuses the certificate for the role %s: %s", strings.TrimSuffix(role, "-dovecot"), rolesMustMatch))
	return refused
}

// ErrToken refuses a token that StoreToken cannot take.
var ErrToken = errors.New("agent token refused")

// StoreToken reads one join token from r and puts it where the waiting agent
// reads it. The volume's private directory is the only place it is written to,
// and no error contains it.
func StoreToken(r io.Reader, identityDir, tokenFile string) error {
	raw, e := io.ReadAll(io.LimitReader(r, maxTokenFile+1))
	if e != nil {
		return fmt.Errorf("%w: it cannot be read", ErrToken)
	}
	token, e := join.ParseToken(strings.TrimSpace(string(raw)))
	if len(raw) > maxTokenFile || e != nil {
		return fmt.Errorf("%w: standard input must hold one token as \"server add\" or \"server token\" prints it", ErrToken)
	}
	if e = tokenUseful(identityDir); e != nil {
		return e
	}
	dir, name := filepath.Split(tokenFile)
	dir = filepath.Clean(dir)
	d, e := privatefile.Open(dir)
	if e != nil {
		return fmt.Errorf("%w: %s must be a private directory (0700) of this user", ErrToken, dir)
	}
	defer func() { _ = d.Close() }()
	if d.Write(name, []byte(token.String()+"\n"), 0600) != nil {
		return fmt.Errorf("%w: %s cannot be written", ErrToken, tokenFile)
	}
	return nil
}

// tokenUseful refuses a token for a server whose join was already sent. It
// only reads: the running agent holds the identity's lock.
func tokenUseful(identityDir string) error {
	d, e := privatefile.Open(identityDir)
	if e != nil {
		return fmt.Errorf("%w: %s must be a private directory (0700) of this user", ErrToken, identityDir)
	}
	defer func() { _ = d.Close() }()
	raw, e := d.Read("identity.json", maxIdentity, 0600)
	if errors.Is(e, fs.ErrNotExist) {
		return nil
	}
	i := &identity{}
	if e != nil || json.Unmarshal(raw, &i.state) != nil {
		return fmt.Errorf("%w: the agent's identity cannot be read", ErrToken)
	}
	switch {
	case i.state.ServerID > 0:
		return fmt.Errorf("%w: this server is already enrolled as %s; if it must join again, see \"Rejoin a server\" in docs/operations/agent.md", ErrToken, i.state.Name)
	case i.enrolled():
		return fmt.Errorf("%w: %w: the answer to the earlier token was lost; see \"Start the enrolment again\" in docs/operations/agent.md", ErrToken, ErrJoinUnknown)
	}
	return nil
}
