package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/config"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

func newServerCmd(o options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Add, list, configure and remove servers, and create their join tokens",
	}
	cmd.AddCommand(newServerConfigureCmd(o), newServerRolesCmd(o), newServerAddCmd(o), newServerTokenCmd(o), newServerRemoveCmd(o), newServerListCmd(o))
	return cmd
}

// cliEnv is what a server or secrets command works with: the store and
// the configuration.
type cliEnv struct {
	st  *store.Store
	cfg config.Config
}

// openCLI opens the store with the database URL from the environment.
func openCLI(ctx context.Context, o options) (*cliEnv, error) {
	cfg := config.Load(os.Getenv)
	dbURL, err := cfg.RequireDatabaseURL()
	if err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, dbURL, o.storeOptions...)
	if err != nil {
		return nil, err
	}
	return &cliEnv{st: st, cfg: cfg}, nil
}

func (e *cliEnv) secretsConfig() secrets.Config { return secrets.Config{KEKFile: e.cfg.KEKFile} }

// keyring reads the secrets (under the bootstrap lock, shared) and prints
// CD28's warning to stderr while they were never exported.
func (e *cliEnv) keyring(ctx context.Context, stderr io.Writer) (*secrets.Keyring, error) {
	kr, err := secrets.Read(ctx, e.st, e.secretsConfig())
	if err != nil {
		return nil, err
	}
	warnUnexported(stderr, kr.Exported(), e.cfg.KEKFile)
	return kr, nil
}

// warnOutdated names the servers that do not get a change that was just stored,
// because their release does not work with this control. For a locked mailbox, a
// changed password or a removed server that matters at once. The change stands,
// so nothing here is an error of the command.
func warnOutdated(ctx context.Context, stderr io.Writer, st *store.Store) {
	servers, err := st.OutdatedServers(ctx)
	printOutdated(stderr, servers, err)
}

// printOutdated prints the warnings of warnOutdated.
func printOutdated(stderr io.Writer, servers []store.OutdatedServer, err error) {
	if err != nil {
		fmt.Fprintln(stderr, "warning: cannot tell whether every server gets this change:", err)
	}
	for _, s := range servers {
		runs := "still runs " + s.Release
		if s.Release == agentprotocol.UnknownRelease {
			runs = "runs an unknown release"
		}
		fmt.Fprintf(stderr, "warning: %s %s and does not get this change: update it now\n", s.Name, runs)
	}
}

// releaseText is the column RELEASE of server list.
func releaseText(r store.AgentRelease, known bool) string {
	switch {
	case !known:
		return "-"
	case !r.Compatible:
		return r.Release + " (needs the update)"
	}
	return r.Release
}

// warnUnexported prints CD28's warning while the secrets were never
// exported.
func warnUnexported(stderr io.Writer, exported bool, kekFile string) {
	if !exported {
		fmt.Fprintln(stderr, "warning: control secrets never exported: "+kekWarning(kekFile))
	}
}

func newServerAddCmd(o options) *cobra.Command {
	var (
		roles string
		ttl   time.Duration
	)
	cmd := &cobra.Command{
		Use:   "add <name> --roles <role,...>",
		Short: "Add a server and print its one-time join token on stdout",
		Long: "Adds the server <name> (a lowercase DNS label) with its roles (control, edge, store, filter, groupware)\n" +
			"and prints a join token, valid for --ttl (5m to 24h), once on stdout. The token is not stored and never logged.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			rs := splitRoles(roles)
			if err := join.CheckServerSpec(args[0], rs); err != nil {
				return err
			}
			e, err := openCLI(ctx, o)
			if err != nil {
				return err
			}
			defer e.st.Close()
			kr, err := e.keyring(ctx, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			t, err := join.AddServer(ctx, e.st, kr.Anchor(pki.AnchorService).Cert, args[0], rs, ttl, time.Now())
			if errors.Is(err, store.ErrExists) {
				return fmt.Errorf("a server named %s exists already", args[0])
			}
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), t.String())
			return err
		},
	}
	cmd.Flags().StringVar(&roles, "roles", "", "the server's roles, comma-separated: control, edge, store, filter, groupware")
	cmd.Flags().DurationVar(&ttl, "ttl", join.DefaultTTL, "the token's lifetime, from 5m to 24h")
	return cmd
}

// splitRoles splits a comma-separated role list; empty items stay, so
// that CheckServerSpec refuses them.
func splitRoles(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func newServerRolesCmd(o options) *cobra.Command {
	var add, remove string
	cmd := &cobra.Command{
		Use:   "roles <name> --add filter | --remove filter",
		Short: "Give an existing server the role filter, or take it away",
		Long: "Gives a server that has joined the role filter, or takes it away together with the addresses of its filter gate\n" +
			"and the certificates of the filter. The server keeps its name, its id and its other certificates. The other roles\n" +
			"never change. Set the same roles in COMPOSE_PROFILES on that server.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			adds, removes := cmd.Flags().Changed("add"), cmd.Flags().Changed("remove")
			if adds == removes {
				return usagef("%s needs --add filter or --remove filter", cmd.CommandPath())
			}
			if role := add + remove; role != "filter" {
				return usagef("only the role filter can be added or removed")
			}
			name := lowerASCII(args[0])
			if removes {
				return removeFilterRole(cmd, o, name)
			}
			return withStore(cmd, o, func(st *store.Store) error {
				roles, configured, err := st.AddFilterRole(cmd.Context(), name)
				if err != nil {
					return err
				}
				text := fmt.Sprintf("%s now has the roles %s", name, strings.Join(roles, ","))
				if !configured {
					text += fmt.Sprintf(". Next: nuntius server configure %s --filter-gate-ipv4 <address of its filter gate>", name)
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), text)
				return err
			})
		},
	}
	cmd.Flags().StringVar(&add, "add", "", "the role to add: filter")
	cmd.Flags().StringVar(&remove, "remove", "", "the role to remove: filter")
	return cmd
}

// removeFilterRole needs the keys, unlike adding the role: it signs new lists.
func removeFilterRole(cmd *cobra.Command, o options, name string) error {
	ctx := cmd.Context()
	e, err := openCLI(ctx, o)
	if err != nil {
		return err
	}
	defer e.st.Close()
	kr, err := e.keyring(ctx, cmd.ErrOrStderr())
	if err != nil {
		return err
	}
	roles, revoked, err := pki.RemoveFilterRole(ctx, e.st, kr, name, time.Now())
	if errors.Is(err, pki.ErrListsTooLarge) {
		return fmt.Errorf("%s keeps the role filter: %w; %s", name, err, listsTooLargeHelp)
	}
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintf(cmd.OutOrStdout(), "%s now has the roles %s: %d certificates of the filter revoked\n", name, strings.Join(roles, ","), revoked); err != nil {
		return err
	}
	warnOutdated(ctx, cmd.ErrOrStderr(), e.st)
	return nil
}

func newServerTokenCmd(o options) *cobra.Command {
	var (
		ttl    time.Duration
		rejoin bool
	)
	cmd := &cobra.Command{
		Use:   "token <name>",
		Short: "Print a new join token for a server; older tokens stop working",
		Long: "Prints a join token for the server <name>, which has not joined yet, once on stdout. Older tokens stop working.\n" +
			"With --rejoin it prints one for a server that has joined and whose agent lost its key, or whose certificate has\n" +
			"expired. When that token is used, every certificate of the server is revoked and its present agent is locked out.\n" +
			"See \"Rejoin a server\" in docs/operations/agent.md.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			e, err := openCLI(ctx, o)
			if err != nil {
				return err
			}
			defer e.st.Close()
			kr, err := e.keyring(ctx, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			create := join.NewToken
			if rejoin {
				// Before anybody deletes volumes for a rejoin that control must refuse.
				if err := pki.CheckRevocable(ctx, e.st, kr, args[0], time.Now()); errors.Is(err, pki.ErrListsTooLarge) {
					return fmt.Errorf("no token: the server %s cannot join again now: %w; %s", args[0], err, listsTooLargeHelp)
				} else if err != nil {
					return err
				}
				create = join.NewRejoinToken
			}
			t, err := create(ctx, e.st, kr.Anchor(pki.AnchorService).Cert, args[0], ttl, time.Now())
			if err != nil {
				return err
			}
			if rejoin {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: this token replaces the keys of the server %s: as soon as it is used, the present agent of %s is locked out, and this cannot be undone\n", args[0], args[0])
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), t.String())
			return err
		},
	}
	cmd.Flags().DurationVar(&ttl, "ttl", join.DefaultTTL, "the token's lifetime, from 5m to 24h")
	cmd.Flags().BoolVar(&rejoin, "rejoin", false, "for a server that has joined: the token replaces its keys and locks out its present agent")
	return cmd
}

func newServerRemoveCmd(o options) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "remove <name>",
		Short: "Remove a server: revoke its certificates and tokens and reissue the revocation lists",
		Long: "Marks the server removed, revokes every certificate of it, invalidates its tokens and reissues the\n" +
			"revocation lists, in one transaction. The control server, and a store server that still holds\n" +
			"mailboxes, cannot be removed. The row is kept for the lists.\n" +
			"When the lists would be too large to publish, nothing is changed. --force removes the server all the same, but\n" +
			"then gates keep their old lists until enough certificates have expired (at most 30 days), and stop after 7.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			e, err := openCLI(ctx, o)
			if err != nil {
				return err
			}
			defer e.st.Close()
			kr, err := e.keyring(ctx, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			remove := pki.RevokeServer
			var unpublished error
			if force {
				remove = func(ctx context.Context, st *store.Store, a pki.AnchorKeys, name string, now time.Time) (n int, err error) {
					n, unpublished, err = pki.ForceRevokeServer(ctx, st, a, name, now)
					return n, err
				}
			}
			n, err := remove(ctx, e.st, kr, args[0], time.Now())
			if errors.Is(err, pki.ErrListsTooLarge) {
				return fmt.Errorf("the server %s was not removed: %w; %s", args[0], err, listsTooLargeHelp)
			}
			if err != nil {
				return err
			}
			if unpublished != nil {
				return fmt.Errorf("the server %s was removed and %d certificates revoked, but the new lists do not reach every gate: %w; %s", args[0], n, unpublished, listsTooLargeHelp)
			}
			if _, err = fmt.Fprintf(cmd.OutOrStdout(), "removed %s: %d certificates revoked, revocation lists reissued\n", args[0], n); err != nil {
				return err
			}
			warnOutdated(ctx, cmd.ErrOrStderr(), e.st)
			return nil
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "remove the server although the revocation lists cannot be published then")
	return cmd
}

const listsTooLargeHelp = `cut the server off from the network; see "Revocation lists too large" in docs/operations/agent.md`

func newServerListCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the servers: roles, store state, release, joined, removed, the agent certificate's expiry and the id",
		Long: "Lists the servers. While a change has not been published to them, or the daily renewal is overdue, it warns on\n" +
			"stderr and names an exceeded limit. It also warns while there is an edge but no filter. RELEASE is what the server's agent last named. A server that needs the update\n" +
			"gets no change: it goes on with its old data.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			e, err := openCLI(ctx, o)
			if err != nil {
				return err
			}
			defer e.st.Close()
			kr, err := secrets.Read(ctx, e.st, e.secretsConfig())
			if err != nil {
				return err
			}
			warnUnexported(cmd.ErrOrStderr(), kr.Exported(), e.cfg.KEKFile)
			if err := warnUnpublished(ctx, cmd.ErrOrStderr(), e.st, time.Now()); err != nil {
				return err
			}
			if err := warnWithoutFilter(ctx, cmd.ErrOrStderr(), e.st); err != nil {
				return err
			}
			servers, err := e.st.ListServers(ctx)
			if err != nil {
				return err
			}
			expiry, err := e.st.AgentCertificateExpiries(ctx)
			if err != nil {
				return err
			}
			releases, err := e.st.AgentReleases(ctx)
			if err != nil {
				return err
			}
			stores, err := e.st.ListStores(ctx)
			if err != nil {
				return err
			}
			states := map[string]string{}
			for _, s := range stores {
				states[s.Server] = s.State
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tROLES\tSTORE\tRELEASE\tJOINED\tREMOVED\tAGENT CERTIFICATE EXPIRES\tID")
			for _, s := range servers {
				agent, state := "-", "-"
				if v, ok := states[s.Name]; ok && s.RemovedAt == nil {
					state = v
				}
				if t, ok := expiry[s.ID]; ok && s.RemovedAt == nil {
					agent = timeText(&t)
				}
				release, known := releases[s.ID]
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n", s.Name, strings.Join(s.Roles, ","), state, releaseText(release, known && s.RemovedAt == nil), timeText(s.JoinedAt), timeText(s.RemovedAt), agent, s.ID)
			}
			return w.Flush()
		},
	}
}

// warnWithoutFilter warns while an edge has joined but no filter: Postfix then takes
// no mail. `migrate` has it too, because the update from 0.2.0 comes past it before the
// new edge starts.
func warnWithoutFilter(ctx context.Context, stderr io.Writer, st *store.Store) error {
	waits, err := st.EdgeWithoutFilter(ctx)
	if err != nil || !waits {
		return err
	}
	_, err = fmt.Fprintln(stderr, "warning: no server that has joined has the role filter and an address for its filter gate, so mail waits: nuntius server roles <name> --add filter, then nuntius server configure <name> --filter-gate-ipv4 <address>")
	return err
}

// warnUnpublished warns while the servers do not get the current data: a
// change waits for its publication, or the daily renewal is overdue. It names
// the limits that the data exceeds; any other cause is only in control's log.
// Lists that are too large for the control gate alone do not hold a publication
// up, so it warns of them also when everything is published.
func warnUnpublished(ctx context.Context, stderr io.Writer, st *store.Store, now time.Time) error {
	p, err := st.PublicationState(ctx)
	if err != nil {
		return err
	}
	lists, err := st.ListCRLs(ctx)
	if err != nil {
		return err
	}
	tooLarge := pki.CheckPublishable(lists)
	if p.Current && p.Published != nil && now.Before(p.Published.Add(pki.ReissueAge+time.Minute)) {
		if tooLarge != nil {
			_, err = fmt.Fprintf(stderr, "warning: %s; %s\n", tooLarge, listsTooLargeHelp)
		}
		return err
	}
	cause := "normal for some seconds after a change; if it stays, see the log of control (desired state not ready)"
	if len(p.Exceeded) > 0 {
		cause = "a limit is exceeded: " + strings.Join(p.Exceeded, "; ")
	} else if tooLarge != nil {
		cause = fmt.Sprintf("%s; %s", tooLarge, listsTooLargeHelp)
	}
	last := "never"
	if p.Published != nil {
		last = timeText(p.Published)
	}
	_, err = fmt.Fprintf(stderr, "warning: the servers do not have the latest changes (last publication: %s): %s\n", last, cause)
	return err
}

func timeText(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format(time.DateTime) + " UTC"
}

func newServerConfigureCmd(o options) *cobra.Command {
	var v4, v6, edge, filter4, filter6 string
	var remove4, remove6 bool
	cmd := &cobra.Command{Use: "configure <name>", Short: "Set a server's gate addresses: allocate a store's route or correct its address", Long: "Sets the gate addresses of the server <name>. The first call for a store server also allocates its route.\n" +
		"A later call may correct the address of a store, also of an active one with mailboxes. For an active store\n" +
		"every address it has must be given again or be removed with --remove-store-gate-ipv4 or\n" +
		"--remove-store-gate-ipv6; the last address cannot be removed. A published edge address cannot change.\n" +
		"The filter gate needs the role filter first: nuntius server roles <name> --add filter.", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if v4 != "" && remove4 || v6 != "" && remove6 {
			return usagef("a store gate address cannot be set and removed in one call")
		}
		e, err := openCLI(cmd.Context(), o)
		if err != nil {
			return err
		}
		defer e.st.Close()
		c := store.DesiredConfig{RemoveStoreIPv4: remove4, RemoveStoreIPv6: remove6}
		for _, p := range []struct {
			raw string
			dst *netip.Addr
		}{{v4, &c.StoreIPv4}, {v6, &c.StoreIPv6}, {edge, &c.EdgeIPv4}, {filter4, &c.FilterIPv4}, {filter6, &c.FilterIPv6}} {
			if p.raw != "" {
				a, err := netip.ParseAddr(p.raw)
				if err != nil || a.String() != p.raw {
					return errors.New("gate address must be a canonical IP literal")
				}
				*p.dst = a
			}
		}
		if c.Mesh, err = parsePrefixes(e.cfg.MeshPrefixes); err != nil {
			return err
		}
		if c.EdgePrivate, err = parsePrefixes(e.cfg.EdgePrivatePrefixes); err != nil {
			return err
		}
		if err = e.st.ConfigureServer(cmd.Context(), args[0], c); err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "configured "+args[0])
		return err
	}}
	cmd.Flags().StringVar(&v4, "store-gate-ipv4", "", "store gate IPv4 in configured mesh")
	cmd.Flags().StringVar(&v6, "store-gate-ipv6", "", "store gate IPv6 in configured mesh")
	cmd.Flags().BoolVar(&remove4, "remove-store-gate-ipv4", false, "remove the store's gate IPv4 (the last address cannot be removed)")
	cmd.Flags().BoolVar(&remove6, "remove-store-gate-ipv6", false, "remove the store's gate IPv6 (the last address cannot be removed)")
	cmd.Flags().StringVar(&filter4, "filter-gate-ipv4", "", "filter gate IPv4 in configured mesh")
	cmd.Flags().StringVar(&filter6, "filter-gate-ipv6", "", "filter gate IPv6 in configured mesh")
	cmd.Flags().StringVar(&edge, "edge-gate-ipv4", "", "edge gate IPv4 in configured edge-private allocation")
	return cmd
}
func parsePrefixes(raw string) ([]netip.Prefix, error) {
	out := []netip.Prefix{}
	if raw == "" {
		return out, nil
	}
	for _, v := range strings.Split(raw, ",") {
		p, err := netip.ParsePrefix(v)
		if err != nil || p != p.Masked() || p.String() != v {
			return nil, errors.New("configured gate allocation must be canonical CIDR")
		}
		out = append(out, p)
	}
	return out, nil
}
