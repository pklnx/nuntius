package main

import (
	"fmt"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/store"
)

func newAdminCmd(o options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "admin",
		Short: "Add, list, reset and remove the administrators of the web page",
	}
	cmd.AddCommand(newAdminAddCmd(o), newAdminListCmd(o), newAdminResetCmd(o), newAdminRemoveCmd(o))
	return cmd
}

// parseAdmin is the administrator's name s, lowercased: the schema's
// admins_name_format, so that with "admin:" it fits the audit log.
func parseAdmin(s string) (string, error) {
	n := lowerASCII(s)
	if len(n) > store.MaxAdminName {
		return "", usagef("invalid administrator name %q: longer than %d characters", s, store.MaxAdminName)
	}
	end := func(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }
	ok := n != "" && end(n[0]) && end(n[len(n)-1])
	for i := range len(n) {
		c := n[i]
		ok = ok && (end(c) || c == '.' || c == '_' || c == '-')
	}
	if !ok {
		return "", usagef("invalid administrator name %q: want a-z, 0-9, '.', '_' and '-', with a letter or a digit at both ends", s)
	}
	return n, nil
}

// printLink prints what was done and the one-time link. Only here does the
// secret of a link leave the program, so an error must not quote it.
func printLink(cmd *cobra.Command, name, done string, link store.AdminLink) error {
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "administrator %s %s\n"+
		"This link sets up the login. It works once and until %s. Who has it becomes %s, so give it to nobody else:\n%s\n",
		name, done, banTime(link.Expires), name, link.URL)
	if err != nil {
		return fmt.Errorf("administrator %s %s, but the link could not be written: make a new one with admin reset", name, done)
	}
	return nil
}

func newAdminAddCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "add <name>",
		Short: "Add an administrator and print the link for the set-up of the login",
		Long: "Add an administrator. The command prints a link that works once, for one hour. There the\n" +
			"administrator sets up a passkey, or a password with a code from an app. The link needs the name of the\n" +
			"page, so run web set --admin-name first.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := parseAdmin(args[0])
			if err != nil {
				return err
			}
			return withStore(cmd, o, func(st *store.Store) error {
				link, err := st.AddAdmin(cmd.Context(), name)
				if err != nil {
					return err
				}
				return printLink(cmd, name, "added", link)
			})
		},
	}
}

func newAdminResetCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "reset <name>",
		Short: "Remove every way of an administrator to log in, end the sessions, and print a new link",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := parseAdmin(args[0])
			if err != nil {
				return err
			}
			return withStore(cmd, o, func(st *store.Store) error {
				link, err := st.ResetAdmin(cmd.Context(), name)
				if err != nil {
					return err
				}
				return printLink(cmd, name, "reset: the password, the passkeys and the sessions are gone", link)
			})
		},
	}
}

func newAdminRemoveCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "remove <name>",
		Short: "Remove an administrator and end the sessions",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := parseAdmin(args[0])
			if err != nil {
				return err
			}
			return withStore(cmd, o, func(st *store.Store) error {
				if err := st.RemoveAdmin(cmd.Context(), name); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "administrator %s removed\n", name)
				return err
			})
		},
	}
}

func newAdminListCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the administrators, how they can log in, and whether their link is still open",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withStore(cmd, o, func(st *store.Store) error {
				list, err := st.ListAdmins(cmd.Context())
				if err != nil {
					return err
				}
				now := time.Now()
				rows := make([][]string, 0, len(list))
				for _, a := range list {
					link := "none"
					switch {
					case a.LinkExpires == nil:
					case a.LinkExpires.After(now):
						link = "open until " + banTime(*a.LinkExpires)
					default:
						link = "expired"
					}
					rows = append(rows, []string{a.Name, yesNo(a.Password), strconv.FormatInt(a.Passkeys, 10), link})
				}
				return printTable(cmd, []string{"NAME", "PASSWORD", "PASSKEYS", "LINK"}, rows)
			})
		},
	}
}
