package main

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/store"
)

func newWebCmd(o options) *cobra.Command {
	cmd := &cobra.Command{Use: "web", Short: "Set the names of the web pages"}
	cmd.AddCommand(newWebSetCmd(o))
	return cmd
}

func newWebSetCmd(o options) *cobra.Command {
	var admin, user string
	var yes bool
	cmd := &cobra.Command{
		Use:   "set",
		Short: "Store the name of the page for administrators and of the one for users",
		Long: "Store the names of the two pages, for example admin.example.org and account.example.org. Each page\n" +
			"needs a name of its own, which the mail server does not use.\n" +
			"Passkeys work only at the name that they were made for. So with another name for the administrators\n" +
			"every passkey, open link and session of them ends. If there are administrators, the command first says\n" +
			"what ends, and needs --yes.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := needChange(cmd, "admin-name", "user-name"); err != nil {
				return err
			}
			var n store.WebNames
			var err error
			if n.Admin, err = optionalName(cmd, "admin-name", admin, parseDomain); err != nil {
				return err
			}
			if n.User, err = optionalName(cmd, "user-name", user, parseDomain); err != nil {
				return err
			}
			if n.Admin == n.User {
				return usagef("--admin-name and --user-name are both %s: each page needs a name of its own", n.Admin)
			}
			return withStore(cmd, o, func(st *store.Store) error {
				now, reset, err := st.SetWebNames(cmd.Context(), n, yes)
				if err != nil {
					return err
				}
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "page for administrators: %s\npage for users: %s\n", cmp.Or(now.Admin, "no name"), cmp.Or(now.User, "no name")); err != nil {
					return err
				}
				if len(reset) > 0 {
					_, err = fmt.Fprintf(cmd.OutOrStdout(), "These administrators need admin reset to log in again: %s\n", strings.Join(reset, ", "))
				}
				return err
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&admin, "admin-name", "", "the name of the page for administrators")
	f.StringVar(&user, "user-name", "", "the name of the page for users")
	f.BoolVar(&yes, "yes", false, "also if passkeys, links and sessions of administrators end")
	return cmd
}
