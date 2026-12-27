package main

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/sourcelimit"
	"github.com/pklnx/nuntius/internal/store"
)

func newBanCmd(o options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ban",
		Short: "List and remove bans of addresses that guess passwords, and say which networks are never banned",
	}
	cmd.AddCommand(newBanListCmd(o), newBanRemoveCmd(o), newBanAllowCmd(o))
	return cmd
}

// parseBanNetwork is parseTrustedNetwork, but an IPv6 address alone means its
// /64: that is what a ban is about.
func parseBanNetwork(s string) (netip.Prefix, error) {
	p, err := parseTrustedNetwork(s)
	if err == nil && !strings.Contains(s, "/") {
		p = sourcelimit.Source(p.Addr())
	}
	return p, err
}

// banTime is a time in the lists.
func banTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

func newBanListCmd(o options) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the active bans of all edges and the networks that are never banned",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withStore(cmd, o, func(st *store.Store) error {
				now := time.Now()
				bans, err := st.ListBans(cmd.Context(), all, now)
				if err != nil {
					return err
				}
				allowed, err := st.AllowedNetworks(cmd.Context())
				if err != nil {
					return err
				}
				header := []string{"NETWORK", "STARTED", "ENDS", "PROTOCOL", "GUESSES", "EDGE"}
				if all {
					header = append(header, "STATE")
				}
				rows := make([][]string, 0, len(bans))
				for _, b := range bans {
					row := []string{b.Network.String(), banTime(b.Started), banTime(b.Ends), b.Protocol, strconv.Itoa(b.Guesses), b.Edge}
					if all {
						state := "active"
						switch {
						case b.Lifted != nil:
							state = "removed " + banTime(*b.Lifted)
						case !b.Ends.After(now):
							state = "ended"
						}
						row = append(row, state)
					}
					rows = append(rows, row)
				}
				if err := printTable(cmd, header, rows); err != nil {
					return err
				}
				never := make([]string, 0, len(allowed)+1)
				for _, n := range allowed {
					never = append(never, n.String())
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "\nNever banned: %s\n", strings.Join(append(never, "private networks"), ", "))
				return err
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "also the bans of the last 30 days that ended or were removed")
	return cmd
}

func newBanRemoveCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "remove <address or network>",
		Short: "End the ban of an address on every edge",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			network, err := parseBanNetwork(args[0])
			if err != nil {
				return err
			}
			return withStore(cmd, o, func(st *store.Store) error {
				if err := st.RemoveBan(cmd.Context(), network, time.Now()); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "the ban of %s is removed; each edge follows with its next exchange, usually within 15 seconds\n", network)
				return err
			})
		},
	}
}

func newBanAllowCmd(o options) *cobra.Command {
	var remove bool
	cmd := &cobra.Command{
		Use:   "allow <network>",
		Short: "Never ban a network, for example an office, and end the bans inside it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			network, err := parseBanNetwork(args[0])
			if err != nil {
				return err
			}
			return withStore(cmd, o, func(st *store.Store) error {
				if remove {
					if err := st.DisallowNetwork(cmd.Context(), network); err != nil {
						return err
					}
					_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s can be banned again\n", network)
					return err
				}
				ended, err := st.AllowNetwork(cmd.Context(), network, time.Now())
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s is never banned from now on (bans ended: %d)\n", network, ended)
				return err
			})
		},
	}
	cmd.Flags().BoolVar(&remove, "remove", false, "take the network off the list again")
	return cmd
}
