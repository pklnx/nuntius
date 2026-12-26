package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/store"
)

func newTrustedSenderCmd(o options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "trusted-sender",
		Short: "Add, remove and list networks that may send mail as an address of a domain",
	}
	cmd.AddCommand(
		newTrustedSenderChangeCmd(o, "add", "Trust a network, for example of a newsletter service, to send as a domain", "%s may now send mail as an address of %s\n", (*store.Store).AddTrustedSender),
		newTrustedSenderChangeCmd(o, "remove", "Stop trusting a network", "%s may no longer send mail as an address of %s\n", (*store.Store).RemoveTrustedSender),
		newTrustedSenderListCmd(o),
	)
	return cmd
}

// The largest networks that can be trusted, as the schema has them.
const (
	minTrustedIPv4 = 16
	minTrustedIPv6 = 32
)

// parseTrustedNetwork parses a network, or a single address as a network of one.
func parseTrustedNetwork(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil && !strings.Contains(s, "/") {
		var a netip.Addr
		if a, err = netip.ParseAddr(s); err == nil && a.Zone() == "" {
			p = netip.PrefixFrom(a, a.BitLen())
		}
	}
	switch {
	case err != nil || !p.IsValid() || p.Addr().Is4In6():
		return netip.Prefix{}, usagef("invalid network %q: want an address or a network such as 192.0.2.0/24 or 2001:db8:1::/48", s)
	case p != p.Masked():
		return netip.Prefix{}, usagef("invalid network %q: do you mean %s?", s, p.Masked())
	case p.Addr().Is4() && p.Bits() < minTrustedIPv4 || p.Addr().Is6() && p.Bits() < minTrustedIPv6:
		return netip.Prefix{}, usagef("the network %s is too large: IPv4 from /%d, IPv6 from /%d", p, minTrustedIPv4, minTrustedIPv6)
	}
	return p, nil
}

func newTrustedSenderChangeCmd(o options, verb, short, done string, change func(*store.Store, context.Context, store.TrustedSender) error) *cobra.Command {
	return &cobra.Command{
		Use:   verb + " <domain> <network>",
		Short: short,
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, err := parseDomain(args[0])
			if err != nil {
				return err
			}
			network, err := parseTrustedNetwork(args[1])
			if err != nil {
				return err
			}
			return withStore(cmd, o, func(st *store.Store) error {
				if err := change(st, cmd.Context(), store.TrustedSender{Domain: domain, Network: network}); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), done, network, domain)
				return err
			})
		},
	}
}

func newTrustedSenderListCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "list [<domain>]",
		Short: "List the trusted networks",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var domain string
			if len(args) == 1 {
				var err error
				if domain, err = parseDomain(args[0]); err != nil {
					return err
				}
			}
			return withStore(cmd, o, func(st *store.Store) error {
				list, err := st.ListTrustedSenders(cmd.Context(), domain)
				if err != nil {
					return err
				}
				rows := make([][]string, 0, len(list))
				for _, t := range list {
					rows = append(rows, []string{t.Domain, t.Network.String()})
				}
				return printTable(cmd, []string{"DOMAIN", "NETWORK"}, rows)
			})
		},
	}
}
