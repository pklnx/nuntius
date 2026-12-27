package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

func newDKIMCmd(o options) *cobra.Command {
	cmd := &cobra.Command{Use: "dkim", Short: "Make, show, activate and retire the keys that sign a domain's mail"}
	cmd.AddCommand(newDKIMAddCmd(o), newDKIMShowCmd(o), newDKIMActivateCmd(o), newDKIMRetireCmd(o))
	return cmd
}

// parseSelector is the selector s, lowercased: a DNS label.
func parseSelector(s string) (string, error) {
	if n := lowerASCII(s); isLabel(n) {
		return n, nil
	}
	return "", usagef("invalid selector %q: want a DNS label (a-z, 0-9 and -, at most 63 characters)", s)
}

// domainAndSelector parses the domain argument and the required --selector.
func domainAndSelector(cmd *cobra.Command, domain, selector string) (string, string, error) {
	d, err := parseDomain(domain)
	if err != nil {
		return "", "", err
	}
	if !cmd.Flags().Changed("selector") {
		return "", "", usagef("%s needs --selector; nuntius dkim show %s lists the keys", cmd.CommandPath(), d)
	}
	s, err := parseSelector(selector)
	return d, s, err
}

func newDKIMAddCmd(o options) *cobra.Command {
	var selector string
	cmd := &cobra.Command{
		Use:   "add <domain>",
		Short: "Make a new DKIM key for a domain or an alias domain and print its DNS record",
		Long: "Makes a new DKIM key (RSA 2048) for a domain or an alias domain and prints the DNS record with its public part.\n" +
			"The private part is stored sealed and never shown. Nothing is signed with the key before dkim activate.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			domain, err := parseDomain(args[0])
			if err != nil {
				return err
			}
			if !cmd.Flags().Changed("selector") {
				selector = "n" + time.Now().UTC().Format("20060102")
			}
			sel, err := parseSelector(selector)
			if err != nil {
				return err
			}
			e, err := openCLI(ctx, o)
			if err != nil {
				return err
			}
			defer e.st.Close()
			k, err := secrets.AddDKIMKey(ctx, e.st, e.secretsConfig(), domain, sel)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "key %s made for %s. Publish this record, wait until it is visible, then run: nuntius dkim activate %s --selector %s\n\n%s\n",
				sel, domain, domain, sel, dkimRecord(domain, k))
			return err
		},
	}
	cmd.Flags().StringVar(&selector, "selector", "", "the key's name in DNS (default n and today's date, for example n20261226)")
	return cmd
}

func newDKIMShowCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "show <domain>",
		Short: "Show the DKIM keys of a domain or an alias domain, their state and DNS records",
		Long: "Shows the DKIM keys of a domain or an alias domain, their state and DNS records. KEY is the name of the key in\n" +
			"control's log and in the messages of secrets export and secrets restore.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := parseDomain(args[0])
			if err != nil {
				return err
			}
			return withStore(cmd, o, func(st *store.Store) error {
				d, err := st.SendingDomain(cmd.Context(), name)
				if err != nil {
					return err
				}
				out := cmd.OutOrStdout()
				if len(d.Keys) == 0 {
					_, err := fmt.Fprintf(out, "%s has no DKIM key: run nuntius dkim add %s\n", name, name)
					return err
				}
				rows := make([][]string, 0, len(d.Keys))
				for _, k := range d.Keys {
					rows = append(rows, []string{k.Selector, k.State, store.DKIMSecretName(k.ID), timeText(&k.CreatedAt), timeText(k.ActivatedAt), timeText(k.ReplacedAt)})
				}
				if err := printTable(cmd, []string{"SELECTOR", "STATE", "KEY", "MADE", "ACTIVE SINCE", "REPLACED"}, rows); err != nil {
					return err
				}
				fmt.Fprintln(out)
				return printDKIMRecords(out, d)
			})
		},
	}
}

func newDKIMActivateCmd(o options) *cobra.Command {
	var selector string
	cmd := &cobra.Command{
		Use:   "activate <domain> --selector <name>",
		Short: "Sign a domain's mail with this key from now on",
		Long: "Signs the mail of a domain or an alias domain with this key from now on. It takes a new key, or an old one that\n" +
			"was in use before. Its DNS record must be visible first: this command cannot check it.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, sel, err := domainAndSelector(cmd, args[0], selector)
			if err != nil {
				return err
			}
			return withStore(cmd, o, func(st *store.Store) error {
				before, err := st.ActivateDKIMKey(cmd.Context(), domain, sel, time.Now())
				if err != nil {
					return err
				}
				return printActivated(cmd.OutOrStdout(), before, sel)
			})
		},
	}
	cmd.Flags().StringVar(&selector, "selector", "", "the key's name (required)")
	return cmd
}

// printActivated says what the activation of the key sel did to the domain, and
// what comes next.
func printActivated(w io.Writer, before store.SendingDomain, sel string) error {
	active, key := before.Active(), before.Key(sel)
	var b strings.Builder
	if active == key {
		fmt.Fprintf(&b, "%s already signs with %s: nothing changed.\n", before.Name, sel)
	} else {
		fmt.Fprintf(&b, "%s now signs with %s.", before.Name, sel)
		if active != nil {
			fmt.Fprintf(&b, " Keep the DNS record of %s for 14 days, then run: nuntius dkim retire %s --selector %s\n", active.Selector, before.Name, active.Selector)
			fmt.Fprintf(&b, "To go back before that: nuntius dkim activate %s --selector %s", before.Name, active.Selector)
		}
		b.WriteByte('\n')
	}
	if key.State == store.DKIMOld {
		fmt.Fprintf(&b, "%s is an older key: this record must still be published, or receivers do not accept the signature:\n\n%s\n", sel, dkimRecord(before.Name, *key))
	}
	if !before.Sending {
		fmt.Fprintf(&b, "Sending is still off. Next: nuntius domain sending on %s\n", before.Name)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func newDKIMRetireCmd(o options) *cobra.Command {
	var selector string
	var now bool
	cmd := &cobra.Command{
		Use:   "retire <domain> --selector <name>",
		Short: "Delete a DKIM key that is not in use any more",
		Long: "Deletes a DKIM key with its private part. This cannot be undone. A new key can go at once, a replaced one 14 days\n" +
			"after it was replaced, because mail signed with it can still be on its way. --now does not wait: for a stolen key.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, sel, err := domainAndSelector(cmd, args[0], selector)
			if err != nil {
				return err
			}
			return withStore(cmd, o, func(st *store.Store) error {
				k, err := st.RetireDKIMKey(cmd.Context(), domain, sel, now, time.Now())
				if err != nil {
					return err
				}
				next := "Now remove its DNS record " + dkimRecordName(domain, sel)
				if k.State == store.DKIMActive && !now {
					next = "Mail signed with it can still be on its way: remove its DNS record " + dkimRecordName(domain, sel) + " after 14 days"
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "key %s of %s deleted. %s\n", sel, domain, next)
				return err
			})
		},
	}
	cmd.Flags().StringVar(&selector, "selector", "", "the key's name (required)")
	cmd.Flags().BoolVar(&now, "now", false, "delete a replaced key before its 14 days are over, for example a stolen one")
	return cmd
}

func dkimRecordName(domain, selector string) string { return selector + "._domainkey." + domain }

// dkimRecord is the zone-file line of the key: its public part only.
func dkimRecord(domain string, k store.DKIMKey) string {
	return txtRecord(dkimRecordName(domain, k.Selector), "v=DKIM1; k=rsa; p="+base64.StdEncoding.EncodeToString(k.Public))
}

func printDKIMRecords(w io.Writer, d store.SendingDomain) error {
	for _, k := range d.Keys {
		if _, err := fmt.Fprintf(w, "%s\n", dkimRecord(d.Name, k)); err != nil {
			return err
		}
	}
	return nil
}

// maxTXTString is the longest single string of a TXT record.
const maxTXTString = 255

// txtRecord is a TXT record as a line of a zone file. A long value is split
// into strings, which receivers join without a space. The value has no quote
// and no backslash.
func txtRecord(name, value string) string {
	var parts []string
	for len(value) > maxTXTString {
		parts = append(parts, `"`+value[:maxTXTString]+`"`)
		value = value[maxTXTString:]
	}
	parts = append(parts, `"`+value+`"`)
	return name + ". IN TXT " + strings.Join(parts, " ")
}
