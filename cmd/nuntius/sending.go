package main

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/store"
)

var errNoMailName = errors.New("the mail name is not known: set NUNTIUS_HOSTNAME in .env and start nuntius again")

func newDomainSendingCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "sending <on|off> <domain>",
		Short: "Let a domain or an alias domain send to the internet, or stop it",
		Long: "Switches sending to the internet on or off for a domain or an alias domain. It is off at first. It needs an\n" +
			"active DKIM key (nuntius dkim) and the DNS records that nuntius domain dns prints.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[0] != "on" && args[0] != "off" {
				return usagef("invalid value %q: want on or off, then the domain", args[0])
			}
			name, err := parseDomain(args[1])
			if err != nil {
				return err
			}
			return withStore(cmd, o, func(st *store.Store) error {
				waiting, err := st.SetSending(cmd.Context(), name, args[0] == "on")
				if err != nil {
					return err
				}
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "sending is %s for %s\n", args[0], name); err != nil {
					return err
				}
				switch {
				case waiting == 1:
					fmt.Fprintf(cmd.ErrOrStderr(), "1 alias of %s leads outside: its mail waits until sending is on again\n", name)
				case waiting > 1:
					fmt.Fprintf(cmd.ErrOrStderr(), "%d aliases of %s lead outside: their mail waits until sending is on again\n", waiting, name)
				}
				return nil
			})
		},
	}
}

func newDomainDNSCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "dns <domain>",
		Short: "Print the DNS records that a domain or an alias domain needs",
		Long: "Prints the DNS records for mail of a domain or an alias domain as lines of a zone file. The lines that start\n" +
			"with ; are notes. In the web form of a DNS provider, join the quoted parts of a TXT record without a space.",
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
				m, err := st.MailSettings(cmd.Context())
				if err != nil {
					return err
				}
				if m.MailName == "" {
					return errNoMailName
				}
				return printDNS(cmd.OutOrStdout(), d, m.MailName)
			})
		},
	}
}

// printDNS prints the records of the domain for the mail server mailName.
func printDNS(w io.Writer, d store.SendingDomain, mailName string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s. IN MX 10 %s.\n", d.Name, mailName)
	fmt.Fprintf(&b, "; If %s has an SPF record already, join the two: only one is allowed.\n", d.Name)
	b.WriteString(txtRecord(d.Name, "v=spf1 mx ~all") + "\n")
	if len(d.Keys) == 0 {
		fmt.Fprintf(&b, "; No DKIM key yet: run nuntius dkim add %s\n", d.Name)
	}
	if err := printDKIMRecords(&b, d); err != nil {
		return err
	}
	b.WriteString(txtRecord("_dmarc."+d.Name, "v=DMARC1; p=none") + "\n")
	fmt.Fprintf(&b, "; The mail server, once for all domains. Its name needs the A and AAAA records of the server,\n"+
		"; and the reverse name of these addresses (set at the server's provider) must be %s.\n", mailName)
	// A name can have only one SPF record.
	if mailName != d.Name {
		b.WriteString(txtRecord(mailName, "v=spf1 a -all") + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func newSendingLimitCmd(o options) *cobra.Command {
	cmd := &cobra.Command{Use: "sending-limit", Short: "Show and change how many recipients the mailboxes can reach"}
	cmd.AddCommand(newSendingLimitShowCmd(o), newSendingLimitSetCmd(o))
	return cmd
}

const (
	helpHour = "recipients in an hour"
	helpDay  = "recipients in a day; a mail to 20 people counts as 20"
)

// parseLimit parses a limit: 1 to store.MaxSendingLimit.
func parseLimit(flag, s string) (int32, error) {
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil || n < 1 || n > store.MaxSendingLimit || strconv.FormatInt(n, 10) != s {
		return 0, usagef("invalid --%s %q: want a number of recipients from 1 to %d", flag, s, store.MaxSendingLimit)
	}
	return int32(n), nil
}

// parseMailboxLimit is parseLimit, or 0 for default.
func parseMailboxLimit(flag, s string) (int32, error) {
	if s == "default" {
		return 0, nil
	}
	n, err := parseLimit(flag, s)
	if err != nil {
		return 0, usagef("invalid --%s %q: want default, or a number of recipients from 1 to %d", flag, s, store.MaxSendingLimit)
	}
	return n, nil
}

func newSendingLimitShowCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show the limits and the mailboxes with limits of their own",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withStore(cmd, o, func(st *store.Store) error {
				m, err := st.MailSettings(cmd.Context())
				if err != nil {
					return err
				}
				list, err := st.ListMailboxLimits(cmd.Context())
				if err != nil {
					return err
				}
				out := cmd.OutOrStdout()
				if _, err := fmt.Fprintf(out, "The limits count recipients: a mail to 20 people counts as 20.\n\nmailbox, in an hour: %d\nmailbox, in a day: %d\nall mailboxes of one edge, in an hour: %d (one mailbox gets at most %d of them)\n",
					m.Limits.MailboxHour, m.Limits.MailboxDay, m.Limits.EdgeHour, m.Limits.MailboxHourMax()); err != nil {
					return err
				}
				if len(list) == 0 {
					return nil
				}
				text := func(n int32) string {
					if n == 0 {
						return "default"
					}
					return strconv.Itoa(int(n))
				}
				rows := make([][]string, 0, len(list))
				for _, l := range list {
					rows = append(rows, []string{l.Address.String(), text(l.Hour), text(l.Day)})
				}
				fmt.Fprintln(out)
				return printTable(cmd, []string{"MAILBOX", "HOUR", "DAY"}, rows)
			})
		},
	}
}

func newSendingLimitSetCmd(o options) *cobra.Command {
	var hour, day, edge string
	cmd := &cobra.Command{
		Use:   "set",
		Short: "Change the limits; nuntius mailbox set changes those of one mailbox",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := needChange(cmd, "mailbox-hour", "mailbox-day", "edge-hour"); err != nil {
				return err
			}
			var c store.SendingLimits
			for _, f := range []struct {
				name, raw string
				dst       *int32
			}{{"mailbox-hour", hour, &c.MailboxHour}, {"mailbox-day", day, &c.MailboxDay}, {"edge-hour", edge, &c.EdgeHour}} {
				if !cmd.Flags().Changed(f.name) {
					continue
				}
				n, err := parseLimit(f.name, f.raw)
				if err != nil {
					return err
				}
				*f.dst = n
			}
			return withStore(cmd, o, func(st *store.Store) error {
				l, err := st.SetSendingLimits(cmd.Context(), c)
				if err != nil {
					return err
				}
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "sending limits updated: %d recipients in an hour and %d in a day for a mailbox, %d in an hour for all mailboxes of one edge\n",
					l.MailboxHour, l.MailboxDay, l.EdgeHour); err != nil {
					return err
				}
				own, err := st.ListMailboxLimits(cmd.Context())
				if err != nil {
					return err
				}
				warnSendingLimits(cmd.ErrOrStderr(), l, own)
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&hour, "mailbox-hour", "", "for each mailbox without a limit of its own: "+helpHour)
	cmd.Flags().StringVar(&day, "mailbox-day", "", "for each mailbox without a limit of its own: "+helpDay)
	cmd.Flags().StringVar(&edge, "edge-hour", "", "for all mailboxes of one edge together: "+helpHour+"; one mailbox gets at most half")
	return cmd
}

// maxWarnedMailboxes is how many mailboxes a warning names.
const maxWarnedMailboxes = 10

// warnSendingLimits warns of hour limits that never count in full, because one
// mailbox gets at most half of the edge's hour.
func warnSendingLimits(w io.Writer, l store.SendingLimits, own []store.MailboxLimit) {
	if l.MailboxHour > l.MailboxHourMax() {
		warnHourLimit(w, "a mailbox without a limit of its own", l.MailboxHour, l)
	}
	more := 0
	for _, m := range own {
		if m.Hour <= l.MailboxHourMax() {
			continue
		}
		if more++; more <= maxWarnedMailboxes {
			warnHourLimit(w, m.Address.String(), m.Hour, l)
		}
	}
	if more > maxWarnedMailboxes {
		fmt.Fprintf(w, "warning: the same holds for %d more mailboxes: see nuntius sending-limit show\n", more-maxWarnedMailboxes)
	}
}

func warnHourLimit(w io.Writer, who string, hour int32, l store.SendingLimits) {
	fmt.Fprintf(w, "warning: for %s %d recipients in an hour count, not %d: one mailbox gets at most half of the edge's hour limit (%d). To allow more: nuntius sending-limit set --edge-hour <number>\n",
		who, l.MailboxHourMax(), hour, l.EdgeHour)
}
