package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/pklnx/nuntius/internal/quarantine"
	"github.com/pklnx/nuntius/internal/store"
)

func newQuarantineCmd(o options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "quarantine",
		Short: "List, show, export, release and delete the mail that the filter refused",
	}
	cmd.AddCommand(newQuarantineListCmd(o), newQuarantineShowCmd(o), newQuarantineExportCmd(o), newQuarantineReleaseCmd(o), newQuarantineDeleteCmd(o), newQuarantineRetentionCmd(o))
	return cmd
}

// withReader runs fn with the store and the key of the refused mails.
func withReader(cmd *cobra.Command, o options, fn func(ctx context.Context, r quarantine.Reader) error) error {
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
	return fn(ctx, quarantine.Reader{Store: e.st, Key: kr.Quarantine()})
}

func parseRefusedID(s string) (int64, error) {
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id < 1 {
		return 0, usagef("invalid number %q: want the number of a refused mail from quarantine list", s)
	}
	return id, nil
}

// checkReason checks --reason; an empty one means every reason.
func checkReason(s string) error {
	if s != "" && !slices.Contains(store.RefusedReasons, s) {
		return usagef("invalid reason %q: want %s", s, strings.Join(store.RefusedReasons, ", "))
	}
	return nil
}

// sizeText is a size for people.
func sizeText(n int64) string {
	if n < 1<<10 {
		return strconv.FormatInt(n, 10) + " B"
	}
	v, unit := float64(n)/(1<<10), "KiB"
	for _, u := range []string{"MiB", "GiB"} {
		if v < 1024 {
			break
		}
		v, unit = v/1024, u
	}
	return strconv.FormatFloat(v, 'f', 1, 64) + " " + unit
}

// copyStates are the states of a copy for people.
var copyStates = map[string]string{
	store.CopyWriting:  "being stored",
	store.CopyKept:     "kept",
	store.CopyTooLarge: "none: too large",
	store.CopyFull:     "none: store full",
	store.CopyFailed:   "none: failed",
}

func copyState(m store.RefusedMail) string {
	if quarantine.Missing(m) {
		return "missing"
	}
	return copyStates[m.Copy]
}

// copyText is the state in full, for one mail.
func copyText(m store.RefusedMail) string {
	s := copyState(m)
	if m.Copy == store.CopyFull && m.Reason == "virus" {
		s += ". Copies with a virus are the first to go when other mail needs the room"
	}
	return s
}

func senderText(d quarantine.Details) string {
	if d.From == "" {
		return "<>" // a notice of another server
	}
	return quarantine.Printable(d.From)
}

// maxCell is how many characters of an address or a subject the list shows.
const maxCell = 60

func cell(s string) string {
	if r := []rune(s); len(r) > maxCell {
		return string(r[:maxCell-1]) + "…"
	}
	return s
}

func recipientsCell(d quarantine.Details) string {
	if len(d.To) == 0 {
		return strconv.Itoa(d.Recipients) + " recipients"
	}
	s := cell(quarantine.Printable(d.To[0]))
	if d.Recipients > 1 {
		s += fmt.Sprintf(" +%d", d.Recipients-1)
	}
	return s
}

// maxList is the most that --limit takes: the list is in memory until the audit
// row is saved.
const maxList = 10_000

func newQuarantineListCmd(o options) *cobra.Command {
	var reason, to, from string
	var limit int
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List refused mails, the newest first, and how much is used",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkReason(reason); err != nil {
				return err
			}
			if limit < 1 || limit > maxList {
				return usagef("invalid limit %d: want 1 to %d", limit, maxList)
			}
			return withReader(cmd, o, func(ctx context.Context, r quarantine.Reader) error {
				var rows [][]string
				unread := 0 // left out, because the filter cannot be compared
				err := r.Store.WalkRefusedMails(ctx, func(m store.RefusedMail) bool {
					if reason != "" && m.Reason != reason {
						return true
					}
					who := []string{"", "", ""}
					d, err := quarantine.Open(r.Key, m)
					switch {
					case err != nil && to+from != "":
						unread++
						return true
					case err != nil:
						who[0] = "cannot be read: " + err.Error()
					case !contains(from, d.From) || !contains(to, d.To...):
						return true
					default:
						who = []string{cell(senderText(d)), recipientsCell(d), cell(quarantine.Printable(d.Subject))}
					}
					rows = append(rows, append([]string{strconv.FormatInt(m.ID, 10), banTime(m.ReceivedAt), sizeText(m.Size), m.Reason, copyState(m)}, who...))
					return len(rows) < limit
				})
				if err != nil {
					return err
				}
				foot, err := quarantineFoot(ctx, r.Store, quarantine.Limits)
				if err != nil {
					return err
				}
				if unread > 0 {
					foot = fmt.Sprintf("%d mails cannot be read, so they were not compared: see the list without --from and --to\n", unread) + foot
				}
				if err := r.Store.LogRefusedMails(ctx, "quarantine.list", "", map[string]any{"shown": len(rows)}); err != nil {
					return err
				}
				if err := printTable(cmd, []string{"NUMBER", "RECEIVED", "SIZE", "REASON", "COPY", "FROM", "TO", "SUBJECT"}, rows); err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "\n%s", foot)
				return err
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&reason, "reason", "", "only this kind of reason: "+strings.Join(store.RefusedReasons, ", "))
	f.StringVar(&from, "from", "", "only mails whose sender contains this text")
	f.StringVar(&to, "to", "", "only mails with this text in one of the first 20 recipients")
	f.IntVar(&limit, "limit", 50, "at most this many mails")
	return cmd
}

// contains says whether one of values contains part, in any case of the letters.
func contains(part string, values ...string) bool {
	return part == "" || slices.ContainsFunc(values, func(v string) bool {
		return strings.Contains(strings.ToLower(v), strings.ToLower(part))
	})
}

// quarantineFoot says how much is used and how many mails have no copy.
func quarantineFoot(ctx context.Context, st *store.Store, lim store.RefusedLimits) (string, error) {
	use, err := st.RefusedMailUse(ctx)
	if err != nil {
		return "", err
	}
	states, err := st.RefusedMailStates(ctx)
	if err != nil {
		return "", err
	}
	days, err := st.RefusedMailDays(ctx)
	if err != nil {
		return "", err
	}
	s := fmt.Sprintf("Used: %s of %s, %d of %d mails. Refused mail is kept for %d days.\n", sizeText(use.Bytes), sizeText(lim.Total), use.Mails, lim.Mails, days)
	if use.Dead >= 1<<20 {
		s += fmt.Sprintf("Another %s are not free again yet: the clean-up runs every hour.\n", sizeText(use.Dead))
	}
	if n := states[store.CopyTooLarge] + states[store.CopyFull] + states[store.CopyFailed]; n > 0 {
		s += fmt.Sprintf("Without a copy: %d too large, %d because the store was full, %d failed.\n", states[store.CopyTooLarge], states[store.CopyFull], states[store.CopyFailed])
	}
	if use.Mails >= lim.Mails {
		s += "The list is full: new mails are refused as before, but nothing about them is kept. Delete old ones with quarantine delete.\n"
	}
	filters, err := st.FiltersWithoutQuarantine(ctx, time.Now())
	if err != nil {
		return "", err
	}
	return s + noCopies(filters), nil
}

func newQuarantineShowCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "show <number>",
		Short: "Show the data about a refused mail and its header lines, never its text",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseRefusedID(args[0])
			if err != nil {
				return err
			}
			return withReader(cmd, o, func(ctx context.Context, r quarantine.Reader) error {
				m, err := r.Store.RefusedMail(ctx, id)
				if err != nil {
					return err
				}
				d, err := quarantine.Open(r.Key, m)
				if err != nil {
					return fmt.Errorf("the refused mail %d cannot be read: %w", id, err)
				}
				header, more, headerErr := r.Header(ctx, m)
				if errors.Is(headerErr, quarantine.ErrNoCopy) {
					headerErr = nil
				}
				now := time.Now()
				releases, err := r.Store.Releases(ctx, id, now)
				if err != nil {
					return err
				}
				var lines []string
				for _, v := range releases {
					lines = append(lines, releaseLine(v, now))
				}
				if err := r.Store.LogRefusedMails(ctx, "quarantine.show", strconv.FormatInt(id, 10), nil); err != nil {
					return err
				}
				if _, err := io.WriteString(cmd.OutOrStdout(), showText(m, d, lines, header, more)); err != nil {
					return err
				}
				if headerErr != nil {
					return fmt.Errorf("the copy of the refused mail %d cannot be read: %w", id, headerErr)
				}
				return nil
			})
		},
	}
}

func showText(m store.RefusedMail, d quarantine.Details, releases, header []string, more bool) string {
	to := make([]string, 0, len(d.To))
	for _, a := range d.To {
		to = append(to, quarantine.Printable(a))
	}
	recipients := strings.Join(to, ", ")
	if d.Recipients > len(to) {
		recipients += fmt.Sprintf(" (the first %d of %d)", len(to), d.Recipients)
	}
	var b strings.Builder
	for _, l := range [][2]string{
		{"Number", strconv.FormatInt(m.ID, 10)},
		{"Received", banTime(m.ReceivedAt)},
		{"Size", sizeText(m.Size)},
		{"Reason", m.Reason + ": " + quarantine.Printable(d.Finding)},
		{"Copy", copyText(m)},
		{"Filter", m.Server},
		{"Client", d.Client.String()},
		{"From", senderText(d)},
		{"To", recipients},
		{"Subject", quarantine.Printable(d.Subject)},
	} {
		fmt.Fprintf(&b, "%-9s %s\n", l[0]+":", l[1])
	}
	if len(releases) > 0 {
		b.WriteString("\nReleased to:\n")
	}
	for _, l := range releases {
		b.WriteString("  " + l + "\n")
	}
	if len(header) > 0 {
		b.WriteString("\nHeader lines of the mail:\n")
	}
	for _, l := range header {
		b.WriteString("  " + l + "\n")
	}
	if more {
		b.WriteString("  (more than 64 KiB: the rest is left out)\n")
	}
	return b.String()
}

// isTerminal says whether w is a terminal.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd())) //nolint:gosec // a file descriptor fits an int
}

func newQuarantineExportCmd(o options) *cobra.Command {
	var withVirus bool
	cmd := &cobra.Command{
		Use:   "export <number>",
		Short: "Write a refused mail to stdout, as it came",
		Long: "Writes a refused mail to stdout, byte for byte:\n" +
			"  ./nuntius quarantine export 5 > refused.eml\n" +
			"The mail can be dangerous. Keep the ending .eml, and do not open the file on this server\n" +
			"or in a mail program with real accounts.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseRefusedID(args[0])
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if isTerminal(out) {
				return usagef("stdout is a terminal: write the mail to a file, for example ./nuntius quarantine export %d > refused.eml", id)
			}
			return withReader(cmd, o, func(ctx context.Context, r quarantine.Reader) error {
				m, err := r.Store.RefusedMail(ctx, id)
				if err != nil {
					return err
				}
				// The data first: they prove that the reason was not changed.
				_, err = quarantine.Open(r.Key, m)
				if err == nil && m.Reason == "virus" && !withVirus {
					return fmt.Errorf("the refused mail %d contains a virus: add --with-virus if you want it all the same", id)
				}
				if err == nil {
					err = r.Check(ctx, m)
				}
				if err != nil {
					return fmt.Errorf("the refused mail %d cannot be exported: %w", id, err)
				}
				if err := r.Store.LogRefusedMails(ctx, "quarantine.export", strconv.FormatInt(id, 10), nil); err != nil {
					return err
				}
				return r.Write(ctx, m, out)
			})
		},
	}
	cmd.Flags().BoolVar(&withVirus, "with-virus", false, "also a mail with a virus")
	return cmd
}

func newQuarantineDeleteCmd(o options) *cobra.Command {
	var reason, before string
	var yes bool
	cmd := &cobra.Command{
		Use:   "delete <number>...",
		Short: "Delete refused mails: by number, or many with --reason and --before",
		Long: "Deletes refused mails and their copies: those with the numbers, or all that fit\n" +
			"--reason and --before. The second form only counts them unless --yes is there.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			many := reason != "" || before != ""
			if many == (len(args) > 0) {
				return usagef("give either numbers, or --reason or --before")
			}
			if err := checkReason(reason); err != nil {
				return err
			}
			ids := make([]int64, 0, len(args))
			for _, a := range args {
				id, err := parseRefusedID(a)
				if err != nil {
					return err
				}
				ids = append(ids, id)
			}
			f := store.RefusedFilter{Before: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), Reason: reason}
			if before != "" {
				var err error
				if f.Before, err = time.Parse(time.DateOnly, before); err != nil {
					return usagef("invalid date %q: want for example 2027-01-31", before)
				}
			}
			return withStore(cmd, o, func(st *store.Store) error {
				if many {
					return deleteMany(cmd, st, f, before, yes)
				}
				if err := st.DeleteRefusedMailsByID(cmd.Context(), ids); err != nil {
					return err
				}
				return deleted(cmd, st, "refused mail "+strings.Join(args, ", ")+" deleted")
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&reason, "reason", "", "all with this kind of reason: "+strings.Join(store.RefusedReasons, ", "))
	f.StringVar(&before, "before", "", "all that arrived before this day (UTC), for example 2027-01-31")
	f.BoolVar(&yes, "yes", false, "with --reason or --before: delete them, do not only count")
	return cmd
}

func deleteMany(cmd *cobra.Command, st *store.Store, f store.RefusedFilter, before string, yes bool) error {
	ctx := cmd.Context()
	n, err := st.CountRefusedMails(ctx, f)
	if err != nil {
		return err
	}
	if n == 0 || !yes {
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "refused mails that fit: %d; nothing is deleted%s\n", n, map[bool]string{true: "", false: " without --yes"}[n == 0])
		return err
	}
	// First, because this takes several transactions and can be interrupted.
	if err := st.LogRefusedMails(ctx, "quarantine.delete", "several", map[string]any{"mails": n, "reason": f.Reason, "before": before}); err != nil {
		return err
	}
	n, err = st.DeleteRefusedMails(ctx, f)
	if err != nil {
		return fmt.Errorf("refused mails deleted: %d, then it failed: %w", n, err)
	}
	return deleted(cmd, st, fmt.Sprintf("refused mails deleted: %d", n))
}

// deleted prints text, which says what was deleted, and frees the space. If that
// fails, the hourly clean-up does it.
func deleted(cmd *cobra.Command, st *store.Store, text string) error {
	if _, err := fmt.Fprintln(cmd.OutOrStdout(), text); err != nil {
		return err
	}
	if err := st.VacuumRefusedMails(cmd.Context()); err != nil {
		fmt.Fprintln(cmd.ErrOrStderr(), "warning: the space is not free again yet; the clean-up tries it within an hour:", err)
	}
	return nil
}

func newQuarantineRetentionCmd(o options) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "retention [<days>]",
		Short: "Show or set how many days refused mail is kept (1 to 90)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			days := 0
			if len(args) == 1 {
				var err error
				if days, err = strconv.Atoi(args[0]); err != nil || days < 1 || days > 90 {
					return usagef("invalid number of days %q: want 1 to 90", args[0])
				}
			}
			return withStore(cmd, o, func(st *store.Store) error {
				ctx, out := cmd.Context(), cmd.OutOrStdout()
				if days == 0 {
					n, err := st.RefusedMailDays(ctx)
					if err != nil {
						return err
					}
					_, err = fmt.Fprintf(out, "refused mail is kept for %d days\n", n)
					return err
				}
				due, err := st.SetRefusedMailDays(ctx, days, yes, time.Now())
				if err != nil {
					return err
				}
				if due > 0 && !yes {
					return fmt.Errorf("with %d days, %d refused mails are deleted within an hour: add --yes if you want that; nothing is changed", days, due)
				}
				text := fmt.Sprintf("refused mail is kept for %d days from now on", days)
				if due > 0 {
					text += fmt.Sprintf("; %d older ones are deleted within an hour", due)
				}
				_, err = fmt.Fprintln(out, text)
				return err
			})
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "also if this deletes mails that are there now")
	return cmd
}
