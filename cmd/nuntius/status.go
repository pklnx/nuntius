package main

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/store"
)

// From when `nuntius status` warns.
const (
	// The agents report once a minute.
	statusOld = 10 * time.Minute
	// Postfix deletes mail after 7 days (maximal_queue_lifetime).
	statusWaitsLong = 5 * 24 * time.Hour
	// One server that is away is normal, and Postfix tries the first times within
	// minutes.
	statusNoConnection = time.Hour
	// ClamAV makes new signatures nearly every day, and freshclam asks every two hours.
	statusSignaturesOld = 3 * 24 * time.Hour
	// filter-valkey starts again by itself within seconds.
	statusValkeyDown = 5 * time.Minute
	// rspamd counts what it has learned from so many mails of each kind on
	// (min_learns in deploy/filter/rspamd/rspamd.conf).
	statusLearned = 200
)

// A statusSection prints one part of `nuntius status` and returns its warnings.
type statusSection func(ctx context.Context, w io.Writer, st *store.Store, now time.Time) (warnings []string, err error)

func newStatusCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show how mail goes at each server: what waits, for how long, and how the filter works",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withStore(cmd, o, func(st *store.Store) error {
				for _, section := range []statusSection{mailStatusSection} {
					warnings, err := section(cmd.Context(), cmd.OutOrStdout(), st, time.Now())
					if err != nil {
						return err
					}
					for _, w := range warnings {
						if _, err := fmt.Fprintln(cmd.ErrOrStderr(), "warning: "+w); err != nil {
							return err
						}
					}
				}
				return nil
			})
		},
	}
}

func mailStatusSection(ctx context.Context, w io.Writer, st *store.Store, now time.Time) ([]string, error) {
	servers, err := st.ListMailStatus(ctx)
	if err != nil {
		return nil, err
	}
	if len(servers) == 0 {
		_, err := fmt.Fprintln(w, "No server with the role edge or filter has joined.")
		return nil, err
	}
	noCopies, err := st.FiltersWithoutQuarantine(ctx, now)
	if err != nil {
		return nil, err
	}
	var warnings []string
	for i, sv := range servers {
		if i > 0 {
			if _, err := fmt.Fprintln(w); err != nil {
				return nil, err
			}
		}
		if err := printMailStatus(w, sv, now); err != nil {
			return nil, err
		}
		warnings = append(warnings, mailWarnings(sv, now)...)
		if slices.Contains(noCopies, sv.Server) {
			warnings = append(warnings, sv.Server+": no copies of refused mail come from the filter there now, because it has no certificate for control: see the log of nuntius-agent there")
		}
	}
	return warnings, nil
}

// waited is a length of time in the two largest units.
func waited(d time.Duration) string {
	m := max(0, int(d/time.Minute))
	switch {
	case m >= 24*60:
		return fmt.Sprintf("%d d %d h", m/(24*60), m/60%24)
	case m >= 60:
		return fmt.Sprintf("%d h %d min", m/60, m%60)
	default:
		return fmt.Sprintf("%d min", m)
	}
}

// filterName is what FilterOpen is about at a server with these roles.
func filterName(roles []string) string {
	switch {
	case !slices.Contains(roles, "filter"):
		return "way to the filter gate"
	case !slices.Contains(roles, "edge"):
		return "filter gate"
	}
	return "filter gate or the way to it"
}

func printMailStatus(out io.Writer, sv store.ServerMailStatus, now time.Time) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "%s\n", sv.Server)
	m := sv.Status
	if m == nil {
		fmt.Fprintln(w, "  no report yet")
		return w.Flush()
	}
	edge := slices.Contains(sv.Roles, "edge")
	if q := m.Queue; edge && q != nil {
		for _, g := range []struct {
			name string
			store.MailGroup
		}{{"waits for mailboxes here", q.Here}, {"waits for other servers", q.Outside}, {"waits, not tried yet", q.Untried}} {
			fmt.Fprintf(w, "  %s:\t%d", g.name, g.Mails)
			if g.Oldest != nil {
				fmt.Fprintf(w, ", the oldest for %s", waited(now.Sub(*g.Oldest)))
			}
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "  mail counted:\t%s\n", banTime(q.Counted))
	} else if edge {
		fmt.Fprintln(w, "  waiting mail:\tnot known")
	}
	state := "closed"
	if m.FilterOpen {
		state = "open"
	}
	fmt.Fprintf(w, "  %s:\t%s since %s\n", filterName(sv.Roles), state, banTime(m.FilterSince))
	if edge {
		data := "not known"
		if m.Data != nil {
			data = banTime(*m.Data) + ", " + waited(now.Sub(*m.Data)) + " old"
		}
		fmt.Fprintf(w, "  data of the edge:\t%s\n", data)
	}
	if slices.Contains(sv.Roles, "filter") {
		printFilter(w, m, now)
	}
	fmt.Fprintf(w, "  last report:\t%s\n", banTime(m.Reported))
	return w.Flush()
}

// printFilter prints what the filter works with.
func printFilter(w io.Writer, m *store.MailStatus, now time.Time) {
	signatures, learning, lists := "not known", "not known", "not known"
	if g := m.Signatures; g != nil && g.Made != nil {
		signatures = fmt.Sprintf("%d of %s, %s old", g.Number, banTime(*g.Made), waited(now.Sub(*g.Made)))
	}
	if c := m.Checks; c != nil {
		use := "in use"
		if c.Spam < statusLearned || c.Normal < statusLearned {
			use = fmt.Sprintf("not in use before there are %d of each", statusLearned)
		}
		// After a start without filter-valkey rspamd has no numbers yet and says 0.
		if c.ValkeyDown == nil || c.Spam+c.Normal > 0 {
			learning = fmt.Sprintf("%d spam, %d normal: %s", c.Spam, c.Normal, use)
		}
		lists = "none"
		if len(c.Lists) > 0 {
			lists = strings.Join(c.Lists, ", ")
		}
	}
	fmt.Fprintf(w, "  virus signatures:\t%s\n  learned mails:\t%s\n  block lists:\t%s\n", signatures, learning, lists)
}

// filterWarnings is the part of mailWarnings about the filter's own numbers.
func filterWarnings(m *store.MailStatus, now time.Time, warn func(string, ...any)) {
	switch g := m.Signatures; {
	case g == nil:
		warn("the virus signatures are not known; if it stays so for 10 minutes, see whether filter-clamd runs there")
	case now.Sub(g.Asked) > statusOld:
		warn("filter-clamd last answered %s ago: see whether it runs there", waited(now.Sub(g.Asked)))
	default:
		if g.NewestFail {
			warn("the newest virus signatures do not load, so older ones are in use: see \"The virus signatures\" in docs/operations/mail.md")
		}
		if g.Made == nil {
			warn("filter-clamd does not say how old its virus signatures are: see \"The virus signatures\" in docs/operations/mail.md")
		} else if age := now.Sub(*g.Made); age > statusSignaturesOld && !g.FirstDay {
			warn("the virus signatures are %s old, so newer viruses may not be found: see \"The virus signatures\" in docs/operations/mail.md", waited(age))
		}
	}
	c := m.Checks
	if c == nil {
		warn("there are no numbers of filter-rspamd; if it stays so for 10 minutes, see its log there")
		return
	}
	if age := now.Sub(c.Written); age > statusOld {
		warn("the numbers of filter-rspamd are %s old: see whether it runs there", waited(age))
		return
	}
	if c.ValkeyDown != nil && now.Sub(*c.ValkeyDown) > statusValkeyDown {
		warn("filter-valkey does not answer since %s: mail still arrives, but without the learned words and without the delay of doubtful mail. See its log there", banTime(*c.ValkeyDown))
	}
	for _, name := range c.Refused {
		warn("the block list %s refuses the questions of this server, so it does not count: see \"Block lists\" in docs/operations/mail.md", name)
	}
	for _, name := range c.Silent {
		warn("the block list %s has not answered for more than an hour, so it does not count: see \"Block lists\" in docs/operations/mail.md", name)
	}
}

// mailWarnings says what needs the operator. Old figures say nothing about now, so
// then there is only the warning about them.
func mailWarnings(sv store.ServerMailStatus, now time.Time) (out []string) {
	warn := func(format string, a ...any) { out = append(out, sv.Server+": "+fmt.Sprintf(format, a...)) }
	m := sv.Status
	if m == nil {
		warn("no report about mail yet; if it stays so for 10 minutes, see the log of the agent there")
		return out
	}
	if age := now.Sub(m.Reported); age > statusOld {
		warn("the last report is %s old, so nobody knows how mail goes there: see whether the agent there runs and reaches control", waited(age))
		return out
	}
	if !m.FilterOpen {
		// Another filter can still take the mail of an edge, so say only what is known.
		effect := "so mail may wait"
		switch {
		case !slices.Contains(sv.Roles, "filter"):
			effect = "so no mail is taken there"
		case !slices.Contains(sv.Roles, "edge"):
			effect = "so this server's filter takes no mail"
		}
		warn("the %s is closed since %s, %s: see \"When mail waits for the filter\" in docs/operations/mail.md", filterName(sv.Roles), banTime(m.FilterSince), effect)
	}
	if slices.Contains(sv.Roles, "filter") {
		filterWarnings(m, now, warn)
	}
	if !slices.Contains(sv.Roles, "edge") {
		return out
	}
	q := m.Queue
	if q == nil {
		warn("the waiting mail is not counted; if it stays so for 10 minutes, see whether edge-postfix runs there")
		return out
	}
	if age := now.Sub(q.Counted); age > statusOld {
		warn("the waiting mail was last counted %s ago: see whether edge-postfix runs there", waited(age))
		return out
	}
	if o := q.Here.Oldest; o != nil && now.Sub(*o) > statusWaitsLong {
		warn("mail for mailboxes here waits for %s; after 7 days it is deleted, and a sender at another server is not told: see \"Mail that waits\" in docs/operations/mail.md", waited(now.Sub(*o)))
	}
	if o := q.Outside.Oldest; o != nil && q.NoConnection == q.Outside.Mails && now.Sub(*o) > statusNoConnection {
		servers := fmt.Sprintf("%d other servers", q.Servers)
		if q.Servers == 1 {
			servers = "1 other server"
		}
		warn("no mail gets out: there is no connection to %s, and the oldest mail waits for %s. The usual reasons: the provider has closed port 25 for outgoing mail, or the firewall file of this server is an old one. See \"Mail that waits\" in docs/operations/mail.md", servers, waited(now.Sub(*o)))
	}
	return out
}
