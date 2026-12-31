package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/quarantine"
	"github.com/pklnx/nuntius/internal/store"
)

const (
	// releaseWait is how long the command waits for the delivery. An edge asks every
	// few seconds.
	releaseWait = 30 * time.Second
	releaseLook = 500 * time.Millisecond
)

// releaseCauses say why a released mail did not reach a mailbox.
var releaseCauses = map[string]string{
	store.ReleaseFull:    "the mailbox is full",
	store.ReleaseStore:   "its store cannot be reached",
	store.ReleaseRefused: "its store refused the mail",
	store.ReleaseEdge:    "the edge server could not finish",
	store.ReleaseOff:     "the mailbox is switched off",
	store.ReleaseCopy:    "the copy is damaged",
}

func newQuarantineReleaseCmd(o options) *cobra.Command {
	var again, withVirus bool
	cmd := &cobra.Command{
		Use:   "release <number>",
		Short: "Deliver a refused mail to its recipients here after all",
		Long: "Delivers a refused mail to the mailboxes here that its recipients lead to today, without\n" +
			"another look of the filter. Addresses outside this installation get nothing. The copy\n" +
			"stays in the quarantine until its time is over. If a mailbox cannot take the mail now,\n" +
			"Nuntius tries again for more than an hour; quarantine show says who has it.",
		Args: cobra.ExactArgs(1),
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
				// The data first: they prove that the reason was not changed.
				d, err := quarantine.Open(r.Key, m)
				if err == nil && m.Reason == "virus" && !withVirus {
					return errors.New("this mail contains a virus. If you are sure, repeat with --with-virus")
				}
				if err == nil {
					err = r.Check(ctx, m)
				}
				if errors.Is(err, quarantine.ErrNoCopy) {
					return fmt.Errorf("there is no copy of mail %d, so it cannot be released", id)
				}
				if err != nil {
					return fmt.Errorf("mail %d cannot be released: %w", id, err)
				}
				ordered, err := r.Store.OrderRelease(ctx, store.ReleaseOrder{Mail: id, To: d.To, Again: again, Virus: m.Reason == "virus",
					Find: func(dir *store.Recipients, address string) (int64, int64) {
						_, _, mailbox, alias := edgereplica.FindRecipient(dir, address)
						return mailbox, alias
					}}, time.Now())
				if err != nil {
					return err
				}
				out := cmd.OutOrStdout()
				if d.Recipients > len(d.To) {
					_, _ = fmt.Fprintf(out, "the mail had %d recipients, only the first %d are known. The others get nothing\n", d.Recipients, len(d.To))
				}
				for _, a := range ordered.Outside {
					_, _ = fmt.Fprintf(out, "not sent to an address outside this installation: %s\n", a)
				}
				var open []int64
				for _, v := range ordered.Mailboxes {
					if v.Open() {
						open = append(open, v.MailboxID)
					}
				}
				if len(open) == 0 {
					return nothingToRelease(id, ordered.Mailboxes)
				}
				days, err := r.Store.RefusedMailDays(ctx)
				if err != nil {
					return err
				}
				if time.Until(m.ReceivedAt.Add(time.Duration(days)*24*time.Hour)) < 24*time.Hour {
					_, _ = fmt.Fprintf(out, "the copy of mail %d is deleted within a day. Whoever does not have the mail by then does not get it\n", id)
				}
				return awaitRelease(ctx, out, r.Store, id, open, orDefault(o.releaseWait, releaseWait))
			})
		},
	}
	f := cmd.Flags()
	f.BoolVar(&again, "again", false, "deliver it once more to mailboxes that have it, or may have it")
	f.BoolVar(&withVirus, "with-virus", false, "deliver it although it contains a virus")
	return cmd
}

func orDefault(d, standard time.Duration) time.Duration {
	if d == 0 {
		return standard
	}
	return d
}

// nothingToRelease says why an order began nothing.
func nothingToRelease(id int64, all []store.Release) error {
	if len(all) == 0 {
		return errors.New("none of the recipients has a mailbox here now. Nothing was released")
	}
	var last time.Time
	var maybe []string
	for _, v := range all {
		if v.Ended.After(last) {
			last = v.Ended
		}
		if v.State == store.ReleaseUnclear {
			maybe = append(maybe, v.Address)
		}
	}
	day := last.UTC().Format(time.DateOnly)
	if len(maybe) > 0 {
		return fmt.Errorf("mail %d was released on %s and may have arrived: %s. Look into the mailbox first. To deliver it once more, add --again", id, day, strings.Join(maybe, ", "))
	}
	return fmt.Errorf("mail %d was released on %s. To deliver it once more, add --again", id, day)
}

// awaitRelease waits until every one of these mailboxes has the mail or had a first try,
// and says what became of it. The delivery does not need the command.
func awaitRelease(ctx context.Context, out io.Writer, st *store.Store, id int64, boxes []int64, wait time.Duration) error {
	until := time.Now().Add(wait)
	for {
		all, err := st.Releases(ctx, id, time.Now())
		if err != nil {
			return err
		}
		all = slices.DeleteFunc(all, func(v store.Release) bool { return !slices.Contains(boxes, v.MailboxID) })
		if len(all) < len(boxes) { // they go only with the mail
			return fmt.Errorf("mail %d was deleted while it was being released. Whoever does not have it by now does not get it", id)
		}
		tried := !slices.ContainsFunc(all, func(v store.Release) bool {
			return v.Open() && (v.State == store.ReleaseSending || v.Cause == "" && v.Unknown == 0)
		})
		if tried || !time.Now().Before(until) {
			return releaseOutcome(out, id, all)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(releaseLook):
		}
	}
}

func releaseOutcome(out io.Writer, id int64, all []store.Release) error {
	var arrived []string
	var b strings.Builder
	open, missing := false, false
	for _, v := range all {
		switch v.State {
		case store.ReleaseDone:
			arrived = append(arrived, v.Address)
		case store.ReleaseFailed:
			missing = true
			fmt.Fprintf(&b, "mail %d did not reach %s: %s\n", id, v.Address, releaseCauses[v.Cause])
		case store.ReleaseUnclear:
			fmt.Fprintf(&b, "mail %d may have arrived: %s. No answer came\n", id, v.Address)
		default:
			open = true
			if v.Unknown > 0 {
				fmt.Fprintf(&b, "mail %d may have arrived: %s. No answer came\n", id, v.Address)
			} else if v.Cause != "" {
				fmt.Fprintf(&b, "mail %d did not reach %s yet: %s\n", id, v.Address, releaseCauses[v.Cause])
			}
		}
	}
	if len(arrived) > 0 {
		_, _ = fmt.Fprintf(out, "mail %d has arrived: %s\n", id, strings.Join(arrived, ", "))
	}
	if open {
		fmt.Fprintf(&b, "mail %d is not delivered yet. It goes on by itself; look with: ./nuntius quarantine show %d\n", id, id)
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return err
	}
	if missing {
		return fmt.Errorf("mail %d was not delivered to everybody. To try again, repeat the command", id)
	}
	return nil
}

// releaseLine is what quarantine show says about one mailbox.
func releaseLine(v store.Release, now time.Time) string {
	next := "; next try at " + banTime(v.Due)
	if !v.Due.After(now) {
		next = "; the next try waits for an edge server"
	}
	s := ""
	switch {
	case v.State == store.ReleaseDone:
		s = "arrived at " + banTime(v.Ended)
	case v.State == store.ReleaseFailed:
		s = "did not arrive: " + releaseCauses[v.Cause] + " (last try " + banTime(v.Ended) + ")"
	case v.State == store.ReleaseUnclear:
		s = "may have arrived, no answer came (last try " + banTime(v.Ended) + ")"
	case v.State == store.ReleaseSending:
		s = "is being delivered"
	case v.Unknown > 0:
		s = "may have arrived, no answer came" + next
	case v.Cause != "":
		s = "did not arrive yet: " + releaseCauses[v.Cause] + next
	default:
		s = "waits for an edge server since " + banTime(v.Ordered)
	}
	return v.Address + ": " + s
}

// noCopies says that the filters of these servers hand over no copy now.
func noCopies(servers []string) string {
	if len(servers) == 0 {
		return ""
	}
	return "No copies come from the filter of " + strings.Join(servers, ", ") + " now: it has no certificate for control. Look at the log of nuntius-agent there.\n"
}
