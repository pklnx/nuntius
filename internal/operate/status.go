package operate

import (
	"context"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/store"
)

// From when the status warns.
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
)

// LearnedNeeded is from how many learned mails of each kind on rspamd counts what
// it has learned (min_learns in deploy/filter/rspamd/rspamd.conf).
const LearnedNeeded = 200

// WarningKind is what a Warning is about. The caller has the words for it.
type WarningKind string

// The kinds of warnings.
const (
	WarnNoReport          WarningKind = "no-report"          // the server has not said anything yet
	WarnOldReport         WarningKind = "old-report"         // Age: since its last report
	WarnFilterClosed      WarningKind = "filter-closed"      // no mail gets to the filter, since Status.FilterSince
	WarnNoCopies          WarningKind = "no-copies"          // the filter cannot bring copies of refused mail to control
	WarnSignaturesUnknown WarningKind = "signatures-unknown" // nothing known about the virus signatures
	WarnSignaturesSilent  WarningKind = "signatures-silent"  // Age: since filter-clamd last answered
	WarnSignaturesFail    WarningKind = "signatures-fail"    // the newest ones do not load
	WarnSignaturesUndated WarningKind = "signatures-undated" // filter-clamd does not say how old they are
	WarnSignaturesOld     WarningKind = "signatures-old"     // Age: of the signatures
	WarnChecksUnknown     WarningKind = "checks-unknown"     // no numbers of filter-rspamd
	WarnChecksOld         WarningKind = "checks-old"         // Age: of these numbers
	WarnValkeyDown        WarningKind = "valkey-down"        // filter-valkey is away, since Status.Checks.ValkeyDown
	WarnListRefused       WarningKind = "list-refused"       // List: this block list refuses the questions
	WarnListSilent        WarningKind = "list-silent"        // List: this block list does not answer
	WarnQueueUnknown      WarningKind = "queue-unknown"      // the waiting mail is not counted
	WarnQueueOld          WarningKind = "queue-old"          // Age: since it was last counted
	WarnWaitsHere         WarningKind = "waits-here"         // Age: of the oldest mail for mailboxes here
	WarnNoConnection      WarningKind = "no-connection"      // Age: of the oldest mail for other servers; none can be reached
)

// WarningKinds are all kinds.
var WarningKinds = []WarningKind{
	WarnNoReport, WarnOldReport, WarnFilterClosed, WarnNoCopies,
	WarnSignaturesUnknown, WarnSignaturesSilent, WarnSignaturesFail, WarnSignaturesUndated, WarnSignaturesOld,
	WarnChecksUnknown, WarnChecksOld, WarnValkeyDown, WarnListRefused, WarnListSilent,
	WarnQueueUnknown, WarnQueueOld, WarnWaitsHere, WarnNoConnection,
}

// Warning is something at a server that needs the operator.
type Warning struct {
	Kind WarningKind
	// Age and List are set where the kind says so.
	Age  time.Duration
	List string
}

// ServerStatus is how mail goes at a server, and what needs the operator there.
type ServerStatus struct {
	store.ServerMailStatus
	Warnings []Warning
}

// ServerStatuses is the status of every joined server with the role edge or filter,
// by name.
func ServerStatuses(ctx context.Context, st *store.Store, now time.Time) ([]ServerStatus, error) {
	servers, err := st.ListMailStatus(ctx)
	if err != nil || len(servers) == 0 {
		return nil, err
	}
	noCopies, err := st.FiltersWithoutQuarantine(ctx, now)
	if err != nil {
		return nil, err
	}
	out := make([]ServerStatus, 0, len(servers))
	for _, sv := range servers {
		s := ServerStatus{sv, MailWarnings(sv, now)}
		if slices.Contains(noCopies, sv.Server) {
			s.Warnings = append(s.Warnings, Warning{Kind: WarnNoCopies})
		}
		out = append(out, s)
	}
	return out, nil
}

// MailWarnings says what in the server's report needs the operator. Old figures say
// nothing about now, so then there is only the warning about them.
func MailWarnings(sv store.ServerMailStatus, now time.Time) (out []Warning) {
	warn := func(k WarningKind, age time.Duration) { out = append(out, Warning{Kind: k, Age: age}) }
	m := sv.Status
	if m == nil {
		warn(WarnNoReport, 0)
		return out
	}
	if age := now.Sub(m.Reported); age > statusOld {
		warn(WarnOldReport, age)
		return out
	}
	if !m.FilterOpen {
		warn(WarnFilterClosed, 0)
	}
	if slices.Contains(sv.Roles, "filter") {
		out = append(out, filterWarnings(m, now)...)
	}
	if !slices.Contains(sv.Roles, "edge") {
		return out
	}
	q := m.Queue
	if q == nil {
		warn(WarnQueueUnknown, 0)
		return out
	}
	if age := now.Sub(q.Counted); age > statusOld {
		warn(WarnQueueOld, age)
		return out
	}
	if o := q.Here.Oldest; o != nil && now.Sub(*o) > statusWaitsLong {
		warn(WarnWaitsHere, now.Sub(*o))
	}
	if o := q.Outside.Oldest; o != nil && q.NoConnection == q.Outside.Mails && now.Sub(*o) > statusNoConnection {
		warn(WarnNoConnection, now.Sub(*o))
	}
	return out
}

// filterWarnings is the part of MailWarnings about the filter's own numbers.
func filterWarnings(m *store.MailStatus, now time.Time) (out []Warning) {
	warn := func(k WarningKind, age time.Duration) { out = append(out, Warning{Kind: k, Age: age}) }
	switch g := m.Signatures; {
	case g == nil:
		warn(WarnSignaturesUnknown, 0)
	case now.Sub(g.Asked) > statusOld:
		warn(WarnSignaturesSilent, now.Sub(g.Asked))
	default:
		if g.NewestFail {
			warn(WarnSignaturesFail, 0)
		}
		if g.Made == nil {
			warn(WarnSignaturesUndated, 0)
		} else if age := now.Sub(*g.Made); age > statusSignaturesOld && !g.FirstDay {
			warn(WarnSignaturesOld, age)
		}
	}
	c := m.Checks
	if c == nil {
		warn(WarnChecksUnknown, 0)
		return out
	}
	if age := now.Sub(c.Written); age > statusOld {
		warn(WarnChecksOld, age)
		return out
	}
	if c.ValkeyDown != nil && now.Sub(*c.ValkeyDown) > statusValkeyDown {
		warn(WarnValkeyDown, 0)
	}
	for _, name := range c.Refused {
		out = append(out, Warning{Kind: WarnListRefused, List: name})
	}
	for _, name := range c.Silent {
		out = append(out, Warning{Kind: WarnListSilent, List: name})
	}
	return out
}
