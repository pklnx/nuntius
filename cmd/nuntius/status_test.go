package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/store"
)

// Every warning of `nuntius status`, and beside it what is just no reason to warn
// (pklnx/nuntius#163).
func TestMailWarnings(t *testing.T) {
	now := time.Date(2027, 1, 4, 8, 12, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	group := func(n int, oldest time.Duration) store.MailGroup {
		return store.MailGroup{Mails: n, Oldest: ago(oldest)}
	}
	const (
		day    = 24 * time.Hour
		see    = `: see "When mail waits for the filter" in docs/operations/mail.md`
		closed = " is closed since 2027-01-04 08:10 UTC, "
	)
	// good is a server with all three groups, each as old as it may be.
	good := func() store.ServerMailStatus {
		return store.ServerMailStatus{Server: "one", Roles: []string{"edge", "filter"}, Status: &store.MailStatus{
			Reported: *ago(10 * time.Minute), FilterOpen: true, FilterSince: *ago(2 * time.Minute), Data: ago(time.Hour),
			Queue: &store.MailQueue{Counted: *ago(10 * time.Minute), Here: group(2, 5*day), Outside: group(3, time.Hour), Untried: group(1, 6*day), NoConnection: 3, Servers: 2},
		}}
	}
	for name, c := range map[string]struct {
		change func(*store.ServerMailStatus)
		want   []string // the start of each
	}{
		"all is well":  {func(*store.ServerMailStatus) {}, nil},
		"nothing here": {func(s *store.ServerMailStatus) { s.Status.Queue = &store.MailQueue{Counted: now} }, nil},
		"mail here for more than 5 days": {func(s *store.ServerMailStatus) { s.Status.Queue.Here = group(1, 5*day+time.Minute) },
			[]string{`mail for mailboxes here waits for 5 d 0 h; after 7 days it is deleted, and a sender at another server is not told: see "Mail that waits"`}},
		"no connection for more than an hour": {func(s *store.ServerMailStatus) { s.Status.Queue.Outside = group(3, 61*time.Minute) },
			[]string{"no mail gets out: there is no connection to 2 other servers, and the oldest mail waits for 1 h 1 min. The usual reasons: the provider has closed port 25 for outgoing mail, or the firewall file of this server is an old one."}},
		"to one server": {func(s *store.ServerMailStatus) {
			s.Status.Queue.Outside, s.Status.Queue.NoConnection, s.Status.Queue.Servers = group(1, 2*time.Hour), 1, 1
		}, []string{"no mail gets out: there is no connection to 1 other server, and"}},
		"one mail with another reason": {func(s *store.ServerMailStatus) {
			s.Status.Queue.Outside, s.Status.Queue.NoConnection = group(3, 6*day), 2
		}, nil},
		"old numbers": {func(s *store.ServerMailStatus) {
			s.Status.Queue.Counted, s.Status.Queue.Here = *ago(11 * time.Minute), group(1, 6*day)
		}, []string{"the waiting mail was last counted 11 min ago: see whether edge-postfix runs there"}},
		"no numbers": {func(s *store.ServerMailStatus) { s.Status.Queue = nil }, []string{"the waiting mail is not counted;"}},
		"an old report": {func(s *store.ServerMailStatus) {
			s.Status.Reported, s.Status.FilterOpen = *ago(11 * time.Minute), false
		}, []string{"the last report is 11 min old, so nobody knows how mail goes there"}},
		"no report": {func(s *store.ServerMailStatus) { s.Status = nil }, []string{"no report about mail yet"}},
		"the gate is closed": {func(s *store.ServerMailStatus) {
			s.Status.FilterOpen, s.Status.Queue.Here = false, group(1, 6*day)
		}, []string{"the filter gate or the way to it" + closed + "so mail may wait" + see, "mail for mailboxes here"}},
		"no way from the edge": {func(s *store.ServerMailStatus) { s.Roles, s.Status.FilterOpen = []string{"edge"}, false }, []string{"the way to the filter gate" + closed + "so no mail is taken there" + see}},
		"only the filter":      {func(s *store.ServerMailStatus) { s.Roles, s.Status.Queue = []string{"filter"}, nil }, nil},
		"only the filter, closed": {func(s *store.ServerMailStatus) {
			s.Roles, s.Status.Queue, s.Status.FilterOpen = []string{"filter"}, nil, false
		}, []string{"the filter gate" + closed + "so this server's filter takes no mail" + see}},
	} {
		sv := good()
		c.change(&sv)
		got := mailWarnings(sv, now)
		ok := len(got) == len(c.want)
		for i := 0; ok && i < len(got); i++ {
			ok = strings.HasPrefix(got[i], "one: "+c.want[i])
		}
		if !ok {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The command with its database.
func TestStatusCommand(t *testing.T) {
	c := newCLIDB(t)
	c.ok(t, "No server with the role edge or filter has joined.\n", "", "status")
	c.exec(t, `INSERT INTO servers (name, roles, joined_at, removed_at) VALUES
		('a-edge', '{edge}', now(), NULL), ('b-filter', '{filter}', now(), NULL), ('c-new', '{edge}', now(), NULL),
		('d-store', '{store}', now(), NULL), ('e-waits', '{edge}', NULL, NULL), ('f-gone', '{edge}', now(), now())`)
	now := time.Now().UTC()
	at := func(d time.Duration) string { return now.Add(-d).Format("2006-01-02 15:04 UTC") }
	c.exec(t, `INSERT INTO mail_status (server_id, reported_at, filter_open, filter_since, data_at, counted_at, here_mails, here_oldest, outside_mails, outside_oldest, untried_mails, untried_oldest, no_connection, unreached_servers)
		SELECT id, $1::timestamptz, true, $1::timestamptz - interval '1 day', $1::timestamptz - interval '3 hours', $1::timestamptz - interval '1 minute', 2, $1::timestamptz - interval '65 minutes', 4, $1::timestamptz - interval '26 hours', 0, NULL, 4, 3 FROM servers WHERE name = 'a-edge'`, now)
	c.exec(t, `INSERT INTO mail_status (server_id, reported_at, filter_open, filter_since, here_mails, outside_mails, untried_mails, no_connection, unreached_servers)
		SELECT id, $1::timestamptz, false, $1::timestamptz - interval '5 minutes', 0, 0, 0, 0, 0 FROM servers WHERE name = 'b-filter'`, now)
	code, out, stderr, msg := c.run(t, "", nil, "status")
	want := fmt.Sprintf(`a-edge
  waits for mailboxes here:  2, the oldest for 1 h 5 min
  waits for other servers:   4, the oldest for 1 d 2 h
  waits, not tried yet:      0
  mail counted:              %s
  way to the filter gate:    open since %s
  data of the edge:          %s, 3 h 0 min old
  last report:               %s

b-filter
  filter gate:  closed since %s
  last report:  %s

c-new
  no report yet
`, at(time.Minute), at(24*time.Hour), at(3*time.Hour), at(0), at(5*time.Minute), at(0))
	if code != 0 || out != want {
		t.Errorf("exit %d (%s):\n%s\nwant\n%s", code, msg, out, want)
	}
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "warning: a-edge: no mail gets out: there is no connection to 3 other servers") ||
		!strings.HasPrefix(lines[1], "warning: b-filter: the filter gate is closed since ") || !strings.HasPrefix(lines[2], "warning: c-new: no report about mail yet") {
		t.Errorf("warnings:\n%s", stderr)
	}
}
