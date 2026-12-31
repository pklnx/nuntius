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
			Queue:      &store.MailQueue{Counted: *ago(10 * time.Minute), Here: group(2, 5*day), Outside: group(3, time.Hour), Untried: group(1, 6*day), NoConnection: 3, Servers: 2},
			Signatures: &store.Signatures{Asked: *ago(10 * time.Minute), Number: 28196, Made: ago(3 * day)},
			Checks:     &store.FilterChecks{Written: *ago(10 * time.Minute), Spam: 3, ValkeyDown: ago(5 * time.Minute), Lists: []string{"mailspike", "spamhaus", "surbl"}},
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
		"only the edge": {func(s *store.ServerMailStatus) {
			s.Roles, s.Status.Signatures, s.Status.Checks = []string{"edge"}, nil, nil
		}, nil},
		"no numbers of the filter": {func(s *store.ServerMailStatus) { s.Status.Signatures, s.Status.Checks = nil, nil },
			[]string{"the virus signatures are not known; if it stays so for 10 minutes, see whether filter-clamd runs there", "there are no numbers of filter-rspamd;"}},
		"old numbers of the filter": {func(s *store.ServerMailStatus) {
			s.Status.Signatures.Asked, s.Status.Signatures.NewestFail = *ago(11 * time.Minute), true
			s.Status.Checks.Written, s.Status.Checks.Refused = *ago(12 * time.Minute), []string{"surbl"}
		}, []string{"filter-clamd last answered 11 min ago: see whether it runs there", "the numbers of filter-rspamd are 12 min old: see whether it runs there"}},
		"signatures of more than 3 days": {func(s *store.ServerMailStatus) { s.Status.Signatures.Made = ago(3*day + time.Minute) },
			[]string{`the virus signatures are 3 d 0 h old, so newer viruses may not be found: see "The virus signatures" in docs/operations/mail.md`}},
		"old signatures on the first day": {func(s *store.ServerMailStatus) {
			s.Status.Signatures.Made, s.Status.Signatures.FirstDay = ago(32*day), true
		}, nil},
		"signatures without a date": {func(s *store.ServerMailStatus) { s.Status.Signatures.Number, s.Status.Signatures.Made = 0, nil },
			[]string{"filter-clamd does not say how old its virus signatures are"}},
		"the newest signatures do not load": {func(s *store.ServerMailStatus) { s.Status.Signatures.NewestFail = true },
			[]string{"the newest virus signatures do not load, so older ones are in use"}},
		"filter-valkey is away for more than 5 minutes": {func(s *store.ServerMailStatus) { s.Status.Checks.ValkeyDown = ago(6 * time.Minute) },
			[]string{"filter-valkey does not answer since 2027-01-04 08:06 UTC: mail still arrives, but without the learned words"}},
		"block lists that do not count": {func(s *store.ServerMailStatus) {
			s.Status.Checks.Refused, s.Status.Checks.Silent = []string{"spamhaus"}, []string{"surbl"}
		}, []string{`the block list spamhaus refuses the questions of this server, so it does not count: see "Block lists"`, "the block list surbl has not answered for more than an hour, so it does not count"}},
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
	c.exec(t, `UPDATE mail_status SET checked_at = $1::timestamptz, learned_spam = 412, learned_normal = 380, lists = '{spamhaus,surbl}', lists_refused = '{surbl}', lists_silent = '{}',
		signatures_at = $1::timestamptz, signatures_number = 28196, signatures_made = $1::timestamptz - interval '30 hours', signatures_fail = false, signatures_first_day = false
		WHERE server_id = (SELECT id FROM servers WHERE name = 'b-filter')`, now)
	// A filter that is enrolled and has no certificate for the way of the copies.
	c.exec(t, `INSERT INTO certificates (serial, anchor, server_id, purpose, spki_sha256, not_before, not_after, der)
		SELECT '\x01', 'agent', id, 'agent', decode(repeat('00', 32), 'hex'), $1::timestamptz, $1::timestamptz + interval '1 day', '\x00' FROM servers WHERE name = 'b-filter'`, now)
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
  filter gate:       closed since %s
  virus signatures:  28196 of %s, 1 d 6 h old
  learned mails:     412 spam, 380 normal: in use
  block lists:       spamhaus, surbl
  last report:       %s

c-new
  no report yet
`, at(time.Minute), at(24*time.Hour), at(3*time.Hour), at(0), at(5*time.Minute), at(30*time.Hour), at(0))
	if code != 0 || out != want {
		t.Errorf("exit %d (%s):\n%s\nwant\n%s", code, msg, out, want)
	}
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	if len(lines) != 5 || !strings.HasPrefix(lines[0], "warning: a-edge: no mail gets out: there is no connection to 3 other servers") ||
		!strings.HasPrefix(lines[1], "warning: b-filter: the filter gate is closed since ") || !strings.HasPrefix(lines[2], "warning: b-filter: the block list surbl refuses") ||
		!strings.HasPrefix(lines[3], "warning: b-filter: no copies of refused mail come from the filter there now") || !strings.HasPrefix(lines[4], "warning: c-new: no report about mail yet") {
		t.Errorf("warnings:\n%s", stderr)
	}

	// Without numbers, and with too few learned mails.
	for _, one := range [][2]string{
		{"learned_normal = 199", "  learned mails:     412 spam, 199 normal: not in use before there are 200 of each\n"},
		{"learned_normal = 200", "  learned mails:     412 spam, 200 normal: in use\n"},
		{"learned_spam = 0, learned_normal = 0, valkey_down_since = now()", "  learned mails:     not known\n"},
		{"valkey_down_since = NULL", "  learned mails:     0 spam, 0 normal: not in use before there are 200 of each\n"},
		{"lists_refused = '{}', lists = '{}'", "  block lists:       none\n"},
		{"checked_at = NULL, learned_spam = NULL, learned_normal = NULL, lists = NULL, lists_refused = NULL, lists_silent = NULL", "  learned mails:     not known\n  block lists:       not known\n"},
	} {
		change, want := one[0], one[1]
		c.exec(t, "UPDATE mail_status SET "+change+" WHERE lists IS NOT NULL")
		if _, out, _, _ := c.run(t, "", nil, "status"); !strings.Contains(out, want) {
			t.Errorf("%s:\n%s\nwant\n%s", change, out, want)
		}
	}
}
