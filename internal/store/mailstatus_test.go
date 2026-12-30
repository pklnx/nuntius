package store_test

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/store"
)

func (b *banFixture) mailStatus(server int64, m store.MailStatus) {
	b.t.Helper()
	must(b.t, b.st.AgentTransaction(context.Background(), func(ctx context.Context, tx *store.AgentTx) error {
		if _, err := tx.PKI.LockServerID(ctx, server); err != nil {
			return err
		}
		return tx.ReportMailStatus(ctx, server, m)
	}))
}

// One row for each server, always the last report; only the time since when the way
// to the filter is open or closed stays (pklnx/nuntius#163).
func TestMailStatusOfServers(t *testing.T) {
	b := newBanFixture(t)
	ctx := context.Background()
	exec(t, b.conn, "UPDATE servers SET joined_at = now() WHERE id <> $1", b.f.srv1)
	list := func(want ...store.ServerMailStatus) {
		t.Helper()
		got, err := b.st.ListMailStatus(ctx)
		must(t, err)
		for _, s := range got {
			if s.Status != nil {
				s.Status.Reported, s.Status.FilterSince = s.Status.Reported.UTC(), s.Status.FilterSince.UTC()
				times := []*time.Time{s.Status.Data}
				if q := s.Status.Queue; q != nil {
					times = append(times, &q.Counted, q.Here.Oldest, q.Outside.Oldest, q.Untried.Oldest)
				}
				for _, at := range times {
					if at != nil {
						*at = at.UTC()
					}
				}
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
	two, four := store.ServerMailStatus{Server: "srv2", Roles: []string{"edge"}}, store.ServerMailStatus{Server: "srv4", Roles: []string{"store", "edge"}}
	list(two, four)

	// Every number and every time of the two reports is another one.
	ago := func(minutes int) *time.Time { return new(b.now.Add(-time.Duration(minutes) * time.Minute)) }
	first := store.MailStatus{Reported: b.now, FilterOpen: true, Data: ago(1), Queue: &store.MailQueue{Counted: *ago(2),
		Here: store.MailGroup{Mails: 11, Oldest: ago(3)}, Outside: store.MailGroup{Mails: 12, Oldest: ago(4)}, Untried: store.MailGroup{Mails: 13, Oldest: ago(5)}, NoConnection: 9, Servers: 8}}
	b.mailStatus(b.f.srv2, first)
	first.FilterSince = b.now
	two.Status = &first
	list(two, four)

	next := store.MailStatus{Reported: b.now.Add(time.Minute), FilterOpen: true, Data: ago(21), Queue: &store.MailQueue{Counted: *ago(22),
		Here: store.MailGroup{Mails: 31, Oldest: ago(23)}, Outside: store.MailGroup{Mails: 32, Oldest: ago(24)}, Untried: store.MailGroup{Mails: 33, Oldest: ago(25)}, NoConnection: 29, Servers: 28}}
	b.mailStatus(b.f.srv2, next)
	next.FilterSince = first.FilterSince // still open
	two.Status = &next
	list(two, four)

	last := store.MailStatus{Reported: b.now.Add(2 * time.Minute)} // closed, and no numbers
	b.mailStatus(b.f.srv2, last)
	last.FilterSince = last.Reported
	two.Status = &last
	list(two, four)

	exec(t, b.conn, "DELETE FROM servers WHERE id = $1", b.f.srv2)
	list(four)
	var n int
	if must(t, b.conn.QueryRow(ctx, "SELECT count(*) FROM mail_status").Scan(&n)); n != 0 {
		t.Errorf("%d rows of a server that is gone", n)
	}
}

// Every constraint of 00014 refuses with its name, and the nearest allowed row
// passes.
func TestMailStatusConstraints(t *testing.T) {
	b := newBanFixture(t)
	row := func(server any, counted, here, hereOldest, outside, outsideOldest, untried, untriedOldest, noConnection, servers string) string {
		return fmt.Sprintf(`INSERT INTO mail_status (server_id, reported_at, filter_open, filter_since, counted_at, here_mails, here_oldest, outside_mails, outside_oldest, untried_mails, untried_oldest, no_connection, unreached_servers)
			VALUES (%v, now(), true, now(), %s, %s, %s, %s, %s, %s, %s, %s, %s)`, server, counted, here, hereOldest, outside, outsideOldest, untried, untriedOldest, noConnection, servers)
	}
	const no, now = "NULL", "now()"
	id := b.f.srv2
	empty := row(id, no, "0", no, "0", no, "0", no, "0", "0")
	runRuleCases(t, b.conn, []ruleCase{
		{"no numbers", []string{empty}, false, "", ""},
		{"all numbers", []string{row(id, now, "1", now, "2", now, "3", now, "2", "1")}, false, "", ""},
		{"a server without a connection beside one that answers", []string{row(id, now, "0", no, "2", now, "0", no, "0", "1")}, false, "", ""},
		{"two servers", []string{empty, row(b.f.srv4, no, "0", no, "0", no, "0", no, "0", "0")}, false, "", ""},
		{"a server twice", []string{empty, empty}, false, "23505", "mail_status_pkey"},
		{"no such server", []string{row(999, no, "0", no, "0", no, "0", no, "0", "0")}, false, "23503", "mail_status_server_id_fkey"},
		{"here without a time", []string{row(id, now, "1", no, "0", no, "0", no, "0", "0")}, false, "23514", "mail_status_here_mails"},
		{"here below 0", []string{row(id, now, "-1", no, "0", no, "0", no, "0", "0")}, false, "23514", "mail_status_here_mails"},
		{"outside without mail", []string{row(id, now, "0", no, "0", now, "0", no, "0", "0")}, false, "23514", "mail_status_outside_mails"},
		{"untried without a time", []string{row(id, now, "0", no, "0", no, "1", no, "0", "0")}, false, "23514", "mail_status_untried_mails"},
		{"more without a connection than there are", []string{row(id, now, "0", no, "2", now, "0", no, "3", "1")}, false, "23514", "mail_status_no_connection_range"},
		{"no connection to no server", []string{row(id, now, "0", no, "2", now, "0", no, "1", "0")}, false, "23514", "mail_status_unreached_servers"},
		{"numbers of no time", []string{row(id, no, "1", now, "0", no, "0", no, "0", "0")}, false, "23514", "mail_status_counted"},
	})
}
