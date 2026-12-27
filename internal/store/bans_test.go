package store_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/banlist"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// banFixture is a database with two edges, srv2 and srv4, and a time of its own.
type banFixture struct {
	*testDB
	t   *testing.T
	f   fixture
	now time.Time
	n   int
}

func newBanFixture(t *testing.T) *banFixture {
	t.Helper()
	d := newTestDB(t)
	return &banFixture{testDB: d, t: t, f: seed(t, d), now: time.Date(2027, 1, 4, 8, 12, 0, 0, time.UTC)}
}

// report is a new ban of an address.
func (b *banFixture) report(network string, age time.Duration) store.BanReport {
	b.n++
	return store.BanReport{ID: fmt.Sprintf("%032x", b.n), Network: netip.MustParsePrefix(network), Protocol: "imap", Guesses: 10, Age: age}
}

// exchange does what control does for the agent of an edge.
func (b *banFixture) exchange(edge int64, reports ...store.BanReport) store.BanExchange {
	b.t.Helper()
	var x store.BanExchange
	must(b.t, b.st.AgentTransaction(context.Background(), func(ctx context.Context, tx *store.AgentTx) (err error) {
		if _, err = tx.PKI.LockServerID(ctx, edge); err != nil {
			return err
		}
		x, err = tx.ExchangeBans(ctx, edge, reports, b.now)
		return err
	}))
	return x
}

// left is how long the network is still banned for every edge.
func (b *banFixture) left(network string) time.Duration {
	b.t.Helper()
	for _, a := range b.exchange(b.f.srv4).Active {
		if a.Network.String() == network {
			return a.Ends.Sub(b.now)
		}
	}
	return 0
}

// takes wants that control takes r, and how long its network is banned then.
func (b *banFixture) takes(edge int64, r store.BanReport, left time.Duration) {
	b.t.Helper()
	if x := b.exchange(edge, r); !slices.Equal(x.Taken, []string{r.ID}) {
		b.t.Fatalf("%s at %s was not taken", r.Network, b.now)
	}
	if got := b.left(r.Network.String()); got != left {
		b.t.Fatalf("%s at %s: %v left, want %v", r.Network, b.now, got, left)
	}
}

func (b *banFixture) rows() (n int) {
	b.t.Helper()
	must(b.t, b.conn.QueryRow(context.Background(), "SELECT count(*) FROM bans").Scan(&n))
	return n
}

const (
	bannedNetwork = "198.51.100.7/32"
	bannedIPv6    = "2001:db8:0:1::/64"
)

func TestBanLengths(t *testing.T) {
	b := newBanFixture(t)
	const h = time.Hour
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), h)
	// Another edge reports the same address: taken, and nothing changes.
	b.now = b.now.Add(10 * time.Minute)
	b.takes(b.f.srv4, b.report(bannedNetwork, 0), 50*time.Minute)
	if n := b.rows(); n != 1 {
		t.Fatalf("%d rows for one ban", n)
	}
	b.now = b.now.Add(50 * time.Minute) // its end
	if got := b.left(bannedNetwork); got != 0 {
		t.Fatalf("%v left at the end", got)
	}
	// Again within a day after the end: 4 hours, then 24, and never more.
	b.now = b.now.Add(24*h - time.Second)
	b.takes(b.f.srv4, b.report(bannedNetwork, 0), 4*h)
	b.now = b.now.Add(4 * h)
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), 24*h)
	b.now = b.now.Add(24 * h)
	b.takes(b.f.srv2, b.report(bannedNetwork, 30*time.Second), 24*h-30*time.Second)
	// Another address does not get longer with it.
	b.takes(b.f.srv2, b.report(bannedIPv6, 0), h)
	// Quiet for a day after the end: an hour again.
	b.now = b.now.Add(48*h - 30*time.Second)
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), h)
	// After the operator removed one: an hour again.
	b.now = b.now.Add(h)
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), 4*h)
	must(t, b.st.RemoveBan(context.Background(), netip.MustParsePrefix(bannedNetwork), b.now))
	if got := b.left(bannedNetwork); got != 0 {
		t.Fatalf("%v left after the removal", got)
	}
	b.now = b.now.Add(time.Second)
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), h)
}

// The answer was lost and the edge reports the same ban again.
func TestBanIsTakenOnce(t *testing.T) {
	b := newBanFixture(t)
	ctx := context.Background()
	r := b.report(bannedNetwork, 0)
	b.takes(b.f.srv2, r, time.Hour)
	b.now, r.Age = b.now.Add(time.Minute), time.Minute
	b.takes(b.f.srv2, r, 59*time.Minute)
	if n := b.rows(); n != 1 {
		t.Errorf("%d rows for one report", n)
	}
	// The same after the operator removed it: it stays removed. So does the ban
	// that another edge made before the removal.
	other := b.report(bannedNetwork, 0)
	b.now = b.now.Add(time.Minute)
	must(t, b.st.RemoveBan(ctx, netip.MustParsePrefix(bannedNetwork), b.now))
	b.now = b.now.Add(time.Minute)
	r.Age, other.Age = 3*time.Minute, 2*time.Minute
	b.takes(b.f.srv2, r, 0)
	b.takes(b.f.srv4, other, 0)
	// The id alone decides, not the age: a server that was paused counts too little.
	r.Age = 0
	b.takes(b.f.srv2, r, 0)
	r.Age = 3 * time.Minute
	// A ban that began after the removal counts.
	b.takes(b.f.srv4, b.report(bannedNetwork, 59*time.Second), time.Hour-59*time.Second)
	// The same id from another edge is another ban.
	b.takes(b.f.srv4, store.BanReport{ID: r.ID, Network: netip.MustParsePrefix(bannedIPv6), Protocol: "smtp", Guesses: 30}, time.Hour)
	// The same report after its end.
	b.now = b.now.Add(2 * time.Hour)
	r.Age = time.Hour
	b.takes(b.f.srv2, r, 0)
}

// Without control for a time: a ban ends when the edge alone would end it, also
// if the address was banned before.
func TestLateReport(t *testing.T) {
	b := newBanFixture(t)
	b.takes(b.f.srv2, b.report(bannedNetwork, 55*time.Minute), 5*time.Minute)
	b.now = b.now.Add(2 * time.Hour)
	b.takes(b.f.srv2, b.report(bannedNetwork, 55*time.Minute), 5*time.Minute)
	b.now = b.now.Add(2 * time.Hour)
	b.takes(b.f.srv2, b.report(bannedNetwork, 2*time.Minute+time.Second), 58*time.Minute-time.Second)
	b.now = b.now.Add(2 * time.Hour)
	b.takes(b.f.srv2, b.report(bannedNetwork, time.Hour), 0) // over
	b.takes(b.f.srv2, b.report(bannedNetwork, 2*time.Minute), 4*time.Hour-2*time.Minute)
}

func TestNeverBannedNetworks(t *testing.T) {
	b := newBanFixture(t)
	ctx := context.Background()
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), time.Hour)
	b.takes(b.f.srv2, b.report(bannedIPv6, 0), time.Hour)
	b.takes(b.f.srv2, b.report("198.51.101.7/32", 0), time.Hour)
	ended, err := b.st.AllowNetwork(ctx, netip.MustParsePrefix("198.51.100.0/24"), b.now)
	must(t, err)
	if ended != 1 || b.left(bannedNetwork) != 0 || b.left(bannedIPv6) == 0 || b.left("198.51.101.7/32") == 0 {
		t.Errorf("%d bans ended; left: %v, %v, %v", ended, b.left(bannedNetwork), b.left(bannedIPv6), b.left("198.51.101.7/32"))
	}
	b.now = b.now.Add(time.Minute)
	// The others of the request are taken, and it is no lack of room.
	good, allowed, private := b.report("198.51.102.1/32", 0), b.report(bannedNetwork, 0), b.report("10.0.0.1/32", 0)
	if x := b.exchange(b.f.srv2, private, allowed, good); !slices.Equal(x.Taken, []string{good.ID}) || x.Full || b.left("10.0.0.1/32") != 0 || b.left(bannedNetwork) != 0 {
		t.Errorf("%+v, want only %s taken", x, good.ID)
	}

	if _, err := b.st.AllowNetwork(ctx, netip.MustParsePrefix("198.51.100.0/24"), b.now); !errors.Is(err, store.ErrExists) || err.Error() != "198.51.100.0/24 is already never banned" {
		t.Errorf("twice: %v", err)
	}
	must(t, b.st.DisallowNetwork(ctx, netip.MustParsePrefix("198.51.100.0/24")))
	if err := b.st.DisallowNetwork(ctx, netip.MustParsePrefix("198.51.100.0/24")); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("not there: %v", err)
	}
	b.takes(b.f.srv2, allowed, time.Hour)

	// The bound of the list.
	exec(t, b.conn, "INSERT INTO ban_allowed_networks (network) SELECT set_masklen('192.0.0.0'::inet + n, 32)::cidr FROM generate_series(1, $1::integer) n", banlist.MaxAllowed-1)
	_, err = b.st.AllowNetwork(ctx, netip.MustParsePrefix("2001:db8::/32"), b.now)
	must(t, err)
	refused(t, b.testDB, "one more", "the installation has the maximum of 1000 networks that are never banned: remove some first", func() error {
		_, err := b.st.AllowNetwork(ctx, netip.MustParsePrefix("2001:db9::/32"), b.now)
		return err
	})
	if list, err := b.st.AllowedNetworks(ctx); err != nil || len(list) != banlist.MaxAllowed {
		t.Errorf("%d networks (%v)", len(list), err)
	}
}

// fill adds n active bans of an edge.
func (b *banFixture) fill(edge int64, second, n int) {
	b.t.Helper()
	exec(b.t, b.conn, `INSERT INTO bans (server_id, report_id, network, protocol, guesses, started_at, ends_at)
		SELECT $1, md5($2::integer || '/' || n), set_masklen('198.0.0.0'::inet + $2::integer * 65536 + n, 32)::cidr, 'imap', 10, $4::timestamptz, $4::timestamptz + interval '1 hour' FROM generate_series(1, $3::integer) n`, edge, second, n, b.now)
}

// One edge has at most 1,000 active bans and all together 2,000. A ban above it
// is not taken, and what is over makes room.
func TestBansOfControlAreBounded(t *testing.T) {
	b := newBanFixture(t)
	b.fill(b.f.srv2, 1, banlist.MaxOwn-1)
	last, above := b.report(bannedNetwork, 0), b.report(bannedIPv6, 0)
	if x := b.exchange(b.f.srv2, last, above); !slices.Equal(x.Taken, []string{last.ID}) || !x.Full || len(x.Active) != banlist.MaxOwn {
		t.Fatalf("at the bound of one edge: %d taken, full %v, %d active", len(x.Taken), x.Full, len(x.Active))
	}
	// A report that needs no room is still taken.
	if x := b.exchange(b.f.srv2, last, b.report(bannedNetwork, 0)); len(x.Taken) != 2 || x.Full {
		t.Errorf("known ones at the bound: %+v", x.Taken)
	}
	b.fill(b.f.srv4, 2, banlist.MaxOwn-2)
	b.takes(b.f.srv4, above, time.Hour)
	b.fill(b.f.srv1, 3, 1)
	more := b.report("198.51.100.8/32", 0)
	if x := b.exchange(b.f.srv4, more); len(x.Taken) != 0 || !x.Full || len(x.Active) != banlist.MaxActive {
		t.Fatalf("at the bound of all: %d taken, full %v, %d active", len(x.Taken), x.Full, len(x.Active))
	}
	must(t, b.st.RemoveBan(context.Background(), netip.MustParsePrefix(bannedNetwork), b.now))
	b.takes(b.f.srv4, more, time.Hour)
	b.now = b.now.Add(time.Hour)
	b.takes(b.f.srv2, b.report("198.51.100.9/32", 0), time.Hour)
}

// The bound of all holds inside one request too: what is taken is in the list.
// A taken ban that is not there would be gone at its own edge.
func TestBansBoundedInOneRequest(t *testing.T) {
	b := newBanFixture(t)
	const room = 50
	b.fill(b.f.srv2, 1, banlist.MaxOwn)
	b.fill(b.f.srv4, 2, banlist.MaxOwn-room)
	var reports []store.BanReport
	var ids []string
	for i := range banlist.MaxReports {
		reports = append(reports, b.report(fmt.Sprintf("198.51.100.%d/32", i), 0))
		ids = append(ids, reports[i].ID)
	}
	x := b.exchange(b.f.srv1, reports...)
	if !slices.Equal(x.Taken, ids[:room]) || !x.Full || len(x.Active) != banlist.MaxActive {
		t.Errorf("%d taken, full %v, %d active, want %d, true, %d", len(x.Taken), x.Full, len(x.Active), room, banlist.MaxActive)
	}
	for _, r := range reports[:len(x.Taken)] {
		if !slices.ContainsFunc(x.Active, func(a store.ActiveBan) bool { return a.Network == r.Network }) {
			t.Fatalf("%s is taken and not in the list", r.Network)
		}
	}
}

func TestBansArePurged(t *testing.T) {
	b := newBanFixture(t)
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), time.Hour)
	b.now = b.now.Add(time.Hour + 30*24*time.Hour)
	b.exchange(b.f.srv2)
	if n := b.rows(); n != 1 {
		t.Errorf("%d rows 30 days after the end", n)
	}
	b.now = b.now.Add(time.Second)
	b.exchange(b.f.srv2)
	if n := b.rows(); n != 0 {
		t.Errorf("%d rows after 30 days", n)
	}
	// Never more than a hundred thousand that are over. The first of the two
	// rows below that bound still runs, so it stays.
	b.now = b.now.Add(time.Hour)
	b.fill(b.f.srv2, 1, 1)
	b.now = b.now.Add(-time.Hour)
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), time.Hour)
	b.now = b.now.Add(time.Hour)
	exec(t, b.conn, "SELECT setval(pg_get_serial_sequence('bans', 'id'), (SELECT max(id) FROM bans) + 99999)")
	b.takes(b.f.srv2, b.report(bannedIPv6, 0), time.Hour)
	if n := len(b.exchange(b.f.srv2).Active); n != 2 || b.rows() != 2 {
		t.Errorf("%d active of %d rows, want the two active ones alone", n, b.rows())
	}
}

func TestListAndRemoveBans(t *testing.T) {
	b := newBanFixture(t)
	ctx := context.Background()
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), time.Hour)
	b.now = b.now.Add(2 * time.Hour)
	b.takes(b.f.srv4, b.report(bannedIPv6, 0), time.Hour)
	b.now = b.now.Add(time.Minute)
	must(t, b.st.RemoveBan(ctx, netip.MustParsePrefix("2001:db8:0:1::9/128"), b.now))
	b.now = b.now.Add(time.Minute)
	b.takes(b.f.srv4, b.report(bannedIPv6, 0), time.Hour)
	show := func(past bool) string {
		list, err := b.st.ListBans(ctx, past, b.now)
		must(t, err)
		var out []string
		for _, r := range list {
			out = append(out, fmt.Sprintf("%s %s %s %d %v", r.Network, r.Edge, r.Protocol, r.Guesses, r.Lifted != nil))
		}
		return strings.Join(out, "; ")
	}
	if got, want := show(false), "2001:db8:0:1::/64 srv4 imap 10 false"; got != want {
		t.Errorf("active: %s, want %s", got, want)
	}
	if got, want := show(true), "2001:db8:0:1::/64 srv4 imap 10 false; 2001:db8:0:1::/64 srv4 imap 10 true; 198.51.100.7/32 srv2 imap 10 false"; got != want {
		t.Errorf("all: %s, want %s", got, want)
	}
	for _, network := range []string{bannedNetwork, "2001:db8:0:2::/64", "2001:db8::/48"} {
		if err := b.st.RemoveBan(ctx, netip.MustParsePrefix(network), b.now); !errors.Is(err, store.ErrNotFound) || err.Error() != "no active ban for "+network {
			t.Errorf("%s: %v", network, err)
		}
	}
	var rows []string
	r, err := b.conn.Query(ctx, "SELECT action || ' ' || object || ' ' || details::text FROM audit_log WHERE action LIKE 'ban%' ORDER BY id")
	must(t, err)
	for r.Next() {
		var s string
		must(t, r.Scan(&s))
		rows = append(rows, s)
	}
	must(t, r.Err())
	if want := []string{`ban.remove 2001:db8:0:1::9/128 {"bans": 1}`}; !slices.Equal(rows, want) {
		t.Errorf("audit: %q, want %q", rows, want)
	}
}

// A ban and its removal are no change of the desired state: every server would
// get a new generation. A network that is never banned is one, for the edges.
func TestBansAndTheGeneration(t *testing.T) {
	b := newBanFixture(t)
	ctx := context.Background()
	revision := func() (n int64) {
		must(t, b.conn.QueryRow(ctx, "SELECT data_revision FROM desired_state_head").Scan(&n))
		return n
	}
	before := revision()
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), time.Hour)
	must(t, b.st.RemoveBan(ctx, netip.MustParsePrefix(bannedNetwork), b.now))
	if got := revision(); got != before {
		t.Errorf("revision %d after a ban and its removal, want %d", got, before)
	}
	_, err := b.st.AllowNetwork(ctx, netip.MustParsePrefix(bannedNetwork), b.now)
	must(t, err)
	if got := revision(); got != before+1 {
		t.Errorf("revision %d after ban allow, want %d", got, before+1)
	}
	must(t, b.st.DisallowNetwork(ctx, netip.MustParsePrefix(bannedNetwork)))
	if got := revision(); got != before+2 {
		t.Errorf("revision %d after ban allow --remove, want %d", got, before+2)
	}
}

// The lock of the bans comes after 9801 (locks.go). The place after the servers
// row is tested with the real request in internal/agentapi.
func TestBanLockOrder(t *testing.T) {
	b := newBanFixture(t)
	ctx := context.Background()
	network := netip.MustParsePrefix("198.51.100.0/24")
	allow := func() <-chan error {
		done := make(chan error, 1)
		go func() { _, err := b.st.AllowNetwork(ctx, network, b.now); done <- err }()
		return done
	}
	free := func(class int32) (ok bool) {
		must(t, b.conn.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1, 0)", class).Scan(&ok))
		return ok
	}
	release := holdLock(t, b.testDB, store.LockClassBans, "0")
	done := allow()
	storetest.WaitFor(t, b.conn, done, "ban allow waits for the bans", storetest.AdvisoryWaitQuery, store.LockClassBans)
	if free(store.LockClassDesiredState) {
		t.Error("ban allow waits for 16100 and does not hold 9801")
	}
	release()
	must(t, <-done)

	must(t, b.st.DisallowNetwork(ctx, network))
	release = holdLock(t, b.testDB, store.LockClassDesiredState, "0")
	done = allow()
	storetest.WaitFor(t, b.conn, done, "ban allow waits for the desired state", storetest.AdvisoryWaitQuery, store.LockClassDesiredState)
	if !free(store.LockClassBans) {
		t.Error("ban allow waits for 9801 and holds 16100")
	}
	// An exchange and a removal need no 9801: they go on beside it.
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), time.Hour)
	must(t, b.st.RemoveBan(ctx, netip.MustParsePrefix(bannedNetwork), b.now))
	release()
	must(t, <-done)

	holdLock(t, b.testDB, store.LockClassBans, "0")
	wantLockTimeout(t, "ban remove", b.short.RemoveBan(ctx, network, b.now))
}

// Every constraint of 00011 refuses with its name, and the nearest allowed row
// passes.
func TestBanConstraints(t *testing.T) {
	b := newBanFixture(t)
	type row struct{ server, id, network, protocol, guesses, ends string }
	id := strings.Repeat("0f", 16)
	ban := func(change func(*row)) string {
		r := row{fmt.Sprint(b.f.srv2), id, bannedNetwork, "imap", "10", "interval '24 hours'"}
		change(&r)
		return fmt.Sprintf("INSERT INTO bans (server_id, report_id, network, protocol, guesses, started_at, ends_at) VALUES (%s, '%s', '%s', '%s', %s, now(), now() + %s)", r.server, r.id, r.network, r.protocol, r.guesses, r.ends)
	}
	same := func(*row) {}
	allowed := func(n string) []string { return one("INSERT INTO ban_allowed_networks (network) VALUES ('%s')", n) }
	cases := []ruleCase{
		{"a ban", []string{ban(same)}, false, "", ""},
		{"the same id twice", []string{ban(same), ban(func(r *row) { r.network = bannedIPv6 })}, false, "23505", "bans_report_key"},
		{"the same id of another edge", []string{ban(same), ban(func(r *row) { r.server = fmt.Sprint(b.f.srv4) })}, false, "", ""},
		{"no such server", []string{ban(func(r *row) { r.server = "999" })}, false, "23503", "bans_server_id_fkey"},
		{"allowed twice", append(allowed("192.0.2.0/24"), allowed("192.0.2.0/24")...), false, "23505", "ban_allowed_networks_pkey"},
	}
	for _, c := range []struct {
		constraint string
		values     map[string]bool
		set        func(*row, string)
	}{
		{"bans_report_id_format", map[string]bool{id[1:]: false, id + "0": false, strings.ToUpper(id): false, "": false}, func(r *row, v string) { r.id = v }},
		{"bans_network_size", map[string]bool{"192.0.2.0/31": false, bannedIPv6: true, "2001:db8::1/128": false, "2001:db8::/63": false}, func(r *row, v string) { r.network = v }},
		{"bans_protocol_check", map[string]bool{"pop3": true, "smtp": true, "lmtp": false}, func(r *row, v string) { r.protocol = v }},
		{"bans_guesses_range", map[string]bool{"9": false, "100": true, "101": false}, func(r *row, v string) { r.guesses = v }},
		{"bans_length", map[string]bool{"interval '1 second'": true, "interval '0'": false, "interval '24 hours 1 second'": false}, func(r *row, v string) { r.ends = v }},
	} {
		for v, ok := range c.values {
			rc := ruleCase{name: c.constraint + " " + v, stmts: []string{ban(func(r *row) { c.set(r, v) })}}
			if !ok {
				rc.code, rc.constraint = "23514", c.constraint
			}
			cases = append(cases, rc)
		}
	}
	for n, ok := range map[string]bool{"10.1.0.0/16": true, "10.0.0.0/15": false, "2001:db8::/32": true, "2001:db8::/31": false} {
		rc := ruleCase{name: "allowed " + n, stmts: allowed(n)}
		if !ok {
			rc.code, rc.constraint = "23514", "ban_allowed_networks_size"
		}
		cases = append(cases, rc)
	}
	runRuleCases(t, b.conn, cases)
}

// Down after use, and up again: the bans are gone, and control publishes again.
func TestBansDownAndUp(t *testing.T) {
	b := newBanFixture(t)
	ctx := context.Background()
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), time.Hour)
	_, err := b.st.AllowNetwork(ctx, netip.MustParsePrefix("192.0.2.0/24"), b.now)
	must(t, err)
	exec(t, b.conn, "UPDATE desired_state_head SET published_revision = data_revision")
	must(t, b.st.MigrateDownTo(ctx, 10))
	var current bool
	must(t, b.conn.QueryRow(ctx, "SELECT published_revision = data_revision FROM desired_state_head").Scan(&current))
	if current {
		t.Error("the publication with the allowed networks still counts after Down")
	}
	_, err = b.st.Migrate(ctx)
	must(t, err)
	if list, err := b.st.AllowedNetworks(ctx); err != nil || len(list) != 0 || b.rows() != 0 {
		t.Errorf("after up again: %v (%v), %d bans", list, err, b.rows())
	}
	b.takes(b.f.srv2, b.report(bannedNetwork, 0), time.Hour)
}
