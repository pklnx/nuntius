package main

import (
	"context"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/banlist"
)

func TestBanCommands(t *testing.T) {
	c := newCLIDB(t)
	seedCLI(t, c)
	const header = "NETWORK  STARTED  ENDS  PROTOCOL  GUESSES  EDGE\n"
	c.ok(t, header+"\nNever banned: private networks\n", "", "ban", "list")

	// A ban of now, one that ended, and one of an IPv6 network.
	c.exec(t, `INSERT INTO servers (name, roles) VALUES ('edge-x', '{edge}')`)
	now := time.Now().UTC()
	ban := func(id, network string, start time.Time, length time.Duration) string {
		c.exec(t, `INSERT INTO bans (server_id, report_id, network, protocol, guesses, started_at, ends_at)
			SELECT id, md5($1), $2::text::cidr, 'imap', 12, $3::timestamptz, $3::timestamptz + make_interval(secs => $4) FROM servers WHERE name = 'edge-x'`, id, network, start, length.Seconds())
		return start.Format("2006-01-02 15:04 UTC") + "  " + start.Add(length).Format("2006-01-02 15:04 UTC") + "  imap      12       edge-x"
	}
	old := ban("a", "198.51.100.9/32", now.Add(-48*time.Hour), time.Hour)
	v4 := ban("b", "198.51.100.7/32", now.Add(-time.Minute), banlist.Second)
	v6 := ban("c", "2001:db8:0:1::/64", now.Add(-time.Second), banlist.First)
	const (
		wide   = "NETWORK            STARTED               ENDS                  PROTOCOL  GUESSES  EDGE"
		narrow = "NETWORK          STARTED               ENDS                  PROTOCOL  GUESSES  EDGE"
		never  = "\nNever banned: private networks\n"
	)
	c.ok(t, wide+"\n2001:db8:0:1::/64  "+v6+"\n198.51.100.7/32    "+v4+"\n"+never, "", "ban", "list")
	c.ok(t, wide+"    STATE\n2001:db8:0:1::/64  "+v6+"  active\n198.51.100.7/32    "+v4+"  active\n198.51.100.9/32    "+old+"  ended\n"+never, "", "ban", "list", "--all")

	// An address alone means what is banned with it.
	c.ok(t, "the ban of 2001:db8:0:1::/64 is removed; each edge follows with its next exchange, usually within 15 seconds\n", "", "ban", "remove", "2001:DB8:0:1::99")
	c.fail(t, exitFailed, "no active ban for 2001:db8:0:1::/64", "", "ban", "remove", "2001:db8:0:1::99")
	c.fail(t, exitFailed, "no active ban for 198.51.100.9/32", "", "ban", "remove", "198.51.100.9")
	c.ok(t, narrow+"\n198.51.100.7/32  "+v4+"\n"+never, "", "ban", "list")

	c.ok(t, "198.51.100.0/24 is never banned from now on (bans ended: 1)\n", "", "ban", "allow", "198.51.100.0/24")
	c.ok(t, "2001:db8:0:2::/64 is never banned from now on (bans ended: 0)\n", "", "ban", "allow", "2001:db8:0:2::1")
	c.ok(t, header+"\nNever banned: 198.51.100.0/24, 2001:db8:0:2::/64, private networks\n", "", "ban", "list")
	c.fail(t, exitExists, "198.51.100.0/24 is already never banned", "", "ban", "allow", "198.51.100.0/24")
	c.ok(t, "198.51.100.0/24 can be banned again\n", "", "ban", "allow", "--remove", "198.51.100.0/24")
	c.fail(t, exitFailed, "198.51.100.0/24 is not on the list of networks that are never banned", "", "ban", "allow", "--remove", "198.51.100.0/24")

	for _, verb := range []string{"remove", "allow"} {
		c.fail(t, exitUsage, "do you mean 192.0.2.0/24?", "", "ban", verb, "192.0.2.1/24")
		c.fail(t, exitUsage, "too large", "", "ban", verb, "10.0.0.0/8")
		c.fail(t, exitUsage, "invalid network", "", "ban", verb, "mail.example.org")
	}
	c.exec(t, "INSERT INTO ban_allowed_networks (network) SELECT set_masklen('192.0.0.0'::inet + n, 32)::cidr FROM generate_series(1, $1::integer) n", banlist.MaxAllowed-1)
	c.fail(t, exitFailed, "the installation has the maximum of 1000 networks that are never banned", "", "ban", "allow", "203.0.113.0/24")

	var state int
	if err := c.conn.QueryRow(context.Background(), "SELECT count(*) FROM audit_log WHERE action IN ('ban.remove', 'ban.allow', 'ban.disallow')").Scan(&state); err != nil || state != 4 {
		t.Errorf("%d audit rows (%v), want 4", state, err)
	}
}
