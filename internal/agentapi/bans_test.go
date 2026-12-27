package agentapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/banlist"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

const bansPath = "/agent/v1/bans"

func banReport(i int, network string, age int) banlist.Report {
	return banlist.Report{ID: fmt.Sprintf("%032x", i), Network: network, Protocol: "imap", Guesses: 10, Age: age}
}

func bansBody(t *testing.T, reports ...banlist.Report) string {
	t.Helper()
	if reports == nil {
		reports = []banlist.Report{}
	}
	b, err := json.Marshal(agentprotocol.BansRequest{Version: 1, Reports: reports})
	must(t, err)
	return string(b)
}

// bans sends reports and returns the taken ids and the seconds left by network.
func (c *client) bans(reports ...banlist.Report) ([]string, map[string]int) {
	c.t.Helper()
	r, b := c.request("POST", bansPath, bansBody(c.t, reports...), "")
	status(c.t, r, 200, b)
	var resp agentprotocol.BansResponse
	must(c.t, desiredstate.DecodeJSON(b, &resp))
	must(c.t, banlist.ValidList(resp.Taken, resp.Bans))
	left := map[string]int{}
	for _, ban := range resp.Bans {
		left[ban.Network] = ban.Left
	}
	return resp.Taken, left
}

// What one edge reports, the other gets with the time that is left; and a
// removal reaches both. The network of a mail user is in the answer, no more.
func TestBansOfTwoEdges(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, leaf := f.joined(t, "edge-two", []string{"edge"})
	one, two := f.dial(t, true, f.leaf), f.dial(t, true, leaf)
	before := f.counts(t)

	const network = "198.51.100.7/32"
	report := banReport(1, network, 55*60)
	if taken, left := one.bans(report, banReport(2, "10.0.0.1/32", 0)); !slices.Equal(taken, []string{report.ID}) || len(left) != 1 || left[network] != 300 {
		t.Fatalf("taken %v, left %v", taken, left)
	}
	f.clock.Add(60)
	if taken, left := two.bans(); len(taken) != 0 || left[network] != 240 {
		t.Fatalf("the second edge: taken %v, left %v", taken, left)
	}
	must(t, f.st.RemoveBan(ctx, netip.MustParsePrefix(network), f.now()))
	report.Age += 60
	for name, c := range map[string]*client{"one": one, "two": two} {
		if _, left := c.bans(); len(left) != 0 {
			t.Errorf("edge %s after the removal: %v", name, left)
		}
	}
	// The answer to the first request was lost: the same report again.
	if taken, left := one.bans(report); !slices.Equal(taken, []string{report.ID}) || len(left) != 0 {
		t.Errorf("the same report after the removal: taken %v, left %v", taken, left)
	}
	after := f.counts(t)
	if after[0] != before[0] || after[1] != before[1] || after[2] != before[2]+1 {
		t.Errorf("revision, generation, audit rows %v, before %v: want one audit row more", after, before)
	}
}

// What the edges would refuse, and with it the whole list: no time left, and
// more than the longest ban, after control's clock was set back.
func TestSecondsLeftOfBans(t *testing.T) {
	f := newFixture(t)
	start := f.now()
	for network, left := range map[string]time.Duration{
		"198.51.100.1/32": time.Second - time.Millisecond,
		"198.51.100.2/32": time.Second,
		"198.51.100.3/32": banlist.Longest,
	} {
		_, err := f.sql.Exec(context.Background(), `INSERT INTO bans (server_id, report_id, network, protocol, guesses, started_at, ends_at)
			VALUES ($1, md5($2), $2::text::cidr, 'imap', 10, $3::timestamptz, $3::timestamptz + make_interval(secs => $4))`, f.sid, network, start, left.Seconds())
		must(t, err)
	}
	c := f.dial(t, true, f.leaf)
	const longest = int(banlist.Longest / time.Second)
	if _, left := c.bans(); !maps.Equal(left, map[string]int{"198.51.100.2/32": 1, "198.51.100.3/32": longest}) {
		t.Errorf("seconds left: %v", left)
	}
	f.clock.Add(-10)
	if _, left := c.bans(); !maps.Equal(left, map[string]int{"198.51.100.1/32": 10, "198.51.100.2/32": 11, "198.51.100.3/32": longest}) {
		t.Errorf("seconds left after the clock was set back: %v", left)
	}
}

func TestBansRequestRefused(t *testing.T) {
	f := newFixture(t)
	good := banReport(1, "198.51.100.7/32", 0)
	many := make([]banlist.Report, banlist.MaxReports+1)
	for i := range many {
		many[i] = banReport(i, fmt.Sprintf("198.51.100.%d/32", i), 0)
	}
	replace := func(old, new string) string { return strings.Replace(bansBody(t, good), old, new, 1) }
	for name, body := range map[string]string{
		"101 reports":       bansBody(t, many...),
		"one wrong of two":  bansBody(t, good, banReport(2, "198.51.100.0/24", 0)),
		"an id twice":       bansBody(t, good, good),
		"unknown field":     replace(`"protocol"`, `"user":"ann","protocol"`),
		"missing field":     replace(`"guesses":10,`, ``),
		"no reports":        `{"version":1}`,
		"null":              `{"version":1,"reports":null}`,
		"another version":   replace(`"version":1`, `"version":2`),
		"in the future":     replace(`"age_seconds":0`, `"age_seconds":-1`),
		"more than an hour": replace(`"age_seconds":0`, `"age_seconds":3601`),
	} {
		r, b := f.dial(t, true, f.leaf).request("POST", bansPath, body, "")
		if r.StatusCode != 400 {
			t.Errorf("%s: %d %s", name, r.StatusCode, b)
		}
	}
	for method, path := range map[string]string{"GET": bansPath, "PUT": bansPath, "POST": bansPath + "?x=1"} {
		body := ""
		if method != "GET" {
			body = bansBody(t, good)
		}
		if r, b := f.dial(t, true, f.leaf).request(method, path, body, ""); r.StatusCode != 404 {
			t.Errorf("%s %s: %d %s", method, path, r.StatusCode, b)
		}
	}
	_, storeOnly := f.joined(t, "store-two", []string{"store"})
	r, b := f.dial(t, true, storeOnly).request("POST", bansPath, bansBody(t, good), "")
	status(t, r, 403, b)

	// An agent of 0.2.0.
	c := f.dial(t, true, f.leaf)
	body := bansBody(t, good)
	_, err := fmt.Fprintf(c.c, "POST %s HTTP/1.1\r\nHost: control.nuntius.internal\r\nNuntius-Agent-Release: 0.2.0\r\nNuntius-Agent-Schema: 1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", bansPath, len(body), body)
	must(t, err)
	r, err = http.ReadResponse(c.r, nil)
	must(t, err)
	b, _ = io.ReadAll(r.Body)
	status(t, r, 426, b)

	c = f.dial(t, true, f.leaf)
	if _, left := c.bans(); len(left) != 0 {
		t.Errorf("a refused request left bans: %v", left)
	}
	if taken, left := c.bans(many[:banlist.MaxReports]...); len(taken) != banlist.MaxReports || len(left) != banlist.MaxReports {
		t.Errorf("100 reports: %d taken, %d active", len(taken), len(left))
	}
}

// The full list goes to an edge in one answer, and control says once an hour
// that there is no room for more.
func TestFullListOfBans(t *testing.T) {
	f := newFixture(t)
	var log bytes.Buffer
	f.s.Log = slog.New(slog.NewTextHandler(&log, nil))
	other, _ := f.joined(t, "edge-two", []string{"edge"})
	fill := func(server int64, second int) {
		_, err := f.sql.Exec(context.Background(), `INSERT INTO bans (server_id, report_id, network, protocol, guesses, started_at, ends_at)
			SELECT $1, md5($2::integer || '/' || n), ('2001:db8:' || to_hex(60000 + $2::integer) || ':' || to_hex(60000 + n) || '::/64')::cidr, 'imap', 10, $3::timestamptz, $3::timestamptz + interval '24 hours' FROM generate_series(1, 1000) n`, server, second, f.now())
		must(t, err)
	}
	fill(f.sid, 1)
	fill(other, 2)
	c := f.dial(t, true, f.leaf)
	report := banReport(1, "198.51.100.7/32", 0)
	for range 2 {
		if taken, left := c.bans(report); len(taken) != 0 || len(left) != banlist.MaxActive {
			t.Fatalf("%d taken, %d active", len(taken), len(left))
		}
	}
	const line = "there are too many bans"
	if n := strings.Count(log.String(), line); n != 1 {
		t.Errorf("%d warnings, want 1: %s", n, &log)
	}
	f.clock.Add(3600)
	c.bans(report)
	if n := strings.Count(log.String(), line); n != 2 {
		t.Errorf("%d warnings an hour later, want 2", n)
	}
}

// The fixed place of the lock of the bans: 9801, servers row, 16100 (locks.go).
// The real request waits for the bans with its servers row held, and for its
// row without the lock of the bans; it never needs 9801.
func TestBansLockOrder(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	hold := func(sql string, args ...any) (release func()) {
		tx, err := f.sql.Begin(ctx)
		must(t, err)
		_, err = tx.Exec(ctx, sql, args...)
		must(t, err)
		return func() { must(t, tx.Rollback(ctx)) }
	}
	send := func() <-chan error {
		c, done := f.dial(t, true, f.leaf), make(chan error, 1)
		body := bansBody(t, banReport(1, "198.51.100.7/32", 0))
		go func() {
			_, err := fmt.Fprintf(c.c, "POST %s HTTP/1.1\r\nHost: control.nuntius.internal\r\nNuntius-Agent-Release: dev\r\nNuntius-Agent-Schema: 1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", bansPath, len(body), body)
			if err == nil {
				var r *http.Response
				if r, err = http.ReadResponse(c.r, nil); err == nil && r.StatusCode != 200 {
					err = fmt.Errorf("status %d", r.StatusCode)
				}
			}
			done <- err
		}()
		return done
	}
	finish := func(done <-chan error) {
		t.Helper()
		select {
		case err := <-done:
			must(t, err)
		case <-time.After(testwait.Limit(t)):
			t.Fatal("no answer")
		}
	}
	const lock = "SELECT pg_advisory_xact_lock($1, 0)"

	release := hold(lock, store.LockClassBans)
	done := send()
	storetest.WaitFor(t, f.sql, done, "a report waits for the bans", storetest.AdvisoryWaitQuery, store.LockClassBans)
	if _, err := f.sql.Exec(ctx, "SAVEPOINT s"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sql.Exec(ctx, "SELECT 1 FROM servers WHERE id = $1 FOR UPDATE NOWAIT", f.sid); err == nil || !strings.Contains(err.Error(), "55P03") {
		t.Errorf("the servers row is free while the report waits for 16100: %v", err)
	}
	_, err := f.sql.Exec(ctx, "ROLLBACK TO s")
	must(t, err)
	release()
	finish(done)

	release = hold("SELECT 1 FROM servers WHERE id = $1 FOR UPDATE", f.sid)
	done = send()
	storetest.WaitFor(t, f.sql, done, "a report waits for the servers row", storetest.LockWaitQuery)
	var free bool
	must(t, f.sql.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1, 0)", store.LockClassBans).Scan(&free))
	if !free {
		t.Error("the report waits for the servers row and holds 16100")
	}
	release()
	finish(done)

	release = hold(lock, store.LockClassDesiredState)
	finish(send())
	release()
}
