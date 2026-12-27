package edge

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/banlist"
	"github.com/pklnx/nuntius/internal/testwait"
)

const (
	guesserNetwork = guesserAddress + "/32"
	otherNetwork   = otherAddress + "/32"
)

// take gives the edge a list as the agent does.
func (f *banFixture) take(taken []string, bans ...banlist.Ban) {
	f.t.Helper()
	if taken == nil {
		taken = []string{}
	}
	if bans == nil {
		bans = []banlist.Ban{}
	}
	if err := f.s.bans.replace(banlist.List{Version: banlist.Version, Taken: taken, Bans: bans}, f.s.elapsed()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *banFixture) reports() []banlist.Report { return f.s.bans.reports(f.s.elapsed()).Bans }

// isFree asks with the right password, which costs a check.
func (f *banFixture) isFree(from string) {
	f.t.Helper()
	before := f.checks.Load()
	f.wants(from, "smtp", "one@example.test", rightPassword, verdictOK)
	if f.checks.Load() == before {
		f.t.Fatalf("no check for %s", from)
	}
}

// The agent asks while logins run (for the race detector). The logins go on
// until the last exchange is done, and that waits for bans of theirs, so the
// two always meet.
func TestExchangeBesideLogins(t *testing.T) {
	b := newBans()
	const now = time.Second
	var done atomic.Bool
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := 0; !done.Load(); i++ {
				from := address(g<<16 + i/banGuesses%(1<<16))
				b.banned(from, now)
				b.wrong(from, "imap", uint64(i), now)
			}
		})
	}
	offered, limit := 0, time.Now().Add(testwait.Limit(t))
	for round := 0; round < 200 || offered < 100 && time.Now().Before(limit); round++ {
		var taken []string
		for _, r := range b.reports(now).Bans {
			taken = append(taken, r.ID)
		}
		offered += len(taken)
		if err := b.replace(banlist.List{Version: banlist.Version, Taken: append([]string{}, taken...), Bans: []banlist.Ban{{Network: otherNetwork, Left: 60}}}, now); err != nil {
			t.Error(err)
			break
		}
	}
	done.Store(true)
	wg.Wait()
	if offered < 100 {
		t.Errorf("%d bans in the reports: the logins did not run beside them", offered)
	}
}

// Each own ban has a random id and its age, and is offered until control took it
// or it ends.
func TestReportsOfOwnBans(t *testing.T) {
	f := newBanFixture(t)
	if r := f.s.bans.reports(0); r.Version != 1 || r.Bans == nil || len(r.Bans) != 0 {
		t.Fatalf("without a ban: %+v", r)
	}
	f.guess(guesserAddress, banGuesses)
	first := f.reports()
	if len(first) != 1 || first[0].Network != guesserNetwork || first[0].Guesses != banGuesses || first[0].Age != 0 || banlist.ValidReports(first) != nil {
		t.Fatalf("reports: %+v", first)
	}
	f.at(55*time.Minute + time.Millisecond)
	later := f.reports()
	if len(later) != 1 || later[0].ID != first[0].ID || later[0].Age != 55*60+1 {
		t.Errorf("55 minutes later: %+v, want the id %s and the age rounded up", later, first[0].ID)
	}
	f.at(banLength - time.Nanosecond)
	if r := f.reports(); len(r) != 1 || r[0].Age != 3600 || banlist.ValidReports(r) != nil {
		t.Errorf("at its last moment: %+v", r)
	}
	f.at(banLength)
	if r := f.reports(); len(r) != 0 {
		t.Errorf("a ban that is over: %+v", r)
	}
	// The next ban of the same address is another one.
	f.guess(guesserAddress, banGuesses)
	if r := f.reports(); len(r) != 1 || r[0].ID == first[0].ID {
		t.Errorf("the next ban: %+v", r)
	}
}

// A ban that control does not take, or whose answer was lost, does not stand in
// front of a newer one, and every ban gets its turn.
func TestReportsTakeTurns(t *testing.T) {
	f := newBanFixture(t)
	ban := func(i int) {
		f.at(time.Duration(i) * time.Second)
		for n := range uint64(banGuesses) {
			f.s.wrongLogin(address(i), "imap", n)
		}
	}
	networks := func() []string {
		var out []string
		for _, r := range f.reports() {
			out = append(out, r.Network)
		}
		return out
	}
	const all = 2*banlist.MaxReports + 50
	for i := range all {
		ban(i)
	}
	one := networks()
	if len(one) != banlist.MaxReports || one[0] != address(0).network.String() || one[99] != address(99).network.String() {
		t.Fatalf("the first time: %d from %s, want the 100 oldest", len(one), one[0])
	}
	ban(all)
	seen := map[string]bool{}
	for _, n := range slices.Concat(one, networks(), networks()) {
		seen[n] = true
	}
	if len(seen) != all+1 || !seen[address(all).network.String()] {
		t.Errorf("%d of %d bans offered in three times, the newest: %v", len(seen), all+1, seen[address(all).network.String()])
	}
	ban(all + 1)
	if again := networks(); again[0] != address(all+1).network.String() {
		t.Errorf("a new ban waits behind those that were offered: first is %s", again[0])
	}
}

// The bans of every edge apply over every protocol, end by themselves without
// control, and end at once when the list has them no more.
func TestListOfControl(t *testing.T) {
	f := newBanFixture(t)
	f.isFree(guesserAddress)
	f.take(nil, banlist.Ban{Network: guesserNetwork, Left: 4 * 3600}, banlist.Ban{Network: "2001:db8:0:1::/64", Left: 60})
	f.isBanned(guesserAddress)
	f.isBanned("2001:db8:0:1:ffff::1")
	f.isFree("2001:db8:0:2::1")
	f.isFree(otherAddress)
	if len(f.reports()) != 0 {
		t.Error("a ban of the list is reported as an own one")
	}

	// Without control the list goes on, and new bans are made for an hour.
	f.guess(otherAddress, banGuessesKnown)
	f.at(60 * time.Second)
	f.isFree("2001:db8:0:1:ffff::1")
	f.at(banLength)
	f.isFree(otherAddress)
	f.at(4*time.Hour - time.Second)
	f.isBanned(guesserAddress)
	f.at(4 * time.Hour)
	f.isFree(guesserAddress)

	f.take(nil, banlist.Ban{Network: guesserNetwork, Left: 3600})
	f.isBanned(guesserAddress)
	f.take(nil)
	f.isFree(guesserAddress)
	// A new process starts empty.
	if s := newService(f.clock, ""); len(s.bans.list)+len(s.bans.own) != 0 {
		t.Error("a new process has bans")
	}
}

// A list that names a network that is never banned changes nothing for it.
func TestListNamesNeverBanned(t *testing.T) {
	f := newBanFixture(t)
	f.p.BanExempt = []string{"198.51.100.0/29"}
	f.publish(t, 2, f.clock.Now())
	f.take(nil, banlist.Ban{Network: guesserNetwork, Left: 60}, banlist.Ban{Network: "10.0.0.1/32", Left: 60}, banlist.Ban{Network: otherNetwork, Left: 60})
	f.isFree(guesserAddress)
	f.isFree("10.0.0.1")
	f.isBanned(otherAddress)
}

// Control took a ban: from then on only its list counts. A ban that was made
// after the agent asked stays until the next time.
func TestTakenBans(t *testing.T) {
	f := newBanFixture(t)
	f.guess(guesserAddress, banGuesses)
	id := f.reports()[0].ID
	f.guess(otherAddress, banGuesses)
	f.take([]string{id}, banlist.Ban{Network: guesserNetwork, Left: 24 * 3600})
	f.isBanned(guesserAddress)
	f.isBanned(otherAddress)
	if r := f.reports(); len(r) != 1 || r[0].Network != otherNetwork {
		t.Errorf("still to report: %+v", r)
	}
	f.at(banLength)
	f.isBanned(guesserAddress) // longer than the edge alone would
	f.isFree(otherAddress)

	// Taken, and already removed by the operator: over here too. After a good
	// login it takes 30 guesses.
	f.guess(otherAddress, banGuessesKnown)
	f.take([]string{f.reports()[0].ID})
	f.isFree(otherAddress)
	f.isFree(guesserAddress)

	// Not taken: it goes on here.
	f.guess(guesserAddress, banGuessesKnown)
	f.take(nil)
	f.isBanned(guesserAddress)
}

// Ten old devices ban their office once. They must not ban it again when the ban
// ends, however long it was, and also at an edge that got it from control.
func TestOldDevicesAfterLongBan(t *testing.T) {
	devices := func(f *banFixture) {
		f.t.Helper()
		for i := range banGuesses {
			f.wants(guesserAddress, "imap", "one@example.test", fmt.Sprint("old ", i), verdictFailed)
		}
	}
	long := banlist.Ban{Network: guesserNetwork, Left: int(banlist.Longest / time.Second)}
	for name, c := range map[string]struct {
		prepare func(f *banFixture)
		end     time.Duration
	}{
		"own ban made longer": {func(f *banFixture) { devices(f); f.take([]string{f.reports()[0].ID}, long) }, 24 * time.Hour},
		"last look at the end": {func(f *banFixture) {
			devices(f)
			f.take([]string{f.reports()[0].ID}, long)
			f.at(23 * time.Hour)
			f.take(nil, banlist.Ban{Network: guesserNetwork, Left: 3600})
		}, 24 * time.Hour},
		// Here they failed over a longer time than ten minutes, so nothing was banned.
		"ban of another edge": {func(f *banFixture) {
			for i := range banGuesses {
				f.at(time.Duration(i) * banWindow)
				f.wants(guesserAddress, "imap", "one@example.test", fmt.Sprint("old ", i), verdictFailed)
			}
			f.take(nil, long)
		}, 90*time.Minute + 24*time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			f := newBanFixture(t)
			c.prepare(f)
			f.at(c.end - time.Second)
			f.isBanned(guesserAddress)
			f.at(c.end)
			f.take(nil)
			before := f.checks.Load()
			f.at(c.end + 23*time.Hour) // the devices were off for the night
			f.take(nil)
			devices(f)
			if got := f.checks.Load() - before; got != 0 {
				t.Errorf("%d checks for old devices", got)
			}
			f.isFree(guesserAddress)
			// A day after their last use they are forgotten.
			before = f.checks.Load()
			f.at(c.end + 47*time.Hour)
			f.wants(guesserAddress, "imap", "one@example.test", "old 0", verdictFailed)
			if got := f.checks.Load() - before; got != 1 {
				t.Errorf("%d checks a day later, want 1", got)
			}
		})
	}
}

// A ban that the operator removes early does not make the memory longer than a
// day after that, and a ban does not bring back what was forgotten before it.
func TestMemoryEndsWithTheBan(t *testing.T) {
	f := newBanFixture(t)
	f.wants(guesserAddress, "imap", "one@example.test", "old", verdictFailed)
	f.take(nil, banlist.Ban{Network: guesserNetwork, Left: 24 * 3600})
	f.at(time.Hour)
	f.take(nil)
	f.at(25*time.Hour - time.Second)
	if n := len(f.s.bans.guessers); n != 1 {
		t.Fatalf("%d addresses", n)
	}
	f.at(25 * time.Hour)
	f.take(nil, banlist.Ban{Network: guesserNetwork, Left: 60})
	f.take(nil)
	before := f.checks.Load()
	f.wants(guesserAddress, "imap", "one@example.test", "old", verdictFailed)
	if got := f.checks.Load() - before; got != 1 {
		t.Errorf("%d checks for a login that was forgotten, want 1", got)
	}
}

// socketRequest sends one raw request and returns the status code and the body.
func socketRequest(t *testing.T, path, raw string) (int, string) {
	t.Helper()
	c, err := net.DialTimeout("unix", path, testwait.Limit(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err = c.SetDeadline(time.Now().Add(testwait.Limit(t))); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, raw) // a refusal can come before the end
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}

func putRequest(body string) string {
	return fmt.Sprintf("PUT /bans HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

const getBans = "GET /bans HTTP/1.1\r\nHost: x\r\n\r\n"

func TestBansOnTheStatusSocket(t *testing.T) {
	f := newBanFixture(t)
	path := statusSocket(t, f.s)
	f.guess(guesserAddress, banGuesses)
	code, body := socketRequest(t, path, getBans)
	var r banlist.Reports
	if code != 200 || json.Unmarshal([]byte(body), &r) != nil || r.Version != 1 || banlist.ValidReports(r.Bans) != nil || len(r.Bans) != 1 {
		t.Fatalf("GET /bans: %d %s", code, body)
	}
	if strings.Contains(body, "one@") || strings.Contains(body, "guess ") || !strings.Contains(body, guesserAddress) {
		t.Errorf("the report names a user or a password, or no address: %s", body)
	}
	code, body = socketRequest(t, path, putRequest(`{"version":1,"taken":["`+r.Bans[0].ID+`"],"bans":[{"network":"`+otherNetwork+`","seconds_left":60}]}`))
	if code != 200 || body != `{"version":1}` {
		t.Fatalf("PUT /bans: %d %s", code, body)
	}
	f.isFree(guesserAddress)
	f.isBanned(otherAddress)

	// Nothing of a refused list applies, and the one before stays.
	bans := make([]string, banlist.MaxActive+1)
	for i := range bans {
		bans[i] = fmt.Sprintf(`{"network":"%s","seconds_left":60}`, address(i).network)
	}
	list := func(bans []string) string {
		return `{"version":1,"taken":[],"bans":[` + strings.Join(bans, ",") + `]}`
	}
	good := `{"network":"` + guesserNetwork + `","seconds_left":60}`
	for name, raw := range map[string]string{
		"one ban too many": putRequest(list(bans)),
		"too long":         putRequest(list([]string{good}) + strings.Repeat(" ", banlist.MaxListBytes)),
		"a wrong network":  putRequest(list([]string{good, `{"network":"192.0.2.0/24","seconds_left":60}`})),
		"unknown field":    putRequest(`{"version":1,"taken":[],"bans":[` + good + `],"user":"x"}`),
		"no bans":          putRequest(`{"version":1,"taken":[]}`),
		"no taken":         putRequest(`{"version":1,"bans":[` + good + `]}`),
		"other version":    putRequest(`{"version":2,"taken":[],"bans":[` + good + `]}`),
		"two values":       putRequest(list([]string{good}) + `{}`),
		"half a list":      putRequest(list([]string{good})[:40]),
		"no body":          "PUT /bans HTTP/1.1\r\nHost: x\r\n\r\n",
		"chunked":          "PUT /bans HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"a query":          "GET /bans?x HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET with a body":  "GET /bans HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\nx",
		"POST":             "POST" + putRequest(list([]string{good}))[3:],
		"PUT /status":      strings.Replace(putRequest(list([]string{good})), "/bans", "/status", 1),
	} {
		if code, body := socketRequest(t, path, raw); code != 400 {
			t.Errorf("%s: %d %s", name, code, body)
		}
		f.isFree(guesserAddress)
		f.isBanned(otherAddress)
	}
	// The full list is taken.
	if code, body := socketRequest(t, path, putRequest(list(bans[:banlist.MaxActive]))); code != 200 || len(f.s.bans.list) != banlist.MaxActive {
		t.Errorf("the full list: %d %s, %d bans", code, body, len(f.s.bans.list))
	}
	f.isFree(otherAddress)
	if code, st, _ := getStatus(t, path, statusGet); code != 200 || st.Schema != StatusSchema {
		t.Errorf("GET /status beside it: %d %+v", code, st)
	}
}
