package banlist

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func report(i int) Report {
	return Report{ID: fmt.Sprintf("%032x", i), Network: "2001:db8:ffff:ffff::/64", Protocol: "imap", Guesses: MaxGuesses, Age: 3600}
}

func TestValidReports(t *testing.T) {
	full := make([]Report, MaxReports)
	for i := range full {
		full[i] = report(i)
		full[i].Network = "ffff:ffff:ffff:ffff::/64"
	}
	for name, reports := range map[string][]Report{"none": {}, "one": {report(1)}, "full": full} {
		if err := ValidReports(reports); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The largest one fits into a request.
	if b, err := json.Marshal(Reports{Version: Version, Bans: full}); err != nil || len(b) > MaxReportBytes {
		t.Errorf("%d reports have %d bytes, want at most %d (%v)", len(full), len(b), MaxReportBytes, err)
	}
	bad := map[string][]Report{"nil": nil, "one too many": append(full, report(MaxReports)), "an id twice": {report(1), report(1)}}
	for name, change := range map[string]func(*Report){
		"short id": func(r *Report) { r.ID = r.ID[1:] }, "capital id": func(r *Report) { r.ID = strings.Repeat("A", 32) }, "no id": func(r *Report) { r.ID = "" },
		"IPv4 /31": func(r *Report) { r.Network = "192.0.2.0/31" }, "address alone": func(r *Report) { r.Network = "192.0.2.1" },
		"IPv6 /128": func(r *Report) { r.Network = "2001:db8::1/128" }, "bits behind the mask": func(r *Report) { r.Network = "2001:db8::1/64" },
		"IPv4 in IPv6": func(r *Report) { r.Network = "::ffff:192.0.2.1/128" }, "other spelling": func(r *Report) { r.Network = "2001:DB8::/64" }, "no network": func(r *Report) { r.Network = "" },
		"lmtp": func(r *Report) { r.Protocol = "lmtp" }, "few guesses": func(r *Report) { r.Guesses = MinGuesses - 1 }, "many guesses": func(r *Report) { r.Guesses = MaxGuesses + 1 },
		"in the future": func(r *Report) { r.Age = -1 }, "too old": func(r *Report) { r.Age = 3601 },
	} {
		r := report(1)
		change(&r)
		bad[name] = []Report{r}
	}
	for name, reports := range bad {
		if ValidReports(reports) == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestValidList(t *testing.T) {
	ids, bans := make([]string, MaxReports), make([]Ban, MaxActive)
	for i := range ids {
		ids[i] = fmt.Sprintf("%032x", i)
	}
	for i := range bans {
		bans[i] = Ban{"ffff:ffff:ffff:ffff::/64", int(Longest / time.Second)}
	}
	if err := ValidList(ids, bans); err != nil {
		t.Error(err)
	}
	if b, err := json.Marshal(List{Version: Version, Taken: ids, Bans: bans}); err != nil || len(b) > MaxListBytes {
		t.Errorf("the largest list has %d bytes, want at most %d (%v)", len(b), MaxListBytes, err)
	}
	if err := ValidList([]string{}, []Ban{{"192.0.2.1/32", 1}}); err != nil {
		t.Error(err)
	}
	for name, l := range map[string]List{
		"no ids": {Bans: bans}, "no bans": {Taken: ids}, "ids": {Taken: append(ids, ids[0]), Bans: bans}, "bans": {Taken: ids, Bans: append(bans, bans[0])},
		"id": {Taken: []string{"x"}, Bans: bans}, "network": {Taken: ids, Bans: []Ban{{"192.0.2.0/24", 1}}},
		"over": {Taken: ids, Bans: []Ban{{"192.0.2.1/32", 0}}}, "too long": {Taken: ids, Bans: []Ban{{"192.0.2.1/32", 86401}}},
	} {
		if ValidList(l.Taken, l.Bans) == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestNever(t *testing.T) {
	for a, want := range map[string]bool{
		"10.0.0.1": true, "172.31.0.1": true, "192.168.0.1": true, "127.0.0.1": true, "169.254.1.1": true, "100.64.0.1": true, "0.0.0.0": true, "::": true, "::1": true, "fd00::1": true, "fe80::1": true,
		"192.0.2.1": false, "172.32.0.1": false, "100.128.0.0": false, "2001:db8::1": false,
	} {
		if got := Never(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v, want %v", a, got, want)
		}
	}
	if !Never(netip.Addr{}) {
		t.Error("a missing address")
	}
}
