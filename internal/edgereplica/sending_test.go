package edgereplica

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The rule for an address outside, in the file and in the database, is one:
// TestSendingValuesAgree (cmd/nuntius) runs the same values through both.
func TestValidExternalAddress(t *testing.T) {
	long := strings.Repeat("d", 60) + "." + strings.Repeat("e", 60) + "." + strings.Repeat("f", 60) + ".test"
	for address, want := range map[string]bool{
		"b@outside.test": true, "name+word@outside.test": true, "o'hara_x=y@outside.test": true, "_x@outside.test": true, "a-@outside.test": true,
		strings.Repeat("a", 64) + "@outside.test": true, strings.Repeat("a", 65) + "@outside.test": false,
		strings.Repeat("a", 64) + "@" + long: true, strings.Repeat("a", 64) + "@g." + strings.Repeat("h", 4) + long: false,
		"": false, "@outside.test": false, "b": false, "b@": false, "b@outside": false, "b@127.0.0.1": false, "B@outside.test": false, "b@Outside.test": false,
		"-b@outside.test": false, ".b@outside.test": false, "b.@outside.test": false, "a..b@outside.test": false, "a b@outside.test": false, "a@b@outside.test": false,
		"a/b@outside.test": false, "\"b\"@outside.test": false, "b@outside.test\n": false, "b\n@outside.test": false, "ä@outside.test": false, "b@outside.test.": false,
	} {
		if got := ValidExternalAddress(address); got != want {
			t.Errorf("%q: %v, want %v", address, got, want)
		}
	}
}

func TestSendingFields(t *testing.T) {
	outside := func(n int) []ExternalTarget {
		out := make([]ExternalTarget, n)
		for i := range out {
			out[i] = ExternalTarget{1, fmt.Sprintf("b%04d@outside.test", i)}
		}
		return out
	}
	filters := func(n int) []Filter {
		out := make([]Filter, n)
		for i := range out {
			out[i] = Filter{int64(i + 1), fmt.Sprintf("s%d.filter.nuntius.internal", i), nil, nil}
		}
		return out
	}
	networks := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
		}
		return out
	}
	for name, c := range map[string]struct {
		change func(*Payload)
		ok     bool
	}{
		"unchanged":                      {func(*Payload) {}, true},
		"limit of an unknown mailbox":    {func(p *Payload) { p.MailboxLimits[1].MailboxID = 3 }, false},
		"limit twice":                    {func(p *Payload) { p.MailboxLimits[1].MailboxID = 1 }, false},
		"limits not sorted":              {func(p *Payload) { p.MailboxLimits[0], p.MailboxLimits[1] = p.MailboxLimits[1], p.MailboxLimits[0] }, false},
		"limit without a value":          {func(p *Payload) { p.MailboxLimits[0].Hour = nil }, false},
		"only a day limit":               {func(p *Payload) { p.MailboxLimits[0] = MailboxLimit{1, nil, ptr(1)} }, true},
		"hour limit 0":                   {func(p *Payload) { p.MailboxLimits[0].Hour = ptr(0) }, false},
		"hour limit 1":                   {func(p *Payload) { p.MailboxLimits[0].Hour = ptr(1) }, true},
		"hour limit at the maximum":      {func(p *Payload) { p.MailboxLimits[0].Hour = ptr(MaxLimit) }, true},
		"hour limit above the maximum":   {func(p *Payload) { p.MailboxLimits[0].Hour = ptr(MaxLimit + 1) }, false},
		"day limit 0":                    {func(p *Payload) { p.MailboxLimits[1] = MailboxLimit{2, nil, ptr(0)} }, false},
		"day limit above the maximum":    {func(p *Payload) { p.MailboxLimits[1].Day = ptr(MaxLimit + 1) }, false},
		"hour limit equal to the day":    {func(p *Payload) { p.MailboxLimits[1].Hour = ptr(500) }, true},
		"hour limit above the day":       {func(p *Payload) { p.MailboxLimits[1].Hour = ptr(501) }, false},
		"default hour 0":                 {func(p *Payload) { p.SendingLimits.MailboxHour = 0 }, false},
		"default day above the maximum":  {func(p *Payload) { p.SendingLimits.MailboxDay = MaxLimit + 1 }, false},
		"default hour above the day":     {func(p *Payload) { p.SendingLimits.MailboxHour = 1501 }, false},
		"edge hour 0":                    {func(p *Payload) { p.SendingLimits.EdgeHour = 0 }, false},
		"edge hour above the maximum":    {func(p *Payload) { p.SendingLimits.EdgeHour = MaxLimit + 1 }, false},
		"edge hour below the mailbox":    {func(p *Payload) { p.SendingLimits.EdgeHour = 1 }, true},
		"outside target, unknown alias":  {func(p *Payload) { p.ExternalTargets[2].AliasID = 9 }, false},
		"outside target, alias 0":        {func(p *Payload) { p.ExternalTargets[0].AliasID = 0 }, false},
		"outside target of a catch-all":  {func(p *Payload) { p.ExternalTargets[2].AliasID = 4 }, false},
		"outside target twice":           {func(p *Payload) { p.ExternalTargets[1].Address = p.ExternalTargets[0].Address }, false},
		"outside targets not sorted":     {func(p *Payload) { p.ExternalTargets[0].Address = "z@outside.test" }, false},
		"outside aliases not sorted":     {func(p *Payload) { p.ExternalTargets[0].AliasID = 3 }, false},
		"outside target not an address":  {func(p *Payload) { p.ExternalTargets[2].Address = "-c@outside.test" }, false},
		"outside target in capitals":     {func(p *Payload) { p.ExternalTargets[2].Address = "C@outside.test" }, false},
		"outside target in an own name":  {func(p *Payload) { p.ExternalTargets[2].Address = "one@example.test" }, true},
		"alias only outside":             {func(p *Payload) { p.Aliases[0].Targets = []int64{} }, true},
		"alias without any target":       {func(p *Payload) { p.Aliases[2].Targets = []int64{} }, false},
		"100 targets of both kinds":      {func(p *Payload) { p.ExternalTargets = outside(MaxTargets - 1) }, true},
		"101 targets of both kinds":      {func(p *Payload) { p.ExternalTargets = outside(MaxTargets) }, false},
		"100 targets outside":            {func(p *Payload) { p.Aliases[0].Targets, p.ExternalTargets = []int64{}, outside(MaxTargets) }, true},
		"no mail name":                   {func(p *Payload) { p.MailName = "" }, true},
		"mail name without a dot":        {func(p *Payload) { p.MailName = "mail" }, false},
		"mail name in capitals":          {func(p *Payload) { p.MailName = "Mail.example.test" }, false},
		"never banned: address":          {func(p *Payload) { p.BanExempt[0] = "192.0.2.1" }, false},
		"never banned: bits behind":      {func(p *Payload) { p.BanExempt[0] = "192.0.2.1/24" }, false},
		"never banned: IPv4 in IPv6":     {func(p *Payload) { p.BanExempt[0] = "::ffff:192.0.2.0/120" }, false},
		"never banned: everyone":         {func(p *Payload) { p.BanExempt[0] = "0.0.0.0/0" }, false},
		"never banned: twice":            {func(p *Payload) { p.BanExempt[0] = "2001:0db8:0::/32" }, false},
		"never banned: another spelling": {func(p *Payload) { p.BanExempt[1] = "2001:0db8:0::/32" }, true},
		"never banned: maximum":          {func(p *Payload) { p.BanExempt = networks(MaxBanExempt) }, true},
		"never banned: too many":         {func(p *Payload) { p.BanExempt = networks(MaxBanExempt + 1) }, false},
		"8 filters":                      {func(p *Payload) { p.Filters = filters(8) }, true},
		"9 filters":                      {func(p *Payload) { p.Filters = filters(9) }, false},
		"filter server 0":                {func(p *Payload) { p.Filters[0].ServerID = 0 }, false},
		"filter server twice":            {func(p *Payload) { p.Filters[1].ServerID = 1 }, false},
		"filter name twice":              {func(p *Payload) { p.Filters[1].GateName = p.Filters[0].GateName }, false},
		"filter name not a name":         {func(p *Payload) { p.Filters[1].GateName = "a b" }, false},
		"filter IPv4 as IPv6":            {func(p *Payload) { p.Filters[0].GateIPv4 = ptr("fd00::1") }, false},
		"filter IPv6 as IPv4":            {func(p *Payload) { p.Filters[0].GateIPv6 = ptr("10.1.0.1") }, false},
		"no key":                         {func(p *Payload) { p.Role.SRSKeys = []string{} }, true},
		"3 keys":                         {func(p *Payload) { p.Role.SRSKeys = append(p.Role.SRSKeys, testKey(t)) }, false},
		"short key":                      {func(p *Payload) { p.Role.SRSKeys[1] = base64.RawURLEncoding.EncodeToString(make([]byte, 16)) }, false},
		"same key twice":                 {func(p *Payload) { p.Role.SRSKeys[1] = p.Role.SRSKeys[0] }, false},
		"key not base64url":              {func(p *Payload) { p.Role.SRSKeys[0] = "+" + p.Role.SRSKeys[0][1:] }, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := sendingFixture(t)
			c.change(&f.p)
			if _, err := Encode(f.id, 1, f.p, fixtureTime); (err == nil) != c.ok {
				t.Fatalf("encode: %v, want accepted=%v", err, c.ok)
			}
			// The reader finds the same without the writer's check.
			if err := Validate(f.wire(t), f.id, fixtureTime); (err == nil) != c.ok {
				t.Fatalf("validate: %v, want accepted=%v", err, c.ok)
			}
			// Control checks its rows before there is an edge; it has no keys then.
			if strings.Contains(name, "key") {
				return
			}
			if err := ValidateRows(f.p); (err == nil) != c.ok {
				t.Fatalf("rows: %v, want accepted=%v", err, c.ok)
			}
		})
	}
}

// null stands only where the format says so, and both decoders agree.
func TestSendingFieldsNull(t *testing.T) {
	f := sendingFixture(t)
	good := f.wire(t)
	for old, ok := range map[string]bool{
		`"sending":true`: false, `"mailbox_limits":[`: false, `"id":1,"h":10`: false, `"h":20`: true, `"d":500`: true,
		`"external_targets":[`: false, `"alias_id":1`: false, `"address":"b@outside.test"`: false, `"sending_limits":{`: false,
		`"mailbox_hour":300`: false, `"mailbox_day":1500`: false, `"edge_hour":2500`: false, `"mail_name":"mail.example.test"`: false,
		`"ban_exempt":[`: false, `"192.0.2.0/24"`: false, `"filters":[`: false, `"server_id":4`: false, `"gate_name":"mail-one.filter.nuntius.internal"`: false,
		`"gate_ipv4":"10.1.0.9"`: true, `"gate_ipv6":"fd00::9"`: true, `"srs_keys":[`: false,
	} {
		t.Run(old, func(t *testing.T) {
			key, value, _ := strings.Cut(old, ":")
			to := key + ":null"
			switch {
			case value == "":
				to = "null"
			case strings.Contains(value, ","):
				to += value[strings.Index(value, ","):]
			case strings.HasSuffix(value, "[") || strings.HasSuffix(value, "{"):
				to = key + `:null,"unknown_` + key[1:] + ":" + value
			}
			data := rewritePayload(t, good, func(b []byte) []byte {
				if !bytes.Contains(b, []byte(old)) {
					t.Fatal("the fixture has no such field")
				}
				return bytes.Replace(b, []byte(old), []byte(to), 1)
			})
			if err := Validate(data, f.id, fixtureTime); (err == nil) != ok {
				t.Fatalf("%v, want accepted=%v", err, ok)
			}
			var e Envelope
			if err := json.Unmarshal(data, &e); err != nil {
				t.Fatal(err)
			}
			var a, b Payload
			errA, errB := strictJSON(e.Payload, &a), legacyStrictJSON(e.Payload, &b)
			if (errA == nil) != (errB == nil) || errA == nil && !reflect.DeepEqual(a, b) {
				t.Fatalf("the decoders differ: %v and %v", errA, errB)
			}
		})
	}
}

func TestSendingLookups(t *testing.T) {
	f := sendingFixture(t)
	inside := f.p
	inside.ExternalTargets = nil
	if both, only := count(f.p, 0).Targets, count(inside, 0).Targets; both != only+3 {
		t.Errorf("%d targets with 3 outside, %d without", both, only)
	}
	f.p.Domains = append(f.p.Domains, Domain{2, 1, "quiet.test", true, false}, Domain{3, 1, "off.test", false, true})
	f.p.AliasDomains = append(f.p.AliasDomains, AliasDomain{2, "quiet-alias.test", 1, true, false}, AliasDomain{3, "off-alias.test", 1, false, true}, AliasDomain{4, "alias-of-off.test", 3, true, true}, AliasDomain{5, "own.test", 2, true, true})
	three := f.p.Mailboxes[0]
	three.ID, three.LocalPart = 3, "three"
	f.p.Mailboxes = append(f.p.Mailboxes, three)
	empty, err := NewLoader(f.id, newClock(fixtureTime))
	if err != nil {
		t.Fatal(err)
	}
	if empty.Sending("example.test") != Temporary || empty.AnySending() != Temporary || empty.SendingLimits("one@example.test").Status != Temporary {
		t.Fatal("an answer without a file")
	}
	l := loadFixture(t, f, newClock(fixtureTime))
	for domain, want := range map[string]Status{
		"example.test": Found, "Example.TEST": Found, "alias.test": Found, "own.test": Found,
		"quiet.test": Absent, "off.test": Absent, "quiet-alias.test": Absent, "off-alias.test": Absent, "alias-of-off.test": Absent, "unknown.test": Absent, "": Absent, "exämple.test": Absent,
	} {
		if got := l.Sending(domain); got != want {
			t.Errorf("sending of %q: %s, want %s", domain, got, want)
		}
	}
	for address, want := range map[string]Limits{
		"one@example.test":      {Found, 1, 10, 1500, 2500},
		"DISABLED@example.test": {Found, 1, 20, 500, 2500},
		"three@example.test":    {Found, 1, 300, 1500, 2500},
		// A login is a canonical mailbox, never an alias or an alias domain.
		"one@alias.test": {Status: Absent, Generation: 1}, "list@example.test": {Status: Absent, Generation: 1}, "one+word@example.test": {Status: Absent, Generation: 1}, "": {Status: Absent, Generation: 1},
	} {
		if got := l.SendingLimits(address); got != want {
			t.Errorf("limits of %q: %+v, want %+v", address, got, want)
		}
	}
	if got := l.AnySending(); got != Found {
		t.Errorf("a domain may send, and the answer is %s", got)
	}
	// A changed limit arrives with the next file.
	f.p.MailboxLimits, f.p.SendingLimits.EdgeHour = f.p.MailboxLimits[1:], 77
	f.renew(t, 2, 2, fixtureTime)
	if err := l.Load(f.wire(t)); err != nil {
		t.Fatal(err)
	}
	if got, want := l.SendingLimits("one@example.test"), (Limits{Found, 2, 300, 1500, 77}); got != want {
		t.Fatalf("after the change: %+v, want %+v", got, want)
	}
}

// TestExternalTargetWaits: until an edge can forward, the mail of an alias that
// leads outside waits, also for its targets inside. The mail of our own users does not.
func TestExternalTargetWaits(t *testing.T) {
	f := sendingFixture(t)
	l := loadFixture(t, f, newClock(fixtureTime))
	for _, lookup := range []func(string) Result{l.Resolve, l.Aliases} {
		if r := lookup("list@example.test"); r.Status != Temporary || len(r.Recipients) != 0 {
			t.Fatalf("an alias that leads outside answers %+v", r)
		}
		// The inactive alias leads outside too, but the catch-all takes its mail.
		if r := lookup("inactive@example.test"); r.Status != Found {
			t.Fatalf("an inactive alias answers %+v", r)
		}
	}
	r, outside := l.UserAliases("list@example.test")
	inside := len(r.Recipients) - outside
	if r.Status != Found || outside != 2 || inside != 1 || !reflect.DeepEqual(r.Recipients, []string{"b@outside.test", "name+word@outside.test", "one@example.test"}) {
		t.Fatalf("the mail of a user goes to %+v, %d outside", r, outside)
	}
	for address, want := range map[string]Status{"one@example.test": Absent, "a b@example.test": Absent, "x@outside.test": Absent, "one+word@example.test": Found} {
		if r, outside := l.UserAliases(address); r.Status != want || outside != 0 {
			t.Errorf("%s: %+v, %d outside", address, r, outside)
		}
	}
	f.p.ExternalTargets = []ExternalTarget{}
	f.renew(t, 2, 2, fixtureTime)
	if err := l.Load(f.wire(t)); err != nil {
		t.Fatal(err)
	}
	if r := l.Resolve("list@example.test"); r.Status != Found {
		t.Fatalf("without the outside target: %+v", r)
	}
}

// The filter must recognize the same aliases as the edge, in every spelling:
// its test runs the same file (pklnx/nuntius#165, #166).
func TestRecipientSpellings(t *testing.T) {
	raw, err := os.ReadFile("testdata/recipient-spellings.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		About        string
		Domains      []Domain
		AliasDomains []AliasDomain `json:"alias_domains"`
		Mailboxes    []string
		Aliases      []struct {
			Address string
			Active  bool
		}
		Cases []struct{ Recipient, Alias string }
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&file); err != nil {
		t.Fatal(err)
	}
	// loader has an outside target only for the aliases that want selects.
	loader := func(t *testing.T, want func(string) bool) *Loader {
		f := newFixture(t)
		ids := map[string]int64{}
		for i := range file.Domains {
			file.Domains[i].GroupID = 1
			ids[file.Domains[i].Name] = file.Domains[i].ID
		}
		for i := range file.AliasDomains {
			file.AliasDomains[i].ID = int64(i + 1)
		}
		one := f.p.Mailboxes[0]
		f.p.Domains, f.p.AliasDomains, f.p.Mailboxes, f.p.Aliases, f.p.SendAs = file.Domains, file.AliasDomains, nil, nil, []SendAs{}
		for i, address := range file.Mailboxes {
			m := one
			local, domain, _ := strings.Cut(address, "@")
			m.ID, m.LocalPart, m.DomainID = int64(i+1), local, ids[domain]
			f.p.Mailboxes = append(f.p.Mailboxes, m)
		}
		for i, a := range file.Aliases {
			local, domain, _ := strings.Cut(a.Address, "@")
			f.p.Aliases = append(f.p.Aliases, Alias{int64(i + 1), ids[domain], &local, a.Active, []int64{1}})
			if want(a.Address) {
				f.p.ExternalTargets = append(f.p.ExternalTargets, ExternalTarget{int64(i + 1), "b@outside.test"})
			}
		}
		return loadFixture(t, f, newClock(fixtureTime))
	}
	for _, c := range file.Cases {
		t.Run(c.Recipient, func(t *testing.T) {
			// Exactly this alias answers: with its outside target the mail waits,
			// with those of all others it does not.
			asked := strings.TrimSuffix(c.Recipient, ".") // as Postfix and internal/edge do
			only := loader(t, func(alias string) bool { return alias == c.Alias }).Resolve(asked)
			others := loader(t, func(alias string) bool { return alias != c.Alias }).Resolve(asked)
			if (only.Status == Temporary) != (c.Alias != "") || others.Status == Temporary {
				t.Fatalf("want alias %q: %s with its outside target, %s with the others'", c.Alias, only.Status, others.Status)
			}
		})
	}
}

// Half of the edge's limit is rounded up: with a limit of 1 one mail still goes out.
func TestMailboxHourMax(t *testing.T) {
	for edge, want := range map[int]int{1: 1, 2: 1, 3: 2, 1999: 1000, 2000: 1000, MaxLimit: MaxLimit / 2} {
		if got := MailboxHourMax(edge); got != want {
			t.Errorf("half of %d is %d, want %d", edge, got, want)
		}
	}
}
