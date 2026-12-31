package edgereplica

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

const day = 24 * time.Hour

func reload(t *testing.T, l *Loader, f *fixture, g uint64) {
	t.Helper()
	f.renew(t, g, int64(g), fixtureTime)
	if err := l.Load(f.wire(t)); err != nil {
		t.Fatal(err)
	}
}

// Every way to write an alias is forwarded, and counts for the one alias.
func TestForwardAlias(t *testing.T) {
	f := sendingFixture(t)
	l := loadFixture(t, f, newClock(fixtureTime))
	for written, tail := range map[string]string{
		"list@example.test":           "#list@example.test.forward.invalid",
		"LIST@Example.TEST":           "#list@example.test.forward.invalid",
		"list+word@example.test":      "#list+word@example.test.forward.invalid",
		"List+a=b#c@example.test":     "#list+a=b#c@example.test.forward.invalid",
		"list@alias.test":             "#list@alias.test.forward.invalid",
		"list+Word+more@ALIAS.test":   "#list+word+more@alias.test.forward.invalid",
		"list+name+word@example.test": "#list+name+word@example.test.forward.invalid",
	} {
		want := []string{"b#outside.test" + tail, "name+word#outside.test" + tail, "one@example.test"}
		if r := l.ForwardAliases(written); r.Status != Found || !reflect.DeepEqual(r.Recipients, want) {
			t.Errorf("%s: %+v, want %q", written, r, want)
		}
		alias := Forward{Status: Found, Alias: "list@example.test", Ready: true, MailName: "mail.example.test"}
		if got := l.ForwardAlias(written); got != alias {
			t.Errorf("%s: %+v", written, got)
		}
		for i, second := range want[:2] {
			alias.Target = []string{"b@outside.test", "name+word@outside.test"}[i]
			for _, spelling := range []string{second, strings.ToUpper(second)} {
				if got, second := l.ForwardTarget(spelling); !second || got != alias {
					t.Errorf("%s: %+v %t", spelling, got, second)
				}
			}
		}
	}
	for _, other := range []string{"one@example.test", "nobody@outside.test", "inactive@example.test", "", "@", "list", "list@other.test"} {
		if got := l.ForwardAlias(other); got.Status != Absent {
			t.Errorf("%s: %+v", other, got)
		}
		if got, second := l.ForwardTarget(other); second || got.Status != Absent {
			t.Errorf("%s in the second pass: %+v %t", other, got, second)
		}
	}
	for _, wrong := range []string{
		"c#outside.test#list@example.test", "b#outside.test#one@example.test", "b#outside.test#inactive@example.test", "b#outside.test#",
		"b#outside.test", "#", "", "b", "one#example.test#list@example.test", "@outside.test#list@example.test", "b@outside.test", "b#outside.test#list@example.test#",
		"b#outside.test#\xff@example.test", "b#outside.test#list@\u00fc", "\x01", "b#outside.test#list\x00@example.test", "\u212a",
	} {
		if got, second := l.ForwardTarget(wrong + ".forward.invalid"); !second || got.Status != Absent {
			t.Errorf("%s: %+v %t", wrong, got, second)
		}
	}

	// Postfix of 0.2.0 asks `aliases`, and knows no second pass.
	if r := l.Aliases("list@example.test"); r.Status != Temporary || len(r.Recipients) != 0 {
		t.Errorf("for a Postfix without a second pass: %+v", r)
	}

	// A target that is taken away takes no more mail, also not what is on its way.
	f.p.ExternalTargets = f.p.ExternalTargets[1:]
	reload(t, l, &f, 2)
	if got, _ := l.ForwardTarget("b#outside.test#list@example.test.forward.invalid"); got.Status != Absent {
		t.Errorf("a target that is gone: %+v", got)
	}
	if got, _ := l.ForwardTarget("name+word#outside.test#list@example.test.forward.invalid"); got.Status != Found {
		t.Errorf("the target that stays: %+v", got)
	}
	if got, second := newLoader(t, f).ForwardTarget("x.forward.invalid"); !second || got.Status != Temporary {
		t.Errorf("without a replica: %+v %t", got, second)
	}
	if got := newLoader(t, f).ForwardAlias("list@example.test"); got.Status != Temporary {
		t.Errorf("without a replica: %+v", got)
	}
}

func upperASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' {
			return r - ('a' - 'A')
		}
		return r
	}, s)
}

func newLoader(t *testing.T, f fixture) *Loader {
	t.Helper()
	l, err := NewLoader(f.id, newClock(fixtureTime))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// The whole alias waits, with its targets here, while something is missing.
func TestForwardNotReady(t *testing.T) {
	for name, change := range map[string]func(*Payload){
		"sending is off": func(p *Payload) { p.Domains[0].Sending = false },
		"no key":         func(p *Payload) { p.Role.SRSKeys = []string{} },
		"no mail name":   func(p *Payload) { p.MailName = "" },
	} {
		t.Run(name, func(t *testing.T) {
			f := sendingFixture(t)
			change(&f.p)
			l := loadFixture(t, f, newClock(fixtureTime))
			// The alias domain has a switch of its own. The domain of the alias decides.
			for _, written := range []string{"list@example.test", "list+word@example.test", "list@alias.test"} {
				if r := l.ForwardAliases(written); r.Status != Temporary || len(r.Recipients) != 0 {
					t.Errorf("%s: %+v", written, r)
				}
				if got := l.ForwardAlias(written); got.Status != Found || got.Ready {
					t.Errorf("%s: %+v", written, got)
				}
				if got, _ := l.ForwardTarget("b#outside.test#" + written + forwardSuffix); got.Status != Found || got.Ready {
					t.Errorf("%s in the second pass: %+v", written, got)
				}
			}
			if r, outside := l.UserAliases("list@example.test"); r.Status != Found || outside != 2 {
				t.Errorf("the mail of a user: %+v, %d outside", r, outside)
			}
			if r := l.ForwardAliases("one+word@example.test"); r.Status != Found {
				t.Errorf("an address here: %+v", r)
			}
		})
	}
	f := sendingFixture(t)
	f.p.AliasDomains[0].Sending = false
	if got := loadFixture(t, f, newClock(fixtureTime)).ForwardAlias("list@alias.test"); !got.Ready {
		t.Errorf("sending is off only for the alias domain: %+v", got)
	}
}

func TestReturnAddress(t *testing.T) {
	f := sendingFixture(t)
	clock := newClock(fixtureTime)
	l := loadFixture(t, f, clock)
	for _, c := range []struct{ sender, back string }{
		{"x@second.test", ""},
		{"Xaver.Big@Second.TEST", ""},
		{"a=b=c@second.test", ""},
		{"a#b+c!d@second.test", ""},
		{"SRS0=ab=cd=third.test=x@second.test", ""}, // of another server: packed again
		{"SRS1=ab=second.test==cd=ef=third.test=x@second.test", ""},
		{`"a b"@second.test`, ""},
		{`"a\"b\\c@d"@second.test`, ""},
		{`"plain"@second.test`, "plain@second.test"},
		{`"a..b"@second.test`, ""},
		{`"Kim."@second.test`, ""},
		{`".kim"@second.test`, ""},
		{"a%b@second.test", ""},
		{"a!b@second.test", ""},
		{"=x@second.test", ""},
		{"list@example.test", ""},
		{"postmaster@mail.example.test", ""},
		{"SRS0=ab=cd=third.test=x@mail.example.test", ""}, // looks like ours, and is not
	} {
		if c.back == "" {
			c.back = c.sender
		}
		out, status := l.ForwardSender(c.sender)
		if status != Found || !strings.HasSuffix(out, "@mail.example.test") || !strings.HasPrefix(out, "SRS0=") || strings.ContainsAny(out, `"\%! `) || strings.Contains(out, "..") || strings.Contains(out, ".@") {
			t.Errorf("%s: %q, %s", c.sender, out, status)
			continue
		}
		if again, status := l.ForwardSender(out); status != Absent {
			t.Errorf("%s changes again: %q, %s", out, again, status)
		}
		if back, form, status := l.ReturnAddress(out); back != c.back || !form || status != Found {
			t.Errorf("%s: back to %q, %t, %s", out, back, form, status)
		}
		// Servers on the way can change capitals.
		for _, changed := range []string{lowerASCII(out), upperASCII(out)} {
			if back, _, status := l.ReturnAddress(changed); !strings.EqualFold(back, c.back) || status != Found {
				t.Errorf("%s: back to %q, %s", changed, back, status)
			}
		}
		for _, lookup := range []func(string) Result{l.ForwardAliases, func(a string) Result { r, _ := l.UserAliases(a); return r }} {
			if r := lookup(out); r.Status != Found || !reflect.DeepEqual(r.Recipients, []string{c.back}) {
				t.Errorf("the alias map has for %s: %+v", out, r)
			}
		}
	}
	for _, none := range []string{"@second.test", `""@second.test`, "m\u00fcller@second.test", "x@m\u00fcller.test", "x\xff@second.test", "x\x01@second.test", "x\x7f@second.test", "SRS0=\xff@mail.example.test", "x@[192.0.2.1]", "x@second..test"} {
		if out, status := l.ForwardSender(none); out != "<>" || status != Found {
			t.Errorf("%q: %q, %s", none, out, status)
		}
	}
	for _, same := range []string{"x", "", "@mail.example.test"} {
		if out, status := l.ForwardSender(same); status != Absent {
			t.Errorf("%q: %q, %s", same, out, status)
		}
	}

	good, _ := l.ForwardSender("x@second.test")
	part := strings.SplitN(strings.TrimSuffix(good, "@mail.example.test"), "=", 5)
	if len(part[1]) != 12 {
		t.Fatalf("the check of %s has %d characters", good, len(part[1]))
	}
	join := func(p ...string) string { return strings.Join(p, "=") + "@mail.example.test" }
	other := "a"
	if part[1][0] == 'a' {
		other = "b"
	}
	for name, wrong := range map[string]string{
		"another check":                   join("SRS0", other+part[1][1:], part[2], part[3], part[4]),
		"a short check":                   join("SRS0", part[1][:4], part[2], part[3], part[4]),
		"no check":                        join("SRS0", "", part[2], part[3], part[4]),
		"another day":                     join("SRS0", part[1], returnDay(fixtureTime, 1), part[3], part[4]),
		"no day":                          join("SRS0", part[1], "", part[3], part[4]),
		"another domain":                  join("SRS0", part[1], part[2], "third.test", part[4]),
		"another name":                    join("SRS0", part[1], part[2], part[3], "y"),
		"no name":                         join("SRS0", part[1], part[2], part[3], ""),
		"a signed one with no name":       join("SRS0", l.current.returnCheck(f.p.Role.SRSKeys[0], part[2], part[3], ""), part[2], part[3], ""),
		"a signed one with an empty code": join("SRS0", l.current.returnCheck(f.p.Role.SRSKeys[0], part[2], part[3], "="), part[2], part[3], "="),
		"a part is missing":               join("SRS0", part[1], part[2], part[3]),
		"nothing":                         "SRS0=@mail.example.test",
		// The parts together are the same text.
		"moved":    join("SRS0", part[1], part[2], part[3]+"=x", ""),
		"moved =":  join("SRS0", part[1], part[2], "second", "test=x"),
		"moved @":  join("SRS0", part[1], part[2], "second.te", "stx"),
		"unquoted": `"SRS0=` + part[1] + `"@mail.example.test`,
	} {
		if back, form, status := l.ReturnAddress(wrong); !form || status != Absent {
			t.Errorf("%s, %s: %q, %t, %s", name, wrong, back, form, status)
		}
		if r := l.ForwardAliases(wrong); r.Status != Absent {
			t.Errorf("the alias map has for %s: %+v", wrong, r)
		}
	}
	// Our own check does not help an address that we would write in another way.
	for _, name := range []string{"a..b", "a.", ".a", "a b", `a"b`, "a@b"} {
		signed := "SRS0=" + l.current.returnCheck(f.p.Role.SRSKeys[0], part[2], part[3], name) + "=" + part[2] + "=" + part[3] + "=" + name
		for _, wrong := range []string{signed + "@mail.example.test", quote(signed) + "@mail.example.test"} {
			if back, form, status := l.ReturnAddress(wrong); !form || status != Absent {
				t.Errorf("%s: %q, %t, %s", wrong, back, form, status)
			}
			if r := l.ForwardAliases(wrong); r.Status != Absent {
				t.Errorf("the alias map has for %s: %+v", wrong, r)
			}
		}
	}
	for _, wrong := range []string{`"` + strings.Replace(good, "@", `"@`, 1), join("SRS0", l.current.returnCheck(f.p.Role.SRSKeys[0], part[2], part[3], "=1"), part[2], part[3], "=1")} {
		if back, form, status := l.ReturnAddress(wrong); !form || status != Absent {
			t.Errorf("%s: %q, %t, %s", wrong, back, form, status)
		}
	}
	for _, not := range []string{strings.Replace(good, "SRS0", "SRS1", 1), strings.Replace(good, "mail.", "", 1), "postmaster@mail.example.test", "SRS0", "", "one@example.test"} {
		if back, form, status := l.ReturnAddress(not); form || status != Absent {
			t.Errorf("%s: %q, %t, %s", not, back, form, status)
		}
	}
	for name, want := range map[string]Status{"mail.example.test": Found, "MAIL.example.test": Found, "example.test": Found, "test": Absent, "other.test": Absent} {
		if r := l.Domain(name); r.Status != want {
			t.Errorf("domain %s: %s", name, r.Status)
		}
	}

	// It is good for 21 days, and one day before for an edge whose clock is behind.
	for age, want := range map[time.Duration]Status{-2 * day: Absent, -day: Found, 0: Found, 21 * day: Found, 22 * day: Absent, 500 * day: Absent} {
		clock.mu.Lock()
		clock.now = fixtureTime.Add(age)
		clock.mu.Unlock()
		if _, form, status := l.ReturnAddress(good); !form || status != want {
			t.Errorf("after %s: %s", age, status)
		}
	}
}

// Both keys check, and the first one signs.
func TestReturnKeys(t *testing.T) {
	f := sendingFixture(t)
	l := loadFixture(t, f, newClock(fixtureTime))
	first, _ := l.ForwardSender("x@second.test")
	old := f.p.Role.SRSKeys[0]
	set := func(g uint64, name string, keys ...string) {
		f.p.MailName, f.p.Role.SRSKeys = name, append([]string{}, keys...)
		reload(t, l, &f, g)
	}
	check := func(step string, want Status) {
		t.Helper()
		if _, form, status := l.ReturnAddress(first); !form || status != want {
			t.Errorf("%s: %t, %s", step, form, status)
		}
	}
	const name = "mail.example.test"
	set(2, name, testKey(t), old)
	check("one new key", Found)
	if second, _ := l.ForwardSender("x@second.test"); second == first {
		t.Error("the new key does not sign")
	}
	set(3, name, testKey(t), testKey(t))
	check("two new keys", Absent)
	set(4, name)
	check("no key", Temporary)
	if out, status := l.ForwardSender("x@second.test"); status != Temporary {
		t.Errorf("without a key: %q, %s", out, status)
	}
	if r := l.ForwardAliases(first); r.Status != Temporary {
		t.Errorf("the alias map without a key: %+v", r)
	}
	// The mail name is signed too.
	set(5, "mx.example.test", old)
	if _, _, status := l.ReturnAddress(strings.Replace(first, "@mail.", "@mx.", 1)); status != Absent {
		t.Errorf("under another mail name: %s", status)
	}
	set(6, "", old)
	if out, status := l.ForwardSender("x@second.test"); status != Temporary {
		t.Errorf("without a mail name: %q, %s", out, status)
	}
	if _, form, status := l.ReturnAddress(first); form || status != Absent {
		t.Errorf("without a mail name: %t, %s", form, status)
	}
	empty := newLoader(t, f)
	if _, _, status := empty.ReturnAddress(first); status != Temporary {
		t.Errorf("without a replica: %s", status)
	}
	if _, status := empty.ForwardSender("x@second.test"); status != Temporary {
		t.Errorf("without a replica: %s", status)
	}
}

// A sender whose return address would be too long is left out.
func TestReturnAddressLength(t *testing.T) {
	l := loadFixture(t, sendingFixture(t), newClock(fixtureTime))
	domain := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".test"
	short, _ := l.ForwardSender("x@" + domain)
	room := maxPath - len(short)
	longest, status := l.ForwardSender("x" + strings.Repeat("y", room) + "@" + domain)
	if len(longest) != maxPath || status != Found {
		t.Fatalf("%q (%d), %s", longest, len(longest), status)
	}
	if out, status := l.ForwardSender("xx" + strings.Repeat("y", room) + "@" + domain); out != "<>" || status != Found {
		t.Fatalf("%q, %s", out, status)
	}
}
