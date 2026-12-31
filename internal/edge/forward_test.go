package edge

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
)

// forwardFixture has the aliases "away" (to two targets outside), "both" (to one here and
// one outside) and "other" in a second domain, and can forward for example.test.
func forwardFixture(t *testing.T) (*edgeFixture, *bytes.Buffer) {
	t.Helper()
	f := newFixture(t)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	f.p.Aliases = append(f.p.Aliases,
		edgereplica.Alias{ID: 5, DomainID: 1, LocalPart: pointer("away"), Active: true, Targets: []int64{}},
		edgereplica.Alias{ID: 6, DomainID: 1, LocalPart: pointer("both"), Active: true, Targets: []int64{1}},
		edgereplica.Alias{ID: 7, DomainID: 2, LocalPart: pointer("off"), Active: true, Targets: []int64{}})
	f.p.ExternalTargets = []edgereplica.ExternalTarget{{AliasID: 5, Address: "a@outside.test"}, {AliasID: 5, Address: "b@outside.test"}, {AliasID: 6, Address: "c@outside.test"}, {AliasID: 7, Address: "d@outside.test"}}
	f.p.Domains[0].Sending = true
	f.p.MailName, f.p.Role.SRSKeys = "mail.example.test", []string{base64.RawURLEncoding.EncodeToString(key)}
	f.publish(t, 2, f.clock.Now())
	log := &bytes.Buffer{}
	f.s.log = slog.New(slog.NewTextHandler(log, nil))
	return f, log
}

// rcpt asks as the port that such a recipient comes to.
func (f *edgeFixture) rcpt(login, from, to string) string {
	port := "25"
	if login != "" {
		port = "587"
	} else if strings.Contains(strings.ToLower(to), ".forward.invalid") {
		port = secondPassPort
	}
	return f.ask(port, login, from, to)
}

func (f *edgeFixture) ask(port, login, from, to string) string {
	return f.s.answerPolicy(policyQuestion{state: "RCPT", port: port, login: login, sender: from, recipient: to, instance: "1"}, &policyMail{})
}

func (f *edgeFixture) wants(t *testing.T, login, from, to, want string) {
	t.Helper()
	if got := f.rcpt(login, from, to); got != want {
		t.Fatalf("login %q, from %q to %q: %q, want %q", login, from, to, got, want)
	}
}

const header = "PREPEND X-Nuntius-Forwarded: mail.example.test"

func TestForwardPolicy(t *testing.T) {
	f, _ := forwardFixture(t)
	login := f.name(0)
	good, status := f.l.ForwardSender("x@second.test")
	if status != edgereplica.Found {
		t.Fatal(status)
	}
	wrong := strings.Replace(good, "second", "third", 1)
	const second = "a#outside.test#away@example.test.forward.invalid"
	for _, c := range []struct{ what, login, from, to, want string }{
		{"to an alias outside", "", "x@second.test", "away@example.test", "DUNNO"},
		{"to one here and outside", "", "", "Both+word@alias.test.", "DUNNO"},
		{"to an alias here", "", "x@second.test", "list@example.test", "DUNNO"},
		{"to nobody", "", "x@second.test", "nobody@outside.test", "DUNNO"},
		{"sending off for the domain of the alias", "", "x@second.test", "off@other.test", policyNotNow},
		{"the same with a route", "", "x@second.test", "@second.test:off@other.test", policyNotNow},

		{"second pass", "", "x@second.test", second, policyYes},
		{"second pass, another spelling", "", "", "A#Outside.test#away+word@ALIAS.test.Forward.Invalid", policyYes},
		{"second pass, sending off", "", "", "d#outside.test#off@other.test.forward.invalid", policyNotNow},
		{"second pass, a target of another alias", "", "", "c#outside.test#away@example.test.forward.invalid", policyNoTarget},
		{"second pass, a made-up alias", "", "", "x#third.test#nobody@nowhere.test.forward.invalid", policyNoTarget},
		{"second pass, a target here", "", "", "one#example.test#both@example.test.forward.invalid", policyNoTarget},
		{"with a login", login, "one@example.test", second, policyNoAddress},
		{"with a login, capitals and a dot", login, "one@example.test", strings.ToUpper(second) + ".", policyNoAddress},
		{"with a login and a route", login, "one@example.test", "@second.test:" + second, policyNoAddress},
		{"with a login, a made-up alias", login, "one@example.test", "x@forward.invalid.forward.invalid", policyNoAddress},

		{"a notice", "", "", good, "DUNNO"},
		{"a notice, in capitals, with a dot", "", "", strings.ToUpper(good) + ".", "DUNNO"},
		{"a mail to a return address", "", "x@second.test", good, policyOnlyNotices},
		{"the same with a route", "", "x@second.test", "@second.test:" + good, policyOnlyNotices},
		{"with a login to a return address", login, "one@example.test", good, policyOnlyNotices},
		{"with a login and no sender", login, "", good, policyOnlyNotices},
		{"a wrong return address: the map refuses it", "", "", wrong, "DUNNO"},
	} {
		if got := f.rcpt(c.login, c.from, c.to); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
	if n := f.s.notices.edge.last(minutesOfHour, 0); n != 2 {
		t.Errorf("%d notices counted, want 2: wrong addresses count too, or good ones do not", n)
	}
	if n := f.s.forwards.edge.last(minutesOfHour, 0); n != 2 {
		t.Errorf("%d forwards counted, want 2: port 25 counts too, or the second pass does not", n)
	}

	// Whatever stands before the internal domain, and nothing else on the inner port.
	for _, odd := range []string{"", "x", "a#outside.test#\u00fc@example.test", "a#outside.test#away@example.test\x01", "\xff#outside.test#away@example.test", "a#outside.test#\xff@b", "a#outside.test#\x7f@b", "\u212a", strings.Repeat("x", 300)} {
		for _, dot := range []string{"", "."} {
			to := odd + ".Forward.INVALID" + dot
			if got := f.ask(secondPassPort, "", "", to); got != policyNoTarget {
				t.Errorf("%q in the second pass: %q", to, got)
			}
			if got := f.ask("25", "", "", to); got != policyNoAddress {
				t.Errorf("%q on port 25: %q", to, got)
			}
			for _, port := range []string{"465", "587"} {
				if got := f.ask(port, login, "one@example.test", to); got != policyNoAddress {
					t.Errorf("%q on port %s: %q", to, port, got)
				}
			}
		}
	}
	if got := f.ask("25", "", "", second); got != policyNoAddress {
		t.Errorf("the second pass on port 25: %q", got)
	}
	if got := f.ask(secondPassPort, login, "", second); got != policyNoAddress {
		t.Errorf("a login in the second pass: %q", got)
	}
	for _, to := range []string{"away@example.test", "one@example.test", "x@outside.test", good, "x@forward.invalid", "\xff@example.test", "\xff", "@"} {
		if got := f.ask(secondPassPort, "", "", to); got != policyNoAddress {
			t.Errorf("%q in the second pass: %q", to, got)
		}
	}

	// The header comes before the text, from the mail that had the recipient.
	var mail policyMail
	for i, c := range []struct{ state, instance, to, want string }{
		{"DATA", "1", "", policyUnavailable},
		{"RCPT", "1", second, policyYes},
		{"DATA", "1", "", header},
		{"DATA", "2", "", policyUnavailable},
		{"RCPT", "2", "b#outside.test#both@example.test.forward.invalid", policyNoTarget},
		{"DATA", "2", "", policyUnavailable},
	} {
		q := policyQuestion{state: c.state, port: secondPassPort, recipient: c.to, instance: c.instance, recipients: 1}
		if got := f.s.answerPolicy(q, &mail); got != c.want {
			t.Errorf("question %d: %q, want %q", i, got, c.want)
		}
	}

	for what, change := range map[string]func(){
		"no key":       func() { f.p.Role.SRSKeys = []string{} },
		"no mail name": func() { f.p.MailName = "" },
	} {
		old := f.p
		change()
		f.publish(t, f.l.Receipt().Generation+1, f.clock.Now())
		f.wants(t, "", "x@second.test", "away@example.test", policyNotNow)
		f.wants(t, "", "x@second.test", second, policyNotNow)
		f.wants(t, "", "x@second.test", "list@example.test", "DUNNO")
		if what == "no key" {
			f.wants(t, "", "", good, policyUnavailable)
		}
		f.p = old
	}
	f.l.Close()
	if got := f.s.forwardLookup(f.l, policyQuestion{port: secondPassPort, recipient: second}, &policyMail{}); got != policyUnavailable {
		t.Errorf("without a replica between the two looks: %q", got)
	}
	f.s.loader.Store(nil)
	for _, to := range []string{"away@example.test", second, good, "one@example.test"} {
		f.wants(t, "", "", to, policyUnavailable)
	}
}

// The data get too old between the first look at them and the last.
func TestForwardExpires(t *testing.T) {
	f, _ := forwardFixture(t)
	good, _ := f.l.ForwardSender("x@second.test")
	now, deadline := f.clock.Now(), f.l.Receipt().StoreDeadline
	g := f.l.Receipt().Generation
	for to, want := range map[string]string{"away@example.test": "DUNNO", "a#outside.test#away@example.test.forward.invalid": policyYes, good: "DUNNO"} {
		f.clock.jump(1000, deadline)
		f.wants(t, "", "", to, want)
		looks := 1000 - f.clock.looks
		f.clock.jump(0, now)
		for n := 1; n <= looks; n++ {
			f.clock.jump(n, deadline)
			if got := f.rcpt("", "", to); got != policyUnavailable {
				t.Errorf("%s expired at look %d of %d: %q", to, n, looks, got)
			}
			f.clock.set(now)
			g++
			f.publish(t, g, now)
		}
	}
}

// The limits count by the alias itself, and port 25 puts mail off only if there is no
// room at all.
func TestForwardLimits(t *testing.T) {
	f, log := forwardFixture(t)
	f.s.forwards = newLimited(3, 5, 7)
	start := f.clock.Now()
	at := func(d time.Duration) { f.clock.set(start.Add(d)) }
	to := func(target, alias string) string { return target + "#outside.test#" + alias + ".forward.invalid" }
	port25 := func(alias, want string) { t.Helper(); f.wants(t, "", "x@second.test", alias, want) }
	pass := func(target, alias, want string) {
		t.Helper()
		f.wants(t, "", "x@second.test", to(target, alias), want)
	}

	pass("a", "away+1@example.test", policyYes)
	pass("b", "away+2@alias.test", policyYes)
	port25("away+3@example.test", "DUNNO") // room for one of its two targets
	pass("a", "Away+4@example.test", policyYes)
	pass("b", "away@example.test", policyNotNow)
	pass("b", "away+5@example.test", policyNotNow)
	for _, alias := range []string{"away@example.test", "AWAY+6@example.test", "away+7@alias.test"} {
		port25(alias, policyNotNow)
	}
	port25("both@example.test", "DUNNO")
	if got := log.String(); strings.Count(got, "level=WARN") != 1 || !strings.Contains(got, `msg="limit for forwarded mail reached" alias=away@example.test limit=hour`) {
		t.Errorf("log at the hour's limit of one alias:\n%s", got)
	}
	// The edge's hour: 3 of this alias and 4 of the other are 7.
	pass("c", "both@example.test", policyYes)
	at(59 * time.Minute)
	pass("c", "both@example.test", policyYes)
	at(time.Hour)
	pass("a", "away@example.test", policyYes)
	pass("a", "away@example.test", policyYes)
	pass("a", "away@example.test", policyNotNow) // the day of the alias
	port25("away@example.test", policyNotNow)
	at(24*time.Hour + time.Minute)
	pass("a", "away@example.test", policyYes)

	f.s.forwards = newLimited(3, 5, 4)
	log.Reset()
	for range 3 {
		pass("a", "away@example.test", policyYes)
	}
	pass("c", "both@example.test", policyYes)
	pass("c", "both@example.test", policyNotNow)
	port25("both@example.test", policyNotNow)
	port25("list@example.test", "DUNNO") // an alias here does not count
	if got := log.String(); strings.Count(got, "level=WARN") != 1 || !strings.Contains(got, "limit=edge") {
		t.Errorf("log at the edge's limit:\n%s", got)
	}
	// The users have their own numbers.
	if n := f.s.sending.edge.last(minutesOfHour, int(f.s.elapsed()/time.Minute)); n != 0 {
		t.Errorf("%d recipients counted for the users", n)
	}
	if got := f.s.policyAnswer(f.name(0), 1); got != "DUNNO" {
		t.Errorf("a user while forwards are at their limit: %q", got)
	}
}

// One mail names an alias at most twice on port 25, and in the second pass a target counts
// once for a mail.
func TestForwardNames(t *testing.T) {
	f, _ := forwardFixture(t)
	var mail policyMail
	asks := func(instance, login, to, want string) {
		t.Helper()
		q := policyQuestion{state: "RCPT", login: login, sender: "one@example.test", recipient: to, instance: instance}
		if strings.HasSuffix(to, ".forward.invalid") {
			q.port = secondPassPort
		}
		if got := f.s.answerPolicy(q, &mail); got != want {
			t.Errorf("mail %s to %s: %q, want %q", instance, to, got, want)
		}
	}
	for _, instance := range []string{"1", "2"} { // two mails of one session
		asks(instance, "", "off@other.test", policyNotNow)
		asks(instance, "", "away@example.test", "DUNNO")
		asks(instance, "", "Away+1@alias.test", "DUNNO")
		asks(instance, "", "away+2@example.test", policyNotNow)
		asks(instance, "", "@second.test:away@example.test.", policyNotNow)
		asks(instance, "", "both@example.test", "DUNNO") // another alias
		for i := range 30 {
			asks(instance, "", fmt.Sprintf("one+%d@example.test", i), "DUNNO")
			asks(instance, "", fmt.Sprintf("list+%d@example.test", i), "DUNNO")
		}
		if want := map[string]int{"away@example.test": 2, "both@example.test": 1}; !maps.Equal(mail.named, want) {
			t.Errorf("remembered of mail %s: %v, want %v", instance, mail.named, want)
		}
	}
	for i := range 5 {
		asks("user", f.name(0), fmt.Sprintf("away+%d@example.test", i), "DUNNO")
	}
	if len(mail.named) != 0 || mail.more != 5 {
		t.Errorf("a user's mail: %v, %d more", mail.named, mail.more)
	}

	f.s.forwards = newLimited(3, 5, 7)
	for i := range 10 {
		for _, target := range []string{"a", "b"} {
			asks("second", "", fmt.Sprintf("%s#outside.test#away+%d@example.test.forward.invalid", target, i), policyYes)
		}
	}
	if n := f.s.forwards.edge.last(minutesOfHour, 0); n != 2 {
		t.Errorf("%d counted for two targets, want 2", n)
	}
	asks("next", "", "a#outside.test#away@example.test.forward.invalid", policyYes)
	asks("next", "", "b#outside.test#away@example.test.forward.invalid", policyNotNow)
	asks("next", "", "b#outside.test#away+1@example.test.forward.invalid", policyNotNow)
	asks("next", "", "a#outside.test#away+1@example.test.forward.invalid", policyYes)
}

// A mail to a return address has this one recipient, on port 25.
func TestReturnAddressAlone(t *testing.T) {
	f, _ := forwardFixture(t)
	good, _ := f.l.ForwardSender("x@second.test")
	const box, alias, nobody = "one@example.test", "away@example.test", "nobody@other.test"
	var mail policyMail
	instance := 0
	sender := ""
	rcpt := func(to, want string) {
		t.Helper()
		if got := f.s.answerPolicy(policyQuestion{state: "RCPT", port: "25", sender: sender, recipient: to, instance: fmt.Sprint(instance)}, &mail); got != want {
			t.Errorf("mail %d to %s: %q, want %q", instance, to, got, want)
		}
	}
	data := func(recipients int, want string) {
		t.Helper()
		if got := f.s.answerPolicy(policyQuestion{state: "DATA", port: "25", instance: fmt.Sprint(instance), recipients: recipients}, &mail); got != want {
			t.Errorf("the text of mail %d to %d: %q, want %q", instance, recipients, got, want)
		}
	}
	// Two sessions, and more mails in each.
	for range 2 {
		mail = policyMail{}
		instance++
		rcpt(good, "DUNNO")
		for _, to := range []string{box, alias, good, nobody} {
			rcpt(to, policyAlone)
		}
		data(1, "DUNNO")
		data(2, policyAgain)
		instance++
		for _, to := range []string{box, "one+word@alias.test", alias, "both@example.test", "list@example.test"} {
			rcpt(to, "DUNNO")
		}
		rcpt(good, policyAlone)
		rcpt(nobody, "DUNNO") // Postfix refuses it, so it does not count
		data(5, "DUNNO")
		data(6, policyAgain)
		data(4, policyAgain)
		instance++
		rcpt(nobody, "DUNNO")
		rcpt(strings.Replace(good, "=x@", "=y@", 1), "DUNNO")
		rcpt(good, "DUNNO")
		data(1, "DUNNO")
	}
	if n := f.s.notices.edge.last(minutesOfHour, 0); n != 4 {
		t.Errorf("%d notices counted, want 4: one that waits counts too", n)
	}
	// The connection is new in the middle of a mail.
	instance++
	rcpt(good, "DUNNO")
	mail = policyMail{}
	rcpt(box, "DUNNO")
	data(2, policyAgain)
	mail = policyMail{}
	data(2, policyAgain)
	data(1, "DUNNO")
	// What it knows of the mail before does not count.
	rcpt(box, "DUNNO")
	rcpt(alias, "DUNNO")
	instance++
	data(2, policyAgain)
	// With another sender it is no notice: it is refused for good, and the others go on.
	instance++
	sender = "x@third.test"
	rcpt(box, "DUNNO")
	rcpt(good, policyOnlyNotices)
	rcpt(alias, "DUNNO")
	data(2, "DUNNO")
}

func TestNoticeLimits(t *testing.T) {
	f, log := forwardFixture(t)
	f.s.notices = newLimited(2, 100, 5)
	notice := func(first, want string) {
		t.Helper()
		to, _ := f.l.ForwardSender(first)
		f.wants(t, "", "", to, want)
	}
	good, _ := f.l.ForwardSender("x@second.test")
	for range 10 { // these use up nothing
		f.wants(t, "", "", strings.Replace(good, "=x@", "=y@", 1), "DUNNO")
		f.wants(t, "", "y@second.test", good, policyOnlyNotices)
	}
	notice("x@second.test", "DUNNO")
	f.wants(t, "", "", strings.ToUpper(good), "DUNNO")
	notice("x@second.test", policyNoticesFull)
	notice("y@second.test", "DUNNO")
	notice("y@second.test", "DUNNO")
	notice("y@second.test", policyNoticesFull)
	notice("z@second.test", "DUNNO")
	notice("w@second.test", policyNoticesFull)
	if got := log.String(); strings.Count(got, "level=WARN") != 3 || strings.Contains(got, "second.test") {
		t.Errorf("log:\n%s", got)
	}
	f.clock.set(f.clock.Now().Add(time.Hour))
	notice("w@second.test", "DUNNO")
}

func TestForwardLimitNumbers(t *testing.T) {
	s := newService(nil, "172.30.1.2")
	if f, n := &s.forwards, &s.notices; f.hour != 200 || f.day != 1000 || f.all != 2000 || n.hour != 20 || n.all != 200 {
		t.Errorf("forwards %d %d %d, notices %d %d", f.hour, f.day, f.all, n.hour, n.all)
	}
}
