package edge

import (
	"crypto/rand"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
)

// name is the current login name of mailbox i of the fixture.
func (f *edgeFixture) name(i int) string {
	m := f.p.Mailboxes[i]
	for _, d := range f.p.Domains {
		if d.ID == m.DomainID {
			return f.s.smtpName(m.LocalPart+"@"+d.Name, m.PasswordHash)
		}
	}
	return ""
}

func TestSMTPName(t *testing.T) {
	f := newFixture(t)
	const address, hash = "one@example.test", "stored"
	name := f.s.smtpName(address, hash)
	if !regexp.MustCompile(`^[0-9a-f]{8}/one@example\.test$`).MatchString(name) {
		t.Fatalf("name %q", name)
	}
	if f.s.smtpName(address, hash) != name {
		t.Error("the same mailbox and password have two names")
	}
	prefix := func(name string) string { p, _, _ := strings.Cut(name, "/"); return p }
	for what, other := range map[string]string{
		"password": f.s.smtpName(address, hash+"x"),
		"address":  f.s.smtpName("two@example.test", hash),
		"key":      newService(f.clock, f.id.EdgeGateIP).smtpName(address, hash),
	} {
		if prefix(other) == prefix(name) {
			t.Errorf("another %s has the same prefix", what)
		}
	}
}

// Every way in which a session can lose its right to send ends it, and what only
// nobody can tell right now does not.
func TestSMTPSessionMap(t *testing.T) {
	const temporary = "TEMP unavailable"
	for what, tc := range map[string]struct {
		change func(*edgeFixture)
		want   string
	}{
		"new data, nothing changed here": {func(f *edgeFixture) { f.p.Mailboxes[2].State = "disabled" }, "OK DUNNO"},
		"new password":                   {func(f *edgeFixture) { f.p.Mailboxes[0].PasswordHash = storedHash(rand.Text()) }, "OK " + sessionEnds},
		"locked":                         {func(f *edgeFixture) { f.p.Mailboxes[0].State = "disabled" }, "OK " + sessionEnds},
		"without SMTP":                   {func(f *edgeFixture) { f.p.Mailboxes[0].SMTP = false }, "OK " + sessionEnds},
		"renamed":                        {func(f *edgeFixture) { f.p.Mailboxes[0].LocalPart = "new" }, "OK " + sessionEnds},
		"inactive domain":                {func(f *edgeFixture) { f.p.Domains[0].Active = false }, "OK " + sessionEnds},
		"restart":                        {func(f *edgeFixture) { f.s.nameKey[0]++ }, "OK " + sessionEnds},
		"store without a route":          {func(f *edgeFixture) { f.p.Stores[0].State = "joining" }, temporary},
		"locked, store without a route": {func(f *edgeFixture) {
			f.p.Mailboxes[0].State, f.p.Stores[0].State = "disabled", "joining"
		}, "OK " + sessionEnds},
	} {
		t.Run(what, func(t *testing.T) {
			f := newFixture(t)
			c := dialMap(t, mapSocket(t, f.s))
			name := f.name(0)
			if got := mapRequest(t, c, "smtp_session "+name); got != "OK DUNNO" {
				t.Fatalf("a current name: %q", got)
			}
			tc.change(f)
			f.publish(t, 2, f.clock.Now())
			if got := mapRequest(t, c, "smtp_session "+name); got != tc.want {
				t.Fatalf("%q, want %q", got, tc.want)
			}
		})
	}
	f := newFixture(t)
	c := dialMap(t, mapSocket(t, f.s))
	name := f.name(0)
	for _, other := range []string{"one@example.test", "/one@example.test", "00000000/one@example.test", name[1:], "x" + name, "/" + name, name + "/", strings.ToUpper(name), f.name(1), name[:9] + "other@other.test", name[:9]} {
		if got := mapRequest(t, c, "smtp_session "+other); got != "OK "+sessionEnds {
			t.Errorf("%q: %q", other, got)
		}
	}
	// Without usable data even a wrong name is only put off.
	f.clock.set(f.l.Receipt().StoreDeadline)
	for _, any := range []string{name, "one@example.test"} {
		if got := mapRequest(t, c, "smtp_session "+any); got != temporary {
			t.Errorf("%q past the deadline: %q", any, got)
		}
	}
}

// The data can expire at any moment of a question: a right name never gets the
// answer that ends the session.
func TestSMTPSessionExpiresMeanwhile(t *testing.T) {
	f := newFixture(t)
	name, now, deadline := f.name(0), f.clock.Now(), f.l.Receipt().StoreDeadline
	for n := 1; ; n++ {
		if n > 1 {
			f.publish(t, uint64(n), now)
		}
		f.clock.jump(n, deadline)
		got := f.s.mapReply([]byte("smtp_session " + name))
		if f.clock.jump(0, now) {
			if n < 3 || got != "OK DUNNO" {
				t.Fatalf("after %d looks at the clock: %q", n, got)
			}
			return
		}
		if got != "TEMP unavailable" {
			t.Fatalf("expired at look %d: %q", n, got)
		}
		f.clock.set(now)
	}
}

// An address with several owners: one of them who cannot log in does not take
// it away from the others.
func TestSenderLoginsOwners(t *testing.T) {
	const locked, away = 1, 2
	for what, tc := range map[string]struct {
		first, second int
		want          func(*edgeFixture) string
	}{
		"both current":          {0, 0, func(f *edgeFixture) string { return "OK " + f.name(0) + "," + f.name(3) }},
		"one locked":            {locked, 0, func(f *edgeFixture) string { return "OK " + f.name(3) }},
		"one without a route":   {away, 0, func(f *edgeFixture) string { return "OK " + f.name(3) }},
		"both locked":           {locked, locked, func(*edgeFixture) string { return "NOTFOUND" }},
		"both without a route":  {away, away, func(*edgeFixture) string { return "TEMP unavailable" }},
		"locked, without route": {locked, away, func(*edgeFixture) string { return "TEMP unavailable" }},
	} {
		t.Run(what, func(t *testing.T) {
			f := newFixture(t)
			f.p.Stores = append(f.p.Stores, edgereplica.Store{ID: 2, ServerID: 2, GateName: "store-two", State: "joining"})
			f.p.Mailboxes = append(f.p.Mailboxes, edgereplica.Mailbox{ID: 4, DomainID: 1, LocalPart: "two", StoreID: 1, PasswordHash: storedHash(rand.Text()), SMTP: true, State: "active"})
			f.p.SendAs = append(f.p.SendAs, edgereplica.SendAs{ID: 2, MailboxID: 4, DomainID: 1, LocalPart: pointer("send"), Active: true})
			for i, state := range map[int]int{0: tc.first, 3: tc.second} {
				switch state {
				case locked:
					f.p.Mailboxes[i].State = "disabled"
				case away:
					f.p.Mailboxes[i].StoreID = 2
				}
			}
			f.publish(t, 2, f.clock.Now())
			c := dialMap(t, mapSocket(t, f.s))
			if got, want := mapRequest(t, c, "sender_logins send@example.test"), tc.want(f); got != want {
				t.Fatalf("%q, want %q", got, want)
			}
		})
	}
}

// changingClock runs change once, at the service's next look at the clock. The
// replica has its own clock.
type changingClock struct {
	edgereplica.Clock
	change func()
}

func (c *changingClock) Now() time.Time {
	if change := c.change; change != nil {
		c.change = nil
		change()
	}
	return c.Clock.Now()
}

// A new password that arrives while the old one is being checked gives the old
// one no session, neither before the end of the check nor right after it.
func TestSMTPNameIsOfTheCheckedPassword(t *testing.T) {
	login := authRequest{Version: 1, User: "one@example.test", Protocol: "smtp"}
	f := newFixture(t)
	before := f.name(0)
	arrives := func() {
		f.p.Mailboxes[0].PasswordHash = storedHash(rand.Text())
		f.publish(t, 2, f.clock.Now())
	}
	// The service looks at its clock for the first time after the check when the
	// replica has accepted it.
	clock, verify := &changingClock{Clock: f.clock}, f.s.verify
	f.s.clock = clock
	f.s.verify = func(stored string, pw []byte) (bool, error) {
		clock.change = arrives
		return verify(stored, pw)
	}
	answer, name := f.s.saslLogin(t.Context(), testClient(1), login.User, []byte("päss"))
	if answer != saslAccepted || name != before || before == f.name(0) {
		t.Fatalf("answer %d %q, want the name of the checked password %q", answer, name, before)
	}
	if got := f.s.mapReply([]byte("smtp_session " + name)); got != "OK "+sessionEnds {
		t.Fatalf("the session of the old password: %q", got)
	}

	f = newFixture(t)
	f.s.verify = func(string, []byte) (bool, error) { arrives(); return true, nil }
	if answer, name := f.s.saslLogin(t.Context(), testClient(1), login.User, []byte("päss")); answer != saslTemporary || name != "" {
		t.Fatalf("a new password during the check: %d %q", answer, name)
	}
}

// Only Postfix gets the prefix. nuntius.lua accepts no other user than the
// canonical one.
func TestAuthSocketHasNoPrefix(t *testing.T) {
	f := newFixture(t)
	c, _ := authClient(t, f.s)
	for _, protocol := range []string{"imap", "pop3", "smtp"} {
		if code, r, b := queryAuth(t, c, "/v1/auth", requestBody("ONE@example.test", protocol, "päss")); code != 200 || r.User != "one@example.test" || strings.Contains(string(b), "/one@") {
			t.Errorf("%s: %d %s", protocol, code, b)
		}
	}
}
