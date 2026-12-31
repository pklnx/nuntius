package edge

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/testwait"
)

func mapSocket(t *testing.T, s *service) string {
	t.Helper()
	dir := shortDir(t)
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "maps.sock")
	l, err := privateListener(path, socketPolicy{gid: os.Getegid(), dirMode: 0o750, sockMode: 0o660})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.serveMaps(ctx, s.mapListener(l)) }()
	t.Cleanup(func() {
		cancel()
		if err := receive(t, done); err != nil {
			t.Error(err)
		}
	})
	return path
}
func dialMap(t *testing.T, path string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("unix", path, testwait.Limit(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err = c.SetDeadline(time.Now().Add(testwait.Limit(t))); err != nil {
		t.Fatal(err)
	}
	return c
}
func mapRequest(t *testing.T, c net.Conn, input string) string {
	t.Helper()
	frame := fmt.Sprintf("%d:%s,", len(input), input)
	// Fragment byte-by-byte; the reader must count bytes, not Read calls/runes.
	for i := 0; i < len(frame); i++ {
		if _, err := io.WriteString(c, frame[i:i+1]); err != nil {
			t.Fatal(err)
		}
	}
	r := bufio.NewReader(c)
	length, err := r.ReadString(':')
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSuffix(length, ":"))
	if err != nil || n < 0 || n > maxMapResponse {
		t.Fatal("invalid response length")
	}
	b := make([]byte, n+1)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	if b[n] != ',' {
		t.Fatal("response comma missing")
	}
	return string(b[:n])
}
func TestSocketmapsRealSequentialFraming(t *testing.T) {
	f := newFixture(t)
	c := dialMap(t, mapSocket(t, f.s))
	for _, tc := range []struct{ input, want string }{
		{"domains example.test", "OK 1"}, {"domains alias.test", "OK 1"}, {"domains foreign.test", "NOTFOUND"},
		{"mailboxes one+word@example.test", "OK 1"}, {"aliases one+word@example.test", "OK one@example.test"}, {"mailboxes disabled+word@example.test", "NOTFOUND"}, {"mailboxes list+a:b@example.test", "NOTFOUND"}, {"sender_logins one+word@example.test", "NOTFOUND"},
		{"mailboxes one@example.test", "OK 1"}, {"mailboxes disabled@example.test", "NOTFOUND"}, {"mailboxes inactive@example.test", "OK 1"}, {"mailboxes empty@example.test", "NOTFOUND"},
		{"aliases one@example.test", "NOTFOUND"}, {"aliases one@alias.test", "OK one@example.test"}, {"aliases list@example.test", "OK one@example.test"}, {"aliases inactive@example.test", "OK one@example.test"}, {"aliases empty@example.test", "NOTFOUND"}, {"aliases disabled@example.test", "NOTFOUND"}, {"aliases @example.test", "NOTFOUND"},
		{"sender_logins send@example.test", "OK " + f.name(0)}, {"sender_logins list@example.test", "NOTFOUND"}, {"sender_logins one@alias.test", "OK " + f.name(0)}, {"sender_logins other@other.test", "OK " + f.name(2)}, {"smtp_session " + f.name(0), "OK DUNNO"},
		{"badmap one@example.test", "TEMP unavailable"}, {"domains", "TEMP unavailable"}, {"mailboxes one@example.test extra", "NOTFOUND"}, {"mailboxes ö@example.test", "NOTFOUND"},
	} {
		if got := mapRequest(t, c, tc.input); got != tc.want {
			t.Fatalf("%s: %q want%q", tc.input, got, tc.want)
		}
	}
	// No address here has white space or a NUL: absent for good, also with a
	// catch-all, for every name of a real address and with Postfix's quotes.
	for _, space := range []string{" ", "\t", "\r", "\n", "\x00"} {
		for _, key := range []string{"a#b@sender.test", `"a#b"@sender.test`, "a#b@example.test", `"a#b"@example.test`, "one#@example.test", "#one@example.test", "one+a#b@example.test", `"one+a#b"@example.test`, "one@example.test#", "one@#example.test", "a#b", "#"} {
			key = strings.ReplaceAll(key, "#", space)
			for _, name := range []string{"domains", "mailboxes", "aliases", "aliases_forward", "aliases_user", "sender_logins"} {
				if got := mapRequest(t, c, name+" "+key); got != "NOTFOUND" {
					t.Errorf("%s %q: %q, want NOTFOUND", name, key, got)
				}
			}
		}
		if got := mapRequest(t, c, "domains example.test"+space); got != "NOTFOUND" {
			t.Errorf("domain with %q: %q, want NOTFOUND", space, got)
		}
		// The name of a session: only an exact one goes on, and nothing ends for good.
		if got := mapRequest(t, c, "smtp_session "+f.name(0)+space); got != "TEMP unavailable" {
			t.Errorf("session name with %q: %q, want TEMP", space, got)
		}
	}
	f.p.Aliases[3].Active = false
	f.publish(t, 2, f.clock.Now())
	if got := mapRequest(t, c, "mailboxes absent@example.test"); got != "NOTFOUND" {
		t.Fatal("inactive catchall rescued recipient")
	}
	f.p.Domains[0].Active = false
	f.publish(t, 3, f.clock.Now())
	if got := mapRequest(t, c, "domains example.test"); got != "OK 1" {
		t.Fatal("inactive local domain became foreign")
	}
}
func TestSocketmapRejectsMalformedFrames(t *testing.T) {
	f := newFixture(t)
	path := mapSocket(t, f.s)
	for _, frame := range []string{"-1:x,", "01:x,", "4097:", "999999999999999999:", "x:x,", "1:x;", "0:;", "1:", "4:ab"} {
		c := dialMap(t, path)
		if _, err := io.WriteString(c, frame); err != nil {
			t.Fatal(err)
		}
		if err := c.(*net.UnixConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 1)
		n, err := c.Read(b)
		if n != 0 || err == nil {
			t.Fatalf("malformed frame answered %q: %d %v", frame, n, err)
		}
		var e net.Error
		if errors.As(err, &e) && e.Timeout() {
			t.Fatalf("malformed frame hung: %q", frame)
		}
		_ = c.Close()
	}
	// The full admitted request is bounded, even when the service key is invalid.
	c := dialMap(t, path)
	if got := mapRequest(t, c, "domains "+strings.Repeat("x", maxMapRequest-len("domains "))); got != "NOTFOUND" {
		t.Fatal("bounded frame rejected")
	}
}
func TestSocketmapsFreshnessAndPartialTargetFailure(t *testing.T) {
	f := newFixture(t)
	c := dialMap(t, mapSocket(t, f.s))
	// A valid joining store is structurally accepted but cannot route an active
	// target. Never drop that target and partially deliver the alias.
	second := f.p.Stores[0]
	second.ID = 2
	second.ServerID = 2
	second.GateName = "store-two"
	second.State = "joining"
	second.GateIPv4 = nil
	second.EgressPort = nil
	f.p.Stores = append(f.p.Stores, second)
	f.p.Mailboxes[2].StoreID = 2
	// Cross-group references must be rejected by the shared producer validator.
	f.p.Aliases[0].Targets = []int64{1, 3}
	data, err := edgereplica.Encode(f.id, 1, f.p, f.clock.Now())
	if err == nil || len(data) != 0 {
		t.Fatal("cross-group alias candidate admitted")
	}
	// Move the synthetic mailbox into the same group/domain, then it is an
	// otherwise eligible but unavailable target requiring whole-result TEMP.
	f.p.Mailboxes[2].DomainID = 1
	f.publish(t, 2, f.clock.Now())
	if got := mapRequest(t, c, "aliases list@example.test"); got != "TEMP unavailable" {
		t.Fatalf("partial alias delivery: %s", got)
	}
	if got := mapRequest(t, c, "mailboxes list@example.test"); got != "TEMP unavailable" {
		t.Fatal("unavailable alias became absent")
	}
	f.clock.set(f.clock.Now().Add(6 * 24 * time.Hour))
	if got := mapRequest(t, c, "mailboxes one@example.test"); got != "TEMP unavailable" {
		t.Fatal("stale mailbox routed")
	}
}

// At the store deadline every map tempfails, also domains and sender_logins
// and also answers that would be NOTFOUND (plan test 1). A second earlier,
// every map still answers from the replica.
func TestSocketmapsTempfailAtStoreDeadline(t *testing.T) {
	f := newFixture(t)
	c := dialMap(t, mapSocket(t, f.s))
	deadline := f.l.Receipt().StoreDeadline
	if deadline.IsZero() || !deadline.After(f.clock.Now()) {
		t.Fatal("fixture has no future store deadline")
	}
	queries := []struct{ input, before string }{
		{"domains example.test", "OK 1"}, {"domains foreign.test", "NOTFOUND"},
		{"mailboxes one@example.test", "OK 1"}, {"mailboxes missing@foreign.test", "NOTFOUND"}, {"mailboxes a b@example.test", "NOTFOUND"},
		{"aliases list@example.test", "OK one@example.test"}, {"aliases one@example.test", "NOTFOUND"}, {"aliases a b@example.test", "NOTFOUND"},
		{"sender_logins send@example.test", "OK " + f.name(0)}, {"sender_logins list@example.test", "NOTFOUND"},
		{"aliases_user list@example.test", "OK one@example.test"}, {"aliases_user a b@example.test", "NOTFOUND"},
		{"way_out <>", "OK discard:no notice while sending is off"}, {"way_out one@example.test", "NOTFOUND"},
		{"smtp_session " + f.name(0), "OK DUNNO"}, {"smtp_session one@example.test", "OK " + sessionEnds},
	}
	f.clock.set(deadline.Add(-time.Second))
	for _, q := range queries {
		if got := mapRequest(t, c, q.input); got != q.before {
			t.Fatalf("before the deadline %s: %q want %q", q.input, got, q.before)
		}
	}
	f.clock.set(deadline)
	for _, q := range queries {
		if got := mapRequest(t, c, q.input); got != "TEMP unavailable" {
			t.Fatalf("at the deadline %s: %q", q.input, got)
		}
	}
	// A fresh higher publication restores answers on the same connection.
	f.publish(t, 2, f.clock.Now())
	if got := mapRequest(t, c, "mailboxes one@example.test"); got != "OK 1" {
		t.Fatalf("fresh publication did not restore maps: %q", got)
	}
}

// The maps of the way out (pklnx/nuntius#163): whose mail may leave, and where the
// mail of our own users to an alias goes.
func TestSocketmapsWayOut(t *testing.T) {
	f := newFixture(t)
	c := dialMap(t, mapSocket(t, f.s))
	f.p.ExternalTargets = []edgereplica.ExternalTarget{{AliasID: 1, Address: "a@outside.test"}}
	f.publish(t, 2, f.clock.Now())
	ask := func(when string, answers map[string]string) {
		t.Helper()
		for question, want := range answers {
			if got := mapRequest(t, c, question); got != want {
				t.Errorf("%s: %s: %q, want %q", when, question, got, want)
			}
		}
	}
	ask("all off", map[string]string{
		"way_out <>": "OK discard:no notice while sending is off", "way_out one@example.test": "NOTFOUND", "way_out @example.test": "NOTFOUND",
		"aliases list@example.test": "TEMP unavailable", "mailboxes list@example.test": "TEMP unavailable", "aliases_user list@example.test": "OK a@outside.test,one@example.test",
		"aliases_user one@example.test": "NOTFOUND", "aliases_user one+word@example.test": "OK one@example.test", "aliases_user x@outside.test": "NOTFOUND",
	})
	f.p.Domains[0].Sending = true
	f.publish(t, 3, f.clock.Now())
	ask("one domain on", map[string]string{
		"way_out <>": "OK smtp:", "way_out one@example.test": "OK smtp:", "way_out One@Example.TEST": "OK smtp:", "way_out @example.test": "OK smtp:",
		`way_out "a@other.test"@example.test`: "OK smtp:", `way_out "a b"@example.test`: "OK smtp:",
		"way_out other@other.test": "NOTFOUND", "way_out one@alias.test": "NOTFOUND", "way_out x@outside.test": "NOTFOUND", "way_out MAILER-DAEMON": "NOTFOUND",
		"way_out one@example.test@other.test": "NOTFOUND", "way_out one@example.test ": "NOTFOUND", "way_out one@sub.example.test": "NOTFOUND",
	})
	// An alias domain has its own switch, and needs its domain active.
	f.p.Domains[0].Sending, f.p.AliasDomains[0].Sending = false, true
	f.publish(t, 4, f.clock.Now())
	ask("the alias domain on", map[string]string{"way_out <>": "OK smtp:", "way_out one@alias.test": "OK smtp:", "way_out one@example.test": "NOTFOUND"})
	f.p.Domains[0].Active, f.p.Domains[0].Sending = false, true
	f.publish(t, 5, f.clock.Now())
	ask("the domain not active", map[string]string{"way_out <>": "OK discard:no notice while sending is off", "way_out one@alias.test": "NOTFOUND", "way_out one@example.test": "NOTFOUND"})
	f.s.loader.Store(nil)
	ask("no data", map[string]string{"way_out <>": "TEMP unavailable", "way_out one@example.test": "TEMP unavailable", "way_out x@outside.test": "TEMP unavailable", "aliases_user one@example.test": "TEMP unavailable"})
}

// The maps of forwarded mail (pklnx/nuntius#166).
func TestSocketmapsForward(t *testing.T) {
	f, _ := forwardFixture(t)
	c := dialMap(t, mapSocket(t, f.s))
	wants := func(question, want string) {
		t.Helper()
		if got := mapRequest(t, c, question); got != want {
			t.Errorf("%s: %q, want %q", question, got, want)
		}
	}
	address := func(sender string) string {
		t.Helper()
		got, found := strings.CutPrefix(mapRequest(t, c, "forward_sender "+sender), "OK ")
		if !found || !strings.HasSuffix(got, "@mail.example.test") {
			t.Fatalf("the return address of %s: %q", sender, got)
		}
		return got
	}
	good, quoted := address("x@second.test"), address(`"a, b"@second.test`)
	wants("forward_sender "+good, "NOTFOUND")
	wants("forward_sender x@"+strings.Repeat("a.", 110)+"test", "OK <>")
	wants("domains mail.example.test", "OK 1")
	wants("domains example.org", "NOTFOUND")
	for _, table := range []string{"aliases_forward", "aliases_user"} {
		wants(table+" "+good, "OK x@second.test")
		wants(table+" "+quoted, `OK "a, b"@second.test`)
		wants(table+" "+strings.Replace(good, "=x@", "=y@", 1), "NOTFOUND")
	}
	wants("mailboxes "+good, "NOTFOUND")
	wants("aliases away@example.test", "TEMP unavailable") // Postfix of 0.2.0
	wants("aliases_forward away@example.test", "OK a#outside.test#away@example.test.forward.invalid,b#outside.test#away@example.test.forward.invalid")
	wants("aliases_user away@example.test", "OK a@outside.test,b@outside.test")
	wants("way_out "+good, "OK smtp:")
	wants("way_out x@mail.example.test", "NOTFOUND")

	// After a new key the mail in the queue still goes out.
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	f.p.Role.SRSKeys = []string{base64.RawURLEncoding.EncodeToString(key)}
	f.publish(t, 3, f.clock.Now())
	wants("aliases_forward "+good, "NOTFOUND")
	wants("way_out "+good, "OK smtp:")
	f.p.Domains[0].Sending = false
	f.publish(t, 4, f.clock.Now())
	wants("way_out "+good, "NOTFOUND")
	wants("aliases_forward away@example.test", "TEMP unavailable")
	f.p.Role.SRSKeys = []string{}
	f.publish(t, 5, f.clock.Now())
	wants("forward_sender x@second.test", "TEMP unavailable")
	wants("aliases_forward "+good, "TEMP unavailable")
	f.s.loader.Store(nil)
	wants("forward_sender x@second.test", "TEMP unavailable")
}
