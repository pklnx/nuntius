package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The tests of the way out to other servers (pklnx/nuntius#163). The servers outside
// are containers on the test's own network without a way out, and their names come from
// a stand-in for edge-unbound.

const (
	user    = "one@example.test"
	outside = "someone@outside.test"
	off     = "450 4.7.1 "
	// loginRate is a line of master.cf, as connectionRate.
	loginRate = "  -o smtpd_client_auth_rate_limit=30"
)

// outsideServers starts the servers for outside.test (with IPv6) and second.test, and
// the resolver. more are further names.
func (r *receiving) outsideServers(more map[string][]string) {
	r.t.Helper()
	at := func(n string) []string { return []string{r.net4 + ".3." + n} }
	zone := map[string][]string{
		"outside.test MX": {"mx.outside.test"}, "mx.outside.test A": at("50"), "mx.outside.test AAAA": {r.net6 + ":3::50"},
		"second.test A": at("51"), "foreign.test A": at("50"), "192.0.2.1 A": at("50"),
		"gone.test A":  at("10"), // our own address
		"third.test A": at("51"), "named.test MX": {r.net4 + ".3.51", "mx.outside.test"},
		"number.test MX": at("51"), "hex.test MX": {hexAddress(r.net4 + ".3.51")}, "part.test MX": {r.net4 + ".3.0x33"}, "six-number.test MX": {r.net6 + ":3::51"},
		"away.test fail": nil, "six.test AAAA": {r.net6 + ":3::50"},
	}
	for name, values := range more {
		zone[name] = values
	}
	raw, err := json.Marshal(zone)
	if err != nil {
		r.t.Fatal(err)
	}
	r.run(r.prefix+"-dns", "--network", r.prefix+"-private", "--ip", r.net4+".2.53", "--sysctl", "net.ipv4.ip_unprivileged_port_start=0", r.postfix, "--", "/probe", "-mode", "dns", "-addr", ":53", string(raw))
	for i := range r.servers {
		r.servers[i] = r.prefix + "-outside" + strconv.Itoa(i)
		r.run(r.servers[i], "--network", r.prefix+"-public", "--ip", r.net4+".3.5"+strconv.Itoa(i), "--ip6", r.net6+":3::5"+strconv.Itoa(i), "--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
			r.postfix, "--", "/probe", "-mode", "smtp", "-addr", ":25")
	}
}

// hexAddress is an IPv4 address as one number, a form that system libraries read too.
func hexAddress(address string) string {
	b := netip.MustParseAddr(address).As4()
	return fmt.Sprintf("0x%x", b[:])
}

// notices are the mails with an empty sender that a server took, without their text.
func (r *receiving) notices(container string) []string {
	r.t.Helper()
	return strings.Split(r.must("exec", container, "cat", "/tmp/notices"), "=== ")[1:]
}

// arrival is a mail at a server outside.
type arrival struct {
	from, client, tls string
	to                []string
}

func (r *receiving) arrivals(server int) (out []arrival) {
	r.t.Helper()
	for line := range strings.Lines(r.must("logs", r.servers[server])) {
		switch f := strings.Fields(line); f[0] {
		case "from":
			out = append(out, arrival{from: f[1], client: f[2], tls: f[3]})
		case "mail":
			out[len(out)-1].to = append(out[len(out)-1].to, f[1])
		}
	}
	return out
}

func (r *receiving) arrive(n int) []arrival {
	r.t.Helper()
	r.until(fmt.Sprintf("%d mails are outside", n), func() bool { return len(r.arrivals(0)) >= n })
	return r.arrivals(0)
}

// hands gives in a mail after a login on 587 and returns the last reply, or the first
// one that is no success.
func (r *receiving) hands(sender string, to ...string) string {
	r.t.Helper()
	return r.handsText(sender, "=100", to...)
}

func (r *receiving) handsText(sender, text string, to ...string) string {
	r.t.Helper()
	commands := []string{"MAIL FROM:<" + sender + ">"}
	for _, a := range to {
		commands = append(commands, "RCPT TO:<"+a+">")
	}
	submission := r.net4 + ".3.10:587"
	got := r.talk(r.client, submission, login(submission, "PLAIN", user, "short", append(commands, "DATA", text, "=.")...))[0]
	for _, reply := range got[7:] {
		if reply[0] > '3' {
			return reply
		}
	}
	return last(got)
}

// takes is hands for a mail that Postfix must take, and returns its queue ID.
func (r *receiving) takes(sender string, to ...string) string {
	r.t.Helper()
	got := r.hands(sender, to...)
	id, ok := strings.CutPrefix(got, "250 2.0.0 Ok: queued as ")
	if !ok {
		r.t.Fatalf("from <%s> to %s: %q", sender, to, got)
	}
	return id
}

// waits returns the reasons with which this mail waits.
func (r *receiving) reasons(id string) (out []string) {
	r.t.Helper()
	r.until(id+" waits with a reason", func() bool {
		for _, w := range r.waiting() {
			if w.ID == id && w.Queue == "deferred" && !slices.Contains(w.reasons(), "") {
				out = w.reasons()
				return true
			}
		}
		return false
	})
	return out
}

func (r *receiving) try(id string) { r.t.Helper(); r.must("exec", r.post, "postqueue", "-i", id) }

func (r *receiving) steps(steps ...any) {
	r.t.Helper()
	t := r.t
	for i := 0; i < len(steps); i += 2 {
		f := steps[i+1].(func(t *testing.T))
		if !t.Run(steps[i].(string), func(t *testing.T) { old := r.t; r.t = t; defer func() { r.t = old }(); f(t) }) {
			t.FailNow()
		}
	}
}

// TestNoOpenRelay: with every domain switched on, nothing goes out without a login.
func TestNoOpenRelay(t *testing.T) {
	r := newReceiving(t, connectionRate, loginRate)
	r.outsideServers(nil)
	r.certificate(1)
	r.forwarding(1, newKey(), "mail.example.org", "-sending", "example.test,alias.test,other.test")
	port25 := []string{r.net4 + ".3.10:25", "[" + r.net6 + ":3::10]:25"}
	logins := []string{r.net4 + ".3.10:465", r.net4 + ".3.10:587", "[" + r.net6 + ":3::10]:465", "[" + r.net6 + ":3::10]:587"}
	forms := []string{
		outside, "someone%outside.test@example.test", "someone%outside.test@other.test", "@example.test:someone@outside.test", "outside.test!someone@other.test", `"someone@outside.test"@other.test`,
		"SRS0=ab12=XY=outside.test=someone@other.test", "SRS0=ab12=XY=outside.test=someone@mail.example.org", "SRS1=ab12=outside.test==ab12=XY=outside.test=someone@mail.example.org", "SRS1=ab12=outside.test==ab12=XY=outside.test=someone@other.test", "someone@[" + r.net4 + ".3.50]", "someone@outside.test@example.test",
	}
	// The form of the second pass (master.cf, `forward`), for a target that is there and
	// for one that is made up.
	inner := []string{
		"secret#outside.test#away@example.test.forward.invalid", "someone#outside.test#nobody@nowhere.test.forward.invalid", "someone@example.test.forward.invalid",
		"SECRET#Outside.test#away@example.test.FORWARD.Invalid", "secret#outside.test#away@example.test.forward.invalid.", `"secret#outside.test#away"@example.test.forward.invalid`,
		"@example.test:secret#outside.test#away@example.test.forward.invalid", "secret#outside.test#away%example.test.forward.invalid@example.test.forward.invalid", "someone@forward.invalid",
	}
	// The same with bytes that no address here has.
	var odd []string
	for _, b := range []string{"\u00fc", "\xfc", "\xff\xfe", "\x01"} {
		odd = append(odd, "secret#outside.test#"+b+"@example.test.forward.invalid", b+"#outside.test#away@example.test.forward.invalid",
			"secret#outside.test#away@"+b+".forward.invalid", "secret#outside.test#away"+b+"@example.test.FORWARD.invalid.", b+"@forward.invalid")
	}
	// Postfix itself takes no such byte in the domain.
	noAddress := func(to, got string) bool {
		return slices.Contains(odd, to) && strings.HasSuffix(to, ".forward.invalid") && !strings.Contains(to, "example.test.") && strings.HasPrefix(got, "501 5.1.3 ")
	}
	refused := func(client, address string) {
		t.Helper()
		for _, from := range []string{"outside@sender.test", user, "", "SRS0=ab12=XY=outside.test=someone@example.test"} {
			var sessions [][]string
			for _, to := range forms {
				sessions = append(sessions, envelope(from, "<"+to+">", "DATA", "=100", "=."))
			}
			for i, got := range r.talk(client, address, sessions...) {
				if answer := got[3]; !strings.HasPrefix(answer, "5") {
					t.Errorf("from <%s> to %s over %s: %q, want 5xx", from, forms[i], address, answer)
				}
			}
		}
	}
	r.steps(
		"port 25", func(t *testing.T) {
			r.noRelay(port25)
			for _, address := range port25 {
				refused(r.client, address)
			}
			// From our own networks and from Postfix's own address.
			for _, client := range []string{r.dove, r.post} {
				refused(client, r.net4+".2.10:25")
			}
			// Loopback has no port at all.
			if out, code := docker(t, "exec", r.post, "/probe", "-mode", "talk", "-addr", "127.0.0.1:25", `[["QUIT"]]`); code == 0 {
				t.Errorf("Postfix answers on loopback: %s", out)
			}
			for _, address := range port25 {
				for _, from := range []string{"outside@sender.test", ""} {
					for _, to := range append(slices.Clone(inner), odd...) {
						if got := last(r.talk(r.client, address, envelope(from, "<"+to+">"))[0]); !strings.HasPrefix(got, "554 5.7.1 ") && !noAddress(to, got) {
							t.Errorf("from <%s> to %s over %s: %q, want 554", from, to, address, got)
						}
					}
				}
			}
		},
		"the port of the second pass", func(t *testing.T) {
			for _, c := range []struct{ client, address string }{
				{r.client, r.net4 + ".3.10:10025"}, {r.client, "[" + r.net6 + ":3::10]:10025"}, {r.dove, r.net4 + ".2.10:10025"}, {r.post, r.net4 + ".2.10:10025"},
			} {
				if out, code := docker(t, "exec", c.client, "/probe", "-mode", "talk", "-addr", c.address, `[["QUIT"]]`); code == 0 {
					t.Errorf("%s answers: %s", c.address, out)
				}
			}
			// From inside the container, too, only what an alias has now.
			const loopback = "127.0.0.1:10025"
			for _, from := range []string{"outside@sender.test", user, ""} {
				for _, to := range append([]string{user, "away@example.test", "someone@forward.invalid", "a#b@forward.invalid"}, append(slices.Clone(forms), odd...)...) {
					if got := last(r.talk(r.post, loopback, envelope(from, "<"+to+">"))[0]); !strings.HasPrefix(got, "5") {
						t.Errorf("from <%s> to %s on loopback: %q, want 5xx", from, to, got)
					}
				}
				for to, want := range map[string]string{
					"secret#outside.test#away@example.test.forward.invalid": "250 ", "someone#outside.test#away@example.test.forward.invalid": "550 5.1.1 ",
					"someone#outside.test#nobody@nowhere.test.forward.invalid": "550 5.1.1 ", "one#example.test#both@example.test.forward.invalid": "550 5.1.1 ",
				} {
					if got := last(r.talk(r.post, loopback, envelope(from, "<"+to+">"))[0]); !strings.HasPrefix(got, want) {
						t.Errorf("from <%s> to %s on loopback: %q, want %s", from, to, got, want)
					}
				}
			}
			got := r.talk(r.post, loopback, []string{"EHLO a.test", "MAIL FROM:<x@second.test> RET=HDRS", "ETRN example.test"})[0]
			if strings.Contains(got[1], "DSN") || strings.Contains(got[1], "ETRN") || strings.Contains(got[1], "STARTTLS") || got[2][0] != '5' || got[3][0] == '2' {
				t.Errorf("on loopback: %q", got)
			}
		},
		"the login ports without a login", func(t *testing.T) {
			r.guarded(logins)
			for _, address := range logins {
				hello := slices.DeleteFunc(login(address, "PLAIN", "", ""), func(s string) bool { return strings.HasPrefix(s, "AUTH") })
				for _, from := range []string{user, ""} {
					for _, to := range slices.Concat(forms, inner, odd) {
						if got := last(r.talk(r.client, address, slices.Concat(hello, []string{"MAIL FROM:<" + from + ">", "RCPT TO:<" + to + ">"}))[0]); !strings.HasPrefix(got, "5") {
							t.Errorf("from <%s> to %s over %s: %q, want 5xx", from, to, address, got)
						}
					}
				}
			}
		},
		"no delivery reports", func(t *testing.T) {
			r.noReports(port25[0])
			for _, address := range logins[:2] {
				for _, command := range [][]string{{"MAIL FROM:<" + user + "> RET=HDRS"}, {"MAIL FROM:<" + user + ">", "RCPT TO:<" + outside + "> NOTIFY=SUCCESS"}, {"MAIL FROM:<" + user + ">", "RCPT TO:<" + outside + "> ORCPT=rfc822;x@example.test"}} {
					got := r.talk(r.client, address, login(address, "PLAIN", user, "short", command...))[0]
					if !strings.HasPrefix(last(got), "50") || slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "|DSN") }) {
						t.Errorf("%s over %s: %q", last(command), address, got)
					}
				}
			}
		},
		"with a login", func(t *testing.T) {
			if q := r.queue(); q != "" || len(r.arrivals(0))+len(r.arrivals(1)) != 0 {
				t.Fatalf("something went out before: %v, queue %s", r.arrivals(0), q)
			}
			for _, address := range logins {
				for _, from := range []string{user, ""} {
					for _, to := range append(slices.Clone(inner), odd...) {
						if got := last(r.talk(r.client, address, login(address, "PLAIN", user, "short", "MAIL FROM:<"+from+">", "RCPT TO:<"+to+">"))[0]); !strings.HasPrefix(got, "550 ") && !noAddress(to, got) {
							t.Errorf("from <%s> to %q over %s: %q, want 550", from, to, address, got)
						}
					}
				}
			}
			r.takes(user, outside)
			if got := r.arrive(1); len(got) != 1 || got[0].from != user || !slices.Equal(got[0].to, []string{outside}) {
				t.Errorf("outside: %+v", got)
			}
		},
	)
}

// TestWayOut: whose mail leaves, and when.
func TestWayOut(t *testing.T) {
	r := newReceiving(t, connectionRate, loginRate)
	r.outsideServers(nil)
	r.certificate(1)
	r.publish("1", "-outside")
	generation := 1
	sending := func(domains string) {
		generation++
		r.publish(strconv.Itoa(generation), "-outside", "-sending", domains)
	}
	nothing := func(t *testing.T) {
		t.Helper()
		if a, b := r.arrivals(0), r.arrivals(1); len(a)+len(b) != 0 {
			t.Errorf("outside: %+v %+v", a, b)
		}
	}
	answers := func(t *testing.T, want map[string]string) {
		t.Helper()
		for pair, code := range want {
			from, to, _ := strings.Cut(pair, " ")
			for _, address := range []string{r.net4 + ".3.10:465", r.net4 + ".3.10:587"} {
				got := last(r.talk(r.client, address, login(address, "PLAIN", user, "short", "MAIL FROM:<"+from+">", "RCPT TO:<"+to+">"))[0])
				if !strings.HasPrefix(got, code) {
					t.Errorf("from <%s> to %s over %s: %q, want %s", from, to, address, got, code)
				}
				if code == off && !strings.Contains(got, "sending to other servers is off for this domain") {
					t.Errorf("from <%s> to %s: %q", from, to, got)
				}
			}
		}
	}
	var held string
	r.steps(
		"all domains off", func(t *testing.T) {
			answers(t, map[string]string{
				user + " " + outside: off, " " + outside: off, "one@alias.test " + outside: off, "send@example.test " + outside: off, user + " away@example.test": off, user + " both+word@example.test": off,
				" away@example.test": off, user + " other@other.test": "250 ", " " + user: "250 ", user + " missing@other.test": "550 5.1.1 ",
			})
			nothing(t)
		},
		"another domain on", func(t *testing.T) {
			// The empty sender could leave now, so here only the login decides.
			sending("other.test")
			answers(t, map[string]string{user + " " + outside: off, " " + outside: off, " away@example.test": off, user + " away@example.test": off})
			// Mail that is in the queue without a login does not leave either.
			r.must("exec", r.post, "sh", "-c", "echo text | sendmail -f "+user+" "+outside+" && echo text | sendmail -f someone@sender.test "+outside)
			var all []waiting
			r.until("two mails wait", func() bool {
				all = r.waiting()
				return len(all) == 2 && !slices.ContainsFunc(all, func(w waiting) bool { return slices.Contains(w.reasons(), "") })
			})
			for _, w := range all {
				if w.reasons()[0] != "sending to other servers is off for this domain" {
					t.Errorf("from %s: %q", w.Sender, w.reasons())
				}
				r.must("exec", r.post, "postsuper", "-d", w.ID)
			}
			nothing(t)
		},
		"on", func(t *testing.T) {
			sending("example.test")
			answers(t, map[string]string{"one@alias.test " + outside: off, user + " " + outside: "250 ", " " + outside: "250 ", user + " someone@[" + r.net4 + ".3.50]": "550 5.1.3 "})
			r.takes(user, outside)
			r.arrive(1)
			r.takes("", outside)
			got := r.arrive(2)
			if len(got) != 2 || got[0].from != user || got[1].from != "-" {
				t.Errorf("outside: %+v", got)
			}
		},
		"an alias that leads outside", func(t *testing.T) {
			before := len(r.mails())
			r.takes(user, "both@example.test", "away@alias.test")
			got := r.arrive(3)
			r.until("the mail is at both servers and here", func() bool { return len(r.arrivals(1)) == 1 && len(r.mails()) == before+1 })
			slices.Sort(got[2].to)
			// With the sender of the user.
			if got[2].from != user || !slices.Equal(got[2].to, []string{"o'secret-2@outside.test", "secret@outside.test"}) || r.arrivals(1)[0].from != user || last(r.mails()) != user {
				t.Errorf("outside %+v and %+v, here %q", got[2:], r.arrivals(1), r.mails())
			}
		},
		"off again with mail in the queue", func(t *testing.T) {
			r.must("exec", r.servers[0], "sh", "-c", "echo 450 4.2.0 come back later >/tmp/answer")
			held = r.takes(user, outside)
			if got := r.reasons(held); got[0] != "the other server said: 450 4.2.0 come back later (in reply to RCPT TO command)" {
				t.Errorf("the reason is %q", got)
			}
			r.must("exec", r.servers[0], "rm", "/tmp/answer")
			sending("")
			// qmgr keeps the answer for the last address for up to 30 s. After another
			// mail it asks again.
			r.send(user, 100)
			r.try(held)
			r.until("the mail waits because sending is off", func() bool { return r.reasons(held)[0] == "sending to other servers is off for this domain" })
			if n := len(r.arrivals(0)); n != 3 {
				t.Errorf("%d mails outside, want 3", n)
			}
		},
		"no answer", func(t *testing.T) {
			sending("example.test")
			r.send(user, 100) // qmgr's memory, as above
			r.must("stop", r.edge)
			r.try(held)
			r.until("the mail waits without an answer", func() bool { return r.reasons(held)[0] != "sending to other servers is off for this domain" })
			t.Logf("without nuntius-edge: %q", r.reasons(held))
			if n := len(r.arrivals(0)); n != 3 {
				t.Errorf("%d mails outside, want 3", n)
			}
			for _, to := range []string{outside, user} {
				if got := last(r.talk(r.client, r.net4+".3.10:25", envelope("outside@sender.test", "<"+to+">"))[0]); !strings.HasPrefix(got, "451 ") {
					t.Errorf("port 25 to %s: %q, want 451", to, got)
				}
			}
			r.must("start", r.edge)
			r.must("exec", r.edge, "/fixture-probe", "-mode", "health", "-phase", "ready", "-generation", strconv.Itoa(generation))
			r.send(user, 100)
			r.try(held)
			r.arrive(4)
			r.until("the queue is empty", func() bool { return r.queue() == "" })
		},
		"the addresses behind an alias count", func(t *testing.T) {
			r.must("restart", r.edge) // the numbers start from zero
			r.must("exec", r.edge, "/fixture-probe", "-mode", "health", "-phase", "ready", "-generation", strconv.Itoa(generation))
			mail := func(n int, more ...string) string {
				to := more
				for i := range n {
					to = append(to, fmt.Sprintf("one+%d@example.test", i))
				}
				return r.hands(user, to...)
			}
			// both@ is 1 for its mailbox and 2 for its addresses outside; the limit is 200.
			for _, to := range []string{"both@example.test", "both@example.test.", "Both+word@Example.TEST.", `"both"@example.test`, "both@alias.test."} {
				if got := mail(198, to); !strings.HasPrefix(got, "550 5.5.3 ") {
					t.Errorf("201 recipients in one mail, with %s: %q, want 550", to, got)
				}
			}
			// These are no other ways to write it.
			for _, to := range []string{"both%example.test@[" + r.net4 + ".2.10]", "both%example.test@[" + r.net4 + ".3.10]", "example.test!both@[" + r.net4 + ".3.10]"} {
				if got := mail(0, to); !strings.HasPrefix(got, "550 5.1.") {
					t.Errorf("to %s: %q, want 550", to, got)
				}
			}
			if got := mail(196, "both@example.test"); !strings.HasPrefix(got, "250 ") {
				t.Errorf("199 recipients in one mail: %q, want 250", got)
			}
			if got := mail(0, "both@example.test"); !strings.HasPrefix(got, "450 4.7.1 <DATA>: Data command rejected: Too many recipients in the last hour (200)") {
				t.Errorf("3 more: %q, want 450", got)
			}
			if got := mail(0, "away@example.test"); !strings.HasPrefix(got, "250 ") {
				t.Errorf("1 more: %q, want 250", got)
			}
		},
	)
}

// TestOtherServers: how the mail gets to other servers, and what they see.
func TestOtherServers(t *testing.T) {
	r := newReceiving(t, connectionRate, loginRate)
	container := r.prefix + "-other" // Docker's resolver knows this name
	r.outsideServers(map[string][]string{"closed.test A": {r.must("inspect", "-f", `{{(index .NetworkSettings.Networks "`+r.prefix+`-public").IPAddress}}`, r.other)}})
	r.certificate(1)
	r.publish("1", "-outside", "-sending", "example.test,other.test")
	peak := func() int {
		n := 0
		for _, m := range regexp.MustCompile(`(?m)^peak (\d+)$`).FindAllStringSubmatch(r.must("logs", r.servers[0]), -1) {
			n, _ = strconv.Atoi(m[1])
		}
		return n
	}
	files := func(command string) {
		r.t.Helper()
		for _, server := range r.servers {
			r.must("exec", server, "sh", "-c", command)
		}
	}
	numbers := func(t *testing.T) (n queueNumbers) {
		t.Helper()
		r.must("exec", r.post, "sh", "-c", "mkdir -p /tmp/n && nuntius-queue --count /tmp/n")
		if err := json.Unmarshal([]byte(r.must("exec", r.post, "cat", "/tmp/n/queue.json")), &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	main, err := os.ReadFile(r.mainCF)
	if err != nil {
		t.Fatal(err)
	}
	again := func(old, text string) {
		r.t.Helper()
		if strings.Count(string(main), old) != 1 {
			r.t.Fatalf("main.cf has %q not once", old)
		}
		r.writeMain(strings.Replace(string(main), old, text, 1))
		r.must("restart", r.post)
		r.until("Postfix greets", func() bool { _, code := docker(r.t, "exec", r.post, "nuntius-health"); return code == 0 })
	}
	r.steps(
		"what the other server sees", func(t *testing.T) {
			r.takes(user, outside)
			got := r.arrive(1)[0]
			if got.tls != "tls" || got.client != r.net4+".3.10" && got.client != "::ffff:"+r.net4+".3.10" {
				t.Errorf("%+v, want TLS from the edge's IPv4 address", got)
			}
			mail := r.must("exec", r.servers[0], "cat", "/tmp/last")
			address := r.must("inspect", "-f", `{{(index .NetworkSettings.Networks "`+r.prefix+`-public").IPAddress}}`, r.client)
			if !strings.Contains(mail, "Received:") || strings.Contains(mail, address) || strings.Contains(mail, "client.example.test") || strings.Contains(mail, "Authenticated") {
				t.Errorf("the mail shows where the user is:\n%s", mail)
			}
			// On the way in the address stays: it belongs to another server.
			r.send(user, 100)
			r.delivered(1)
			if mail := r.must("exec", r.dove, "cat", "/tmp/last"); !strings.Contains(mail, address) {
				t.Errorf("no address in a mail from outside:\n%s", mail)
			}
		},
		"names only from our resolver", func(t *testing.T) {
			if got := r.must("exec", r.post, "cat", "/etc/resolv.conf"); got != "nameserver "+r.net4+".2.53" {
				t.Errorf("/etc/resolv.conf: %q", got)
			}
			if _, code := docker(t, "exec", r.client, "getent", "hosts", container); code != 0 {
				t.Fatal("Docker does not know the name of the container, so the test shows nothing")
			}
			if got := r.hands(user, "x@"+container, "x@localhost"); !strings.HasPrefix(got, "250 ") {
				t.Fatalf("a container as the domain: %q", got)
			}
			r.until("both are refused", func() bool {
				return strings.Count(r.must("logs", r.post), "status=bounced (no mail server was found for the domain of this address)") == 2
			})
			if asked := r.must("logs", r.prefix+"-dns"); !strings.Contains(asked, "asked "+container+"\n") {
				t.Errorf("our resolver was not asked: %s", asked)
			}
			r.delivered(2) // one notice for both
		},
		"a mail server has a name", func(t *testing.T) {
			for _, domain := range []string{"number.test", "hex.test", "part.test"} {
				id := r.takes(user, "x@"+domain)
				if got := r.reasons(id)[0]; got != "no mail server was found for the domain of this address" {
					t.Errorf("mail to %s waits because %q", domain, got)
				}
				r.must("exec", r.post, "postsuper", "-d", id)
			}
			address := r.net4 + ".3.51"
			for _, domain := range []string{address, hexAddress(address), hexAddress(address) + ".", strings.ToUpper(hexAddress(address)), r.net4 + ".3.0x33", r.net4 + ".0x333"} {
				if got := r.hands(user, "x@"+domain); got[0] != '5' || !strings.Contains(got, " 5.1.3 ") {
					t.Errorf("mail to x@%s: %q, want 5xx 5.1.3", domain, got)
				}
			}
			// The other one of two has a name.
			n := len(r.arrivals(0))
			r.takes(user, "x@named.test")
			r.arrive(n + 1)
			if got := r.arrivals(1); len(got) != 0 {
				t.Errorf("arrived without a name: %+v", got)
			}
		},
		"connections", func(t *testing.T) {
			files("touch /tmp/hold")
			// More to one server, so that it alone has mail left at the end.
			for i := range 32 {
				r.takes(user, fmt.Sprintf("n%d@%s.test", i, []string{"second", "outside", "outside", "outside"}[i%4]))
			}
			count := func() (n int) {
				for _, m := range []string{r.servers[0], r.servers[1]} {
					n += strings.Count(r.must("logs", m), "peak ")
				}
				return n
			}
			r.until("10 deliveries at once", func() bool { return count() >= 10 })
			files("mv /tmp/hold /tmp/slow")
			r.until("the queue is empty", func() bool { return r.queue() == "" })
			files("rm /tmp/slow")
			if n := peak(); n != 5 || count() != 10 {
				t.Errorf("%d connections to one server and %d in all, want 5 and 10", n, count())
			}
		},
		"servers that cannot be reached", func(t *testing.T) {
			ids := []string{r.takes(user, "a@away.test"), r.takes(user, "b@CLOSED.test")}
			for i := range 12 {
				ids = append(ids, r.takes(user, fmt.Sprintf("a%d@closed.test", i)))
			}
			for _, id := range ids {
				r.reasons(id)
			}
			// All at once: many failures in a row for one server.
			tries := func() int {
				return len(regexp.MustCompile(`(?mi)@closed\.test>.* status=deferred `).FindAllString(r.must("logs", r.post), -1))
			}
			before := tries()
			r.must("exec", r.post, "postqueue", "-f")
			r.until("each is tried again", func() bool { return tries() >= before+13 })
			for i, id := range ids {
				want := "no connection to the other server: Connection refused"
				if i == 0 {
					want = "no mail server was found for the domain of this address"
				}
				if got := r.reasons(id)[0]; got != want {
					t.Errorf("mail %d waits because %q, want %q", i, got, want)
				}
			}
			if n := numbers(t); n.Outside.Mails != 14 || n.NoConnection != 14 || n.Servers != 2 || n.Here.Mails+n.Untried.Mails != 0 {
				t.Errorf("%+v, want 14 mails without a connection to 2 servers", n)
			}
			files("echo 450 4.2.0 later >/tmp/answer")
			held := r.takes(user, outside)
			r.reasons(held)
			if n := numbers(t); n.Outside.Mails != 15 || n.NoConnection != 14 {
				t.Errorf("%+v, want one more that had a connection", n)
			}
			files("rm /tmp/answer")
			for _, id := range append(ids, held) {
				r.must("exec", r.post, "postsuper", "-d", id)
			}
		},
		"silent servers beside a good one", func(t *testing.T) {
			again("smtp_host_lookup = dns", "smtp_host_lookup = dns\nsmtp_helo_timeout = 1s")
			r.must("exec", r.servers[1], "touch", "/tmp/silent")
			for i := range 24 {
				r.takes(user, fmt.Sprintf("s%d@%s.test", i, []string{"second", "third"}[i%2]))
			}
			n := len(r.arrivals(0))
			for range 10 {
				r.takes(user, outside)
			}
			r.arrive(n + 10)
			r.until("only the mail to the silent servers waits", func() bool {
				w := r.waiting()
				return len(w) == 24 && !slices.ContainsFunc(w, func(w waiting) bool { return slices.Contains(w.reasons(), "") })
			})
			// Each of the two begins with 5 connections and ends with one.
			var held []int
			for _, m := range regexp.MustCompile(`(?m)^silent (\d+)$`).FindAllStringSubmatch(r.must("logs", r.servers[1]), -1) {
				n, _ := strconv.Atoi(m[1])
				held = append(held, n)
			}
			t.Logf("connections to the silent servers at once: %v", held)
			if len(held) != 24 || slices.Max(held) > 10 || slices.Max(held[16:]) > 4 {
				t.Errorf("connections to the silent servers at once: %v, want 24, the last ones one or two at once", held)
			}
			r.must("exec", r.servers[1], "rm", "/tmp/silent")
			r.must("exec", r.post, "postsuper", "-d", "ALL")
		},
		"a stolen password", func(t *testing.T) {
			before := len(r.arrivals(0))
			files("echo 450 4.2.0 later >/tmp/answer")
			own := []string{r.takes(user, outside), r.takes("send@example.test", outside), r.takes("", outside)}
			for _, id := range own {
				r.reasons(id)
			}
			r.publish("2", "-outside", "-sending", "example.test,other.test", "-locked")
			if got := last(r.talk(r.client, r.net4+".3.10:587", login(":587", "PLAIN", user, "short"))[0]); !strings.HasPrefix(got, "535 ") {
				t.Errorf("a login after the lock: %q", got)
			}
			show := r.must("exec", r.post, "nuntius-queue", user)
			for _, id := range own {
				if !strings.Contains(show, "\n"+id+"  waits ") {
					t.Errorf("%s is not shown:\n%s", id, show)
				}
			}
			r.must("exec", r.post, "nuntius-queue", user, "--delete")
			files("rm /tmp/answer")
			r.must("exec", r.post, "postqueue", "-f")
			if q := r.queue(); q != "" || len(r.arrivals(0)) != before {
				t.Errorf("%d mails left, queue %s", len(r.arrivals(0))-before, q)
			}
			r.publish("3", "-outside", "-sending", "example.test,other.test")
		},
		"IPv6", func(t *testing.T) {
			// With the documentation address Postfix does not try IPv6 at all.
			zoneless := func(want string) {
				t.Helper()
				n := len(r.arrivals(0))
				r.takes(user, "x@six.test")
				if want == "" {
					r.until("the mail waits or comes back", func() bool { return strings.Contains(r.must("logs", r.post), "to=<x@six.test>") })
					if len(r.arrivals(0)) != n {
						t.Error("mail left over IPv6 with the documentation address")
					}
					return
				}
				if got := r.arrive(n + 1)[n]; got.client != want || got.tls != "tls" {
					t.Errorf("%+v, want TLS from %s", got, want)
				}
			}
			zoneless("")
			again("edge_ipv6 = 2001:db8::10", "edge_ipv6 = 2001:db8::11")
			zoneless(r.net6 + ":3::10")
			id := r.takes(user, "x@six-number.test")
			if got := r.reasons(id)[0]; got != "no mail server was found for the domain of this address" {
				t.Errorf("a mail server that is an IPv6 address: %q", got)
			}
			// The same in the place of a domain, without brackets.
			for _, to := range []string{"x@" + r.net6 + ":3::51", "x@IPv6:" + r.net6 + ":3::51", "x@::ffff:" + r.net4 + ".3.51", "x@" + r.net6 + ":3::51."} {
				got := r.hands(user, to)
				t.Logf("mail to %s: %s", to, got)
				if got[0] != '5' {
					t.Errorf("mail to %s: %q, want 5xx", to, got)
				}
			}
			r.must("exec", r.post, "postsuper", "-d", id)
			// Both kinds: IPv4 first.
			n := len(r.arrivals(0))
			r.takes(user, outside)
			if got := r.arrive(n + 1)[n]; !strings.HasSuffix(got.client, r.net4+".3.10") {
				t.Errorf("%+v, want IPv4", got)
			}
		},
	)
}

// TestOutage: a server outside is away, and Postfix is killed meanwhile. Each mail
// arrives once.
func TestOutage(t *testing.T) {
	r := newReceiving(t, connectionRate, loginRate)
	r.outsideServers(nil)
	r.certificate(1)
	r.publish("1", "-sending", "example.test")
	r.spool = r.prefix + "-spool"
	r.must("volume", "create", r.spool)
	t.Cleanup(func() { _, _ = docker(t, "rm", "-f", "-v", r.post); _, _ = docker(t, "volume", "rm", r.spool) })
	// The queue is on the disk of the machine here, which can be fuller than 8 GiB.
	r.changed("queue_minfree = 8589934592", "queue_minfree = 0", "maximal_queue_lifetime = 7d", "maximal_queue_lifetime = 7d\nqueue_run_delay = 1s\nminimal_backoff_time = 2s\nmaximal_backoff_time = 2s")
	r.must("stop", r.servers[0])
	var want []string
	for i := range 20 {
		want = append(want, fmt.Sprintf("outage-%d@outside.test", i))
		r.takes(user, want[i])
	}
	// Postfix soon tries only one at a time, and each try takes some seconds. The queue
	// shows no reason for a mail that is due again, so the log says how many were tried.
	r.until("8 of the 20 were tried", func() bool {
		return strings.Count(r.must("logs", r.post), " status=deferred ") >= 8
	})
	if n := len(r.waiting()); n != 20 {
		t.Errorf("%d mails wait, want 20", n)
	}
	r.must("kill", r.post)
	r.must("start", r.post)
	r.must("start", r.servers[0])
	r.until("the queue is empty", func() bool { out, code := docker(t, "exec", r.post, "postqueue", "-j"); return code == 0 && out == "" })
	var got []string
	for _, a := range r.arrivals(0) {
		got = append(got, a.to...)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("arrived %v, want each of the 20 once", got)
	}
}

// TestNotices: what a sender learns when a mail does not arrive. A notice says which
// address the sender wrote to and why it failed. It never says which mailbox or which
// address outside is behind an alias, and names nothing of our networks.
func TestNotices(t *testing.T) {
	r := newReceiving(t, connectionRate, loginRate)
	r.outsideServers(nil)
	r.certificate(1)
	r.publish("1", "-outside", "-sending", "example.test")
	const longAlias = "an-alias-with-a-name-that-is-nearly-as-long-as-it-can-be@example.test"
	answer := func(container, text string) {
		r.t.Helper()
		if text == "" {
			r.must("exec", container, "rm", "-f", "/tmp/answer")
			return
		}
		r.must("exec", container, "sh", "-c", `printf '%s\n' "$1" >/tmp/answer`, "sh", text)
	}
	secret := regexp.MustCompile(`(?i)secret|other@other\.test|` + regexp.QuoteMeta(r.net4+".2.") + `|` + regexp.QuoteMeta(r.net6) + `|172\.30\.|\.internal|outside\.test\[|mx\.outside|sasl_`)
	// notice returns the one new notice to the user.
	notices := 0
	notice := func(t *testing.T, what string) string {
		t.Helper()
		notices++
		r.until("the notice about "+what+" is here", func() bool { return len(r.mails()) == notices })
		mail := r.must("exec", r.dove, "cat", "/tmp/last")
		if found := secret.FindString(mail); found != "" {
			t.Errorf("the notice about %s shows %q:\n%s", what, found, mail)
		}
		if strings.Contains(mail, "\nxxxxxxxx") || !strings.Contains(mail, "Subject: test") {
			t.Errorf("the notice about %s has the text of the mail, or not its header:\n%s", what, mail)
		}
		return mail
	}
	r.steps(
		"to a user", func(t *testing.T) {
			for _, c := range []struct{ to, answer, want string }{
				{"away@example.test", "550 5.1.1 <secret@outside.test>: Recipient address rejected: User unknown", "<away@example.test>: the other server said: 550 5.1.1 <(address)>: Recipient"},
				{"away@alias.test", "550 5.1.1 No such user: secret@outside.test.", "<away@alias.test>: the other server said: 550 5.1.1 No such user: (address)"},
				{"away+word@example.test", "550-5.1.1 secret@outside.test is not here\r\n550 5.1.1 ask secret@outside.test", "<away+word@example.test>: the other server said: 550"},
				{longAlias, "550 5.7.1 not allowed", "<" + longAlias + ">: the other server said: 550 5.7.1 not allowed"},
				{outside, "550 5.7.1 not allowed: " + strings.Repeat("a long text ", 20), "<" + outside + ">: the other server said: 550 5.7.1 not allowed: a long text a long text"},
			} {
				answer(r.servers[0], c.answer)
				r.takes(user, c.to)
				mail := notice(t, c.to)
				if !strings.Contains(strings.ReplaceAll(mail, "\n    ", " "), "\n"+c.want) {
					t.Errorf("the notice about %s has no line %q:\n%s", c.to, c.want, mail)
				}
			}
			answer(r.servers[0], "")
			// Its server is this one, which Postfix says with the domain behind the alias.
			r.takes(user, "silent@example.test")
			const silent = "\n<silent@example.test>: the other server did not take this mail\n"
			if mail := notice(t, "a server that is this one"); strings.Contains(mail, "gone.test") || !strings.Contains(strings.ReplaceAll(mail, "\n    ", " "), silent) {
				t.Errorf("the notice has gone.test or no line %q:\n%s", silent, mail)
			}
		},
		"to an alias that leads outside", func(t *testing.T) {
			// It can be the sender of a mail. The notice goes where the alias leads.
			answer(r.servers[1], "550 5.7.1 not allowed")
			before := len(r.arrivals(0))
			r.must("exec", r.post, "sh", "-c", "printf 'Subject: test\\n\\nxxxxxxxxxx\\n' | sendmail -f away@example.test x@second.test")
			got := r.arrive(before + 1)[before]
			if got.from != "-" || !slices.Equal(got.to, []string{"secret@outside.test"}) {
				t.Errorf("%+v", got)
			}
			answer(r.servers[1], "")
			r.until("the queue is empty", func() bool { return r.queue() == "" })
		},
		"refused", func(t *testing.T) {
			// A server outside refuses a notice: nothing is left, and nobody gets another.
			for _, server := range r.servers {
				answer(server, "550 5.1.1 no such user")
			}
			r.must("exec", r.post, "sh", "-c", "printf 'Subject: test\\n\\ntext\\n' | sendmail -f '<>' x@outside.test && printf 'Subject: test\\n\\ntext\\n' | sendmail -f away@example.test x@second.test")
			r.until("both and the notice are refused", func() bool {
				return strings.Count(r.must("logs", r.post), "status=bounced (the other server said: 550 5.1.1 no such user") >= 3
			})
			r.until("the queue is empty", func() bool { return r.queue() == "" })
			for _, server := range r.servers {
				answer(server, "")
			}
			if n := len(r.mails()); n != notices {
				t.Errorf("%d mails here, want %d", n, notices)
			}
		},
		"to a sender outside, about a mailbox behind an alias", func(t *testing.T) {
			// The mailbox cannot be reached until the mail is too old.
			main, err := os.ReadFile(r.mainCF)
			if err != nil {
				t.Fatal(err)
			}
			r.writeMain(strings.Replace(string(main), "maximal_queue_lifetime = 7d", "maximal_queue_lifetime = 2s\nqueue_run_delay = 1s\nminimal_backoff_time = 3s\nmaximal_backoff_time = 3s", 1))
			r.must("restart", r.post)
			r.until("Postfix greets", func() bool { _, code := docker(r.t, "exec", r.post, "nuntius-health"); return code == 0 })
			hidden := regexp.MustCompile(secret.String() + `|one@example\.test`)
			for i, c := range []struct{ to, answer, want string }{
				{"list@example.test", "451 4.3.0 <one@example.test> the store is away", "the mailbox could not take this mail: 451 4.3.0 <(address)> the store is away"},
				{"postbox@example.test", "452 4.2.2 one@example.test: over quota at " + r.net4 + ".2.30", "the mailbox could not take this mail"},
				{"list@example.test", "451 4.4.0 Proxy failed (connect, session=abc)", "the server of the mailbox was not reached"},
				{"list@example.test", "busy", "the mailbox could not take this mail"},
				{"one@alias.test", "closed", "the server of the mailbox was not reached"},
			} {
				r.must("exec", r.dove, "rm", "-f", "/tmp/busy")
				if c.answer == "closed" || c.answer == "busy" {
					r.must("exec", r.dove, "touch", "/tmp/"+c.answer)
				} else {
					answer(r.dove, c.answer)
				}
				before := len(r.arrivals(0))
				if got := last(r.talk(r.client, r.net4+".3.10:25", envelope(outside, "<"+c.to+">", "DATA", "=1000", "."))[0]); !strings.HasPrefix(got, "250 ") {
					t.Fatalf("mail %d: %q", i, got)
				}
				got := r.arrive(before + 1)[before]
				mail := r.must("exec", r.servers[0], "cat", "/tmp/last")
				if got.from != "-" || !slices.Equal(got.to, []string{outside}) || !strings.Contains(strings.ReplaceAll(mail, "\n    ", " "), "\n<"+c.to+">: "+c.want) {
					t.Errorf("mail %d: %+v, want %q\n%s", i, got, c.want, mail)
				}
				if found := hidden.FindString(mail); found != "" {
					t.Errorf("notice %d shows %q:\n%s", i, found, mail)
				}
			}
		},
		"many mails to one server that is away", func(t *testing.T) {
			// Each notice has the reason of master.cf, also after many failures in a row.
			check := func(container, want string, hidden *regexp.Regexp, n int) {
				t.Helper()
				all := r.notices(container)
				for _, mail := range all[len(all)-n:] {
					if found := hidden.FindString(mail); found != "" || !strings.Contains(strings.ReplaceAll(mail, "\n    ", " "), want) {
						t.Errorf("a notice shows %q, or not %q:\n%s", found, want, mail)
					}
				}
			}
			var sessions [][]string
			for range 12 {
				sessions = append(sessions, envelope(outside, "<list@example.test>", "DATA", "=1000", "."))
			}
			before := len(r.arrivals(0))
			r.talk(r.client, r.net4+".3.10:25", sessions...)
			r.arrive(before + 12)
			check(r.servers[0], "\n<list@example.test>: the server of the mailbox was not reached", regexp.MustCompile(secret.String()+`|one@example\.test`), 12)

			r.must("exec", r.dove, "rm", "/tmp/closed")
			r.must("exec", r.dove, "rm", "-f", "/tmp/answer")
			r.must("exec", r.servers[0], "touch", "/tmp/closed")
			here := len(r.mails())
			for range 12 {
				r.takes(user, "away@example.test")
			}
			r.until("12 notices are here", func() bool { return len(r.mails()) == here+12 })
			check(r.dove, "\n<away@example.test>: the connection to the other server broke off", secret, 12)
		},
	)
}
