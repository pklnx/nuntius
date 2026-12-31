package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The tests of mail from outside that goes on to other servers (pklnx/nuntius#166).

const (
	stranger = "x@second.test" // its server is r.servers[1], the targets are at r.servers[0]
	notNow   = "450 4.7.1 "
	// The mail name of the data. That of main.cf is mail.example.org.
	mailName = "edge.mail-name.test"
)

// newKey is a key for return addresses.
func newKey() string {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return base64.RawURLEncoding.EncodeToString(key)
}

// forwarding publishes data with which mail to away@ and both@example.test is forwarded.
func (r *receiving) forwarding(generation int, keys, name string, more ...string) {
	r.t.Helper()
	r.publish(strconv.Itoa(generation), append([]string{"-outside", "-sending", "example.test", "-srs-keys", keys, "-mail-name", name}, more...)...)
}

// comes gives in a mail on port 25 and returns the last reply, or the first refusal.
func (r *receiving) comes(sender, text string, to ...string) string {
	r.t.Helper()
	commands := []string{"EHLO client.example.test", "MAIL FROM:<" + sender + ">"}
	for _, a := range to {
		commands = append(commands, "RCPT TO:<"+a+">")
	}
	got := r.talk(r.client, r.net4+".3.10:25", append(commands, "DATA", text, "=."))[0]
	for _, reply := range got[1:] {
		if reply[0] > '3' {
			return reply
		}
	}
	return last(got)
}

func (r *receiving) taken(sender, text string, to ...string) {
	r.t.Helper()
	if got := r.comes(sender, text, to...); !strings.HasPrefix(got, "250 ") {
		r.t.Fatalf("from <%s> to %s: %q", sender, to, got)
	}
}

func (r *receiving) empty() {
	r.t.Helper()
	r.until("the queue is empty", func() bool { return r.queue() == "" })
}

// answer is what a stand-in says to every recipient; without a text it takes them.
func (r *receiving) answer(container, text string) {
	r.t.Helper()
	if text == "" {
		r.must("exec", container, "rm", "-f", "/tmp/answer")
		return
	}
	r.must("exec", container, "sh", "-c", `printf '%s\n' "$1" >/tmp/answer`, "sh", text)
}

func (r *receiving) lastMail(container string) string {
	r.t.Helper()
	return r.must("exec", container, "cat", "/tmp/last")
}

// senders are those of the mails that the LMTP server took.
func (r *receiving) senderList() []string {
	r.t.Helper()
	return strings.Fields(r.must("exec", r.dove, "cat", "/tmp/senders"))
}

func (r *receiving) greets() {
	r.t.Helper()
	r.until("Postfix greets", func() bool { _, code := docker(r.t, "exec", r.post, "nuntius-health"); return code == 0 })
}

func (r *receiving) edgeReady(generation int) {
	r.t.Helper()
	r.must("exec", r.edge, "/fixture-probe", "-mode", "health", "-phase", "ready", "-generation", strconv.Itoa(generation))
}

// signedMail is a mail with a DKIM signature of second.test and everything that a server
// on the way could change, and the DNS record for it.
func signedMail(t *testing.T) (mail, record string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	// The canonical form is written out by hand.
	body := sha256.Sum256([]byte("gr\u00fc\u00dfe\r\nFrom here\r\n.dot\r\n trailing\r\n"))
	head := "v=1; a=rsa-sha256; c=relaxed/relaxed; d=second.test; s=one; h=from:to:subject:mime-version:from; bh=" + base64.StdEncoding.EncodeToString(body[:]) + "; b="
	sum := sha256.Sum256([]byte("from:Ann <x@second.test>\r\nto:both@example.test\r\nsubject:=?utf-8?q?gr=C3=BC=C3=9Fe?= two spaces\r\nmime-version:1.0\r\ndkim-signature:" + head))
	raw, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	b := base64.StdEncoding.EncodeToString(raw)
	return "Received: from first.test by relay.test; Wed, 30 Dec 2026 10:00:00 +0000\r\n" +
		"DKIM-Signature: " + head + b[:70] + "\r\n\t" + b[70:] + "\r\nFROM:   Ann  <x@second.test>\r\nto: both@example.test\r\n" +
		"Subject: =?utf-8?q?gr=C3=BC=C3=9Fe?=   two  spaces\r\nMIME-version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
		"gr\u00fc\u00dfe \r\nFrom here\r\n..dot\r\n\ttrailing  \r\n\r\n", "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(public)
}

// signatures is what tools/dkim-probe says about a mail that a stand-in has.
func signatures(t *testing.T, mail, record string) string {
	t.Helper()
	cmd := exec.Command("go", "run", "../dkim-probe", "verify", record) // #nosec G204 -- the test's own key
	cmd.Stdin = strings.NewReader(strings.ReplaceAll(mail, "\n", "\r\n") + "\r\n")
	var failure bytes.Buffer
	cmd.Stderr = &failure
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %s", err, &failure)
	}
	return strings.TrimSpace(string(out))
}

// TestForward: what other servers get, what comes back, and to whom.
func TestForward(t *testing.T) {
	r := newReceiving(t, connectionRate, loginRate)
	r.outsideServers(nil)
	r.certificate(1)
	r.forwarding(1, newKey(), mailName)
	const longAlias = "an-alias-with-a-name-that-is-nearly-as-long-as-it-can-be@example.test"
	port25 := r.net4 + ".3.10:25"
	logins := []string{r.net4 + ".3.10:465", r.net4 + ".3.10:587"}
	var back string // the return address of stranger
	form := regexp.MustCompile(`^SRS0=[a-z2-7]{12}=[a-z2-7]{2}=second\.test=x@` + regexp.QuoteMeta(mailName) + `$`)
	// The filter puts a doubtful mail off once, and can learn from a mail (pklnx/nuntius#165). So it
	// must see each mail once: not in the second pass, and no notice of our own.
	filtered := func() int { return strings.Count(r.must("logs", r.filter), "mail") }
	r.steps(
		"a signed mail to a mailbox and two targets", func(t *testing.T) {
			mail, record := signedMail(t)
			before := filtered()
			r.taken(stranger, "+"+mail, "Both+Word@alias.test")
			r.until("it is at both servers and here", func() bool { return len(r.arrivals(0)) == 1 && len(r.arrivals(1)) == 1 && len(r.mails()) == 1 })
			if n := filtered() - before; n != 1 {
				t.Errorf("the filter saw the mail %d times, want 1", n)
			}
			a, b := r.arrivals(0)[0], r.arrivals(1)[0]
			back = a.from
			if !form.MatchString(a.from) || b.from != a.from || !slices.Equal(a.to, []string{"o'secret-2@outside.test"}) || !slices.Equal(b.to, []string{"secret-3@second.test"}) || a.tls != "tls" {
				t.Errorf("outside: %+v and %+v", a, b)
			}
			if got := r.senderList(); !slices.Equal(got, []string{stranger}) || !slices.Equal(r.mails(), []string{user}) {
				t.Errorf("here: %q from %q", r.mails(), got)
			}
			original := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(mail, "\r\n", "\n"), "\n..", "\n."))
			for _, server := range r.servers {
				got := r.lastMail(server)
				added, whole := strings.CutSuffix(strings.TrimSpace(got), original)
				if !whole {
					t.Errorf("the mail is changed:\n%s", got)
				}
				// The filter compares with the mail name of control, not with that of Postfix.
				if n := strings.Count(got, "X-Nuntius-Forwarded: "+mailName+"\n"); n != 1 || strings.Count(got, "X-Nuntius-Forwarded") != 1 {
					t.Errorf("X-Nuntius-Forwarded is there %d times:\n%s", n, added)
				}
				if strings.Contains(added, "127.0.0.1") || strings.Contains(added, "forward.invalid") || strings.Count(added, "Received:") != 1 {
					t.Errorf("the lines above show the way inside:\n%s", added)
				}
				if got := signatures(t, got, record); got != "second.test one good" {
					t.Errorf("the signature: %q", got)
				}
				if got := signatures(t, strings.Replace(got, "dot", "dots", 1), record); got != "second.test one the body was changed" {
					t.Errorf("counter-proof, a changed mail: %q", got)
				}
			}
			if here := r.lastMail(r.dove); strings.Contains(here, "X-Nuntius-Forwarded") || !strings.Contains(here, "Received: from first.test") {
				t.Errorf("the mail here:\n%s", here)
			}
		},
		"a user writes to the same alias", func(t *testing.T) {
			r.takes(user, "both@example.test")
			r.until("it is at both servers and here", func() bool { return len(r.arrivals(0)) == 2 && len(r.arrivals(1)) == 2 && len(r.mails()) == 2 })
			if a, b := r.arrivals(0)[1], r.arrivals(1)[1]; a.from != user || b.from != user || strings.Contains(r.lastMail(r.servers[0]), "X-Nuntius-Forwarded") {
				t.Errorf("%+v, %+v, or the mail is marked as forwarded", a, b)
			}
		},
		"a notice comes back", func(t *testing.T) {
			for _, to := range []string{back, strings.ToLower(back), strings.ToUpper(back), back + ".", `"` + strings.Replace(back, "@", `"@`, 1)} {
				n := len(r.arrivals(1))
				r.taken("", "=100", to)
				r.until("it is at the first sender", func() bool { return len(r.arrivals(1)) == n+1 })
				if got := r.arrivals(1)[n]; got.from != "-" || len(got.to) != 1 || !strings.EqualFold(got.to[0], stranger) {
					t.Errorf("to %s: %+v", to, got)
				}
			}
		},
		"only that", func(t *testing.T) {
			before := len(r.arrivals(0)) + len(r.arrivals(1))
			at := strings.IndexByte(back, '=') + 1
			other := "a"
			if back[at] == 'a' {
				other = "b"
			}
			const only, unknown = "550 5.7.1 ", "550 5.1.1 "
			for _, c := range []struct{ what, from, to, want string }{
				{"a sender", "someone@second.test", back, only},
				{"one of our users as the sender", user, back, only},
				{"itself as the sender", back, back, only},
				{"with a dot", stranger, back + ".", only},
				{"in quotes", stranger, `"` + strings.Replace(back, "@", `"@`, 1), only},
				{"in capitals", stranger, strings.ToUpper(back), only},
				{"with a route", "", "@second.test:" + back, "501 5.1.3 "},
				{"a name in two parts", "", `"SRS0"` + back[4:], "501 5.1.3 "},
				{"another check", "", back[:at] + other + back[at+1:], unknown},
				{"another domain", "", strings.Replace(back, "second.test", "outside.test", 1), unknown},
				{"another name", "", strings.Replace(back, "=x@", "=y@", 1), unknown},
				{"SRS1", "", strings.Replace(back, "SRS0", "SRS1", 1), unknown},
				{"too short", "", "SRS0=x@" + mailName, unknown},
				{"another name at the mail name", "", "info@" + mailName, unknown},
				{"postmaster at the mail name", "", "postmaster@" + mailName, unknown},
				{"the usual form", "", "SRS0=ab12=XY=second.test=x@" + mailName, unknown},
				{"the usual form with a sender", stranger, "SRS0=ab12=XY=second.test=x@" + mailName, only},
			} {
				got := last(r.talk(r.client, port25, envelope(c.from, "<"+c.to+">"))[0])
				if !strings.HasPrefix(got, c.want) || c.want == only && !strings.Contains(got, "this address takes only failure notices") {
					t.Errorf("%s: %q, want %s", c.what, got, c.want)
				}
				for _, address := range logins {
					for _, from := range []string{user, ""} {
						if got := last(r.talk(r.client, address, login(address, "PLAIN", user, "short", "MAIL FROM:<"+from+">", "RCPT TO:<"+c.to+">"))[0]); !strings.HasPrefix(got, "550 ") && (c.want[:3] != "501" || !strings.HasPrefix(got, c.want)) {
							t.Errorf("%s over %s from <%s>: %q, want 550", c.what, address, from, got)
						}
					}
				}
			}
			r.empty()
			if n := len(r.arrivals(0)) + len(r.arrivals(1)); n != before {
				t.Errorf("%d mails went out", n-before)
			}
		},
		"odd first senders, there and back", func(t *testing.T) {
			for _, from := range []string{"a=b=c@second.test", "a#b+c@second.test", `"a b"@second.test`, `"a, b"@second.test`, `"a:b"@second.test`, "SRS0=ab12=XY=third.test=x@second.test", "Big.Name@Second.Test",
				`"a..b"@second.test`, `"Kim."@second.test`, `"a\"b"@second.test`, `"a\\b"@second.test`, `"at@home"@second.test`, "a!b@second.test", "a%b@second.test"} {
				n, m := len(r.arrivals(0)), len(r.arrivals(1))
				r.taken(from, "=100", "away@example.test")
				address := r.arrive(n + 1)[n].from
				if !strings.HasSuffix(address, "@"+mailName) || strings.ContainsAny(address, `"\%! `) || strings.Contains(address, "..") || strings.Contains(address, ".@") {
					t.Errorf("from %s it arrives from %q", from, address)
					continue
				}
				r.taken("", "=100", address)
				r.until("the notice is at the first sender", func() bool { return strings.Count(r.must("logs", r.servers[1]), "\nfrom ")+1 >= m+1 && r.queue() == "" })
				if got := r.must("logs", "--tail", "2", r.servers[1]); !strings.Contains(got, "mail "+from+" ") {
					t.Errorf("from %s the notice went to\n%s", from, got)
				}
			}
			// A name with such dots counts in no other form, on no port.
			check := strings.Join(strings.SplitN(back, "=", 5)[:4], "=") + "="
			for _, name := range []string{"a..b", "a.", ".a"} {
				for _, to := range []string{check + name + "@" + mailName, `"` + check + name + `"@` + mailName} {
					if got := r.comes("", "=100", to); !strings.HasPrefix(got, "550 5.1.1 ") {
						t.Errorf("port 25 for %s: %q", to, got)
					}
					for _, address := range logins {
						if got := last(r.talk(r.client, address, login(address, "PLAIN", user, "short", "MAIL FROM:<>", "RCPT TO:<"+to+">"))[0]); !strings.HasPrefix(got, "550 ") {
							t.Errorf("%s for %s: %q", address, to, got)
						}
					}
				}
			}
		},
		"no sender, and one that is too long", func(t *testing.T) {
			for from, want := range map[string]string{"": "-", strings.Repeat("l", 64) + "@" + strings.Repeat("sub.", 40) + "second.test": "-", strings.Repeat("l", 64) + "@" + strings.Repeat("sub.", 20) + "second.test": ""} {
				n := len(r.arrivals(0))
				r.taken(from, "=100", "away@example.test")
				if got := r.arrive(n + 1)[n].from; want != "" && got != want || want == "" && !strings.HasPrefix(got, "SRS0=") {
					t.Errorf("a sender of %d characters arrives as %q", len(from), got)
				}
			}
		},
		"a return address is the only recipient", func(t *testing.T) {
			n := len(r.arrivals(0))
			r.taken("kim.b@second.test", "=100", "away@example.test")
			address := r.arrive(n + 1)[n].from
			const alone = "450 4.7.1 "
			check := func(what string, text []string, to ...string) {
				t.Helper()
				commands := []string{"EHLO client.example.test", "MAIL FROM:<>"}
				for _, a := range to {
					commands = append(commands, "RCPT TO:<"+a+">")
				}
				got := r.talk(r.client, port25, append(commands, text...))[0]
				if !strings.HasPrefix(got[3], "250 ") || !strings.HasPrefix(got[4], alone) || !strings.HasPrefix(last(got), "250 ") {
					t.Errorf("%s: %q", what, got[3:])
				}
			}
			for _, to := range []string{address, `"` + strings.Replace(address, "@", `"@`, 1)} {
				for _, text := range [][]string{{"DATA", "=100", "=."}, {"+BDAT 3 LAST\r\nx\r\n", "<"}} {
					for _, other := range []string{user, "away@example.test", address} {
						before, here := len(r.arrivals(1)), len(r.mails())
						check(to+" and then "+other, text, to, other)
						r.empty()
						if a, b := len(r.arrivals(1))-before, len(r.mails())-here; a != 1 || b != 0 {
							t.Errorf("to %s and then %s: %d mails to the first sender and %d here", to, other, a, b)
						}
					}
					before, here := len(r.arrivals(1)), len(r.mails())
					check(to+" after another", text, user, to)
					r.delivered(here + 1)
					if a := len(r.arrivals(1)) - before; a != 0 {
						t.Errorf("to %s after another: %d mails to the first sender", to, a)
					}
				}
			}
			// Other mail can have more recipients.
			r.taken("", "=100", user, "one+word@example.test", "other@other.test", "away@example.test")
			r.empty()
		},
		"one mail to several aliases", func(t *testing.T) {
			n := len(r.arrivals(0))
			r.taken(stranger, "=100", "away@example.test", "away+b@alias.test", "both@example.test")
			r.empty()
			var got []string
			for _, a := range r.arrivals(0)[n:] {
				got = append(got, a.to...)
			}
			if slices.Sort(got); !slices.Equal(got, []string{"o'secret-2@outside.test", "secret@outside.test"}) {
				t.Errorf("at the server outside: %q", got)
			}
		},
		"a target refuses", func(t *testing.T) {
			r.answer(r.servers[0], "550 5.1.1 <secret@outside.test>: no such user")
			hidden := regexp.MustCompile(`(?i)secret|forward\.invalid|outside\.test|127\.0\.0\.1|Original-Recipient|` + regexp.QuoteMeta(r.net4+".2."))
			for _, to := range []string{"away@example.test", "away+word@alias.test", longAlias, strings.Replace(longAlias, "@", "+"+strings.Repeat("word", 10)+"@", 1), "both@example.test"} {
				n, here := len(r.notices0(1)), len(r.mails())
				r.taken(stranger, "=100", to)
				r.until("the notice is at the first sender", func() bool { return len(r.notices0(1)) == n+1 })
				r.empty()
				mail := r.notices0(1)[n]
				if found := hidden.FindString(mail); found != "" {
					t.Errorf("the notice about %s shows %q:\n%s", to, found, mail)
				}
				if !strings.HasPrefix(mail, stranger+"\n") || !strings.Contains(strings.ReplaceAll(mail, "\n    ", " "), "\n<"+to+">: the other server said: 550 5.1.1") {
					t.Errorf("the notice does not name %s:\n%s", to, mail)
				}
				if want := map[bool]int{true: 1}[to == "both@example.test"]; len(r.mails()) != here+want {
					t.Errorf("%s: %d mails here, want %d", to, len(r.mails())-here, want)
				}
			}
			r.answer(r.servers[0], "")
			// So short that Postfix breaks no line in it.
			r.answer(r.servers[1], "550 5.1.1 no such user")
			n := len(r.notices0(0))
			before := filtered()
			r.taken("x@outside.test", "=100", "s@alias.test")
			r.until("the notice is at the first sender", func() bool { return len(r.notices0(0)) == n+1 })
			if n := filtered() - before; n != 1 {
				t.Errorf("the filter saw the mail and the notice %d times, want 1", n)
			}
			if mail := r.notices0(0)[n]; strings.Contains(mail, "t@second") || strings.Contains(mail, "forward.invalid") || !strings.Contains(mail, "\n<s@alias.test>:\n    the other server said: 550 5.1.1") {
				t.Errorf("the notice:\n%s", mail)
			}
			r.answer(r.servers[1], "")
		},
		"the filter has a doubt", func(t *testing.T) {
			r.must("exec", r.filter, "touch", "/tmp/stay")
			out, notices, here := len(r.arrivals(0)), len(r.notices0(1)), len(r.mails())
			r.taken(stranger, "=100", "both@example.test")
			r.until("the second pass has an answer", func() bool { return len(r.notices0(1)) == notices+1 || len(r.arrivals(0)) > out })
			r.empty()
			if len(r.arrivals(0)) != out || len(r.mails()) != here+1 {
				t.Fatalf("%d mails outside and %d here, want 0 and 1", len(r.arrivals(0))-out, len(r.mails())-here)
			}
			mail := r.notices0(1)[notices]
			if !strings.Contains(strings.ReplaceAll(mail, "\n    ", " "), "\n<both@example.test>: not forwarded: the filter has a doubt\n") || strings.Contains(mail, "forward.invalid") || strings.Contains(mail, "secret") {
				t.Errorf("the notice:\n%s", mail)
			}
			// Without a sender nobody gets a notice, and the log says why.
			logged := func() int {
				return strings.Count(r.must("logs", r.post), "reject: header X-Nuntius-Stay: own address not confirmed from ")
			}
			before := logged()
			r.taken("", "=100", "both@example.test")
			r.until("the mail is here", func() bool { return len(r.mails()) == here+2 })
			r.empty()
			if len(r.arrivals(0)) != out || len(r.notices0(1)) != notices+1 || logged() != before+1 {
				t.Errorf("without a sender: %d outside, %d notices, %d lines in the log", len(r.arrivals(0))-out, len(r.notices0(1))-notices-1, logged()-before)
			}
			r.must("exec", r.filter, "rm", "/tmp/stay")
		},
	)
}

// notices0 is notices, also before there is one.
func (r *receiving) notices0(server int) []string {
	r.t.Helper()
	if _, code := docker(r.t, "exec", r.servers[server], "test", "-e", "/tmp/notices"); code != 0 {
		return nil
	}
	return r.notices(r.servers[server])
}

// TestForwardFailures: something on the way is missing, before, between and after the two
// passes. No mail is lost, and none goes out that should not.
func TestForwardFailures(t *testing.T) {
	r := newReceiving(t, connectionRate, loginRate)
	r.outsideServers(nil)
	r.certificate(1)
	first := newKey()
	generation := 1
	r.forwarding(generation, first, mailName)
	r.spool = r.prefix + "-spool"
	r.must("volume", "create", r.spool)
	t.Cleanup(func() { _, _ = docker(t, "rm", "-f", "-v", r.post); _, _ = docker(t, "volume", "rm", r.spool) })
	const quick = "queue_run_delay = 1s\nminimal_backoff_time = 2s\nmaximal_backoff_time = 2s\n"
	r.changed("queue_minfree = 8589934592", "queue_minfree = 0", "maximal_queue_lifetime = 7d\n", "maximal_queue_lifetime = 7d\n"+quick)
	main, err := os.ReadFile(r.mainCF)
	if err != nil {
		t.Fatal(err)
	}
	// with starts Postfix again with more lines in main.cf.
	with := func(lines string) {
		r.t.Helper()
		r.writeMain(string(main) + lines)
		r.must("restart", r.post)
		r.greets()
	}
	next := func(keys, name string, more ...string) {
		r.t.Helper()
		generation++
		r.forwarding(generation, keys, name, more...)
	}
	rcpt := func(from, to string) string {
		r.t.Helper()
		return last(r.talk(r.client, r.net4+".3.10:25", envelope(from, "<"+to+">"))[0])
	}
	// held takes a mail that waits between the two passes.
	held := func(to string) string {
		r.t.Helper()
		with("\ndefer_transports = forward\n")
		r.taken(stranger, "=100", to)
		var id string
		r.until("the mail waits between the passes", func() bool {
			w := r.waiting()
			if len(w) == 1 && strings.HasSuffix(w[0].Recipients[0].Address, ".forward.invalid") && w[0].Queue == "deferred" {
				id = w[0].ID
			}
			return id != ""
		})
		return id
	}
	waitsForward := func(id string) {
		r.t.Helper()
		r.until("the mail waits to be forwarded", func() bool {
			return !slices.ContainsFunc(r.reasons(id), func(s string) bool { return s != "this mail waits to be forwarded" })
		})
	}
	numbers := func() (n queueNumbers) {
		r.t.Helper()
		r.must("exec", r.post, "sh", "-c", "mkdir -p /tmp/n && nuntius-queue --count /tmp/n")
		if err := json.Unmarshal([]byte(r.must("exec", r.post, "cat", "/tmp/n/queue.json")), &n); err != nil {
			r.t.Fatal(err)
		}
		return n
	}
	outside := func() int { r.t.Helper(); return len(r.arrivals(0)) }
	r.steps(
		"nuntius-edge is away between the passes", func(t *testing.T) {
			id := held("both@example.test")
			r.until("the mail here is delivered", func() bool { return len(r.mails()) == 1 })
			r.must("stop", r.edge)
			with("")
			// Then Postfix knows no way for any mail.
			r.until("the mail waits without an answer", func() bool { return r.reasons(id)[0] == "address resolver failure" })
			if got := rcpt(stranger, "both@example.test"); !strings.HasPrefix(got, "451 ") {
				t.Errorf("port 25 without nuntius-edge: %q", got)
			}
			r.must("start", r.edge)
			r.edgeReady(generation)
			r.empty()
			if a, b := r.arrivals(0), r.arrivals(1); len(a) != 1 || len(b) != 1 || len(r.mails()) != 1 {
				t.Errorf("outside %+v and %+v, here %d, want each once", a, b, len(r.mails()))
			}
		},
		"sending goes off between the passes", func(t *testing.T) {
			id := held("away@example.test")
			generation++
			r.publish(strconv.Itoa(generation), "-outside", "-sending", "other.test", "-srs-keys", first, "-mail-name", mailName)
			with("")
			waitsForward(id)
			if n := numbers(); n.Outside.Mails != 1 || n.Here.Mails+n.Untried.Mails != 0 {
				t.Errorf("nuntius-queue counts %+v, want one mail for other servers", n)
			}
			if outside() != 1 {
				t.Error("it went out")
			}
			next(first, mailName)
			r.empty()
			if outside() != 2 {
				t.Errorf("%d mails outside after sending is on again, want 2", outside())
			}
		},
		"a target is taken out between the passes", func(t *testing.T) {
			held("away@example.test")
			generation++
			r.publish(strconv.Itoa(generation), "-sending", "example.test", "-srs-keys", first, "-mail-name", mailName)
			with("")
			r.until("the first sender has a notice", func() bool { return len(r.notices0(1)) == 1 })
			r.empty()
			if mail := r.notices0(1)[0]; outside() != 2 || !strings.Contains(mail, "\n<away@example.test>: this mail could not be forwarded\n") {
				t.Errorf("%d mails outside, and the notice:\n%s", outside(), mail)
			}
			next(first, mailName)
		},
		"sending goes off after the second pass", func(t *testing.T) {
			r.answer(r.servers[0], "450 4.2.0 come back later")
			r.taken(stranger, "=100", "away@example.test")
			r.until("the mail waits for the other server", func() bool {
				w := r.waiting()
				return len(w) == 1 && strings.HasPrefix(w[0].Sender, "SRS0=") && strings.HasPrefix(w[0].Recipients[0].Reason, "the other server said: 450 4.2.0")
			})
			id := r.waiting()[0].ID
			generation++
			r.publish(strconv.Itoa(generation), "-outside", "-srs-keys", first, "-mail-name", mailName)
			// qmgr remembers the answer about the last sender. After another mail it asks again.
			r.taken(stranger, "=100", user)
			r.until("all domains off: it waits", func() bool { return r.reasons(id)[0] == "sending to other servers is off for this domain" })
			r.answer(r.servers[0], "")
			// Another domain on, and only a new key: it leaves, by the form of its sender.
			generation++
			r.publish(strconv.Itoa(generation), "-outside", "-sending", "other.test", "-srs-keys", newKey(), "-mail-name", mailName)
			r.taken(stranger, "=100", user)
			r.empty()
			if outside() != 3 {
				t.Errorf("%d mails outside, want 3", outside())
			}
			next(first, mailName)
		},
		"something is missing", func(t *testing.T) {
			for what, args := range map[string][]string{
				"no key":              {"-sending", "example.test", "-mail-name", mailName},
				"no mail name":        {"-sending", "example.test", "-srs-keys", first},
				"sending is off":      {"-srs-keys", first, "-mail-name", mailName},
				"another domain's on": {"-sending", "alias.test,other.test", "-srs-keys", first, "-mail-name", mailName},
			} {
				generation++
				r.publish(strconv.Itoa(generation), append([]string{"-outside"}, args...)...)
				for _, to := range []string{"away@example.test", "both+word@Example.test", "both@alias.test"} {
					if got := rcpt(stranger, to); !strings.HasPrefix(got, notNow) || !strings.Contains(got, "mail to this address cannot be forwarded now") {
						t.Errorf("%s, to %s: %q", what, to, got)
					}
				}
				if got := rcpt(stranger, user); !strings.HasPrefix(got, "250 ") {
					t.Errorf("%s, to a mailbox: %q", what, got)
				}
			}
		},
		"the key changes", func(t *testing.T) {
			next(first, mailName)
			back := r.arrivals(0)[0].from
			second := newKey()
			for _, c := range []struct{ keys, want string }{{first, "250 "}, {second + "," + first, "250 "}, {second, "550 5.1.1 "}} {
				next(c.keys, mailName)
				if got := rcpt("", back); !strings.HasPrefix(got, c.want) {
					t.Errorf("%q, want %s", got, c.want)
				}
			}
			generation++
			r.publish(strconv.Itoa(generation), "-outside", "-sending", "example.test", "-mail-name", mailName)
			if got := rcpt("", back); got[0] != '4' {
				t.Errorf("without a key: %q, want 4xx", got)
			}
			next(first, mailName)
		},
		"a mail as large as allowed", func(t *testing.T) {
			r.writeMain(strings.Replace(string(main), "message_size_limit = 104857600", "message_size_limit = 200000", 1))
			r.must("restart", r.post)
			r.greets()
			n := outside()
			// Just below the limit, found by trying.
			for size := 200000; ; size -= 72 {
				if size < 190000 {
					t.Fatal("no size is taken")
				}
				if got := r.comes(stranger, "="+strconv.Itoa(size), "away@example.test"); strings.HasPrefix(got, "250 ") {
					t.Logf("%d bytes of text", size)
					break
				}
			}
			r.empty()
			if outside() != n+1 {
				t.Errorf("%d mails outside, want 1", outside()-n)
			}
			with("")
		},
		"Postfix is killed", func(t *testing.T) {
			n := outside()
			give := func(name string) {
				var sessions [][]string
				for i := range 15 {
					sessions = append(sessions, []string{"EHLO client.example.test", "MAIL FROM:<" + name + "-" + strconv.Itoa(i) + "@second.test>", "RCPT TO:<away@example.test>", "DATA", "=5000", "=."})
				}
				for _, got := range r.talk(r.client, r.net4+".3.10:25", sessions...) {
					if !strings.HasPrefix(last(got), "250 ") {
						t.Fatal(last(got))
					}
				}
			}
			// 15 mails wait between the passes, and 15 are on their way.
			with("\ndefer_transports = forward\n")
			give("between")
			r.until("15 mails wait", func() bool { return len(r.waiting()) == 15 })
			r.writeMain(string(main))
			r.must("restart", r.post)
			r.greets()
			give("way")
			r.must("kill", r.post)
			t.Logf("killed with %d of 30 outside", outside()-n)
			r.must("start", r.post)
			r.greets()
			r.empty()
			got := map[string]int{}
			for _, a := range r.arrivals(0)[n:] {
				name, _, _ := strings.Cut(a.from[strings.LastIndexByte(a.from[:strings.LastIndexByte(a.from, '@')], '=')+1:], "@")
				got[name]++
			}
			// As with every mail server a mail can come twice if the last answer got lost.
			for i := range 15 {
				for _, name := range []string{"between-" + strconv.Itoa(i), "way-" + strconv.Itoa(i)} {
					if got[name] == 0 {
						t.Errorf("%s is lost", name)
					}
				}
			}
			t.Logf("%d mails arrived for 30", outside()-n)
		},
		"the other server is away", func(t *testing.T) {
			r.writeMain(strings.Replace(string(main), "maximal_queue_lifetime = 7d", "maximal_queue_lifetime = 2s", 1))
			r.must("restart", r.post)
			r.greets()
			r.must("exec", r.servers[0], "touch", "/tmp/closed")
			n := len(r.notices0(1))
			r.taken(stranger, "=100", "both@example.test")
			r.until("the first sender has a notice", func() bool { return len(r.notices0(1)) == n+1 })
			mail := r.notices0(1)[n]
			if !strings.Contains(strings.ReplaceAll(mail, "\n    ", " "), "\n<both@example.test>: the connection to the other server broke off\n") || strings.Contains(mail, "secret") || strings.Contains(mail, "forward.invalid") {
				t.Errorf("the notice:\n%s", mail)
			}
		},
	)
}

// TestForwardLimits: more than an alias, or a return address, may have in an hour.
func TestForwardLimits(t *testing.T) {
	r := newReceiving(t, connectionRate, loginRate)
	r.outsideServers(nil)
	r.certificate(1)
	r.forwarding(1, newKey(), mailName, "-many", "90")
	addresses := func() (n int) {
		for _, a := range r.arrivals(0) {
			n += len(a.to)
		}
		return n
	}
	r.steps(
		"an alias with 90 targets", func(t *testing.T) {
			// Each spelling is the same alias, and a mail is taken while there is any room.
			for i, to := range []string{"many@example.test", "many+1@alias.test", "MANY+2@example.test"} {
				r.taken(stranger, "=100", to)
				r.until("the second pass is over", func() bool {
					w := r.waiting()
					return addresses() == min(200, 90*(i+1)) && !slices.ContainsFunc(w, func(w waiting) bool { return w.Queue != "deferred" })
				})
			}
			n := 0
			for _, w := range r.waiting() {
				for _, reason := range w.reasons() {
					if n++; reason != "this mail waits to be forwarded" {
						t.Errorf("an address waits because %q", reason)
					}
				}
			}
			if addresses() != 200 || n != 70 {
				t.Errorf("%d addresses got the mail and %d wait, want 200 and 70", addresses(), n)
			}
			for _, to := range []string{"many@example.test", "many+3@alias.test"} {
				if got := r.comes(stranger, "=100", to); !strings.HasPrefix(got, notNow) {
					t.Errorf("to %s at the limit: %q", to, got)
				}
			}
			if got := r.must("logs", r.edge); !strings.Contains(got, "limit for forwarded mail reached") || !strings.Contains(got, "many@example.test") {
				t.Errorf("no line in the log of nuntius-edge:\n%s", got)
			}
		},
		"another alias in many spellings", func(t *testing.T) {
			// The third time on port 25 gets 450, for that server to send it again.
			commands := []string{"EHLO client.example.test", "MAIL FROM:<" + stranger + ">", "RCPT TO:<" + user + ">"}
			for i := range 15 {
				commands = append(commands, "RCPT TO:<both+"+strconv.Itoa(i)+"@example.test>")
			}
			before := addresses()
			got := r.talk(r.client, r.net4+".3.10:25", append(commands, "DATA", "=100", "=."))[0]
			for i, reply := range got[4:19] {
				if want := map[bool]string{true: "250 ", false: notNow}[i < 2]; !strings.HasPrefix(reply, want) {
					t.Errorf("spelling %d: %q, want %s", i, reply, want)
				}
			}
			if !strings.HasPrefix(last(got), "250 ") {
				t.Fatal(last(got))
			}
			out := func() bool { q := r.queue(); return !strings.Contains(q, "both") && !strings.Contains(q, "secret-") }
			r.until("the mail is out", out)
			if n := addresses() - before; n != 1 || len(r.arrivals(1)) != 1 {
				t.Errorf("%d and %d mails at the two targets, want 1 and 1", n, len(r.arrivals(1)))
			}
			// The same for mail that waits already.
			r.must("exec", r.post, "sh", "-c", `set --; for i in $(seq 300); do set -- "$@" "o'secret-2#outside.test#both+$i@example.test.forward.invalid" "secret-3#second.test#both+$i@example.test.forward.invalid"; done
				echo text | sendmail -f x@second.test "$@"`)
			r.until("they are out", func() bool { return len(r.arrivals(1)) > 1 && out() })
			t.Logf("600 waiting recipients: %d and %d mails at the two targets", addresses()-before-1, len(r.arrivals(1))-1)
			if a, b := addresses()-before-1, len(r.arrivals(1))-1; a < 1 || b < 1 || a+b > 24 {
				t.Errorf("%d and %d mails for 12 parts of the queue file, want at most 24", a, b)
			}
			r.taken(stranger, "=100", "both@example.test")
			r.until("the next mail is out", out)
		},
		"another alias, and a user", func(t *testing.T) {
			before := addresses()
			r.taken(stranger, "=100", "away@example.test")
			r.takes(user, "many@example.test")
			r.until("both go out", func() bool { return addresses() == before+1+90 })
		},
		"notices to one address", func(t *testing.T) {
			var back string
			for _, a := range r.arrivals(0) {
				if strings.HasPrefix(a.from, "SRS0=") {
					back = a.from
				}
			}
			rcpt := func(from, to string) string {
				return last(r.talk(r.client, r.net4+".3.10:25", envelope(from, "<"+to+">"))[0])
			}
			for range 25 { // no real notice, so they use up nothing
				if got := rcpt("", strings.Replace(back, "=x@", "=y@", 1)); !strings.HasPrefix(got, "550 5.1.1 ") {
					t.Fatalf("a made-up address: %q", got)
				}
			}
			for i := range 20 {
				if got := rcpt("", back); !strings.HasPrefix(got, "250 ") {
					t.Fatalf("notice %d: %q", i+1, got)
				}
			}
			for _, to := range []string{back, strings.ToUpper(back)} {
				if got := rcpt("", to); !strings.HasPrefix(got, "450 4.7.1 ") || !strings.Contains(got, "too many failure notices, try again later") {
					t.Errorf("notice 21: %q", got)
				}
			}
		},
	)
}
