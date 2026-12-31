package main

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
)

// certificate puts a certificate with this serial number where the agent puts it:
// a new file in place of the old one, readable for its owner only.
func (r *receiving) certificate(serial int64) {
	r.t.Helper()
	bundle := publictlsfixture.BundleWithLeaf(r.t, publictlsfixture.Key(r.t), []string{"mail.example.test"}, 0, time.Now(), func(c *x509.Certificate) { c.SerialNumber = big.NewInt(serial) })
	for block, rest := pem.Decode(bundle); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "CERTIFICATE" {
			r.ca += string(pem.EncodeToMemory(block))
		}
	}
	name := filepath.Join(r.tls, "tls.pem")
	if err := os.WriteFile(name+".new", bundle, 0o600); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Rename(name+".new", name); err != nil {
		r.t.Fatal(err)
	}
}

// login is a session up to and with the login, on 587 with STARTTLS.
func login(address, mechanism, user, password string, rest ...string) []string {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	hello := []string{"EHLO client.example.test"}
	if strings.HasSuffix(address, ":587") {
		hello = append(hello, "STARTTLS", "EHLO client.example.test")
	}
	if mechanism == "LOGIN" {
		return slices.Concat(hello, []string{"AUTH LOGIN", b64(user), b64(password)}, rest)
	}
	return slices.Concat(hello, []string{"AUTH PLAIN " + b64("\x00"+user+"\x00"+password)}, rest)
}

func from(sender, to string) []string {
	return []string{"MAIL FROM:<" + sender + ">", "RCPT TO:<" + to + ">"}
}

// TestSubmission runs the login ports 465 and 587 of Postfix's production
// configuration (pklnx/nuntius#5, part 3).
func TestSubmission(t *testing.T) {
	r := newReceiving(t)
	var addresses []string
	for _, port := range []string{":465", ":587"} {
		addresses = append(addresses, r.net4+".3.10"+port, "["+r.net6+":3::10]"+port)
	}
	for _, s := range []struct {
		name string
		f    func([]string)
	}{
		{"not enrolled", r.notEnrolled}, {"no certificate", r.withoutCertificate}, {"senders and recipients", r.senders}, {"only with TLS and a login", r.guarded},
		{"wrong passwords", r.wrongPasswords}, {"failed login", r.failedLogin}, {"login rate", r.loginRate}, {"new certificate", r.newCertificate}, {"outage", r.outage}, {"all connections", r.allConnections},
	} {
		if !t.Run(s.name, func(t *testing.T) { old := r.t; r.t = t; defer func() { r.t = old }(); s.f(addresses) }) {
			t.FailNow()
		}
	}
}

// notEnrolled: without data nuntius-edge cannot say that a password is wrong.
func (r *receiving) notEnrolled(addresses []string) {
	r.certificate(1)
	for i, address := range addresses {
		for _, password := range []string{"short", "wrong"} {
			if got := last(r.talk(r.client, address, login(address, []string{"PLAIN", "LOGIN"}[i%2], "one@example.test", password))[0]); !strings.HasPrefix(got, "454 4.7.0 ") {
				r.t.Errorf("a login without data over %s: %q, want 454", address, got)
			}
		}
	}
	r.publish("1")
}

// withoutCertificate: nobody can log in, and mail from outside still arrives.
func (r *receiving) withoutCertificate(addresses []string) {
	if err := os.Remove(filepath.Join(r.tls, "tls.pem")); err != nil {
		r.t.Fatal(err)
	}
	for _, address := range addresses {
		got := r.talk(r.client, address, login(address, "PLAIN", "one@example.test", "short"))[0]
		want := "closed"
		if strings.HasSuffix(address, ":587") {
			got, want = got[:3], "454 4.7.0 "
		}
		if !strings.HasPrefix(last(got), want) {
			r.t.Errorf("%s without a certificate: %q, want %s", address, got, want)
		}
	}
	got := r.talk(r.client, r.net4+".3.10:25", append([]string{"EHLO client.example.test", "STARTTLS"}, envelope("outside@sender.test", "<one@example.test>", "DATA", "=100", ".")...))[0]
	if !strings.HasPrefix(got[2], "454 4.7.0 ") || !strings.HasPrefix(last(got), "250 2.0.0 ") {
		r.t.Errorf("mail without a certificate: %q", got)
	}
	r.delivered(1)
	r.certificate(1)
}

// senders is the sender table of the plan, and what happens to each recipient.
func (r *receiving) senders(addresses []string) {
	for i, address := range addresses {
		mechanism := []string{"PLAIN", "LOGIN"}[i%2]
		for _, c := range []struct{ user, sender, to, want string }{
			{"one@example.test", "one@example.test", "other@other.test", "250 2.1.5 "},
			{"ONE@Example.TEST", "one@alias.test", "one@example.test", "250 2.1.5 "},
			{"one@example.test", "send@example.test", "list@example.test", "250 2.1.5 "},
			{"one@example.test", "", "one@example.test", "250 2.1.5 "},
			{"one@example.test", "list@example.test", "one@example.test", "553 5.7.1 "},
			{"one@example.test", "unlisted@example.test", "one@example.test", "553 5.7.1 "},
			{"one@example.test", "other@other.test", "one@example.test", "553 5.7.1 "},
			{"one@example.test", "send@other.test", "one@example.test", "553 5.7.1 "},
			{"one@example.test", "someone@foreign.test", "one@example.test", "553 5.7.1 "},
			{"other@other.test", "send@example.test", "one@example.test", "553 5.7.1 "},
			{"one@example.test", `"one "@example.test`, "one@example.test", "553 5.7.1 "},
			{"one@example.test", `"a b"@foreign.test`, "one@example.test", "553 5.7.1 "},
			{"other@other.test", "other@other.test", "one@example.test", "250 2.1.5 "},
			{"one@example.test", "one@example.test", "missing@other.test", "550 5.1.1 "},
			// Nothing goes to other servers while sending is off: the mail program keeps
			// it. With an empty sender too: Postfix would drop such a mail after a 250.
			{"one@example.test", "one@example.test", "someone@foreign.test", "450 4.7.1 "},
			{"one@example.test", "", "someone@foreign.test", "450 4.7.1 "},
			{"one@example.test", "one@example.test", "postmaster", "450 4.7.1 "},
			{"one@example.test", "", "postmaster", "450 4.7.1 "},
		} {
			got := r.talk(r.client, address, login(address, mechanism, c.user, "short", from(c.sender, c.to)...))[0]
			if !strings.HasPrefix(last(got), c.want) || !strings.HasPrefix(got[len(got)-3], "235 2.7.0 ") {
				r.t.Errorf("%s as <%s> to %s over %s: %q, want %s", c.user, c.sender, c.to, address, got, c.want)
			}
		}
	}
	if q := r.queue(); q != "" {
		r.t.Errorf("a recipient that was refused left mail: %s", q)
	}
	before := len(r.mails())
	for _, address := range addresses {
		got := r.talk(r.client, address, login(address, "PLAIN", "one@example.test", "short", append(from("one@example.test", "other@other.test"), "DATA", "=1000", ".")...))[0]
		if !strings.HasPrefix(last(got), "250 2.0.0 ") {
			r.t.Errorf("a mail over %s: %q", address, got)
		}
	}
	r.delivered(before + len(addresses))
}

// guarded: no AUTH on port 25 or before TLS, and no mail without a login.
func (r *receiving) guarded(addresses []string) {
	plain := login("", "PLAIN", "one@example.test", "short")[1]
	outside := r.net4 + ".3.10:25"
	got := r.talk(r.client, outside, []string{"EHLO client.example.test", "STARTTLS", "EHLO client.example.test", plain})[0]
	if got[3] != "tls 1" || strings.Contains(got[1]+got[4], "AUTH") || !strings.HasPrefix(last(got), "503 5.5.1 ") {
		r.t.Errorf("port 25 and a login: %q", got)
	}
	for _, address := range addresses {
		if strings.HasSuffix(address, ":587") {
			got = r.talk(r.client, address, []string{"EHLO client.example.test", plain, "MAIL FROM:<one@example.test>"})[0]
			if strings.Contains(got[1], "AUTH") || !strings.HasPrefix(got[2], "530 5.7.0 ") || !strings.HasPrefix(got[3], "530 5.7.0 ") {
				r.t.Errorf("%s without TLS: %q", address, got)
			}
		}
		without := slices.DeleteFunc(login(address, "PLAIN", "", ""), func(s string) bool { return strings.HasPrefix(s, "AUTH") })
		for _, sender := range []string{"one@example.test", "outside@sender.test"} {
			for _, to := range []string{"one@example.test", "someone@foreign.test", "postmaster", `"postmaster"`, "@example.test:postmaster", `"x@y> " <postmaster>`, "postmaster(@y", "double-bounce@mail.example.org"} {
				if got = r.talk(r.client, address, append(slices.Clone(without), from(sender, to)...))[0]; !strings.HasPrefix(last(got), "5") {
					r.t.Errorf("%s to %s over %s without a login: %q", sender, to, address, got)
				}
			}
		}
		if hello := got[len(got)-3]; !strings.Contains(hello, "AUTH PLAIN LOGIN") || strings.Contains(hello, "ETRN") || strings.Contains(hello, "DSN") {
			r.t.Errorf("%s offers %q", address, hello)
		}
	}
}

func (r *receiving) wrongPasswords(addresses []string) {
	for i, address := range addresses[1:3] { // one of each port and address family
		sessions := [][]string{login(address, []string{"PLAIN", "LOGIN"}[i], "one@example.test", "wrong")}
		for _, user := range []string{"list@example.test", "one@alias.test", "disabled@example.test", "nosmtp@example.test", "missing@example.test"} {
			sessions = append(sessions, login(address, "PLAIN", user, "short"))
		}
		start := time.Now()
		for j, got := range r.talk(r.client, address, sessions...) {
			if !strings.HasPrefix(last(got), "535 5.7.8 ") {
				r.t.Errorf("wrong login %d over %s: %q, want 535", j, address, got)
			}
		}
		if took := time.Since(start); took < time.Duration(len(sessions))*2*time.Second {
			r.t.Errorf("%d wrong logins took %v, want 2 s each", len(sessions), took)
		}
	}
}

// failedLogin: Postfix's log names the account of a failed login, and no text of
// the client can add a line or a word to it. The name gives no rights: neither
// alone nor after a login as somebody else.
func (r *receiving) failedLogin(addresses []string) {
	auth := func(user, password string) string {
		return "AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00"+user+"\x00"+password))
	}
	own := from("one@example.test", "one@example.test")
	for _, address := range addresses[1:3] {
		got := r.talk(r.other, address, login(address, "PLAIN", "one@example.test", "wrong", own...))[0]
		if !strings.HasPrefix(got[len(got)-3], "535 ") || !strings.HasPrefix(last(got), "55") {
			r.t.Errorf("%s: mail after a failed login: %q", address, got)
		}
		got = r.talk(r.other, address, login(address, "PLAIN", "one@example.test", "wrong", append([]string{auth("other@other.test", "short")}, own...)...))[0]
		if !strings.HasPrefix(got[len(got)-3], "235 ") || !strings.HasPrefix(last(got), "553 5.7.1 ") {
			r.t.Errorf("%s: mail as the one whose login failed: %q", address, got)
		}
	}
	const evil = "x@example.test\tuser=forged@example.test\nforged line"
	// Not on addresses[0], where loginRate counts, and not on addresses[1]: Postfix counts
	// the logins of an IPv6 network together, and those before have used up its 30.
	r.talk(r.other, addresses[2], login(addresses[2], "PLAIN", evil, "wrong"))
	var names []string
	logs := r.must("logs", r.post)
	for line := range strings.Lines(logs) {
		if _, name, ok := strings.Cut(line, "authentication failed"); ok {
			_, name, _ = strings.Cut(name, "sasl_username=")
			names = append(names, strings.TrimSpace(name))
		}
	}
	if !slices.Contains(names, "one@example.test") || last(names) != "not-an-address" || strings.Contains(logs, "forged") {
		r.t.Errorf("failed logins in the log: %q", names)
	}
}

// loginRate: the 31st login of a client in a minute is put off.
func (r *receiving) loginRate(addresses []string) {
	sessions := make([][]string, 35)
	for i := range sessions {
		sessions[i] = login(addresses[0], "PLAIN", "one@example.test", "short")
	}
	good := 0
	for _, got := range r.talk(r.other, addresses[0], sessions...) {
		if strings.HasPrefix(last(got), "235 ") {
			good++
		} else if !strings.HasPrefix(last(got), "450 4.7.1 ") {
			r.t.Errorf("a login too many: %q", got)
		}
	}
	if good != 30 {
		r.t.Errorf("%d logins in a minute, want 30", good)
	}
}

// smtpds counts the processes of Postfix that wait for or serve an SMTP client.
func (r *receiving) smtpds() int {
	return len(strings.Fields(r.must("exec", r.post, "sh", "-c", `for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" != smtpd ] || echo "$p"; done`)))
}

// newCertificate: no reload is needed. A connection from before still gets its
// TLS and its login, and no process with the old certificate waits for a client.
func (r *receiving) newCertificate(addresses []string) {
	r.until("no smtpd waits without a client", func() bool { return r.smtpds() == 0 })
	outside, submission := r.net4+".3.10:25", addresses[2]
	waiting := make(chan []string, 2)
	ca := r.ca
	for _, session := range [][]string{login(submission, "PLAIN", "one@example.test", "short"), {"EHLO client.example.test", "STARTTLS", "EHLO client.example.test"}} {
		address := submission
		if len(session) == 3 {
			address = outside
		}
		in, _ := json.Marshal([][]string{slices.Insert(session, 1, "?/tmp/renewed")})
		go func() {
			out, _ := exec.Command("docker", "exec", r.client, "/probe", "-mode", "talk", "-addr", address, "-ca", ca, string(in)).Output()
			var got [][]string
			_ = json.Unmarshal(out, &got)
			waiting <- slices.Concat(got...)
		}()
	}
	r.until("two connections wait", func() bool { return r.smtpds() == 2 })
	r.certificate(2)
	for _, address := range append([]string{outside}, addresses...) {
		for range 3 {
			got := r.talk(r.client, address, []string{"EHLO client.example.test", "STARTTLS"})[0]
			if !slices.Contains(got, "tls 2") {
				r.t.Errorf("%s: %q, want certificate 2", address, got)
			}
		}
	}
	r.must("exec", r.client, "touch", "/tmp/renewed")
	for range 2 {
		if got := <-waiting; !slices.Contains(got, "tls 1") || !strings.HasPrefix(last(got), "2") {
			r.t.Errorf("a connection from before the renewal: %q", got)
		}
	}
	r.until("no smtpd waits without a client", func() bool { return r.smtpds() == 0 })
}

// outage: a mail program must not think that the password is wrong.
func (r *receiving) outage(addresses []string) {
	r.must("stop", r.edge)
	for _, address := range addresses {
		if got := last(r.talk(r.client, address, login(address, "PLAIN", "one@example.test", "short"))[0]); !strings.HasPrefix(got, "4") && got != "closed" {
			r.t.Errorf("a login over %s while nuntius-edge is stopped: %q, want 4xx or a closed connection", address, got)
		}
	}
	r.must("start", r.edge)
	r.must("exec", r.edge, "/fixture-probe", "-mode", "health", "-phase", "ready", "-generation", "1")
	start := time.Now()
	for _, address := range addresses {
		r.until("logins work again over "+address, func() bool {
			return strings.HasPrefix(last(r.talk(r.client, address, login(address, "PLAIN", "one@example.test", "short"))[0]), "235 ")
		})
	}
	r.t.Logf("logins work again after %v", time.Since(start))
}

// deliveries counts the processes that hold a connection to another server.
const deliveries = `n=0; for p in /proc/[0-9]*; do case "$(cat $p/comm 2>/dev/null)" in smtp|lmtp) n=$((n + 1)) ;; esac; done; echo $n`

// allConnections: Postfix has the memory for every connection of master.cf, all
// with TLS, and all deliveries here, outside and to the second pass of forwarded mail
// beside them. A full login port waits instead of refusing.
func (r *receiving) allConnections(addresses []string) {
	r.outsideServers(nil)
	r.publish("2", "-sending", "other.test")
	servers := []string{r.dove, r.servers[0], r.servers[1]}
	before := 0
	peaks := func() (n int) {
		for _, server := range servers {
			n += strings.Count(r.must("logs", server), "peak ")
		}
		return n
	}
	for _, server := range servers {
		r.must("exec", server, "touch", "/tmp/hold")
	}
	before = peaks()
	r.must("exec", r.post, "sh", "-c", `for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
		for to in x@outside.test x@second.test one@example.test; do head -c 200000 /dev/zero | tr '\0' x | fold | sendmail -f other@other.test "$to" || exit 1; done; done`)
	// 5 to each server: Postfix opens more only after a success.
	r.until("15 deliveries at once", func() bool { return peaks()-before >= 10 && r.must("exec", r.post, "sh", "-c", deliveries) == "15" })
	// The second pass: its port and the 3 deliveries to it, which wait because no more
	// than 3 can be there.
	_, second := r.holder(r.post, "127.0.0.1:10025", 3)
	defer second()
	r.must("exec", r.post, "sh", "-c", `for i in 1 2 3; do echo text | sendmail -f other@other.test "x$i#outside.test#a$i@example.test.forward.invalid" || exit 1; done`)
	r.until("18 deliveries at once", func() bool { return r.must("exec", r.post, "sh", "-c", deliveries) == "18" })
	outside := r.net4 + ".3.10:25"
	open := 0
	for _, h := range []struct {
		client, address string
		n               int
	}{
		{r.client, outside, 10}, {r.other, outside, 10}, {r.client, "[" + r.net6 + ":3::10]:25", 10}, {r.dove, r.net4 + ".2.10:25", 10},
		{r.client, addresses[0], 10}, {r.other, addresses[0], 5}, {r.client, addresses[2], 10}, {r.other, addresses[2], 5},
	} {
		got, release := r.holder(h.client, h.address, h.n, "-tls")
		defer release()
		for _, line := range got {
			if strings.HasPrefix(line, "220 ") {
				open++
			}
		}
	}
	if open != 70 {
		r.t.Fatalf("%d connections, want 70", open)
	}
	for _, address := range []string{addresses[0], addresses[2]} {
		if got, release := r.holder(r.other, address, 1, "-wait", "2s"); got[0] != "-" {
			r.t.Errorf("connection 16 over %s: %q", address, got)
			release()
		} else {
			release()
		}
	}
	// What cannot be reclaimed must leave a quarter of the limit free.
	var held, limit int
	for _, line := range strings.Split(r.must("exec", r.post, "sh", "-c", `awk '$1 ~ /^(anon|kernel|sock)$/ { n += $2 } END { print n }' /sys/fs/cgroup/memory.stat; cat /sys/fs/cgroup/memory.max`), "\n") {
		held, limit = limit, 0
		if _, err := fmt.Sscan(line, &limit); err != nil {
			r.t.Fatal(err)
		}
	}
	r.t.Logf("73 connections and 18 deliveries hold %d of %d MiB", held>>20, limit>>20)
	if held > limit*3/4 {
		r.t.Errorf("73 connections hold %d of %d bytes, want at most three quarters", held, limit)
	}
}
