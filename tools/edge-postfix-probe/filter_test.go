package main

import (
	"os"
	"strings"
	"testing"
)

// TestFilter: every mail that comes in on 25, 465 and 587 goes through the filter
// (pklnx/nuntius#160). Without it Postfix takes none, refuses none for good, and is
// healthy.
func TestFilter(t *testing.T) {
	r := newReceiving(t)
	r.publish("1")
	r.certificate(1)
	ports := []string{r.net4 + ".3.10:25", r.net4 + ".3.10:465", r.net4 + ".3.10:587"}
	// send hands in one mail at a port and returns the replies.
	send := func(address string) []string {
		t.Helper()
		mail := []string{"MAIL FROM:<outside@sender.test>", "RCPT TO:<one@example.test>", "DATA", "Subject: a\r\n\r\ntext\r\n."}
		session := append([]string{"EHLO client.example.test"}, mail...)
		if !strings.HasSuffix(address, ":25") {
			mail[0] = "MAIL FROM:<one@example.test>"
			session = login(address, "PLAIN", "one@example.test", "short", mail...)
		}
		return r.talk(r.client, address, session)[0]
	}
	// asked is how many mails the filter has seen to their end.
	asked := func() int { return strings.Count(r.must("logs", r.filter), "mail") }
	arrives := func(from int) {
		t.Helper()
		for i, address := range ports {
			if got := last(send(address)); !strings.HasPrefix(got, "250 2.0.0 ") {
				t.Fatalf("%s: %q, want 250", address, got)
			}
			r.delivered(from + i + 1)
		}
	}
	healthy := func(when string) {
		t.Helper()
		r.until("Postfix is healthy "+when, func() bool { _, code := docker(t, "exec", r.post, "nuntius-health"); return code == 0 })
	}

	arrives(0)
	if n := asked(); n != 3 {
		t.Errorf("the filter saw %d mails, want 3", n)
	}
	r.must("exec", r.filter, "touch", "/tmp/virus")
	for _, address := range ports {
		if got := last(send(address)); got != "554 5.7.1 this mail contains a virus" {
			t.Errorf("a virus over %s: %q", address, got)
		}
	}
	r.delivered(3)
	r.must("exec", r.filter, "rm", "/tmp/virus")

	// The two addresses that are greeted without the filter, Postfix's own and the
	// agent's, send no mail.
	agent := r.prefix + "-agent"
	r.must("run", "-d", "--name", agent, "--pull", "never", "--network", r.prefix+"-private", "--ip", r.net4+".2.30", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--user", "65534:65534", "-v", r.probe+":/probe:ro", "--entrypoint", "/usr/bin/tini", r.postfix, "--", "sleep", "infinity")
	r.remove(agent)
	for _, from := range []string{r.post, agent} {
		got := r.talk(from, r.net4+".2.10:25", envelope("outside@sender.test", "<one@example.test>", "DATA"))[0]
		if !strings.HasPrefix(got[3], "554 5.7.1 ") || !strings.HasPrefix(got[4], "554 ") {
			t.Errorf("%s sends a mail past the filter: %q, want 554", from, got)
		}
	}

	r.must("exec", r.filter, "touch", "/tmp/silent")
	healthy("while the filter does not answer")
	r.must("stop", r.filter)
	healthy("without the filter")
	for _, address := range ports {
		got := send(address)
		var login, mail string
		for _, reply := range got {
			switch {
			case strings.HasPrefix(reply, "454 "):
				login = reply
			case strings.HasPrefix(reply, "451 ") && mail == "":
				mail = reply
			case strings.HasPrefix(reply, "535 "), strings.HasPrefix(reply, "250 2."):
				t.Errorf("%s without the filter: %q", address, reply)
			}
		}
		// 587 has no TLS then, and without TLS neither a login nor a mail.
		if mail != "451 4.7.1 Service unavailable - try again later" && !strings.HasSuffix(address, ":587") ||
			login != "454 4.3.0 Try again later" && !strings.HasSuffix(address, ":25") {
			t.Errorf("%s without the filter: %q", address, got)
		}
	}
	r.delivered(3)

	// Postfix's own notice about a mail that cannot be delivered does not need the
	// filter. The mail comes from inside, because the filter is away.
	data, err := os.ReadFile(r.mainCF)
	if err != nil {
		t.Fatal(err)
	}
	r.writeMain(strings.Replace(string(data), "\ndefault_transport = ", "\ndefault_transport = error:5.4.4 no way there\n#", 1))
	r.must("restart", r.post)
	healthy("after a start without the filter")
	r.must("exec", r.post, "sh", "-c", `printf 'Subject: a\n\ntext\n' | sendmail -f one@example.test nobody@foreign.test`)
	r.delivered(4)
	if mail := r.must("exec", r.dove, "cat", "/tmp/last"); !strings.Contains(mail, "no way there") {
		t.Errorf("the fourth mail is no notice: %q", mail)
	}

	r.must("start", r.filter)
	r.until("the filter answers again", func() bool { _, code := docker(t, "exec", r.filter, "rm", "-f", "/tmp/silent"); return code == 0 })
	arrives(4)
	if n := asked(); n != 9 {
		t.Errorf("the filter saw %d mails, want 9: six that it took and three viruses", n)
	}
}
