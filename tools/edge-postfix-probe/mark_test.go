package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestMark: the mark that sends a mail to the folder Junk (pklnx/nuntius#162) comes
// from the filter alone. Postfix takes away what a sender wrote, on every port, and
// nothing else, and leaves the mark that a filter adds.
func TestMark(t *testing.T) {
	r := newReceiving(t)
	r.publish("1")
	r.certificate(1)
	outside, sender := r.net4+".3.10:25", "outside@sender.test"
	mail := func(from string, lines ...string) []string {
		return []string{"MAIL FROM:<" + from + ">", "RCPT TO:<one@example.test>", "DATA", strings.Join(lines, "\r\n") + "\r\n."}
	}
	n := 0
	// deliver sends the mail and returns its header and its text as they arrive.
	deliver := func(address string, session []string) (string, string) {
		t.Helper()
		if got := last(r.talk(r.client, address, session)[0]); !strings.HasPrefix(got, "250 2.0.0 ") {
			t.Fatalf("%s: %q", address, got)
		}
		n++
		r.delivered(n)
		header, text, _ := strings.Cut(r.must("exec", r.dove, "cat", "/tmp/last"), "\n\n")
		return header, text
	}
	marks := regexp.MustCompile(`(?im)^X-Nuntius-Junk[ \t]*:.*$`)
	const forged = "X-Nuntius-Junk: yes"
	// Attached mails, parts and the text stay as they are.
	attached := []string{
		"MIME-Version: 1.0", "Content-Type: multipart/mixed; boundary=b", "", "--b", "Content-Type: text/plain", forged, "", forged,
		"--b", "Content-Type: message/rfc822", "", forged, "Subject: attached", "", forged, "--b--",
	}
	cases := map[string][]string{
		"as we write it":       {forged, "Subject: a", "", "text"},
		"other letters":        {"Subject: a", "x-nuntius-JUNK : YES", "", "text"},
		"on the next line":     {"Subject: a", "X-Nuntius-Junk:", "\tyes", "To: b", "", "text"},
		"twice, and attached":  append([]string{forged, "Subject: a", "X-Nuntius-Junk\t: yes"}, attached...),
		"a name that is close": {"Subject: a", "X-Nuntius-Junk-Not: yes", forged, "", "text"},
	}
	check := func(what, address string, session, lines []string, want ...string) {
		t.Helper()
		header, text := deliver(address, session)
		if got := marks.FindAllString(header, -1); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s over %s: the mail arrives with the marks %q, want %q", what, address, got, want)
		}
		_, sent, _ := strings.Cut(strings.Join(lines, "\n"), "\n\n")
		if strings.TrimSpace(text) != strings.TrimSpace(sent) {
			t.Errorf("%s over %s: the text arrives as %q, want %q", what, address, text, sent)
		}
		if strings.Contains(header, "\nyes") || strings.Contains(header, "\tyes") || !strings.Contains(header, "Subject: a") ||
			strings.Contains(strings.Join(lines, "\n"), "-Not:") && !strings.Contains(header, "X-Nuntius-Junk-Not: yes") {
			t.Errorf("%s over %s: the header arrives as %q", what, address, header)
		}
	}
	for what, lines := range cases {
		check(what, outside, append([]string{"EHLO client.example.test"}, mail(sender, lines...)...), lines)
	}
	lines := cases["as we write it"]
	for _, port := range []string{":465", ":587"} {
		address := r.net4 + ".3.10" + port
		check("a mail of a user", address, login(address, "PLAIN", "one@example.test", "short", mail("one@example.test", lines...)...), lines)
	}

	// A filter that marks every mail, asked as rspamd will be.
	r.must("exec", "-d", r.dove, "/probe", "-mode", "milter", "-addr", ":11332")
	data, err := os.ReadFile(r.mainCF)
	if err != nil {
		t.Fatal(err)
	}
	r.writeMain(string(data) + "\nsmtpd_milters = inet:" + r.net4 + ".2.11:11332\nmilter_default_action = tempfail\n")
	for what, lines := range cases {
		check(what+", with a filter", outside, append([]string{"EHLO client.example.test"}, mail(sender, lines...)...), lines, forged)
	}
}
