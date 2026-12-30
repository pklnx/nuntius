package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// mailTo is a mail with n recipients, all names of one mailbox. With bdat its text
// goes out with BDAT instead of DATA.
func mailTo(sender string, n int, bdat bool) []string {
	commands := []string{"MAIL FROM:<" + sender + ">"}
	for i := range n {
		commands = append(commands, fmt.Sprintf("RCPT TO:<one+%d@example.test>", i))
	}
	if bdat {
		const text = "Subject: test\r\n\r\ntext" // talk adds the end of the line
		return append(commands, fmt.Sprintf("BDAT %d LAST\r\n%s", len(text)+2, text))
	}
	return append(commands, "DATA", "=.")
}

// TestSending checks the limits of the login ports and of port 25: connections in a
// minute, and recipients of a mailbox (pklnx/nuntius#136).
func TestSending(t *testing.T) {
	r := newReceiving(t)
	r.certificate(1)
	r.publish("1")
	step := func(name string, f func(t *testing.T)) {
		t.Helper()
		if !t.Run(name, func(t *testing.T) { old := r.t; r.t = t; defer func() { r.t = old }(); f(t) }) {
			t.FailNow()
		}
	}
	// The first connections of this client, so its minute starts here. The steps
	// after it use IPv6, where the client is another one for Postfix.
	step("connections in a minute", func(t *testing.T) {
		for _, port := range []string{":25", ":465", ":587"} {
			sessions := make([][]string, 61)
			for i := range sessions {
				sessions[i] = []string{"QUIT"}
			}
			for i, got := range r.talk(r.client, r.net4+".3.10"+port, sessions...) {
				if port == ":465" {
					got = got[1:] // its TLS
				}
				if want := map[bool]string{true: "220 ", false: "421 4.7.0 "}[i < 60]; !strings.HasPrefix(got[0], want) {
					t.Fatalf("connection %d on %s: %q, want %s", i+1, port, got, want)
				}
			}
			if got := last(r.talk(r.other, r.net4+".3.10"+port, []string{"EHLO client.example.test"})[0]); !strings.HasPrefix(got, "250 ") {
				t.Errorf("another client on %s: %q", port, got)
			}
		}
	})

	const one, other = "one@example.test", "other@other.test"
	warnings := func() int {
		return strings.Count(r.must("logs", r.edge), `level=WARN msg="sending limit reached" mailbox=`+one+` limit=hour recipients=200`)
	}
	const inAnHour = "450 4.7.1 <DATA>: Data command rejected: Too many recipients in the last hour (200). Try again later"
	delivered := 0
	for i, port := range []string{":465", ":587"} {
		address := "[" + r.net6 + ":3::10]" + port
		step("recipients on "+port, func(t *testing.T) {
			r.must("restart", r.edge) // the numbers start from zero
			r.must("exec", r.edge, "/fixture-probe", "-mode", "health", "-phase", "ready", "-generation", "1")
			mails := []struct {
				user string
				n    int
				bdat bool
				want string
			}{
				{one, 201, false, "550 5.5.3 <DATA>: Data command rejected: This mail has more recipients than this mailbox may send to at once (200)"},
				{one, 150, true, "250 2.0.0 "},
				{one, 150, true, inAnHour},
				{one, 50, false, "250 2.0.0 "}, // nothing refused counts
				{one, 1, false, inAnHour},
				{one, 1, true, inAnHour},
				{other, 1, false, "250 2.0.0 "},
			}
			// Each mail in a connection of its own, except the last two of one: a
			// refused mail does not end the session.
			var sessions [][]string
			for _, m := range mails {
				sessions = append(sessions, login(port, "PLAIN", m.user, "short", append(mailTo(m.user, m.n, m.bdat), "NOOP")...))
			}
			sessions[4] = slices.Concat(sessions[4], []string{"RSET"}, mailTo("", 1, false)) // the empty sender counts too
			for j, got := range r.talk(r.client, address, sessions...) {
				if j == 4 {
					if !strings.HasPrefix(last(got), inAnHour) {
						t.Errorf("the empty sender on %s: %q, want %s", port, last(got), inAnHour)
					}
					got = got[:len(got)-4] // RSET, MAIL, RCPT, DATA
				}
				m := mails[j]
				if answer := strings.ReplaceAll(got[len(got)-2], "<BDAT>: Bdat command", "<DATA>: Data command"); !strings.HasPrefix(answer, m.want) || !strings.HasPrefix(last(got), "250 2.0.0 ") {
					t.Errorf("mail %d on %s, %d recipients of %s: %q, then %q, want %s", j+1, port, m.n, m.user, answer, last(got), m.want)
				}
				if strings.HasPrefix(m.want, "250 ") {
					delivered++
				}
			}
			r.delivered(delivered)
			if n := warnings(); n != i+1 {
				t.Errorf("%d warnings in the log of nuntius-edge, want %d", n, i+1)
			}
		})
	}
	step("only the policy socket is missing", func(t *testing.T) {
		move := func(from, to string) {
			r.must("run", "--rm", "--pull", "never", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65532:2525",
				"-v", r.prefix+"-maps:/maps", "--entrypoint", "mv", r.postfix, "/maps/"+from, "/maps/"+to)
		}
		send := func(want string) {
			t.Helper()
			for _, port := range []string{":465", ":587"} {
				all := r.talk(r.other, r.net4+".3.10"+port, login(port, "PLAIN", other, "short", mailTo(other, 1, false)...))[0]
				got := last(all)
				if i := slices.IndexFunc(all, func(s string) bool { return strings.HasPrefix(s, "4") }); i >= 0 {
					got = all[i] // of RCPT already
				}
				if !strings.HasPrefix(got, want) {
					t.Errorf("%s: %q, want %s", port, got, want)
				}
			}
		}
		move("policy.sock", "away")
		send("451 4.3.5 ")
		move("away", "policy.sock")
		send("250 2.0.0 ")
		delivered += 2
		r.delivered(delivered)
	})
}
