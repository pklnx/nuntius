package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/password"
)

// sessionCase is a session that is open while something changes: before and
// after are its commands, good is the start of the answer that counts when
// nothing ends the session.
type sessionCase struct {
	name          string
	before, after []string
	good          string
	mail          bool // then a whole mail goes out
}

// sessionCases stop at each step of a mail, with the own, the empty and a foreign
// sender, and end it with DATA and with BDAT.
func sessionCases(own, to string) []sessionCase {
	const text = "Subject: test\r\n\r\ntext" // talk adds the end of the line
	first := fmt.Sprintf("BDAT %d\r\n%s", len(text)+2, text)
	last := fmt.Sprintf("BDAT %d LAST\r\n%s", len(text)+2, text)
	const taken, queued = "250 2.1.5 ", "250 2.0.0 "
	return []sessionCase{
		{"the next mail, own sender", append(from(own, to), "RSET"), from(own, to), taken, false},
		{"the next mail, empty sender", append(from(own, to), "RSET"), from("", to), taken, false},
		{"the next mail, foreign sender", append(from(own, to), "RSET"), from(to, to), "553 5.7.1 ", false},
		{"the first mail, in one packet", nil, []string{strings.Join(append(from("", to), last), "\r\n"), "<", "<"}, taken, true},
		{"the next recipient", from(own, to), []string{"RCPT TO:<" + own + ">"}, taken, false},
		{"DATA", from(own, to), []string{"DATA", "=."}, "354 ", true},
		{"BDAT", from("", to), []string{last}, queued, true},
		{"the end of the text", append(from(own, to), "DATA", "=1000"), []string{"."}, queued, true},
		{"the last part with BDAT", append(from("", to), first), []string{last}, queued, true},
	}
}

// during runs the cases on both login ports at once: every session logs in and
// goes on to its point, then change happens, then they all go on. It returns the
// replies after the change, by port and case.
func (r *receiving) during(round int, cases []sessionCase, change func()) map[string][][]string {
	r.t.Helper()
	// 30 logins in a minute and 10 connections of one address to each port.
	client := []string{r.client, r.other}[round%2]
	host := []string{r.net4 + ".3.10", "[" + r.net6 + ":3::10]"}[round/2%2]
	type result struct {
		port    string
		replies [][]string
		err     error
	}
	results := make(chan result, 2)
	on := fmt.Sprintf("/tmp/on%d", round)
	var ready []string
	for _, port := range []string{":465", ":587"} {
		var sessions [][]string
		for i, c := range cases {
			at := fmt.Sprintf("/tmp/at%d%s-%d", round, port, i)
			ready = append(ready, at)
			sessions = append(sessions, login(port, "PLAIN", "one@example.test", "short", slices.Concat(c.before, []string{"!" + at, "?" + on}, c.after, []string{"NOOP"})...))
		}
		in, _ := json.Marshal(sessions)
		args := []string{"exec", client, "/probe", "-mode", "talk", "-parallel", "-addr", host + port, "-ca", r.ca, string(in)}
		go func() {
			got := result{port: port}
			raw, err := exec.Command("docker", args...).Output()
			if got.err = err; err == nil {
				got.err = json.Unmarshal(raw, &got.replies)
			}
			results <- got
		}()
	}
	r.until("all sessions wait", func() bool {
		_, code := docker(r.t, append([]string{"exec", client, "sh", "-c", `for f; do [ -e "$f" ] || exit 1; done`, "sh"}, ready...)...)
		return code == 0
	})
	change()
	r.must("exec", client, "touch", on)
	out := map[string][][]string{}
	for range 2 {
		got := <-results
		if got.err != nil || len(got.replies) != len(cases) {
			r.t.Fatalf("the sessions on %s: %v %q", got.port, got.err, got.replies)
		}
		for i, c := range cases {
			replies := got.replies[i]
			// The greeting and the login, then a reply for each command but the text.
			skip := slices.IndexFunc(replies, func(s string) bool { return strings.HasPrefix(s, "235 ") }) + 1
			for _, line := range c.before {
				if !strings.HasPrefix(line, "=") {
					skip++
				}
			}
			if skip == 0 || len(replies) <= skip {
				r.t.Fatalf("%s on %s ended before the change: %q", c.name, got.port, replies)
			}
			got.replies[i] = replies[skip:]
		}
		out[got.port] = got.replies
	}
	return out
}

// TestSessions checks what happens to open sessions on the ports 465 and 587 when
// their mailbox is locked or gets a new password, and when nuntius-edge starts
// again or is away (pklnx/nuntius#136).
func TestSessions(t *testing.T) {
	r := newReceiving(t)
	r.certificate(1)
	const one, to = "one@example.test", "other@other.test"
	generation, round, delivered := 0, 0, 0
	publish := func(more ...string) {
		generation++
		r.publish(strconv.Itoa(generation), more...)
	}
	ready := func() {
		r.must("exec", r.edge, "/fixture-probe", "-mode", "health", "-phase", "ready", "-generation", strconv.Itoa(generation))
	}
	newLogin := func(pw, want string) {
		r.t.Helper()
		for _, port := range []string{":465", ":587"} {
			session := login(port, "PLAIN", one, pw)
			if want == "250 2.0.0 " {
				session = append(append(session, from(one, to)...), "DATA", "=100", ".")
				delivered++
			}
			if got := last(r.talk(r.dove, r.net4+".2.10"+port, session)[0]); !strings.HasPrefix(got, want) {
				r.t.Errorf("a new login on %s: %q, want %s", port, got, want)
			}
		}
	}
	publish()
	cases := sessionCases(one, to)
	another := rand.Text()
	stored, err := password.Hash(another)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		name   string
		change func()
		want   string // the answer that counts, or "" for that of the case
		next   string // the answer to the command after it
		after  func()
	}{
		{"locked", func() { publish("-locked") }, "421 4.7.0 ", "closed", func() {
			newLogin("short", "535 5.7.8 ")
			publish()
		}},
		{"new password", func() { publish("-stored-hash", stored) }, "421 4.7.0 ", "closed", func() {
			newLogin("short", "535 5.7.8 ")
			newLogin(another, "250 2.0.0 ")
			publish()
		}},
		{"nuntius-edge starts again", func() { r.must("restart", r.edge); ready() }, "421 4.7.0 ", "closed", func() {
			newLogin("short", "250 2.0.0 ")
		}},
		{"nuntius-edge is away", func() { r.must("stop", r.edge) }, "451 4.3.5 ", "", func() {
			r.must("start", r.edge)
			ready()
			newLogin("short", "250 2.0.0 ")
		}},
		{"new data, nothing changed for the mailbox", func() { publish() }, "", "", func() {}},
	} {
		if !t.Run(s.name, func(t *testing.T) {
			old := r.t
			r.t = t
			defer func() { r.t = old }()
			for port, sessions := range r.during(round, cases, s.change) {
				for i, c := range cases {
					got := sessions[i]
					if strings.HasPrefix(c.after[0], "MAIL ") { // answered without a question
						if !strings.HasPrefix(got[0], "250 2.1.0 ") {
							t.Errorf("%s on %s: %q", c.name, port, got)
						}
						got = got[1:]
					}
					want, next := s.want, s.next
					if want == "" {
						want = c.good
					}
					if next == "" {
						next = "250 2.0.0 " // to NOOP
					}
					if len(got) == 0 || !strings.HasPrefix(got[0], want) || !strings.HasPrefix(last(got), next) || (next == "closed" && len(got) != 2) {
						t.Errorf("%s on %s: %q, want %s, then %s", c.name, port, got, want, next)
						continue
					}
					// Not the same code from another question.
					if s.want != "" && !strings.Contains(got[0], "/"+one+">: SASL login name rejected") {
						t.Errorf("%s on %s: %q does not name the login", c.name, port, got[0])
					}
					if s.want == "" && c.mail {
						delivered++
					}
				}
			}
			round++
			s.after()
			// Nothing of an ended session is in the queue or was delivered.
			r.delivered(delivered)
		}) {
			t.FailNow()
		}
	}
}
