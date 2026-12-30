package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// queued is a waiting mail for the stand-ins of Postfix's tools below.
type queued struct {
	id, sender, login string // login "" for none
	age               time.Duration
	to                [][2]string // address and reason
}

// line is the mail as `postqueue -j` of Postfix 3.10 prints it.
func (q queued) line(now time.Time) string {
	quote := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	to := make([]string, 0, len(q.to))
	for _, r := range q.to {
		reason := ""
		if r[1] != "" {
			reason = `, "delay_reason": ` + quote(r[1])
		}
		to = append(to, `{"address": `+quote(r[0])+reason+`}`)
	}
	return fmt.Sprintf(`{"queue_name": "deferred", "queue_id": "%s", "arrival_time": %d, "message_size": 1000, "forced_expire": false, "sender": %s, "recipients": [%s]}`, q.id, now.Add(-q.age).Unix(), quote(q.sender), strings.Join(to, ", "))
}

// queueTools runs nuntius-queue with stand-ins for Postfix's tools: a mail is a file
// with its line, another one with its envelope.
type queueTools struct {
	t    *testing.T
	dir  string
	path string // of nuntius-queue
	now  time.Time
}

func newQueueTools(t *testing.T, mails ...queued) *queueTools {
	t.Helper()
	path, err := filepath.Abs("../../images/postfix/nuntius-queue")
	if err != nil {
		t.Fatal(err)
	}
	q := &queueTools{t: t, dir: t.TempDir(), path: path, now: time.Now()}
	for _, d := range []string{"bin", "lines", "mails"} {
		if err := os.Mkdir(filepath.Join(q.dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	q.tool("postqueue", `[ "$*" = -j ] || exit 9
for f in "$Q"/lines/*; do [ ! -e "$f" ] || cat "$f"; done`)
	q.tool("postcat", `[ "$1 $#" = "-eq 2" ] || exit 9
cat "$Q/mails/$2"`)
	q.tool("postsuper", `[ "$*" = "-d -" ] || exit 9
while read -r id; do rm "$Q/lines/$id" "$Q/mails/$id"; done`)
	for _, m := range mails {
		q.write("lines/"+m.id, m.line(q.now)+"\n")
		text := "*** ENVELOPE RECORDS deferred/" + m.id + " ***\nnamed_attribute: helo_name=x sasl_username=00000000/victim@example.test\n"
		if m.login != "" {
			text += "named_attribute: sasl_method=PLAIN\nnamed_attribute: sasl_username=1a2b3c4d/" + m.login + "\n"
		}
		q.write("mails/"+m.id, text+"sender: "+m.sender+"\n")
	}
	return q
}

func (q *queueTools) write(name, text string) {
	q.t.Helper()
	if err := os.WriteFile(filepath.Join(q.dir, name), []byte(text), 0o600); err != nil {
		q.t.Fatal(err)
	}
}

func (q *queueTools) tool(name, script string) {
	q.t.Helper()
	q.write("bin/"+name, "#!/bin/sh\n"+script+"\n")
	if err := os.Chmod(filepath.Join(q.dir, "bin", name), 0o700); err != nil { // #nosec G302 -- a program of the test
		q.t.Fatal(err)
	}
}

func (q *queueTools) run(args ...string) (stdout, stderr string, code int) {
	q.t.Helper()
	var out, errs strings.Builder
	cmd := exec.Command(q.path, args...) // #nosec G204 -- the repository's script
	cmd.Env = append(os.Environ(), "Q="+q.dir, "PATH="+filepath.Join(q.dir, "bin")+":"+os.Getenv("PATH"))
	cmd.Stdout, cmd.Stderr = &out, &errs
	if err := cmd.Run(); err != nil {
		exit, ok := errors.AsType[*exec.ExitError](err)
		if !ok {
			q.t.Fatal(err)
		}
		code = exit.ExitCode()
	}
	return out.String(), errs.String(), code
}

func (q *queueTools) left() (ids []string) {
	q.t.Helper()
	files, err := os.ReadDir(filepath.Join(q.dir, "lines"))
	if err != nil {
		q.t.Fatal(err)
	}
	for _, f := range files {
		ids = append(ids, f.Name())
	}
	return ids
}

type queueGroup struct {
	Mails  int
	Oldest int64
}

// queueNumbers is queue.json.
type queueNumbers struct {
	Version                int
	Time                   int64
	Here, Outside, Untried queueGroup
	NoConnection           int `json:"no_connection"`
	Servers                int
}

func (q *queueTools) numbers(mails ...queued) queueNumbers {
	q.t.Helper()
	dir := q.t.TempDir()
	other := newQueueTools(q.t, mails...)
	if _, stderr, code := other.run("--count", dir); code != 0 || stderr != "" {
		q.t.Fatalf("exit %d: %s", code, stderr)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "queue.json")) // #nosec G304 -- the test's own
	if err != nil {
		q.t.Fatal(err)
	}
	if strings.Contains(string(raw), "@") || strings.Contains(string(raw), "test") {
		q.t.Errorf("an address or a server is in the numbers: %s", raw)
	}
	var n queueNumbers
	if err := json.Unmarshal(raw, &n); err != nil {
		q.t.Fatalf("%v: %s", err, raw)
	}
	if n.Version != 1 || n.Time < other.now.Unix() || n.Time > time.Now().Unix() {
		q.t.Errorf("version or time: %s", raw)
	}
	n.Version, n.Time = 0, 0
	for _, g := range []*queueGroup{&n.Here, &n.Outside, &n.Untried} {
		if g.Oldest != 0 {
			g.Oldest = other.now.Unix() - g.Oldest // the age
		}
	}
	return n
}

// The reasons as Postfix 3.10 writes them. TestWaitingMail has those of the real one
// that can come while sending is off.
const (
	reasonDovecot = "host 172.29.2.11[172.29.2.11] said: 451 4.3.0 the store is away (in reply to end of DATA command)"
	reasonOff     = "sending to other servers is off for this domain"
	reasonSaid    = "host mx.other.test[192.0.2.7] said: 450 4.2.0 come back later (in reply to RCPT TO command)"
	reasonClosed  = "connect to mx.other.test[192.0.2.7]:25: Connection timed out"
	reasonNoName  = "Host or domain name not found. Name service error for name=third.test type=MX: Host not found, try again"
	reasonPaused  = "delivery temporarily suspended: "
)

// The three groups, by the reasons, and never an address (pklnx/nuntius#163).
func TestQueueNumbers(t *testing.T) {
	q := newQueueTools(t)
	mail := func(id string, minutes int, to ...string) queued {
		m := queued{id: id, sender: "one@example.test", age: time.Duration(minutes) * time.Minute}
		for _, reason := range to {
			m.to = append(m.to, [2]string{"somebody@other.test", reason})
		}
		return m
	}
	group := func(mails, minutes int) queueGroup { return queueGroup{mails, int64(minutes) * 60} }
	for name, c := range map[string]struct {
		mails []queued
		want  queueNumbers
	}{
		"empty": {nil, queueNumbers{}},
		"one of each, the oldest counts": {
			[]queued{mail("A1", 5, reasonDovecot), mail("A2", 90, reasonDovecot), mail("B1", 7, reasonOff), mail("C1", 0, "")},
			queueNumbers{Here: group(2, 90), Outside: group(1, 7), Untried: group(1, 0)},
		},
		"for both": {[]queued{mail("A1", 5, reasonDovecot, reasonSaid)}, queueNumbers{Here: group(1, 5), Outside: group(1, 5)}},
		// Its notice could not be written.
		"no recipient": {[]queued{mail("A1", 5)}, queueNumbers{Untried: group(1, 5)}},
		"edge Dovecot is away": {
			[]queued{mail("A1", 5, "connect to 172.29.2.11[172.29.2.11]:24: Connection refused"), mail("A2", 5, reasonPaused+"connect to 172.29.2.11[172.29.2.11]:24: Connection refused"),
				mail("A3", 5, "conversation with 172.29.2.11[172.29.2.11] timed out while receiving the initial server greeting"), mail("A4", 5, "lost connection with 172.29.2.11[172.29.2.11] while sending RCPT TO"),
				mail("A5", 5, "the mailbox could not take this mail"), mail("A6", 5, "mail transport unavailable")},
			queueNumbers{Here: group(6, 5)},
		},
		"no connection": {
			[]queued{mail("A1", 5, reasonClosed), mail("A2", 9, reasonPaused+reasonClosed, reasonNoName), mail("A3", 5, reasonNoName)},
			queueNumbers{Outside: group(3, 9), NoConnection: 3, Servers: 2},
		},
		"no connection for one recipient of two": {[]queued{mail("A1", 5, reasonClosed, reasonSaid)}, queueNumbers{Outside: group(1, 5), Servers: 1}},
		"other reasons of other servers": {
			[]queued{mail("A1", 5, "the other server said: 450 4.2.0 come back later"), mail("A2", 5, "lost connection with mx.other.test[192.0.2.7] while sending RCPT TO"),
				mail("A3", 5, "conversation with mx.other.test[2001:db8::7] timed out while sending MAIL FROM"), mail("A4", 5, reasonSaid)},
			queueNumbers{Outside: group(4, 5)},
		},
		// Text of another server that looks like the end of the line or like a reason.
		"odd text": {[]queued{mail("A1", 5, `host mx.other.test[192.0.2.7] said: 450 "}]} \ connect to a[b]:25: x`)}, queueNumbers{Outside: group(1, 5)}},
	} {
		if got := q.numbers(c.mails...); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}

	// A queue that cannot be read, or not all of it, leaves the old numbers.
	for name, script := range map[string]string{
		"an error": "exit 1", "another line": "echo '{\"queue_name\": 1}'",
		"another kind of recipient": "echo '" + strings.Replace(mail("A1", 5, "").line(q.now), `}]}`, `, "group": "x"}]}`, 1) + "'",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "queue.json"), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		broken := newQueueTools(t)
		broken.tool("postqueue", script)
		_, _, code := broken.run("--count", dir)
		if raw, err := os.ReadFile(filepath.Join(dir, "queue.json")); code == 0 || err != nil || string(raw) != "old" { // #nosec G304 -- the test's own
			t.Errorf("%s: exit %d, %q %v", name, code, raw, err)
		}
	}
}

// stolenQueue has what somebody with the password of one@example.test sent, and mail
// that only looks like it.
func stolenQueue(t *testing.T) (q *queueTools, own []string) {
	t.Helper()
	to := [][2]string{{"a@other.test", reasonClosed}, {"b@other.test", ""}}
	const stolen, colleague = "one@example.test", "two@example.test"
	return newQueueTools(t,
		queued{id: "A1", sender: stolen, login: stolen, age: 3 * time.Hour, to: to},
		queued{id: "A2", sender: colleague, login: stolen, age: 50 * time.Hour, to: to[:1]}, // send-as
		queued{id: "A3", sender: "MAILER-DAEMON", login: stolen, to: to[:1]},                // an empty sender
		queued{id: "A4", sender: "One@Example.test", to: to[:1]},                            // no login
		queued{id: "B1", sender: "MAILER-DAEMON", to: [][2]string{{stolen, reasonDovecot}}}, // a notice to the user
		queued{id: "B2", sender: stolen, login: colleague, to: to[:1]},                      // a colleague with send-as
		queued{id: "B3", sender: "someone@example.test", login: "someone@example.test", to: to[:1]},
		queued{id: "B4", sender: "one@example.test.other.test", to: to[:1]},
		queued{id: "C1", sender: `"a b"@example.test`, to: to[:1]},
		queued{id: "C2", sender: "b@example.test", to: to[:1]},
		queued{id: "C3", sender: `"x a b"@example.test`, to: to[:1]},
		queued{id: "C4", sender: `"q\"\\r"@example.test`, to: to[:1]},
	), []string{"A1", "A2", "A3", "A4"}
}

// A stolen password: every mail that was sent with it, and no other
// (pklnx/nuntius#163, plan review, condition 6).
func TestQueueOfStolenPassword(t *testing.T) {
	q, own := stolenQueue(t)
	all := q.left()
	show, stderr, code := q.run("ONE@example.test")
	const want = `Waiting mail of ONE@example.test: 4
A1  waits 3 h 0 min, sender one@example.test, to a@other.test, b@other.test
A2  waits 2 d 2 h, sender two@example.test, to a@other.test
A3  waits 0 min, sender empty, to a@other.test
A4  waits 0 min, sender One@Example.test (no login), to a@other.test
Nothing is deleted. To delete this mail for good, add --delete.
`
	if show != want || stderr != "" || code != 0 {
		t.Errorf("exit %d, %s\n%s\nwant\n%s", code, stderr, show, want)
	}
	if got := q.left(); !slices.Equal(got, all) {
		t.Fatalf("showing deleted mail: %v left of %v", got, all)
	}
	out, stderr, code := q.run("one@example.test", "--delete")
	if !strings.HasSuffix(out, "\nDeleted, or gone in the meantime: 4\n") || strings.Contains(out, "Nothing is deleted") || stderr != "" || code != 0 {
		t.Errorf("exit %d, %s\n%s", code, stderr, out)
	}
	rest := slices.DeleteFunc(slices.Clone(all), func(id string) bool { return slices.Contains(own, id) })
	if got := q.left(); !slices.Equal(got, rest) {
		t.Errorf("left %v, want %v", got, rest)
	}
	if out, _, code := q.run("--delete", "one@example.test"); out != "Waiting mail of one@example.test: 0\n" || code != 0 {
		t.Errorf("a second time: exit %d, %s", code, out)
	}
}

func TestQueueOfOddSenders(t *testing.T) {
	for _, c := range []struct {
		addresses, gone []string
	}{
		{[]string{`"a b"@example.test`}, []string{"C1"}},
		{[]string{`a b@example.test`}, []string{"C1"}},
		{[]string{`"q\"\\r"@example.test`}, []string{"C4"}},
		{[]string{`q"\r@example.test`}, []string{"C4"}},
		{[]string{"b@example.test", "someone@example.test"}, []string{"B3", "C2"}},
		// Not patterns.
		{[]string{".*@example.test", "%@example.test", "*@example.test", "@"}, nil},
		{[]string{".*@example.test", "%@example.test", "*@example.test"}, nil},
		// Only in the name that a client gave itself.
		{[]string{"victim@example.test"}, nil},
	} {
		q, _ := stolenQueue(t)
		all := q.left()
		_, _, _ = q.run(append([]string{"--delete"}, c.addresses...)...)
		want := slices.DeleteFunc(all, func(id string) bool { return slices.Contains(c.gone, id) })
		if got := q.left(); !slices.Equal(got, want) {
			t.Errorf("%q: left %v, want %v", c.addresses, got, want)
		}
	}
	// No address, or something that is none: nothing happens.
	for _, args := range [][]string{nil, {"--delete"}, {"--delete", ""}, {"--delete", "example.test"}, {"--delete", "MAILER-DAEMON"}, {"--delete", "one@example.test", "--all"}, {"<one@example.test>"}, {"one@example.test two@example.test"}} {
		q, _ := stolenQueue(t)
		all := q.left()
		if out, stderr, code := q.run(args...); code != 64 || out != "" || !strings.HasPrefix(stderr, "usage: ") || !slices.Equal(q.left(), all) {
			t.Errorf("%q: exit %d, %q %q", args, code, out, stderr)
		}
	}
}

// Nobody can send commands to the operator's terminal with a sender or a recipient.
func TestQueueShowsNoControlCharacter(t *testing.T) {
	q := newQueueTools(t, queued{id: "A1", sender: "\"\x1b]0;x\a\r\"@example.test", login: "one@example.test", to: [][2]string{{"\x1b[2J@other.test", "\x1b[2J"}}})
	out, stderr, code := q.run("one@example.test")
	if code != 0 || stderr != "" || !strings.Contains(out, `sender \"\u001b]0;x`) || !strings.Contains(out, `to \u001b[2J@other.test`) {
		t.Errorf("exit %d, %q %q", code, out, stderr)
	}
	if strings.ContainsFunc(out, func(c rune) bool { return c != '\n' && c < ' ' }) {
		t.Errorf("a control character is shown: %q", out)
	}
}

// What the script cannot do, it says.
func TestQueueFailures(t *testing.T) {
	q, _ := stolenQueue(t)
	q.tool("postsuper", "cat >/dev/null")
	if out, stderr, code := q.run("one@example.test", "--delete"); code == 0 || !strings.Contains(stderr, "not deleted: A1 A2 A3 A4") || !strings.Contains(out, "gone in the meantime: 0") {
		t.Errorf("nothing deleted: exit %d, %q %q", code, out, stderr)
	}
	// One mail cannot be read: the others still go.
	q, _ = stolenQueue(t)
	if err := os.Remove(filepath.Join(q.dir, "mails", "A2")); err != nil {
		t.Fatal(err)
	}
	if out, stderr, code := q.run("one@example.test", "--delete"); code == 0 || !strings.Contains(stderr, "could not be read, so look at them yourself: A2\n") || !strings.Contains(out, "gone in the meantime: 3") {
		t.Errorf("an unreadable mail: exit %d, %q %q", code, out, stderr)
	}
	// A queue file that is not as Postfix writes it says nothing about a login.
	for name, text := range map[string]string{
		"two logins": "named_attribute: sasl_username=1a2b3c4d/two@example.test\nnamed_attribute: sasl_username=1a2b3c4d/one@example.test\nsender: one@example.test\n",
		"no sender":  "named_attribute: sasl_username=1a2b3c4d/one@example.test\n",
	} {
		q, _ = stolenQueue(t)
		q.write("mails/A2", text)
		if out, stderr, code := q.run("one@example.test", "--delete"); code == 0 || !strings.Contains(stderr, "could not be read, so look at them yourself: A2\n") || !strings.Contains(out, "gone in the meantime: 3") {
			t.Errorf("%s: exit %d, %q %q", name, code, out, stderr)
		}
	}
	// Only the place where Postfix writes the login counts.
	q, _ = stolenQueue(t)
	q.write("mails/B3", "named_attribute: sasl_username=1a2b3c4d/someone@example.test\nsender: someone@example.test\nnamed_attribute: sasl_username=1a2b3c4d/one@example.test\n")
	if out, stderr, code := q.run("one@example.test"); code != 0 || stderr != "" || !strings.HasPrefix(out, "Waiting mail of one@example.test: 4\n") || strings.Contains(out, "B3") {
		t.Errorf("a login after the sender: exit %d, %q %q", code, out, stderr)
	}
	// It was delivered between the list and the look: no error.
	q, _ = stolenQueue(t)
	q.tool("postcat", `[ "$2" != A2 ] || { rm "$Q/lines/A2"; exit 1; }
cat "$Q/mails/$2"`)
	if out, stderr, code := q.run("one@example.test"); code != 0 || stderr != "" || !strings.HasPrefix(out, "Waiting mail of one@example.test: 3\n") {
		t.Errorf("a mail that left: exit %d, %q %q", code, out, stderr)
	}
	known := queued{id: "A9", sender: "one@example.test", to: [][2]string{{"a@other.test", ""}}}.line(q.now)
	for name, script := range map[string]string{
		"an error": "exit 1", "another line": "echo something",
		"another kind of recipient": "echo '" + strings.Replace(known, `}]}`, `}, {"group": "x"}]}`, 1) + "'",
	} {
		q, _ = stolenQueue(t)
		q.tool("postqueue", script)
		if out, stderr, code := q.run("one@example.test", "--delete"); code == 0 || out != "" || stderr == "" {
			t.Errorf("%s: exit %d, %q %q", name, code, out, stderr)
		}
	}
}

// TestWaitingMail: nuntius-queue and the count of the health check with the real
// Postfix (pklnx/nuntius#163).
func TestWaitingMail(t *testing.T) {
	r := newReceiving(t)
	r.publish("1")
	r.certificate(1)
	const user = "one@example.test"
	submission := r.net4 + ".3.10:587"
	r.must("exec", r.dove, "sh", "-c", "echo '451 4.3.0 the store is away' >/tmp/answer")
	r.must("exec", r.post, "mkdir", "/run/nuntius-queue")

	// With the password of one: as itself, with an empty sender, and as another address
	// that it may use. Then a mail without a login, and one of somebody else.
	var own []string
	for _, sender := range []string{user, "", "send@example.test"} {
		got := last(r.talk(r.client, submission, login(submission, "PLAIN", user, "short", append(from(sender, user), "DATA", "=1000", ".")...))[0])
		id, ok := strings.CutPrefix(got, "250 2.0.0 Ok: queued as ")
		if !ok {
			t.Fatalf("mail from <%s>: %q", sender, got)
		}
		own = append(own, id)
	}
	other := r.send(user, 1000)
	r.must("exec", r.post, "sh", "-c", "echo text | sendmail -f "+user+" someone@foreign.test")
	var all []waiting
	r.until("five mails wait with a reason", func() bool {
		all = r.waiting()
		return len(all) == 5 && !slices.ContainsFunc(all, func(w waiting) bool { return slices.Contains(w.reasons(), "") })
	})

	numbers := func(what string) (n queueNumbers) {
		t.Helper()
		if out := r.must("exec", r.post, "nuntius-health"); !strings.HasPrefix(out, "220 ") {
			t.Errorf("%s: the health check says %q", what, out)
		}
		raw := r.must("exec", r.post, "cat", "/run/nuntius-queue/queue.json")
		if strings.Contains(raw, "@") || strings.Contains(raw, "test") {
			t.Errorf("%s: an address is in the numbers: %s", what, raw)
		}
		if err := json.Unmarshal([]byte(raw), &n); err != nil {
			t.Fatalf("%s: %v: %s", what, err, raw)
		}
		return n
	}
	if queue := r.queue(); !strings.Contains(queue, "someone@foreign.test") || !strings.Contains(queue, user) {
		t.Fatalf("the queue has no addresses, so their absence below says nothing: %s", queue)
	}
	if n := numbers("five mails"); n.Here.Mails != 4 || n.Outside.Mails != 1 || n.Untried.Mails != 0 || n.NoConnection != 0 {
		t.Errorf("%+v, want 4 for here and 1 for other servers", n)
	}

	// Only the greeting decides, whatever becomes of the count.
	for name, stub := range map[string]string{"fails": "exit 1", "hangs": "trap '' TERM; while :; do sleep 0.1; done"} {
		start := time.Now()
		out, code := docker(t, "exec", r.post, "bash", "-c", `mkdir -p /tmp/bin && printf '#!/bin/bash\n%s\n' "$1" >/tmp/bin/nuntius-queue && chmod 755 /tmp/bin/nuntius-queue && PATH=/tmp/bin:$PATH exec nuntius-health`, "bash", stub)
		if took := time.Since(start); code != 0 || !strings.HasPrefix(out, "220 ") || took > 5*time.Second {
			t.Errorf("a count that %s: exit %d after %v, %q", name, code, took, out)
		}
	}
	// After a slow greeting there is no time for the count: Docker waits 5 s in all.
	for _, c := range []struct{ wait, mark string }{{"0", "counted"}, {"2.5", ""}} {
		out, code := docker(t, "run", "--rm", "--pull", "never", "--network", "none", "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--entrypoint", "bash", r.postfix, "-c", `
			mkdir -p /tmp/bin /run/nuntius-queue && printf '#!/bin/bash\necho counted >/tmp/mark\n' >/tmp/bin/nuntius-queue && chmod 755 /tmp/bin/nuntius-queue || exit 9
			perl -MSocket -e 'socket(S, PF_INET, SOCK_STREAM, 0) && bind(S, sockaddr_in(25, INADDR_LOOPBACK)) && listen(S, 1) or die $!;
				open(my $up, ">", "/tmp/up"); close $up; accept(C, S) or die $!; select(undef, undef, undef, $ARGV[0]); syswrite(C, "220 slow\r\n"); sysread(C, my $b, 9)' "$1" &
			until [ -e /tmp/up ]; do sleep 0.05; done
			PATH=/tmp/bin:$PATH nuntius-health || exit 8
			cat /tmp/mark 2>/dev/null; exit 0`, "bash", c.wait)
		if want := strings.TrimSpace("220 slow\n" + c.mark); code != 0 || strings.TrimSpace(out) != want {
			t.Errorf("a greeting after %s s: exit %d, %q, want %q", c.wait, code, out, want)
		}
	}
	if out, code := docker(t, "exec", "-e", "NUNTIUS_HEALTH_ADDR=192.0.2.1", r.post, "nuntius-health"); code == 0 {
		t.Errorf("no Postfix at this address, but healthy: %q", out)
	}

	// The stolen password.
	show := r.must("exec", r.post, "nuntius-queue", user)
	for _, id := range own {
		if !strings.Contains(show, "\n"+id+"  waits ") {
			t.Errorf("%s is not shown", id)
		}
	}
	if !strings.HasPrefix(show, "Waiting mail of "+user+": 4\n") || strings.Contains(show, other) || !strings.Contains(show, " (no login), to someone@foreign.test\n") {
		t.Errorf("shown:\n%s", show)
	}
	if got := ids(r.waiting()); !slices.Equal(got, ids(all)) {
		t.Fatalf("showing changed the queue: %v, before %v", got, ids(all))
	}
	if out := r.must("exec", r.post, "nuntius-queue", user, "--delete"); !strings.HasSuffix(out, "\nDeleted, or gone in the meantime: 4") {
		t.Errorf("deleted:\n%s", out)
	}
	if got := ids(r.waiting()); !slices.Equal(got, []string{other}) {
		t.Errorf("left %v, want only %s", got, other)
	}
	if n := numbers("one mail"); n.Here.Mails != 1 || n.Outside.Mails != 0 {
		t.Errorf("after the deletion: %+v", n)
	}
	if logs := r.must("logs", r.post); strings.Contains(logs, "nuntius-queue") {
		t.Errorf("the count or the script is in the log:\n%s", logs)
	}
}
