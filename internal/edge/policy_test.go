//go:build linux

package edge

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/testwait"
)

// dataQuestion is what Postfix 3.10 sends at DATA, without some lines of no use here.
func dataQuestion(login string, recipients int) string {
	return fmt.Sprintf("request=smtpd_access_policy\nprotocol_state=DATA\nprotocol_name=ESMTP\nclient_address=192.0.2.2\nhelo_name=a=b\nsender=\nrecipient=\nrecipient_count=%d\nqueue_id=4X\ninstance=1a.2b\nsasl_method=PLAIN\nsasl_username=%s\nsasl_sender=\n\n", recipients, login)
}

// recipientQuestion is the same at RCPT, in the mail that dataQuestion is about.
func recipientQuestion(login, from, to string) string {
	return strings.NewReplacer("=DATA\n", "=RCPT\n", "sender=\nrecipient=\n", "sender="+from+"\nrecipient="+to+"\n").Replace(dataQuestion(login, 0))
}

// dialPolicy returns a connection that knows the mail of dataQuestion.
func dialPolicy(t *testing.T, path, login string) net.Conn {
	t.Helper()
	c := dialMap(t, path)
	if got := policyRequest(t, c, recipientQuestion(login, "one@example.test", "one@example.test")); got != "DUNNO" {
		t.Fatalf("a recipient here: %q", got)
	}
	return c
}

// policyAnswerLine returns the action, or "closed".
func policyAnswerLine(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	line, err := r.ReadString('\n')
	if line == "" && err != nil && (err == io.EOF || strings.Contains(err.Error(), "reset")) {
		return "closed"
	}
	must(t, err)
	end, err := r.ReadString('\n')
	action, ok := strings.CutPrefix(line, "action=")
	if err != nil || end != "\n" || !ok {
		t.Fatalf("answer %q %q %v", line, end, err)
	}
	return strings.TrimSuffix(action, "\n")
}

func policyRequest(t *testing.T, c net.Conn, question string) string {
	t.Helper()
	_, err := io.WriteString(c, question)
	must(t, err)
	return policyAnswerLine(t, bufio.NewReader(c))
}

func TestPolicyProtocol(t *testing.T) {
	f := newFixture(t)
	path := siblingSocket(t, policySocketName, f.s.servePolicy)
	name := f.name(0)
	c := dialPolicy(t, path, name)
	// One connection for many questions, also in single bytes.
	if got := policyRequest(t, c, dataQuestion(name, 150)); got != "DUNNO" {
		t.Fatalf("150 recipients: %q", got)
	}
	question := dataQuestion(name, 50)
	for i := range question[1:] {
		_, err := io.WriteString(c, question[i:i+1])
		must(t, err)
	}
	if got := policyRequest(t, c, question[len(question)-1:]); got != "DUNNO" {
		t.Fatalf("50 more: %q", got)
	}
	r := bufio.NewReader(c)
	_, err := io.WriteString(c, dataQuestion(name, 1)+dataQuestion(f.name(2), 1)+dataQuestion("", 1))
	must(t, err)
	for _, want := range []string{"450 4.7.1 Too many recipients in the last hour (200). Try again later", "DUNNO", "DUNNO"} {
		if got := policyAnswerLine(t, r); got != want {
			t.Fatalf("%q, want %q", got, want)
		}
	}

	good := dataQuestion(f.name(2), 1)
	replace := func(old, with string) string {
		t.Helper()
		if strings.Count(good, old) != 1 {
			t.Fatalf("%q is not once in the question", old)
		}
		return strings.Replace(good, old, with, 1)
	}
	long := strings.Repeat("x", 1000)
	for what, bad := range map[string]string{
		"another state":           replace("=DATA\n", "=MAIL\n"),
		"RCPT without recipient":  replace("=DATA\n", "=RCPT\n"),
		"no name of the mail":     replace("instance=1a.2b\n", ""),
		"two names of the mail":   replace("sasl_sender=\n", "instance=1a.2b\n"),
		"two senders":             replace("sasl_sender=\n", "sender=\n"),
		"two of RCPT":             replace("sasl_sender=\n", "recipient=\n"),
		"the end of the text":     replace("=DATA\n", "=END-OF-MESSAGE\n"),
		"no state":                replace("protocol_state=DATA\n", ""),
		"another request":         replace("=smtpd_access_policy\n", "=junk\n"),
		"no recipient":            replace("_count=1\n", "_count=0\n"),
		"a negative number":       replace("_count=1\n", "_count=-1\n"),
		"no number":               replace("recipient_count=1\n", ""),
		"a number too large":      replace("_count=1\n", "_count=99999999999999999999\n"),
		"a line without a value":  replace("queue_id=4X\n", "queue_id\n"),
		"two logins":              replace("sasl_sender=\n", "sasl_username=\n"),
		"two ports":               replace("sasl_sender=\n", "server_port=25\nserver_port=10025\n"),
		"two numbers":             replace("sasl_sender=\n", "recipient_count=1\n"),
		"a line too long":         replace("=4X\n", "="+strings.Repeat("x", maxPolicyLine)+"\n"),
		"a question too long":     replace("queue_id=4X\n", strings.Repeat("x="+long+"\n", maxPolicyQuestion/1000+1)),
		"only the start of a map": "7:domains,\n",
	} {
		c := dialPolicy(t, path, f.name(2))
		if got := policyRequest(t, c, bad); got != "closed" {
			t.Errorf("%s: %q", what, got)
		}
	}
	// The port of the second pass, before the text of a mail that this connection does not know.
	if got := policyRequest(t, dialPolicy(t, path, name), replace("sasl_sender=\n", "server_port=10025\n")); got != policyUnavailable {
		t.Errorf("the port of the second pass: %q", got)
	}
	// What a client can choose fits.
	if got := policyRequest(t, dialPolicy(t, path, name), replace("queue_id=4X\n", strings.Repeat("x="+strings.Repeat("x", 2048)+"\n", 3))); got != "DUNNO" {
		t.Errorf("a long question: %q", got)
	}
	if n := f.s.sending.edge.last(minutesOfHour, 0); n != 202 {
		t.Errorf("%d recipients counted, want 202", n)
	}
	// A question that stops in the middle ends the connection.
	c = dialPolicy(t, path, f.name(2))
	if got := policyRequest(t, c, strings.TrimSuffix(good, "\n")); got != "closed" {
		t.Errorf("a question without an end: %q", got)
	}
}

// deadlineConn tells which time limit each read gets.
type deadlineConn struct {
	net.Conn
	limits chan time.Time
}

func (c deadlineConn) SetReadDeadline(t time.Time) error {
	c.limits <- t
	return c.Conn.SetReadDeadline(t)
}

// Between two questions the service waits without a limit, inside one for 2 s.
func TestPolicyIdleTime(t *testing.T) {
	f := newFixture(t)
	peer, own := net.Pipe()
	must(t, peer.SetDeadline(time.Now().Add(testwait.Limit(t))))
	limits, done := make(chan time.Time), make(chan struct{})
	go func() { defer close(done); f.s.policyConnection(deadlineConn{own, limits}) }()
	data := dataQuestion(f.name(0), 1)
	for _, question := range []string{recipientQuestion(f.name(0), "", "one@example.test"), data, data} {
		if limit := receive(t, limits); !limit.IsZero() {
			t.Fatalf("waits for a question until %v", limit)
		}
		before := time.Now()
		_, err := io.WriteString(peer, question[:1])
		must(t, err)
		if limit := receive(t, limits); limit.Before(before.Add(ioTimeout)) || limit.After(time.Now().Add(ioTimeout)) {
			t.Fatalf("the rest of a question has until %v", limit)
		}
		if got := policyRequest(t, peer, question[1:]); got != "DUNNO" {
			t.Fatalf("%q", got)
		}
	}
	receive(t, limits)
	_ = peer.Close()
	receive(t, done)
}

// The mail of a user goes outside only if the sender's domain may send, also through
// an alias, and the addresses outside behind aliases count (pklnx/nuntius#163).
func TestPolicyRecipients(t *testing.T) {
	f := newFixture(t)
	f.p.Aliases[2].Targets = []int64{1, 2}
	f.p.Aliases = append(f.p.Aliases, edgereplica.Alias{ID: 5, DomainID: 1, LocalPart: pointer("away"), Active: true, Targets: []int64{}})
	f.p.ExternalTargets = []edgereplica.ExternalTarget{{AliasID: 1, Address: "a@outside.test"}, {AliasID: 1, Address: "b@outside.test"}, {AliasID: 5, Address: "c@outside.test"}}
	f.p.Domains[1].Sending = true
	f.publish(t, 2, f.clock.Now())
	const off, on = "one@example.test", "other@other.test"
	login, sends := f.name(0), f.name(2)
	for _, c := range []struct {
		what, login, from, to, want string
		more                        int
	}{
		{"nobody", "", on, "x@outside.test", "DUNNO", 0},
		{"off, inside", login, off, "one@example.test", "DUNNO", 0},
		{"off, an alias inside", login, off, "empty@example.test", "DUNNO", 0},
		{"off, outside", login, off, "x@outside.test", policyOff, 0},
		{"off, an alias to inside and outside", login, off, "list@example.test", policyOff, 0},
		{"off, the same with a word and capitals", login, off, "List+word@Example.TEST", policyOff, 0},
		{"off, the same in the alias domain", login, off, "list@alias.test", policyOff, 0},
		{"off, an alias to outside", login, off, "away@example.test", policyOff, 0},
		{"off, no sender: the login decides", login, "", "x@outside.test", policyOff, 0},
		{"off, no sender, an alias", login, "", "list@example.test", policyOff, 0},
		{"off, no sender, inside", login, "", "one@example.test", "DUNNO", 0},
		{"off, a sender whose domain is on", login, on, "x@outside.test", "DUNNO", 0},
		{"on, a sender whose domain is off", sends, off, "x@outside.test", policyOff, 0},
		{"on, a sender of nobody here", sends, "x@outside.test", "x@outside.test", policyOff, 0},
		{"on, outside", sends, on, "x@outside.test", "DUNNO", 0},
		{"on, no sender", sends, "", "x@outside.test", "DUNNO", 0},
		{"on, a name in quotes", sends, "a@example.test@other.test", "a@example.test@outside.test", "DUNNO", 0},
		{"on, an alias to inside and outside", sends, on, "list@example.test", "DUNNO", 2},
		{"on, the same with a dot at the end", sends, on, "list@example.test.", "DUNNO", 2},
		{"on, with two dots it is no address here", sends, on, "list@example.test..", "DUNNO", 0},
		{"off, a mailbox with a dot at the end", login, off, "one@example.test.", "DUNNO", 0},
		{"on, an alias to outside", sends, on, "away@example.test", "DUNNO", 0},
		{"on, a name with white space", sends, on, "li st@example.test", "DUNNO", 0},
	} {
		q := policyQuestion{state: "RCPT", login: c.login, sender: c.from, recipient: c.to, instance: "1"}
		var mail policyMail
		if got := f.s.answerPolicy(q, &mail); got != c.want || mail.more != c.more {
			t.Errorf("%s: %q and %d more, want %q and %d", c.what, got, mail.more, c.want, c.more)
		}
	}

	// What the aliases add holds for one mail, and only on its connection.
	path := siblingSocket(t, policySocketName, f.s.servePolicy)
	c := dialMap(t, path)
	counted := func(want int) {
		t.Helper()
		if n := f.s.sending.edge.last(minutesOfHour, 0); n != want {
			t.Fatalf("%d recipients counted, want %d", n, want)
		}
	}
	ask := func(c net.Conn, question, want string) {
		t.Helper()
		if got := policyRequest(t, c, question); got != want {
			t.Fatalf("%q, want %q", got, want)
		}
	}
	next := strings.NewReplacer("instance=1a.2b\n", "instance=1a.2c\n")
	ask(c, dataQuestion(sends, 1), policyUnavailable) // no recipient before
	for _, to := range []string{"list@example.test", "away@example.test", "x@outside.test"} {
		ask(c, recipientQuestion(sends, on, to), "DUNNO")
	}
	ask(c, next.Replace(dataQuestion(sends, 3)), policyUnavailable)  // another mail
	ask(dialMap(t, path), dataQuestion(sends, 3), policyUnavailable) // another connection
	counted(0)
	ask(c, dataQuestion(sends, 3), "DUNNO")
	counted(5)
	ask(c, next.Replace(recipientQuestion(sends, on, "x@outside.test")), "DUNNO")
	ask(c, next.Replace(dataQuestion(sends, 1)), "DUNNO")
	counted(6)

	// Without data nothing goes on.
	q := policyQuestion{state: "RCPT", login: sends, sender: on, recipient: "one@example.test", instance: "1"}
	now, deadline := f.clock.Now(), f.l.Receipt().StoreDeadline
	f.clock.jump(1000, deadline)
	if got, _ := f.s.recipientAnswer(q); got != "DUNNO" {
		t.Fatalf("%q", got)
	}
	looks := 1000 - f.clock.looks
	f.clock.jump(0, now)
	for n := 1; n <= looks; n++ {
		f.clock.jump(n, deadline)
		if got, _ := f.s.recipientAnswer(q); got != policyUnavailable {
			t.Errorf("expired at look %d of %d: %q", n, looks, got)
		}
		f.clock.set(now)
		f.publish(t, uint64(2+n), now)
	}
	f.s.loader.Store(nil)
	if got, _ := f.s.recipientAnswer(q); got != policyUnavailable {
		t.Errorf("without data: %q", got)
	}
}
