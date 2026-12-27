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

	"github.com/pklnx/nuntius/internal/testwait"
)

// policyQuestion is what Postfix 3.10 sends, without some lines of no use here.
func policyQuestion(login string, recipients int) string {
	return fmt.Sprintf("request=smtpd_access_policy\nprotocol_state=DATA\nprotocol_name=ESMTP\nclient_address=192.0.2.2\nhelo_name=a=b\nsender=\nrecipient=\nrecipient_count=%d\nqueue_id=4X\nsasl_method=PLAIN\nsasl_username=%s\nsasl_sender=\n\n", recipients, login)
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
	c := dialMap(t, path)
	// One connection for many questions, also in single bytes.
	if got := policyRequest(t, c, policyQuestion(name, 150)); got != "DUNNO" {
		t.Fatalf("150 recipients: %q", got)
	}
	question := policyQuestion(name, 50)
	for i := range question[1:] {
		_, err := io.WriteString(c, question[i:i+1])
		must(t, err)
	}
	if got := policyRequest(t, c, question[len(question)-1:]); got != "DUNNO" {
		t.Fatalf("50 more: %q", got)
	}
	r := bufio.NewReader(c)
	_, err := io.WriteString(c, policyQuestion(name, 1)+policyQuestion(f.name(2), 1)+policyQuestion("", 1))
	must(t, err)
	for _, want := range []string{"450 4.7.1 Too many recipients in the last hour (200). Try again later", "DUNNO", "DUNNO"} {
		if got := policyAnswerLine(t, r); got != want {
			t.Fatalf("%q, want %q", got, want)
		}
	}

	good := policyQuestion(f.name(2), 1)
	replace := func(old, with string) string {
		t.Helper()
		if strings.Count(good, old) != 1 {
			t.Fatalf("%q is not once in the question", old)
		}
		return strings.Replace(good, old, with, 1)
	}
	long := strings.Repeat("x", 1000)
	for what, bad := range map[string]string{
		"another state":           replace("=DATA\n", "=RCPT\n"),
		"the end of the text":     replace("=DATA\n", "=END-OF-MESSAGE\n"),
		"no state":                replace("protocol_state=DATA\n", ""),
		"another request":         replace("=smtpd_access_policy\n", "=junk\n"),
		"no recipient":            replace("_count=1\n", "_count=0\n"),
		"a negative number":       replace("_count=1\n", "_count=-1\n"),
		"no number":               replace("recipient_count=1\n", ""),
		"a number too large":      replace("_count=1\n", "_count=99999999999999999999\n"),
		"a line without a value":  replace("queue_id=4X\n", "queue_id\n"),
		"two logins":              replace("sasl_sender=\n", "sasl_username=\n"),
		"two numbers":             replace("sasl_sender=\n", "recipient_count=1\n"),
		"a line too long":         replace("=4X\n", "="+strings.Repeat("x", maxPolicyLine)+"\n"),
		"a question too long":     replace("queue_id=4X\n", strings.Repeat("x="+long+"\n", maxPolicyQuestion/1000+1)),
		"only the start of a map": "7:domains,\n",
	} {
		c := dialMap(t, path)
		if got := policyRequest(t, c, bad); got != "closed" {
			t.Errorf("%s: %q", what, got)
		}
	}
	// What a client can choose fits.
	if got := policyRequest(t, dialMap(t, path), replace("queue_id=4X\n", strings.Repeat("x="+strings.Repeat("x", 2048)+"\n", 3))); got != "DUNNO" {
		t.Errorf("a long question: %q", got)
	}
	if n := f.s.sending.edge.last(minutesOfHour, 0); n != 202 {
		t.Errorf("%d recipients counted, want 202", n)
	}
	// A question that stops in the middle ends the connection.
	c = dialMap(t, path)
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
	question := policyQuestion(f.name(0), 1)
	for range 2 {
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
