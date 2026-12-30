package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// changed starts Postfix anew on the same queue. replace holds pairs of old and new
// text for main.cf.
func (r *receiving) changed(replace ...string) {
	r.t.Helper()
	data, err := os.ReadFile(r.mainCF)
	if err != nil {
		r.t.Fatal(err)
	}
	text := string(data)
	for i := 0; i < len(replace); i += 2 {
		if strings.Count(text, replace[i]) != 1 {
			r.t.Fatalf("main.cf has %q not once", replace[i])
		}
		text = strings.Replace(text, replace[i], replace[i+1], 1)
	}
	r.must("rm", "-f", "-v", r.post)
	r.mainCF = filepath.Join(r.t.TempDir(), "main.cf")
	if err := os.WriteFile(r.mainCF, []byte(text), 0o644); err != nil { // #nosec G306 -- public configuration
		r.t.Fatal(err)
	}
	r.startPostfix(r.post, "")
}

func (r *receiving) logs() string { return r.must("logs", r.post) }

// TestEnds: mail and Postfix come to an end. A stopped container finishes the
// delivery that is under way, and a mail that cannot be delivered leaves the queue
// after its lifetime, also from a sender that no address here can have.
func TestEnds(t *testing.T) {
	r := newReceiving(t)
	r.publish("1")
	r.spool = r.prefix + "-spool"
	r.must("volume", "create", r.spool)
	t.Cleanup(func() { _, _ = docker(t, "volume", "rm", r.spool) })
	// The queue is on the disk of the machine here, which can be fuller than 8 GiB.
	r.changed("queue_minfree = 8589934592", "queue_minfree = 0")

	// underWay hands in a mail and returns when edge Dovecot has its whole text and
	// has not answered.
	underWay := func(to string) string {
		r.must("exec", r.dove, "sh", "-c", "rm -f /tmp/last && touch /tmp/hold")
		id := r.send(to, 1000)
		r.until("the text of the mail is at the LMTP server", func() bool { _, code := docker(t, "exec", r.dove, "test", "-e", "/tmp/last"); return code == 0 })
		return id
	}
	ended := func() {
		t.Helper()
		// 137 would be Docker's SIGKILL.
		if code := r.must("inspect", "-f", "{{.State.ExitCode}}", r.post); code != "0" {
			t.Errorf("Postfix's container exited with %s, want 0", code)
		}
		if !strings.Contains(r.logs(), "nuntius-postfix-start: Postfix has ended with status 143") {
			t.Error("the master did not end on SIGTERM")
		}
	}
	again := func() {
		t.Helper()
		r.must("start", r.post)
		r.until("Postfix greets", func() bool { _, code := docker(t, "exec", r.post, "nuntius-health"); return code == 0 })
		r.until("the queue is empty", func() bool { return r.queue() == "" })
	}

	id := underWay("one@example.test")
	stopped := make(chan string, 1)
	go func() { out, _ := docker(t, "stop", r.post); stopped <- out }()
	r.until("Postfix's container has the signal, or has ended", func() bool {
		return strings.Contains(r.logs(), "nuntius-postfix-start: stopping Postfix") || len(stopped) > 0
	})
	r.must("exec", r.dove, "rm", "/tmp/hold")
	<-stopped
	ended()
	if log := r.logs(); !strings.Contains(log, id+": removed") {
		t.Error("the delivery under way was not finished")
	}
	again()
	if got := r.mails(); len(got) != 1 {
		t.Errorf("one mail was delivered %d times", len(got))
	}

	// A delivery that hangs does not hold up the end.
	underWay("other@other.test")
	r.must("stop", r.post)
	ended()
	r.must("exec", r.dove, "rm", "/tmp/hold")
	again()
	if !strings.Contains(strings.Join(r.mails(), " "), "other@other.test") {
		t.Error("the mail whose delivery was cut off did not arrive")
	}

	r.must("exec", r.dove, "sh", "-c", "echo 451 4.2.0 later >/tmp/answer")
	// The next try is not in the next second: the delivery agent may still hold the
	// lock of the queue file then. qmgr moves such a mail to `incoming` and looks at it
	// again only after 60 s, at its wakeup every 300 s (master.cf). With the product's
	// 300 s between two tries the lock is long gone.
	r.changed("maximal_queue_lifetime = 30d", "maximal_queue_lifetime = 3s\nqueue_run_delay = 1s\nminimal_backoff_time = 3s\nmaximal_backoff_time = 3s")
	senders := []string{"outside@sender.test", `"a b"@sender.test`, "\"a\tb\"@sender.test", "\"a\rb\"@sender.test", `" "@sender.test`, `"a b"@example.test`, `"one "@example.test`}
	sent := map[string]string{}
	for _, from := range senders {
		got := last(r.talk(r.client, r.net4+".3.10:25", envelope(from, "<one@example.test>", "DATA", "=100", "."))[0])
		id, ok := strings.CutPrefix(got, "250 2.0.0 Ok: queued as ")
		if !ok {
			t.Fatalf("mail from %q: %q", from, got)
		}
		sent[id] = from
	}
	r.until("every mail and every notice has left the queue", func() bool { return r.queue() == "" })
	log := r.logs()
	for id, from := range sent {
		if !strings.Contains(log, id+": removed") {
			t.Errorf("the mail from %q did not end", from)
		}
	}
}
