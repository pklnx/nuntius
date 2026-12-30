package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const oldReason = "mail to other servers is not available yet"

// waiting is one line of `postqueue -j`.
type waiting struct {
	Queue      string `json:"queue_name"`
	ID         string `json:"queue_id"`
	Sender     string
	Recipients []struct {
		Address string
		Reason  string `json:"delay_reason"`
	}
}

func (r *receiving) waiting() (out []waiting) {
	r.t.Helper()
	for line := range strings.Lines(r.queue()) {
		if !strings.HasPrefix(line, "{") {
			continue // a warning of postqueue
		}
		var w waiting
		if err := json.Unmarshal([]byte(line), &w); err != nil {
			r.t.Fatalf("%v: %s", err, line)
		}
		out = append(out, w)
	}
	return out
}

func (w waiting) reasons() (out []string) {
	for _, to := range w.Recipients {
		out = append(out, to.Reason)
	}
	return out
}

func ids(mails []waiting) (out []string) {
	for _, w := range mails {
		out = append(out, w.ID)
	}
	slices.Sort(out)
	return out
}

func isOldNotice(w waiting) bool {
	return w.Sender == "MAILER-DAEMON" && !slices.ContainsFunc(w.reasons(), func(s string) bool { return s != oldReason })
}

// oldConfig writes main.cf and master.cf of 0.2.0 (testdata/v0.2.0: both as in that
// release, main.cf cut out of its docker-compose.yml).
func (r *receiving) oldConfig(dir string) {
	r.t.Helper()
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join("testdata", "v0.2.0", name))
		if err != nil {
			r.t.Fatal(err)
		}
		return string(data)
	}
	main := strings.NewReplacer("${NUNTIUS_SUBNET4:-172.29}", r.net4, "${NUNTIUS_SUBNET6:-fd7c:3b9e:5a21}", r.net6, "${NUNTIUS_HOSTNAME:-mail.example.org}", "mail.example.org", "$$", "$").Replace(read("main.cf"))
	if strings.Contains(main, "${") {
		r.t.Fatal("a variable of Compose is left in main.cf of 0.2.0")
	}
	r.mainCF, r.masterCF = filepath.Join(dir, "main.cf"), filepath.Join(dir, "master.cf")
	for name, text := range map[string]string{r.mainCF: main, r.masterCF: read("master.cf")} {
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil { // #nosec G306 -- public configuration
			r.t.Fatal(err)
		}
	}
}

// restartWith starts Postfix anew with these files on the same queue. replace
// holds pairs of old and new text for main.cf.
func (r *receiving) restartWith(mainCF, masterCF string, replace ...string) {
	r.t.Helper()
	r.must("stop", r.post)
	r.must("rm", "-v", r.post)
	data, err := os.ReadFile(mainCF)
	if err != nil {
		r.t.Fatal(err)
	}
	// The queue is on the disk of the machine here, which can be fuller than 8 GiB.
	replace = append(replace, "queue_minfree = 8589934592", "queue_minfree = 0")
	text := string(data)
	for i := 0; i < len(replace); i += 2 {
		if strings.Count(text, replace[i]) != 1 {
			r.t.Fatalf("main.cf has %q not once", replace[i])
		}
		text = strings.Replace(text, replace[i], replace[i+1], 1)
	}
	r.mainCF, r.masterCF = filepath.Join(r.t.TempDir(), "main.cf"), masterCF
	if err := os.WriteFile(r.mainCF, []byte(text), 0o644); err != nil { // #nosec G306 -- public configuration
		r.t.Fatal(err)
	}
	r.startPostfix(r.post, "")
}

// onQueue runs a shell script of the test on the queue while Postfix is stopped. It
// has the image's main.cf: Postfix's tools do not run without the addresses in ours.
func (r *receiving) onQueue(script string, args ...string) string {
	r.t.Helper()
	return r.must(slices.Concat([]string{"run", "--rm"}, r.queueTool(script), args)...)
}

func (r *receiving) queueTool(script string) []string {
	return []string{"--pull", "never", "--network", "none", "-v", r.spool + ":/var/spool/postfix", "--entrypoint", "/bin/bash", r.postfix, "-c", script, "bash"}
}

// older makes waiting mail older, by the days in the first argument, in its queue file
// and without a new time for its next try. now sets that time to now.
const older = `days=$1; shift; for id; do
	f=$(find /var/spool/postfix/deferred -name "$id") && [ -n "$f" ] || exit 1
	touch -r "$f" /tmp/time
	perl -e 'open(F, "+<", $ARGV[0]) or die; binmode F; local $/; $_ = <F>; s/(T.|create_time=)(\d{10})(?!\d)/$1 . ($2 - $ARGV[1]*86400)/ge > 1 or die; seek(F, 0, 0); print F $_ or die; close(F) or die' "$f" "$days" || exit 1
	touch -r /tmp/time "$f"
done`

const now = `for id; do touch "$(find /var/spool/postfix/deferred -name "$id")" || exit 1; done`

// TestOldQueue: what 0.2.0 leaves in the queue (pklnx/nuntius#163, #128). The queue
// is made with the configuration of 0.2.0. The new version deletes the failure
// notices to other servers, and only these, and all other mail still arrives.
func TestOldQueue(t *testing.T) {
	r := newReceiving(t)
	r.publish("1")
	r.certificate(1)
	newMain, newMaster := r.mainCF, r.masterCF
	dir := t.TempDir()
	r.oldConfig(dir)
	oldMain, oldMaster := r.mainCF, r.masterCF
	r.spool = r.prefix + "-spool"
	r.must("volume", "create", r.spool)
	t.Cleanup(func() { _, _ = docker(t, "rm", "-f", "-v", r.post); _, _ = docker(t, "volume", "rm", r.spool) })
	outside, submission := r.net4+".3.10:25", r.net4+".3.10:587"

	hand := func(address, from, to string) string {
		t.Helper()
		session := envelope(from, "<"+to+">", "DATA", "=1000", ".")
		if address == submission {
			session = login(address, "PLAIN", "one@example.test", "short", session[1:]...)
		}
		got := last(r.talk(r.client, address, session)[0])
		id, ok := strings.CutPrefix(got, "250 2.0.0 Ok: queued as ")
		if !ok {
			t.Fatalf("mail from <%s> to %s: %q", from, to, got)
		}
		return id
	}
	// tried waits until n mails wait and each recipient has a reason.
	tried := func(n int) []waiting {
		t.Helper()
		var got []waiting
		defer func() {
			if t.Failed() {
				t.Logf("%d mails wait: %+v", len(got), got)
			}
		}()
		r.until("all mails wait with a reason", func() bool {
			got = r.waiting()
			return len(got) == n && !slices.ContainsFunc(got, func(w waiting) bool {
				return w.Queue != "deferred" || len(w.Recipients) == 0 || slices.Contains(w.reasons(), "")
			})
		})
		return got
	}

	// 0.2.0, with mail that has waited for 31 days. It ends and makes notices. Those to
	// other servers wait, and here also the one to a user, because the store is away.
	r.command = []string{"postfix", "start-fg"} // the command of 0.2.0
	r.must("exec", r.dove, "sh", "-c", "echo '451 4.3.0 the store is away' >/tmp/answer")
	r.restartWith(oldMain, oldMaster)
	for range 3 {
		hand(outside, "outside@sender.test", "one@example.test")
	}
	hand(submission, "one@example.test", "other@other.test")
	ended := ids(tried(4))
	r.must("stop", r.post)
	r.onQueue(older, append([]string{"31"}, ended...)...)
	r.onQueue(now, ended...)
	r.must("start", r.post)
	r.until("Postfix greets", func() bool { _, code := docker(t, "exec", r.post, "nuntius-health"); return code == 0 })
	r.until("four notices wait", func() bool {
		got := r.waiting()
		return len(got) == 4 && !slices.ContainsFunc(got, func(w waiting) bool { return w.Sender != "MAILER-DAEMON" })
	})

	// Mail that waits for the store.
	ordinary := hand(outside, "outside@sender.test", "one@example.test")
	empty := hand(outside, "", "one@example.test")
	late := []string{hand(outside, "outside@sender.test", "other@other.test"), hand(outside, "", "other@other.test")}
	due, own := hand(outside, "outside@sender.test", "one@example.test"), hand(submission, "one@example.test", "other@other.test")
	// These two cannot come from 0.2.0 itself. They show that all recipients count,
	// and that the sender counts too.
	r.must("exec", r.post, "sh", "-c", "echo mixed | sendmail -f '<>' one@example.test someone@foreign.test && echo sender | sendmail -f one@example.test someone@foreign.test")
	all := tried(12)
	var keep, notices []string
	for _, w := range all {
		if isOldNotice(w) {
			notices = append(notices, w.ID)
		} else {
			keep = append(keep, w.ID)
		}
	}
	slices.Sort(keep)
	if len(notices) != 3 {
		t.Fatalf("%d old notices, want 3: %+v", len(notices), all)
	}
	r.must("stop", r.post)

	t.Run("errors and a stop in the middle", func(t *testing.T) {
		// Whatever fails, the command behind the step runs.
		for name, stub := range map[string]string{"postqueue": "exit 1", "postsuper": "exit 1", "sed": "exit 1", "timeout": "kill -9 $$"} {
			got := r.onQueue(`mkdir /tmp/bin && printf '#!/bin/sh\n%s\n' "$2" >"/tmp/bin/$1" && chmod 755 "/tmp/bin/$1" && PATH=/tmp/bin:$PATH nuntius-queue-start echo started`, name, stub)
			if !slices.Contains(strings.Split(got, "\n"), "started") {
				t.Errorf("with a broken %s: %q", name, got)
			}
		}
		// A call that hangs, also after SIGTERM, ends. The limits are 100 times shorter here.
		for _, name := range []string{"postqueue", "postsuper"} {
			got := r.onQueue(`mkdir /tmp/bin && printf '#!/bin/bash\ntrap "" TERM\nwhile :; do sleep 0.1; done\n' >"/tmp/bin/$1" &&
				printf '#!/bin/bash\n[ "$1 $2 $3" = "-k 5 20" ] || echo "wrong limits: $*" >&2\nexec /usr/bin/timeout -k 0.05 0.2 "${@:4}"\n' >/tmp/bin/timeout &&
				chmod 755 /tmp/bin/* && PATH=/tmp/bin:$PATH nuntius-queue-start echo started`, name)
			if !slices.Contains(strings.Split(got, "\n"), "started") || strings.Contains(got, "wrong limits") || !strings.Contains(got, "nuntius-queue-start: ") {
				t.Errorf("with a %s that hangs: %q", name, got)
			}
		}
		if got := ids(r.stopped()); !slices.Equal(got, ids(all)) {
			t.Fatalf("after errors %v wait, want %v", got, ids(all))
		}
		// Stopped for good after the first one.
		name := r.prefix + "-half"
		r.must(append([]string{"run", "-d", "--name", name}, r.queueTool(
			`mkdir /tmp/bin && printf '#!/bin/bash\nread -r id && /usr/sbin/postsuper -d "$id" && touch /tmp/one && exec sleep infinity\n' >/tmp/bin/postsuper && chmod 755 /tmp/bin/postsuper && PATH=/tmp/bin:$PATH nuntius-queue-start echo started`)...)...)
		r.remove(name)
		r.until("one notice is deleted", func() bool { _, code := docker(t, "exec", name, "test", "-e", "/tmp/one"); return code == 0 })
		r.must("kill", name)
		left := slices.DeleteFunc(ids(r.stopped()), func(id string) bool { return slices.Contains(keep, id) })
		if len(left) != 2 {
			t.Fatalf("after the stop %d notices are left, want 2", len(left))
		}
	})

	// The step of the next start deletes the rest, and only that.
	r.command = nil
	r.onQueue(older, append([]string{"8", due, own}, late...)...)
	r.onQueue(now, due) // its turn has come
	r.restartWith(newMain, newMaster)
	logs := r.must("logs", r.post)
	for _, want := range []string{"nuntius-queue-start: failure notices of 0.2.0 to other servers, deleted: 2\n", "nuntius-queue-start: mails that have waited for more than 7 days: 4;"} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log has no line %q", want)
		}
	}
	// The one whose turn has come is tried while the store is still away: it ends,
	// and its notice is dropped. The others that are as old wait for their turn.
	r.until("the mail whose turn has come ends", func() bool {
		return !slices.Contains(ids(r.waiting()), due) && strings.Contains(r.must("logs", r.post), "status=sent (no notice while sending is off)")
	})
	want := slices.DeleteFunc(slices.Clone(keep), func(id string) bool { return id == due })
	if got := ids(r.waiting()); !slices.Equal(got, want) {
		t.Fatalf("%v wait, want %v (ordinary %s, empty sender %s, old %v)", got, want, ordinary, empty, late)
	}

	// The old mail of a user ends: the user gets a notice.
	r.must("exec", r.post, "postqueue", "-i", own)
	r.until("a notice to the user waits", func() bool {
		return slices.ContainsFunc(r.waiting(), func(w waiting) bool {
			return !slices.Contains(want, w.ID) && w.Sender == "MAILER-DAEMON" && w.Recipients[0].Address == "one@example.test"
		})
	})

	// The store is back, and the operator does what the guide says.
	r.must("exec", r.dove, "rm", "/tmp/answer")
	r.must("exec", r.post, "postqueue", "-f")
	// ordinary, empty, the two notices to the user and one half of mixed; late.
	arrive := []string{"one@example.test", "one@example.test", "one@example.test", "one@example.test", "one@example.test", "other@other.test", "other@other.test"}
	r.until("all other mail arrives", func() bool { return len(r.mails()) >= len(arrive) && len(r.waiting()) == 1 })
	got := r.mails()
	slices.Sort(got)
	if !slices.Equal(got, arrive) {
		t.Errorf("arrived: %v, want %v", got, arrive)
	}
	// Only the mail with a sender of this server and a foreign recipient is left.
	if w := r.waiting(); len(w) != 1 || w[0].Sender != "one@example.test" || w[0].Recipients[0].Reason != "sending to other servers is off for this domain" {
		t.Errorf("left: %+v", w)
	}

	// The first domain is switched on: only that mail leaves, and no notice of 0.2.0.
	r.publish("2", "-sending", "example.test")
	r.outsideServers(map[string][]string{"sender.test A": {r.net4 + ".3.50"}})
	r.send("one@example.test", 100) // qmgr keeps its last answer for up to 30 s
	r.must("exec", r.post, "postqueue", "-f")
	r.until("the queue is empty", func() bool { return r.queue() == "" })
	if got := r.arrivals(0); len(got) != 1 || got[0].from != "one@example.test" || !slices.Equal(got[0].to, []string{"someone@foreign.test"}) {
		t.Errorf("outside: %+v", got)
	}

	// A further start finds nothing to delete.
	r.restartWith(newMain, newMaster)
	if logs := r.must("logs", r.post); strings.Contains(logs, "nuntius-queue-start") {
		t.Errorf("a further start: %s", logs)
	}
}

// stopped is what waits while Postfix is stopped.
func (r *receiving) stopped() (out []waiting) {
	r.t.Helper()
	for line := range strings.Lines(r.onQueue("postqueue -j 2>/dev/null")) {
		var w waiting
		if err := json.Unmarshal([]byte(line), &w); err != nil {
			r.t.Fatalf("%v: %s", err, line)
		}
		out = append(out, w)
	}
	return out
}
