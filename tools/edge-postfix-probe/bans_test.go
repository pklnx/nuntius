package main

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Postfix's addresses on the network that TestBans adds. It has no way out, so
// these public addresses are only names.
const (
	outside4 = "203.0.113.2"
	outside6 = "2001:db8:162::2"
)

// TestBans: different wrong logins on the ports 465 and 587 ban their address on
// both: 454 also for the right password. Another address still logs in, port 25
// stays open, and a private address is never banned (pklnx/nuntius#161).
func TestBans(t *testing.T) {
	// First, so that it goes last, when no container uses it any more.
	outside := fmt.Sprintf("nuntius-outside-%d-%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() {
		if t.Skipped() {
			return
		}
		if out, code := docker(t, "network", "rm", outside); code != 0 {
			t.Error(out)
		}
	})
	r := newReceiving(t)
	r.must("network", "create", "--internal", "--ipv6", "--subnet", "203.0.113.0/28", "--subnet", "2001:db8:162::/64", outside)
	r.outside = outside
	main, err := os.ReadFile(r.mainCF)
	if err != nil {
		t.Fatal(err)
	}
	interfaces := regexp.MustCompile(`(?m)^inet_interfaces = .*$`)
	if !interfaces.Match(main) {
		t.Fatal("main.cf has no inet_interfaces")
	}
	r.writeMain(interfaces.ReplaceAllString(string(main), "$0, "+outside4+", ["+outside6+"]"))
	r.must("rm", "-f", "-v", r.post)
	r.startPostfix(r.post, "10g")
	r.must("network", "connect", "--ip", "203.0.113.3", "--ip6", "2001:db8:162::3", r.outside, r.client)
	r.must("network", "connect", "--ip", "203.0.113.4", "--ip6", "2001:db8:162::4", r.outside, r.other)
	r.certificate(1)
	r.publish("1")

	ports := []string{":465", ":587"}
	right := func(when, client, host, want string) {
		t.Helper()
		for _, port := range ports {
			if got := last(r.talk(client, host+port, login(port, "PLAIN", "one@example.test", "short"))[0]); !strings.HasPrefix(got, want) {
				t.Errorf("%s, %s: %q, want %s", when, port, got, want)
			}
		}
	}
	guesses := func(host string, from, to int) {
		t.Helper()
		for i, port := range ports {
			var sessions [][]string
			for n := from + i; n < to; n += len(ports) {
				sessions = append(sessions, login(port, []string{"PLAIN", "LOGIN"}[i], "one@example.test", fmt.Sprint("guess-", n)))
			}
			for _, got := range r.talk(r.client, host+port, sessions...) {
				if !strings.HasPrefix(last(got), "535 5.7.8 ") {
					t.Errorf("a wrong login over %s: %q, want 535", port, last(got))
				}
			}
		}
	}
	banned := func() int { return strings.Count(r.must("logs", r.edge), `msg="address banned"`) }

	guesses(outside4, 0, 9)
	guesses(outside4, 0, 2) // two of them again
	if n := banned(); n != 0 {
		t.Fatal("banned after 9 different wrong logins")
	}
	guesses(outside4, 9, 10)
	if n := banned(); n != 1 {
		t.Errorf("%d bans in the log, want 1", n)
	}
	right("banned", r.client, outside4, "454 4.7.0 ")
	right("another address", r.other, outside4, "235 2.7.0 ")
	right("over IPv6, not banned", r.client, "["+outside6+"]", "235 2.7.0 ")
	if got := last(r.talk(r.client, outside4+":25", envelope("outside@sender.test", "<one@example.test>"))[0]); !strings.HasPrefix(got, "250 2.1.5 ") {
		t.Errorf("mail from the banned address: %q, want 250", got)
	}
	guesses(r.net4+".3.10", 0, 10)
	right("a private address", r.client, r.net4+".3.10", "235 2.7.0 ")
	if n := banned(); n != 1 {
		t.Errorf("%d bans in the log, want 1", n)
	}
	logs := r.must("logs", r.edge)
	if !strings.Contains(logs, "address=203.0.113.3/32 protocol=smtp guesses=10 ") || slices.ContainsFunc([]string{"one@example.test", "guess-", "short"}, func(s string) bool { return strings.Contains(logs, s) }) {
		t.Errorf("log of nuntius-edge: %s", logs)
	}

	// The way out until the bans can be removed one by one.
	r.must("restart", r.edge)
	r.must("exec", r.edge, "/fixture-probe", "-mode", "health", "-phase", "ready", "-generation", "1")
	right("after a restart of nuntius-edge", r.client, outside4, "235 2.7.0 ")
}
