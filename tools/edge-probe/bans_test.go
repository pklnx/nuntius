package main

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
)

// TestEdgeDovecotBans: the production configuration and the real nuntius-edge.
// Different wrong passwords over 993 and 995 ban their address on both, with a
// temporary error also for the right password; another address still logs in. A
// private address, as that of our own gateway, is never banned
// (pklnx/nuntius#161). The networks are the test's own and have no way out, so
// the public addresses are only names.
func TestEdgeDovecotBans(t *testing.T) {
	e := startEdgeService(t)
	const inside, outside4, outside6 = "172.30.1.14", "198.51.100.2", "2001:db8:161::2"
	private, outside := fixtureName("net"), fixtureName("outside")
	must(t, "network", "create", "--internal", "--subnet", "172.30.1.0/24", private)
	t.Cleanup(func() { _, _ = docker(t, "network", "rm", private) })
	must(t, "network", "create", "--internal", "--ipv6", "--subnet", "198.51.100.0/28", "--subnet", "2001:db8:161::/64", outside)
	t.Cleanup(func() { _, _ = docker(t, "network", "rm", outside) })
	e.load("1")
	pki := newTestPKI(t)
	startStore(t, private, "172.30.1.2", mailStoreConfig(), pki)
	agent := newVolume(t, "agent")
	const dir = "/var/lib/nuntius/edge-dovecot/"
	initVolume(t, agent, "65532:61143", "0750", map[string]fixtureFile{
		"ca.pem": {pki.ca, "0640", "65532:61143"}, "client.crt": {pki.clientCert, "0640", "65532:61143"}, "client.key": {pki.clientKey, "0640", "65532:61143"},
		"server.pem": {publictlsfixture.BundleAt(t, publictlsfixture.Key(t), []string{"mail.example.test"}, 0, time.Now()), "0640", "65532:61143"},
		"nuntius.conf": {[]byte("ssl_client_ca_file = " + dir + "ca.pem\nssl_client_cert_file = " + dir + "client.crt\nssl_client_key_file = " + dir + "client.key\n" +
			"ssl_server_cert_file = " + dir + "server.pem\nssl_server_key_file = " + dir + "server.pem\n"), "0640", "65532:61143"},
	})
	startEdgeDovecot(t, edgeDovecot{authVol: e.authVol, agentVol: agent, network: private, ip: inside, outside: outside, outside4: outside4, outside6: outside6})

	imap := func(address, password string) string {
		return end(dialogue(t, address, !strings.HasSuffix(address, ":143"), fmt.Sprintf(`a LOGIN one@example.test "%s"`, password)))
	}
	pop3 := func(address, password string) string {
		return end(dialogue(t, address, true, "USER one@example.test", "PASS "+password))
	}
	// guesses are n new wrong passwords, half of them over POP3 if there is an
	// address for it, a few at once: Dovecot delays each further one more.
	guesses := func(name string, n int, imapAddress, pop3Address string) {
		t.Helper()
		for some := range slices.Chunk(make([]struct{}, n), 4) {
			var wg sync.WaitGroup
			for i := range some {
				n--
				password := fmt.Sprintf("%s-%d", name, n)
				wg.Go(func() {
					login, address, want := imap, imapAddress, "a NO [AUTHENTICATIONFAILED]"
					if i%2 == 1 && pop3Address != "" {
						login, address, want = pop3, pop3Address, "-ERR [AUTH]"
					}
					if got := login(address, password); !strings.HasPrefix(got, want) {
						t.Errorf("%s at %s: %q, want %s", password, address, got, want)
					}
				})
			}
			wg.Wait()
		}
	}
	wants := func(when, got, want string) {
		t.Helper()
		if !strings.HasPrefix(got, want) {
			t.Errorf("%s: %q, want %s", when, got, want)
		}
	}
	var beside sync.WaitGroup
	beside.Go(func() { guesses("inside", 12, inside+":143", "") })
	guesses("guess", 9, outside4+":993", outside4+":995")
	guesses("guess", 2, outside4+":993", outside4+":995") // two of them again
	beside.Wait()
	if logs := must(t, "logs", e.name); strings.Contains(logs, "address banned") {
		t.Fatalf("banned after 9 different wrong logins: %s", logs)
	}
	guesses("last", 1, outside4+":993", "")
	wants("IMAP, banned, right password", imap(outside4+":993", "short"), "a NO [UNAVAILABLE]")
	wants("POP3, banned, right password", pop3(outside4+":995", "short"), "-ERR [SYS/TEMP]")
	wants("IMAP, banned, wrong password", imap(outside4+":993", "wrong"), "a NO [UNAVAILABLE]")
	wants("IMAP, another address", imap("["+outside6+"]:993", "short"), "a OK ")
	wants("POP3, another address", pop3("["+outside6+"]:995", "short"), "+OK ")

	wants("IMAP, a private address", imap(inside+":143", "short"), "a OK ")

	logs := must(t, "logs", e.name)
	for text, n := range map[string]int{
		`msg="address banned"`: 1, "address=198.51.100.1/32 ": 1,
		`msg="many wrong logins from an address that is never banned"`: 1, "address=172.30.1.1/32 ": 1,
		"one@example.test": 0, "guess-": 0, "short": 0,
	} {
		if got := strings.Count(logs, text); got != n {
			t.Errorf("%d times %q in the log of nuntius-edge, want %d: %s", got, text, n, logs)
		}
	}
}
