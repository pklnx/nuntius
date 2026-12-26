package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
	"github.com/pklnx/nuntius/internal/testwait"
)

// mailStoreConfig is storeConfig with POP3 and LMTP on the route's next ports.
func mailStoreConfig() string {
	s := strings.Replace(storeConfig, "protocols = imap\n", "protocols = imap pop3 lmtp\n", 1)
	s = strings.Replace(s, "service pop3-login {\n  chroot =\n", "service pop3-login {\n  chroot =\n  inet_listener pop3 {\n    port = 0\n  }\n  inet_listener pop3s {\n    port = 20001\n    ssl = yes\n  }\n", 1)
	s += "mail_max_userip_connections = 20\n"
	return s + "service lmtp {\n  inet_listener lmtp {\n    port = 20002\n    ssl = yes\n  }\n}\n"
}

// dialogue sends lines one after another and returns each last reply line, or
// "closed". With secure it speaks TLS from the start.
func dialogue(t *testing.T, address string, secure bool, lines ...string) []string {
	t.Helper()
	c, err := net.DialTimeout("tcp", address, testwait.Limit(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(testwait.Limit(t)))
	if secure {
		c = tls.Client(c, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- synthetic certificate; the login is what counts
	}
	r := bufio.NewReader(c)
	read := func() string {
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return "closed"
			}
			// Untagged IMAP replies and all but the last of LMTP's come first.
			if strings.HasPrefix(line, "* ") && !strings.HasPrefix(line, "* OK") || len(line) > 3 && line[3] == '-' {
				continue
			}
			return strings.TrimSpace(line)
		}
	}
	out := []string{read()}
	for _, line := range lines {
		if out[len(out)-1] == "closed" {
			break
		}
		if _, err := io.WriteString(c, line+"\r\n"); err != nil {
			return append(out, "closed")
		}
		out = append(out, read())
	}
	return out
}

func end(replies []string) string { return replies[len(replies)-1] }

// burst opens n connections, sends the last line of the login on all of them at
// once and returns how many got in. The others must fail for now only, never as
// a wrong password.
func burst(t *testing.T, address string, n int, greeting, before, last, ok string) int {
	t.Helper()
	conns := make([]*tls.Conn, n)
	readers := make([]*bufio.Reader, n)
	reply := func(i int) string {
		for {
			line, err := readers[i].ReadString('\n')
			if err != nil {
				return "closed"
			}
			if !strings.HasPrefix(line, "* CAPABILITY") {
				return strings.TrimSpace(line)
			}
		}
	}
	for i := range conns {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: testwait.Limit(t)}, "tcp", address, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- synthetic certificate
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(testwait.Limit(t)))
		conns[i], readers[i] = c, bufio.NewReader(c)
		if got := reply(i); !strings.HasPrefix(got, greeting) {
			t.Fatalf("connection %d: %q", i, got)
		}
		if before != "" {
			_, _ = io.WriteString(c, before+"\r\n")
			if got := reply(i); !strings.HasPrefix(got, "+OK") {
				t.Fatalf("connection %d: %q", i, got)
			}
		}
	}
	start, replies := make(chan struct{}), make(chan string, n)
	for i, c := range conns {
		go func() {
			<-start
			_, _ = io.WriteString(c, last+"\r\n")
			replies <- reply(i)
		}()
	}
	close(start)
	in, answers := 0, map[string]int{}
	for range n {
		got := <-replies
		answers[got]++
		if strings.HasPrefix(got, ok) {
			in++
		} else if strings.Contains(got, "AUTHENTICATIONFAILED") || strings.Contains(got, "[AUTH]") {
			t.Errorf("a login too many looks like a wrong password: %q", got)
		}
	}
	t.Logf("%s: %d of %d at once got in; answers %v", address, in, n, answers)
	return in
}

// silent opens n connections that only read the greeting. They stay open until
// the test ends or the server closes them.
func silent(t *testing.T, address string, n int) {
	t.Helper()
	for i := range n {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: testwait.Limit(t)}, "tcp", address, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- synthetic certificate
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetReadDeadline(time.Now().Add(testwait.Limit(t)))
		if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
			t.Fatalf("connection %d to %s: no greeting: %v", i, address, err)
		}
	}
}

// TestEdgeDovecotClientPorts runs the production configuration and start check
// against the real nuntius-edge and a TLS store. Mail from Postfix must reach
// the store also without a public certificate; then the ports 993 and 995 let
// nobody in. With one they do, and an outage never looks like a wrong password
// (pklnx/nuntius#5).
func TestEdgeDovecotClientPorts(t *testing.T) {
	e := startEdgeService(t)
	network := fixtureName("net")
	must(t, "network", "create", "--internal", "--subnet", "172.30.1.0/24", network)
	t.Cleanup(func() { _, _ = docker(t, "network", "rm", network) })
	e.load("1")
	pki := newTestPKI(t)
	store := startStore(t, network, "172.30.1.2", mailStoreConfig(), pki)

	conf := "ssl_client_ca_file = /var/lib/nuntius/edge-dovecot/ca.pem\nssl_client_cert_file = /var/lib/nuntius/edge-dovecot/client.crt\nssl_client_key_file = /var/lib/nuntius/edge-dovecot/client.key\n"
	start := func(ip string, config []byte, server []byte) string {
		t.Helper()
		files := map[string]fixtureFile{"ca.pem": {pki.ca, "0640", "65532:61143"}, "client.crt": {pki.clientCert, "0640", "65532:61143"}, "client.key": {pki.clientKey, "0640", "65532:61143"}}
		text := conf
		if server != nil {
			files["server.pem"] = fixtureFile{server, "0640", "65532:61143"}
			text += "ssl_server_cert_file = /var/lib/nuntius/edge-dovecot/server.pem\nssl_server_key_file = /var/lib/nuntius/edge-dovecot/server.pem\n"
		}
		files["nuntius.conf"] = fixtureFile{[]byte(text), "0640", "65532:61143"}
		agent := newVolume(t, "agent")
		initVolume(t, agent, "65532:61143", "0750", files)
		return startEdgeDovecot(t, edgeDovecot{config: config, authVol: e.authVol, agentVol: agent, network: network, ip: ip}).name
	}
	deliver := func(ip string) string {
		t.Helper()
		got := dialogue(t, ip+":24", false, "LHLO edge.example.test", "MAIL FROM:<outside@sender.test>", "RCPT TO:<one@example.test>", "DATA", "Subject: test\r\n\r\ntext\r\n.")
		if i := slices.IndexFunc(got, func(s string) bool { return s[0] == '4' }); i >= 0 {
			return got[i]
		}
		return end(got)
	}
	production := productionFile(t, "dovecot.conf")
	const without, with, broken = "172.30.1.11", "172.30.1.12", "172.30.1.13"

	start(without, production, nil)
	if got := deliver(without); !strings.HasPrefix(got, "250 2.0.0 ") {
		t.Errorf("mail without a public certificate: %q, want 250", got)
	}
	for _, port := range []string{":993", ":995"} {
		if got := end(dialogue(t, without+port, true)); got != "closed" {
			t.Errorf("port %s without a certificate: %q", port, got)
		}
	}
	// The counter-proof: this is what `protocol lmtp { ssl = no }` is for.
	setting := []byte("protocol lmtp {\n  ssl = no\n}\n")
	if !bytes.Contains(production, setting) {
		t.Fatal("dovecot.conf has no ssl = no for LMTP")
	}
	start(broken, bytes.Replace(production, setting, nil, 1), nil)
	if got := deliver(broken); !strings.HasPrefix(got, "451 ") {
		t.Errorf("without the setting: %q, want 451", got)
	}

	edge := start(with, production, publictlsfixture.BundleAt(t, publictlsfixture.Key(t), []string{"mail.example.test"}, 0, time.Now()))
	if got := deliver(with); !strings.HasPrefix(got, "250 2.0.0 ") {
		t.Errorf("mail with a public certificate: %q, want 250", got)
	}
	imap := func(password string) string {
		return end(dialogue(t, with+":993", true, fmt.Sprintf(`a LOGIN one@example.test "%s"`, password)))
	}
	pop3 := func(password string) string {
		return end(dialogue(t, with+":995", true, "USER one@example.test", "PASS "+password))
	}
	expect := func(when, password, wantIMAP, wantPOP3 string) {
		t.Helper()
		if got := imap(password); !strings.HasPrefix(got, wantIMAP) {
			t.Errorf("IMAP, %s: %q, want %s", when, got, wantIMAP)
		}
		if got := pop3(password); !strings.HasPrefix(got, wantPOP3) {
			t.Errorf("POP3, %s: %q, want %s", when, got, wantPOP3)
		}
	}
	expect("right password", "short", "a OK ", "+OK ")
	expect("wrong password", "wrong", "a NO [AUTHENTICATIONFAILED]", "-ERR [AUTH]")
	// Dovecot's own limit does not hold for logins at the same moment.
	if got := burst(t, with+":993", 60, "* OK", "", `a LOGIN nopop3@example.test "short"`, "a OK "); got < 1 || got > 20 {
		t.Errorf("%d of 60 IMAP logins of one user at once got in, want at most 20", got)
	}
	if got := burst(t, with+":995", 30, "+OK", "USER noimap@example.test", "PASS short", "+OK "); got < 1 || got > 5 {
		t.Errorf("%d of 30 POP3 logins of one user at once got in, want at most 5", got)
	}
	// Strangers take every place of both ports. The memory is enough, mail still
	// arrives, and a user still gets in: Dovecot ends the oldest connection that has
	// not logged in.
	for _, c := range []struct {
		port string
		n    int
	}{{":993", 12 * 64}, {":995", 4 * 64}} {
		silent(t, with+c.port, c.n)
	}
	peak, limit := cgroupOf(t, edge)
	t.Logf("edge Dovecot with 1024 silent TLS connections: memory.peak %d MiB of %d MiB", peak>>20, limit>>20)
	if peak > limit*9/10 {
		t.Errorf("memory.peak %d is above 90 %% of %d", peak, limit)
	}
	if got := deliver(with); !strings.HasPrefix(got, "250 2.0.0 ") {
		t.Errorf("mail beside full ports: %q, want 250", got)
	}
	expect("full ports", "short", "a OK ", "+OK ")

	must(t, "stop", "-t", "5", store)
	expect("store stopped", "short", "a NO [UNAVAILABLE]", "-ERR [SYS/TEMP]")
	must(t, "stop", "-t", "5", e.name)
	expect("nuntius-edge stopped", "short", "a NO [UNAVAILABLE]", "-ERR [SYS/TEMP]")
	expect("nuntius-edge stopped, wrong password", "wrong", "a NO [UNAVAILABLE]", "-ERR [SYS/TEMP]")
}
