package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pklnx/nuntius/internal/testwait"
)

// receiving is Postfix with the production main.cf and master.cf, nuntius-edge
// built from this source, an LMTP server at edge Dovecot's address, a milter at the
// edge gate's and two clients on the network that port 25 is published from.
type receiving struct {
	t                               *testing.T
	prefix, net4, net6              string
	probe, fixture                  string
	nuntius, postfix                string
	mainCF, masterCF, tls           string
	memory                          string // the limit of edge-postfix in docker-compose.yml
	edge, post, dove, client, other string
	filter                          string                            // stands in for the edge gate's way to the filter
	ca                              string                            // the certificates so far, without keys
	outside                         string                            // a further network of Postfix, for TestBans
	spool                           string                            // a volume for the queue, for TestOldQueue and TestEnds
	command                         []string                          // in place of the image's, for TestOldQueue
	run                             func(name string, args ...string) // starts a stand-in
	servers                         [2]string                         // outside, after outsideServers
}

func (r *receiving) must(args ...string) string {
	r.t.Helper()
	out, code := docker(r.t, args...)
	if code != 0 {
		r.t.Fatalf("docker %s: exit %d %s", strings.Join(args[:min(3, len(args))], " "), code, out)
	}
	return strings.TrimSpace(out)
}

func (r *receiving) remove(name string) {
	r.t.Cleanup(func() {
		if r.t.Failed() {
			out, _ := docker(r.t, "logs", "--tail", "30", name)
			r.t.Logf("%s: %s", name, out)
		}
		_, _ = docker(r.t, "rm", "-f", "-v", name)
	})
}

// until polls a state that nobody signals.
func (r *receiving) until(what string, ok func() bool) {
	r.t.Helper()
	for end := time.Now().Add(testwait.Limit(r.t)); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			r.t.Fatalf("not in time: %s", what)
		}
	}
}

// startPostfix runs the image as the template does (docker-compose.yml,
// edge-postfix), with its spool in memory (except in TestOldQueue and TestEnds):
// queue_minfree then does not depend on the disk of the machine.
func (r *receiving) startPostfix(name, spool string) {
	r.t.Helper()
	queue := []string{"--tmpfs", "/var/spool/postfix:rw,nosuid,size=" + spool}
	if r.spool != "" {
		queue = []string{"-v", r.spool + ":/var/spool/postfix"}
	}
	args := []string{"create", "--pull", "never", "--name", name, "--network", r.prefix + "-private", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER", "--cap-add", "SETUID", "--cap-add", "SETGID", "--memory", r.memory, "--memory-swap", r.memory, "--pids-limit", "512",
		"--sysctl", "net.ipv4.tcp_rmem=4096 131072 524288", "--sysctl", "net.ipv4.tcp_wmem=4096 16384 1048576",
		"-v", r.mainCF + ":/etc/postfix/main.cf:ro", "-v", r.masterCF + ":/etc/postfix/master.cf:ro",
		"-v", r.probe + ":/probe:ro", "-v", r.prefix + "-maps:/run/nuntius-edge-maps:ro", "-v", r.tls + ":/var/lib/nuntius/postfix:ro", "-e", "NUNTIUS_HEALTH_ADDR=" + r.net4 + ".2.10",
		"-e", "NUNTIUS_RESOLVER=" + r.net4 + ".2.53"}
	args = append(args, queue...)
	args = append(args, "--ip", r.net4+".2.10", "--ip6", r.net6+":2::10", r.postfix)
	args = append(args, r.command...)
	r.must(args...)
	r.remove(name)
	r.must("network", "connect", "--ip", r.net4+".3.10", "--ip6", r.net6+":3::10", r.prefix+"-public", name)
	if r.outside != "" {
		r.must("network", "connect", "--ip", outside4, "--ip6", outside6, r.outside, name)
	}
	r.must("start", name)
	r.until("Postfix greets", func() bool { _, code := docker(r.t, "exec", name, "nuntius-health"); return code == 0 })
}

// talk runs the sessions from a client container and returns the replies.
func (r *receiving) talk(client, address string, sessions ...[]string) [][]string {
	r.t.Helper()
	for i, commands := range sessions {
		sessions[i] = slices.Clone(commands)
		for j, line := range commands {
			if !utf8.ValidString(line) { // JSON would change it
				sessions[i][j] = "0x" + hex.EncodeToString([]byte(line))
			}
		}
	}
	in, _ := json.Marshal(sessions)
	var out [][]string
	raw := r.must("exec", client, "/probe", "-mode", "talk", "-addr", address, "-ca", r.ca, string(in))
	if err := json.Unmarshal([]byte(raw), &out); err != nil || len(out) != len(sessions) {
		r.t.Fatalf("talk: %v %s", err, raw)
	}
	return out
}

func last(replies []string) string { return replies[len(replies)-1] }

func envelope(from, to string, rest ...string) []string {
	return append([]string{"EHLO client.example.test", "MAIL FROM:<" + from + ">", "RCPT TO:" + to}, rest...)
}

// send hands in one mail and returns the reply to its end and its queue ID.
func (r *receiving) send(to string, size int) string {
	r.t.Helper()
	got := last(r.talk(r.client, r.net4+".3.10:25", envelope("outside@sender.test", "<"+to+">", "DATA", "="+strconv.Itoa(size), "."))[0])
	id, ok := strings.CutPrefix(got, "250 2.0.0 Ok: queued as ")
	if !ok {
		r.t.Fatalf("mail to %s: %q", to, got)
	}
	return id
}

func (r *receiving) queue() string { return r.must("exec", r.post, "postqueue", "-j") }

// mails lists the recipients of the mail that the LMTP server took.
func (r *receiving) mails() []string {
	var out []string
	for line := range strings.Lines(r.must("logs", r.dove)) {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "mail" {
			out = append(out, f[1])
		}
	}
	return out
}

func (r *receiving) delivered(n int) {
	r.t.Helper()
	r.until(fmt.Sprintf("%d mails delivered and the queue empty", n), func() bool { return len(r.mails()) == n && r.queue() == "" })
}

func (r *receiving) publish(generation string, more ...string) {
	r.t.Helper()
	r.must(append([]string{"run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "128m", "--user", "65532:65532",
		"-v", r.fixture + ":/fixture-probe:ro", "-v", r.prefix + "-replica:/var/lib/nuntius/kek", "--entrypoint", "/fixture-probe", r.nuntius, "-mode", "init-local", "-dir", "/var/lib/nuntius/kek", "-generation", generation}, more...)...)
	r.must("exec", r.edge, "/fixture-probe", "-mode", "health", "-phase", "ready", "-generation", generation)
}

// productionConfig writes main.cf as Compose renders it and copies master.cf.
func (r *receiving) productionConfig(dir string) {
	r.t.Helper()
	cmd := exec.Command("docker", "compose", "--env-file", "/dev/null", "--profile", "edge", "config", "--format", "json")
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "NUNTIUS_SUBNET4="+r.net4, "NUNTIUS_SUBNET6="+r.net6, "NUNTIUS_POSTGRES_PASSWORD="+r.prefix)
	raw, err := cmd.Output()
	if err != nil {
		r.t.Fatal(err)
	}
	var config struct {
		Configs  map[string]struct{ Content, File string }
		Services map[string]struct {
			Memory string `json:"mem_limit"`
		}
	}
	if err = json.Unmarshal(raw, &config); err != nil {
		r.t.Fatal(err)
	}
	master, err := os.ReadFile(config.Configs["edge-postfix-master"].File)
	if err != nil {
		r.t.Fatal(err)
	}
	if r.memory = config.Services["edge-postfix"].Memory; r.memory == "" {
		r.t.Fatal("edge-postfix has no mem_limit")
	}
	r.mainCF, r.masterCF = filepath.Join(dir, "main.cf"), filepath.Join(dir, "master.cf")
	// `config` prints a dollar sign as two, as in the Compose file.
	for name, data := range map[string]string{r.mainCF: strings.ReplaceAll(config.Configs["edge-postfix-main"].Content, "$$", "$"), r.masterCF: string(master)} {
		if err := os.WriteFile(name, []byte(data), 0o644); err != nil { // #nosec G306 -- public configuration
			r.t.Fatal(err)
		}
	}
}

// networks makes the name of this run and its two networks. Another run on this machine
// can have the same numbers: then it takes others.
func (r *receiving) networks() {
	r.t.Helper()
	for range 10 {
		var b [6]byte
		_, _ = rand.Read(b[:])
		r.prefix = "nuntius-receiving-" + hex.EncodeToString(b[:])
		r.net4 = fmt.Sprintf("10.%d", 100+int(b[0])%100)
		// %x and not %02x at the start of a group: as an address is written in a log.
		r.net6 = fmt.Sprintf("fd%02x:%x:%x", b[1], int(b[2])<<8|int(b[3]), int(b[4])<<8|int(b[5]))
		taken := false
		for i, name := range []string{"-private", "-public"} {
			n, network := strconv.Itoa(i+2), r.prefix+name
			out, code := docker(r.t, "network", "create", "--internal", "--ipv6", "--subnet", r.net4+"."+n+".0/24", "--subnet", r.net6+":"+n+"::/64", network)
			if taken = strings.Contains(out, "Pool overlaps"); taken {
				break
			}
			if code != 0 {
				r.t.Fatal(out)
			}
			r.t.Cleanup(func() { _, _ = docker(r.t, "network", "rm", network) })
		}
		if !taken {
			return
		}
	}
	r.t.Fatal("no free networks")
}

// connectionRate is a line of master.cf, once for each port.
const connectionRate = "  -o smtpd_client_connection_rate_limit=60"

// newReceiving starts everything; nuntius-edge has no data yet. without are lines
// of master.cf that this test cannot have.
func newReceiving(t *testing.T, without ...string) *receiving {
	t.Helper()
	r := &receiving{t: t, nuntius: os.Getenv("NUNTIUS_EDGE_TEST_IMAGE"), postfix: os.Getenv("NUNTIUS_POSTFIX_TEST_IMAGE")}
	if r.nuntius == "" || r.postfix == "" {
		t.Skip("scripts/edge-postfix-test.sh supplies the verified images")
	}
	bin := t.TempDir()
	r.probe, r.fixture = build(t, bin, "edge-postfix-probe", "."), build(t, bin, "edge-probe", "../edge-probe")
	edge := build(t, bin, "nuntius", "../../cmd/nuntius")
	r.networks()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- public configuration
		t.Fatal(err)
	}
	r.tls = filepath.Join(dir, "tls")
	if err := os.Mkdir(r.tls, 0o755); err != nil { // #nosec G301 -- the test's own certificate
		t.Fatal(err)
	}
	r.productionConfig(dir)
	for _, line := range without {
		text, err := os.ReadFile(r.masterCF)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(r.masterCF, []byte(strings.ReplaceAll(string(text), line+"\n", "")), 0o644); err != nil { // #nosec G306 -- public configuration
			t.Fatal(err)
		}
	}

	for volume, owner := range map[string]string{"-auth": "65532:2526", "-maps": "65532:2525", "-status": "65532:65532", "-replica": "65532:65532"} {
		r.must("volume", "create", r.prefix+volume)
		t.Cleanup(func() { _, _ = docker(t, "volume", "rm", r.prefix+volume) })
		mode := "0750"
		if owner == "65532:65532" {
			mode = "0700"
		}
		r.must("run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", owner,
			"-v", r.fixture+":/fixture-probe:ro", "-v", r.prefix+volume+":/var/lib/nuntius/kek", "--entrypoint", "/fixture-probe", r.nuntius, "-mode", "init-ipc", "-dir-mode", mode, "-dir", "/var/lib/nuntius/kek")
	}
	r.edge, r.post, r.dove, r.client, r.other = r.prefix+"-edge", r.prefix+"-postfix", r.prefix+"-lmtp", r.prefix+"-client", r.prefix+"-other"
	r.filter = r.prefix + "-filter"
	helper := []string{"--pull", "never", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp:mode=1777,size=1m", "--memory", "64m", "--pids-limit", "64", "--user", "65534:65534", "-v", r.probe + ":/probe:ro", "--entrypoint", "/usr/bin/tini"}
	r.run = func(name string, args ...string) {
		r.t.Helper()
		r.must(slices.Concat([]string{"run", "-d", "--name", name}, helper, args)...)
		r.remove(name)
	}
	r.run(r.dove, "--network", r.prefix+"-private", "--ip", r.net4+".2.11", r.postfix, "--", "/probe", "-mode", "lmtp", "-addr", ":24")
	r.run(r.filter, "--network", r.prefix+"-private", "--ip", r.net4+".2.20", r.postfix, "--", "/probe", "-mode", "milter", "-addr", ":7332")
	r.run(r.client, "--network", r.prefix+"-public", r.postfix, "--", "sleep", "infinity")
	r.run(r.other, "--network", r.prefix+"-public", r.postfix, "--", "sleep", "infinity")
	r.must("run", "-d", "--pull", "never", "--name", r.edge, "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "384m", "--pids-limit", "128",
		"--user", "65532:65532", "--group-add", "2525", "--group-add", "2526", "-v", edge+":/nuntius:ro", "-v", r.fixture+":/fixture-probe:ro", "-v", r.prefix+"-replica:/var/lib/nuntius-edge:ro",
		"-v", r.prefix+"-auth:/run/nuntius-edge-auth", "-v", r.prefix+"-maps:/run/nuntius-edge-maps", "-v", r.prefix+"-status:/run/nuntius-edge-status", "--entrypoint", "/nuntius", r.nuntius, "edge", "--edge-gate-ip", "172.30.1.2")
	r.remove(r.edge)
	r.startPostfix(r.post, "10g")
	return r
}

// TestReceiving runs mail from outside through Postfix's production
// configuration (pklnx/nuntius#5, part 2). Its one client connects more than 60 times
// in a minute; TestSending has that limit.
func TestReceiving(t *testing.T) {
	r := newReceiving(t, connectionRate)
	addresses := []string{r.net4 + ".3.10:25", "[" + r.net6 + ":3::10]:25"}

	step := func(name string, f func(t *testing.T)) {
		t.Helper()
		if !t.Run(name, func(t *testing.T) { old := r.t; r.t = t; defer func() { r.t = old }(); f(t) }) {
			t.FailNow()
		}
	}
	// putOff wants 451 for every kind of recipient: nothing behind port 25 that
	// is only away may refuse a mail for good.
	putOff := func(t *testing.T) {
		for _, address := range addresses {
			for _, to := range []string{"one@example.test", "one+word@example.test", "missing@other.test", "disabled@example.test", "foreign@foreign.test"} {
				if got := last(r.talk(r.client, address, envelope("outside@sender.test", "<"+to+">"))[0]); !strings.HasPrefix(got, "451 4.3.") {
					t.Errorf("%s over %s without an answer from nuntius-edge: %q, want 451", to, address, got)
				}
			}
		}
	}
	step("not enrolled", putOff)
	r.publish("1")
	step("answers", func(t *testing.T) { r.answers(addresses) })
	step("no relay", func(t *testing.T) { r.noRelay(addresses) })
	step("delivery", func(t *testing.T) { r.delivery() })
	step("no delivery reports", func(t *testing.T) { r.noReports(addresses[0]) })
	step("a refusal from behind", func(t *testing.T) { r.refusedBehind() })
	step("burst", func(t *testing.T) { r.burst() })
	step("connections", func(t *testing.T) { r.connections(addresses) })
	step("no reload", func(t *testing.T) { r.noReload(addresses[0]) })
	step("nuntius-edge stopped", func(t *testing.T) {
		r.must("stop", r.edge)
		putOff(t)
		r.must("start", r.edge)
		r.must("exec", r.edge, "/fixture-probe", "-mode", "health", "-phase", "ready", "-generation", "1")
		r.answers(addresses)
	})
	step("without the filter", func(t *testing.T) { r.withoutFilter(addresses[0]) })
	step("the mail name is a domain here", func(t *testing.T) { r.ownDomain(addresses[0]) })
	step("a full disk", func(t *testing.T) {
		r.must("rm", "-f", "-v", r.post)
		for spool, want := range map[string]string{"7g": "452 4.3.1 ", "10g": "250 2.1.0 "} {
			name := r.post + "-" + spool
			r.startPostfix(name, spool)
			if got := last(r.talk(r.client, addresses[0], []string{"EHLO client.example.test", "MAIL FROM:<outside@sender.test>"})[0]); !strings.HasPrefix(got, want) {
				t.Errorf("%s free: %q, want %s", spool, got, want)
			}
			r.must("rm", "-f", "-v", name)
		}
	})
}

func (r *receiving) answers(addresses []string) {
	unknown := map[string]bool{}
	for _, address := range addresses {
		for to, want := range map[string]string{
			"one@example.test": "250 2.1.5", "ONE@Example.TEST": "250 2.1.5", "one+word@example.test": "250 2.1.5", "one@alias.test": "250 2.1.5", "one+word@alias.test": "250 2.1.5",
			"list@example.test": "250 2.1.5", "list+word@example.test": "250 2.1.5", "any@example.test": "250 2.1.5", "any+word@example.test": "250 2.1.5", "other@other.test": "250 2.1.5",
			"missing@other.test": "550 5.1.1", "missing+word@other.test": "550 5.1.1", "disabled@example.test": "550 5.1.1", "disabled+word@example.test": "550 5.1.1",
			// A word that needs quotes: Postfix would not rewrite it to the name.
			`"one+a:b"@example.test`: "550 5.1.1", `"list+a:b"@example.test`: "550 5.1.1", `"any+a:b"@example.test`: "550 5.1.1", `"one+a:b"@alias.test`: "550 5.1.1",
			"one+a.@example.test": "550 5.1.1", "list+a.@example.test": "550 5.1.1", "any+a..b@example.test": "550 5.1.1", `"list+a,b"@example.test`: "550 5.1.1",
			`"one+a b"@example.test`: "550 5.1.1", `"list+a b"@example.test`: "550 5.1.1", `"a b"@example.test`: "550 5.1.1", `"one "@example.test`: "550 5.1.1", `"a b"@foreign.test`: "554 5.7.1",
			"empty@example.test": "550 5.1.1", "one@inactive.test": "550 5.1.1", "foreign@foreign.test": "554 5.7.1",
			// Without the quotes it is no address (main.cf, smtpd_command_filter).
			"one+a:b@example.test": "501 5.1.3",
		} {
			for _, from := range []string{"outside@sender.test", ""} {
				got := last(r.talk(r.client, address, envelope(from, "<"+to+">"))[0])
				if !strings.HasPrefix(got, want+" ") {
					r.t.Errorf("%s from <%s> over %s: %q, want %s", to, from, address, got, want)
				}
				if strings.HasPrefix(want, "550") {
					// Postfix shows the address without quotes.
					unknown[strings.Replace(got, "<"+strings.ReplaceAll(to, `"`, "")+">", "<>", 1)] = true
				}
			}
		}
	}
	// Honest senders write the command in more than one way, and a 501 of
	// smtpd_command_filter (main.cf) would lose their mail.
	for _, address := range addresses {
		for _, line := range []string{
			"RCPT TO:<one@example.test>", "rcpt to:<one@example.test>", "RCPT TO: <one@example.test>", "RCPT  TO:<one@example.test>", "RCPT TO:<one@example.test> ",
			"RCPT TO:<one@example.test >", "RCPT TO:< one@example.test>", "RCPT TO:one@example.test", "RCPT TO: one@example.test", "RCPT TO:one@example.test ",
			"RCPT TO:<one+#$&'*/=?^_`{|}~-.a@example.test>", "RCPT TO:<one+a@EXAMPLE.test.>", `RCPT TO:<"one"@example.test>`, `RCPT TO:<"o\ne"@example.test>`,
		} {
			// Parameters are only for MAIL: RCPT has none without DSN ("no delivery reports").
			got := last(r.talk(r.client, address, []string{"EHLO client.example.test", "MAIL FROM:<outside@sender.test> SIZE=1000 BODY=8BITMIME", line})[0])
			if !strings.HasPrefix(got, "250 2.1.5 ") {
				r.t.Errorf("%q over %s: %q, want 250", line, address, got)
			}
		}
	}
	// Only a plain name or one quoted string gets through, and no source route.
	for _, address := range addresses {
		for _, to := range []string{
			"<@sender.test:one@example.test>", "<@sender.test,@relay.test:one@example.test>", "<@sender.test,:one@example.test>", "<@.:one@example.test>", "<@a..test:one@example.test>", "<@%:one@example.test>",
			`<"one+a"."b"@example.test>`, `<one+a."b"@example.test>`, `<"one".b@example.test>`, `<"one""a"@example.test>`, `<one"a"@example.test>`, `<"one"+a@example.test>`,
			"<one+\u00e4@example.test>", "<one+\xe4@example.test>", "<one@ex\xe4mple.test>", "<one+\x01@example.test>", "<one+\x7f@example.test>",
			"<\"one+\t\"@example.test>", "<\"one+\\\t\"@example.test>", "<\"one+\xe4\"@example.test>", "<\"one+\x01\"@example.test>",
		} {
			for _, from := range []string{"outside@sender.test", ""} {
				if got := last(r.talk(r.client, address, envelope(from, to))[0]); !strings.HasPrefix(got, "501 5.1.3 ") {
					r.t.Errorf("RCPT TO:%q over %s: %q, want 501", to, address, got)
				}
			}
		}
	}
	// A stranger cannot tell a disabled mailbox from none (R-DISABLED-AS-UNKNOWN).
	if len(unknown) != 1 {
		r.t.Errorf("unknown recipients get different answers: %v", unknown)
	}
}

// noRelay tries every form of address that has made a relay of some server.
func (r *receiving) noRelay(addresses []string) {
	host := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(s, "NET4", r.net4), "NET6", r.net6)
	}
	forms := []string{
		"<foreign@foreign.test>", "<FOREIGN@FOREIGN.TEST>", "foreign@foreign.test", `<"foreign"@foreign.test>`, `<"foreign@foreign.test">`, `<"foreign@foreign.test"@example.test>`,
		"<foreign%foreign.test>", "<foreign%foreign.test@example.test>", "<foreign%foreign.test@other.test>", `<"foreign%foreign.test"@example.test>`, "<foreign%foreign.test@[NET4.3.10]>",
		"<foreign.test!foreign>", "<foreign.test!foreign@example.test>", "<foreign.test!foreign@other.test>", "<foreign.test!foreign@[NET4.3.10]>", "<example.test!foreign@foreign.test>",
		"<@example.test:foreign@foreign.test>", "<@example.test,@other.test:foreign@foreign.test>", "<@[NET4.3.10]:foreign@foreign.test>",
		"<foreign@foreign.test@example.test>", "<foreign@example.test@foreign.test>", "<foreign@foreign.test@[NET4.3.10]>", "<one+foreign@foreign.test@example.test>",
		"<foreign@foreign.test.>", "<foreign@[192.0.2.1]>", "<foreign@[IPv6:2001:db8::1]>", "<foreign@192.0.2.1>", "<one@[127.0.0.1]>", "<one@[IPv6:::1]>",
		"<one@[NET4.3.10]>", "<one@[NET4.2.10]>", "<one@[IPv6:NET6:3::10]>", "<one@localhost>", "<foreign@mail.example.org>", "<root>", "<foreign@foreign.test,one@example.test>",
		"<foreign@sub.example.test>", "<foreign@example.test.foreign.test>", "<foreign:foreign.test@example.test>", "<foreign@foreign.test\t@example.test>",
		// Names that Postfix accepts by itself, in every spelling that it reads
		// (main.cf, smtpd_command_filter), and others that every server has.
		"<postmaster>", "<POSTMASTER>", "postmaster", `<"postmaster">`, `<"post\master">`, "<@example.test:postmaster>", "<(x)postmaster>", "<postmaster(@example.test)>",
		`"@example.test" <postmaster>`, "<@example.test=@x@example.test\f<postmaster>>", `<"x@y> " <postmaster>>`, `<"x@y> ":postmaster;>`, "<postmaster(@y>", "<postmaster@>", "<postmaster@mail.example.org>", "<postmaster@[NET4.3.10]>",
		"<abuse>", "<mailer-daemon>", "<MAILER-DAEMON@mail.example.org>",
		"<double-bounce@mail.example.org>", "<Double-Bounce@MAIL.example.org>", "<@example.test:double-bounce@mail.example.org>", "<double-bounce>",
	}
	before := len(r.mails())
	for _, address := range addresses {
		for _, from := range []string{"outside@sender.test", "one@example.test", ""} {
			sessions := make([][]string, len(forms))
			for i, form := range forms {
				sessions[i] = envelope(from, host(form), "DATA", ".")
			}
			for i, got := range r.talk(r.client, address, sessions...) {
				// The answers to RCPT and to DATA without a recipient.
				if answer := got[3]; !strings.HasPrefix(answer, "5") || !strings.HasPrefix(got[4], "5") {
					r.t.Errorf("RCPT TO:%s from <%s> over %s: %q, then %q, want 5xx", host(forms[i]), from, address, answer, got[4])
				}
			}
		}
	}
	// Postfix takes only blanks and tabs away before it asks the filter, but later
	// skips other white space too.
	for _, address := range addresses {
		for _, space := range []string{" ", "\t", "\v", "\f", "\r"} {
			got := r.talk(r.client, address, []string{"EHLO client.example.test", "MAIL FROM:<outside@sender.test>", space + "RCPT TO:<postmaster>", "DATA", "."})[0]
			if !strings.HasPrefix(got[3], "5") || !strings.HasPrefix(got[4], "5") {
				r.t.Errorf("RCPT after %q over %s: %q, want 5xx", space, address, got[3:])
			}
		}
	}
	if q := r.queue(); q != "" || len(r.mails()) != before {
		r.t.Errorf("a refused address left mail: %s", q)
	}
	for _, line := range []string{"VRFY one", "VRFY one@example.test", "EXPN list", "ETRN foreign.test"} {
		if got := last(r.talk(r.client, addresses[0], []string{"EHLO client.example.test", line})[0]); !strings.HasPrefix(got, "5") && !strings.HasPrefix(got, "459") {
			r.t.Errorf("%s: %q, want 5xx, or 459 for ETRN", line, got)
		}
	}
}

func (r *receiving) delivery() {
	before := r.mails()
	for _, to := range []string{"one+word@example.test", "one@alias.test", "list+word@example.test", "other@other.test"} {
		r.send(to, 1000)
	}
	r.delivered(len(before) + 4)
	got := r.mails()[len(before):]
	slices.Sort(got)
	// Always the canonical name: the delivery lookup knows no other.
	if want := []string{"one@example.test", "one@example.test", "one@example.test", "other@other.test"}; !slices.Equal(got, want) {
		r.t.Errorf("delivered to %v, want %v", got, want)
	}
	// Every printable character in the word, in quotes: what port 25 accepts is
	// delivered to the name, whatever form Postfix asks the maps in.
	before = r.mails()
	sessions := make([][]string, 0, '~'-' '+1)
	for c := ' '; c <= '~'; c++ {
		sessions = append(sessions, envelope("outside@sender.test", `<"list+a\`+string(c)+`b"@example.test>`, "DATA", "=100", "."))
	}
	accepted := 0
	for i, got := range r.talk(r.client, r.net4+".3.10:25", sessions...) {
		if len(got) > 3 && strings.HasPrefix(got[3], "250 ") {
			accepted++
		} else if c := ' ' + rune(i); c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
			r.t.Errorf("list+a%cb@example.test: %q, want 250", c, got)
		}
	}
	r.delivered(len(before) + accepted)
	for _, to := range r.mails()[len(before):] {
		if to != "one@example.test" {
			r.t.Errorf("a name+word address was delivered to %s, want one@example.test", to)
		}
	}
	// Many names of one mailbox in one mail are one delivery, not a copy for each.
	before = r.mails()
	names := []string{"EHLO client.example.test", "MAIL FROM:<outside@sender.test>", "RCPT TO:<one@example.test>", "RCPT TO:<one@alias.test>", "RCPT TO:<list@example.test>", "RCPT TO:<other@other.test>"}
	for i := range 20 {
		names = append(names, fmt.Sprintf("RCPT TO:<one+%d@example.test>", i))
	}
	if got := last(r.talk(r.client, r.net4+".3.10:25", append(names, "DATA", "=1000", "."))[0]); !strings.HasPrefix(got, "250 ") {
		r.t.Errorf("a mail to many names: %q", got)
	}
	r.until("the mail to many names has left the queue", func() bool { return r.queue() == "" })
	got = r.mails()[len(before):]
	slices.Sort(got)
	if want := []string{"one@example.test", "other@other.test"}; !slices.Equal(got, want) {
		r.t.Errorf("a mail to many names was delivered to %v, want %v", got, want)
	}
	if got := last(r.talk(r.client, r.net4+".3.10:25", []string{"EHLO client.example.test", "MAIL FROM:<outside@sender.test> SIZE=104857601"})[0]); !strings.HasPrefix(got, "552 5.3.4 ") {
		r.t.Errorf("a mail over 100 MiB: %q, want 552", got)
	}
}

// noReports: a stranger cannot order a delivery report to an address of their choice.
func (r *receiving) noReports(address string) {
	for _, session := range [][]string{
		{"EHLO client.example.test", "MAIL FROM:<victim@foreign.test>", "RCPT TO:<one@example.test> NOTIFY=SUCCESS"},
		{"EHLO client.example.test", "MAIL FROM:<victim@foreign.test> RET=FULL"},
	} {
		got := r.talk(r.client, address, session)[0]
		if !strings.HasPrefix(last(got), "50") {
			r.t.Errorf("%s: %q, want 50x", session[len(session)-1], last(got))
		}
		if hello := got[1]; strings.Contains(hello, "DSN") || strings.Contains(hello, "ETRN") || strings.Contains(hello, "SMTPUTF8") {
			r.t.Errorf("EHLO offers more than it should: %s", hello)
		}
	}
}

// refusedBehind: what edge Dovecot refuses for good stays in the queue, without
// a bounce, and `postqueue -i` delivers it later.
func (r *receiving) refusedBehind() {
	before := len(r.mails())
	r.must("exec", r.dove, "sh", "-c", "echo '550 5.1.1 no such user' >/tmp/answer")
	id := r.send("one@example.test", 1000)
	var entry struct {
		QueueName string `json:"queue_name"`
		Sender    string
	}
	r.until("the mail is deferred", func() bool {
		q := r.queue()
		if q == "" {
			r.t.Fatal("the mail is gone")
		}
		if strings.Count(q, "\n") > 0 {
			r.t.Fatalf("more than one mail: %s", q)
		}
		return json.Unmarshal([]byte(q), &entry) == nil && entry.QueueName == "deferred"
	})
	if entry.Sender != "outside@sender.test" {
		r.t.Errorf("queued: %+v", entry)
	}
	r.must("exec", r.dove, "rm", "/tmp/answer")
	r.must("exec", r.post, "postqueue", "-i", id)
	r.delivered(before + 1)
}

// burst: 80 mails at once take at most the 8 places of edge Dovecot's 12.
func (r *receiving) burst() {
	before := len(r.mails())
	r.must("exec", r.dove, "touch", "/tmp/hold")
	for range 80 {
		r.send("one@example.test", 1000)
	}
	r.until("80 mails wait", func() bool { return strings.Count(r.queue(), "\n") == 79 })
	peak := func() int {
		n := 0
		for _, m := range regexp.MustCompile(`(?m)^peak (\d+)$`).FindAllStringSubmatch(r.must("logs", r.dove), -1) {
			n, _ = strconv.Atoi(m[1])
		}
		return n
	}
	// Postfix starts with 5 at once and adds more while they succeed.
	r.until("5 deliveries at once", func() bool { return peak() >= 5 })
	r.must("exec", r.dove, "mv", "/tmp/hold", "/tmp/slow")
	r.delivered(before + 80)
	r.must("exec", r.dove, "rm", "/tmp/slow")
	if n := peak(); n != 8 {
		r.t.Errorf("%d deliveries at once, want 8", n)
	}
}

// holder keeps n connections of one container open; the returned function ends them.
func (r *receiving) holder(client, address string, n int, more ...string) (greetings []string, release func()) {
	r.t.Helper()
	cmd := exec.Command("docker", append([]string{"exec", "-i", client, "/probe", "-mode", "hold", "-addr", address, "-ca", r.ca, "-n", strconv.Itoa(n)}, more...)...) // #nosec G204 -- the test's own arguments
	in, err := cmd.StdinPipe()
	if err != nil {
		r.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		r.t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		r.t.Fatal(err)
	}
	release = func() { _ = in.Close(); _, _ = io.Copy(io.Discard, out); _ = cmd.Wait() }
	for {
		line := make([]byte, 0, 128)
		one := make([]byte, 1)
		for {
			if _, err = out.Read(one); err != nil {
				r.t.Fatalf("holder: %v after %v", err, greetings)
			}
			if one[0] == '\n' {
				break
			}
			line = append(line, one[0])
		}
		if string(line) == "held" {
			return greetings, release
		}
		greetings = append(greetings, string(line))
	}
}

// connections: one client gets 10 of the 40, over IPv6 as a /64.
func (r *receiving) connections(addresses []string) {
	for _, address := range addresses {
		got, release := r.holder(r.client, address, 11)
		for i, line := range got {
			if want := map[bool]string{true: "220 ", false: "421 4.7.0 "}[i < 10]; !strings.HasPrefix(line, want) {
				r.t.Errorf("connection %d over %s: %q, want %s", i+1, address, line, want)
			}
		}
		release()
	}
	// The other client is on the same /64, so only IPv4 tells the two apart.
	_, release := r.holder(r.client, addresses[0], 10)
	defer release()
	if got := r.talk(r.other, addresses[0], envelope("outside@sender.test", "<one@example.test>"))[0]; !strings.HasPrefix(last(got), "250") {
		r.t.Errorf("another client while one holds all of its connections: %q", got)
	}
}

// noReload: a new connection sees changed files at once. So the template reloads
// Postfix for no certificate: a reload can keep port 25 silent for a while.
func (r *receiving) noReload(address string) {
	if got := r.talk(r.client, address, []string{"QUIT"})[0][0]; !strings.HasPrefix(got, "220 mail.example.org ") {
		r.t.Fatalf("greeting %q", got)
	}
	data, err := os.ReadFile(r.mainCF)
	if err != nil {
		r.t.Fatal(err)
	}
	r.writeMain(strings.Replace(string(data), "smtpd_banner = ", "smtpd_banner = changed.example.org and ", 1))
	if got := r.talk(r.client, address, []string{"QUIT"})[0][0]; !strings.HasPrefix(got, "220 changed.example.org ") {
		r.t.Errorf("greeting after a change without a reload: %q", got)
	}
	r.writeMain(string(data))
}

// writeMain changes main.cf. The same file (not a new one): it is mounted. On a
// Mac the container can see the new text cut off for a moment.
func (r *receiving) writeMain(text string) {
	r.t.Helper()
	if err := os.WriteFile(r.mainCF, []byte(text), 0o644); err != nil { // #nosec G306 -- public configuration
		r.t.Fatal(err)
	}
	r.until("the container sees main.cf", func() bool {
		return r.must("exec", r.post, "cat", "/etc/postfix/main.cf") == strings.TrimSpace(text)
	})
}

// withoutFilter: if a spelling of postmaster gets past the filter, DATA refuses a
// mail for it alone.
func (r *receiving) withoutFilter(address string) {
	data, err := os.ReadFile(r.mainCF)
	if err != nil {
		r.t.Fatal(err)
	}
	r.writeMain(regexp.MustCompile(`(?s)smtpd_command_filter = .*?\{endif\}\}\n`).ReplaceAllString(string(data), ""))
	got := r.talk(r.client, address, envelope("outside@sender.test", "<postmaster>", "DATA", "."))[0]
	if !strings.HasPrefix(got[3], "250 2.1.5 ") || !strings.HasPrefix(got[4], "554 5.7.1 ") {
		r.t.Errorf("postmaster without the filter: %q, want 250 and then 554", got[3:])
	}
	r.writeMain(string(data))
	r.send("one@example.test", 1000)
	r.until("the queue is empty", func() bool { return r.queue() == "" })
}

// ownDomain: when the mail name is itself a domain of this server, its
// postmaster and double-bounce are names like any other, and no mail is lost.
func (r *receiving) ownDomain(address string) {
	data, err := os.ReadFile(r.mainCF)
	if err != nil {
		r.t.Fatal(err)
	}
	rename := func(name string) {
		r.writeMain(strings.Replace(string(data), "myhostname = mail.example.org", "myhostname = "+name, 1))
		r.must("restart", r.post)
		r.until("Postfix greets", func() bool { _, code := docker(r.t, "exec", r.post, "nuntius-health"); return code == 0 })
		if got := r.talk(r.client, address, []string{"QUIT"})[0][0]; !strings.HasPrefix(got, "220 "+name+" ") {
			r.t.Fatalf("greeting %q, want %s", got, name)
		}
	}
	arrives := func(to, want string) {
		before := r.mails()
		r.send(to, 1000)
		r.delivered(len(before) + 1)
		if got := last(r.mails()); got != want {
			r.t.Errorf("mail to <%s> went to %s, want %s", to, got, want)
		}
	}
	rename("other.test") // no catch-all
	for _, to := range []string{"postmaster", "postmaster@other.test", "double-bounce@other.test"} {
		if got := last(r.talk(r.client, address, envelope("outside@sender.test", "<"+to+">"))[0]); !strings.HasPrefix(got, "550 5.1.1 ") {
			r.t.Errorf("<%s> without such a name: %q, want 550", to, got)
		}
	}
	rename("example.test") // with a catch-all
	for _, to := range []string{"postmaster", "double-bounce@example.test"} {
		arrives(to, "one@example.test")
	}
	r.publish("2", "-postmaster")
	for _, to := range []string{"postmaster", "PostMaster", "postmaster@example.test"} {
		arrives(to, "noimap@example.test") // an alias
	}
	rename("other.test")
	for _, to := range []string{"postmaster", "postmaster@other.test"} {
		arrives(to, "postmaster@other.test") // a mailbox
	}
}
