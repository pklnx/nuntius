package main

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func file(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../../" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// number is the one match of the pattern's group.
func number(t *testing.T, text, pattern string) int {
	t.Helper()
	m := regexp.MustCompile(pattern).FindAllStringSubmatch(text, -1)
	if len(m) != 1 {
		t.Fatalf("%d matches of %s, want 1", len(m), pattern)
	}
	n, err := strconv.Atoi(m[0][1])
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestReceivingNumbers checks the numbers of the mail path that stand in more
// than one file and must fit together (pklnx/nuntius#5).
func TestReceivingNumbers(t *testing.T) {
	compose, master := file(t, "docker-compose.yml"), file(t, "deploy/edge/postfix/master.cf")
	connections := number(t, master, `(?m)^smtp +inet .* (\d+) +smtpd$`) + number(t, master, `(?m)^submissions +inet .* (\d+) +smtpd$`) + number(t, master, `(?m)^submission +inet .* (\d+) +smtpd$`)
	deliveries := number(t, master, `(?m)^lmtp +unix .* (\d+) +lmtp$`)
	if n := number(t, compose, `(?m)^ +lmtp_destination_concurrency_limit = (\d+)$`); n != deliveries {
		t.Errorf("main.cf allows %d deliveries at once, master.cf %d", n, deliveries)
	}
	// The agent and the health check need one place each at edge Dovecot, and two
	// may still be closing.
	places := number(t, file(t, "deploy/edge/dovecot/dovecot.conf"), `(?s)service lmtp \{[^}]*?process_limit = (\d+)`)
	if places-2-deliveries < 2 {
		t.Errorf("edge Dovecot has %d places for %d deliveries, the agent and the health check", places, deliveries)
	}
	// The second pass of forwarded mail: one process gives the mail to another.
	second := number(t, master, `(?m)^127\.0\.0\.1:10025 +inet .* (\d+) +smtpd$`)
	if n := number(t, master, `(?m)^forward +unix .* (\d+) +smtp$`); n != second {
		t.Errorf("%d deliveries to the port of the second pass, which takes %d", n, second)
	}
	size := number(t, compose, `(?m)^ +message_size_limit = (\d+)$`)
	if free := number(t, compose, `(?m)^ +queue_minfree = (\d+)$`); free < (connections+deliveries+second)*size {
		t.Errorf("queue_minfree is %d, but %d connections, %d deliveries and %d second passes can write %d", free, connections, deliveries, second, (connections+deliveries+second)*size)
	}
	// Each smtpd holds a connection to the policy service, and one that ends holds it a
	// moment longer.
	if n := number(t, file(t, "internal/edge/policy.go"), `(?m)^\tmaxPolicyConnections = (\d+)$`); n < connections+second+7 {
		t.Errorf("%d places for policy connections, but Postfix can have %d", n, connections+second)
	}
	// Edge Dovecot waits up to 30 s for a store.
	if n := number(t, compose, `(?m)^ +lmtp_rcpt_timeout = (\d+)s$`); n <= 30 {
		t.Errorf("lmtp_rcpt_timeout is %d s, want more than 30", n)
	}
	// The edge gate looks for a filter for up to 20 s before Postfix has an answer,
	// and rspamd gives up before Postfix does.
	gate, rspamd := file(t, "internal/gate/encrypt.go"), file(t, "deploy/filter/rspamd/rspamd.conf")
	for name, least := range map[string]int{
		"connect": number(t, gate, `(?m)^\tfilterSearch += (\d+) \* time.Second$`),
		"content": number(t, rspamd, `(?m)^ +task_timeout = (\d+)s;$`),
	} {
		if n := number(t, compose, `(?m)^ +milter_`+name+`_timeout = (\d+)s$`); n <= least {
			t.Errorf("milter_%s_timeout is %d s, want more than %d", name, n, least)
		}
	}
	// Both lifetimes: the second is for mail with an empty sender.
	days := number(t, compose, `(?m)^ +maximal_queue_lifetime = (\d+)d$`)
	if n := number(t, file(t, "images/postfix/nuntius-queue-start"), `(?m)^days=(\d+)$`); n != days {
		t.Errorf("nuntius-queue-start counts mails older than %d days, main.cf keeps them %d", n, days)
	}
	if !strings.Contains(compose, "\n      bounce_queue_lifetime = $$maximal_queue_lifetime\n") {
		t.Error("bounce_queue_lifetime does not follow maximal_queue_lifetime")
	}
	for _, name := range []string{"docs/development/architecture.md", "docs/operations/mail.md", "docs/operations/agent.md"} {
		if !strings.Contains(file(t, name), strconv.Itoa(days)+" days") {
			t.Errorf("%s does not name the %d days", name, days)
		}
	}
}

// TestReceivingSettings checks settings whose loss no mail in TestReceiving
// shows (pklnx/nuntius#5).
func TestReceivingSettings(t *testing.T) {
	compose, master := file(t, "docker-compose.yml"), file(t, "deploy/edge/postfix/master.cf")
	_, postfix, _ := strings.Cut(compose, "\n  edge-postfix:\n")
	postfix, _, _ = strings.Cut(postfix, "\n    configs:\n")
	_, main, _ := strings.Cut(compose, "\n  edge-postfix-main:\n")
	main, _, _ = strings.Cut(main, "\n  edge-postfix-master:\n")
	smtp := regexp.MustCompile(`(?m)^smtp +inet .*\n(?:  -o .*\n)+`).FindString(master)
	second := regexp.MustCompile(`(?m)^127\.0\.0\.1:10025 +inet .*\n(?:  -o .*\n)+`).FindString(master)
	lmtp := regexp.MustCompile(`(?m)^lmtp +unix .*\n(?:  -o .*\n(?:    .*\n)*)+`).FindString(master)
	submissions := regexp.MustCompile(`(?m)^submissions +inet .*\n(?:  -o .*\n)+`).FindString(master)
	cleanup := regexp.MustCompile(`(?m)^cleanup +unix .*\n(?:  -o .*\n)+`).FindString(master)
	submission := regexp.MustCompile(`(?m)^submission +inet .*\n(?:  -o .*\n)+`).FindString(master)
	const session = "check_sasl_access,socketmap:unix:/run/nuntius-edge-maps/maps.sock:smtp_session"
	const limits = "check_policy_service,unix:/run/nuntius-edge-maps/policy.sock"
	const notInner = `check_recipient_access regexp:{{/[.@]forward\.invalid\.?$$/ 550 5.1.1 no such address}}`
	out := regexp.MustCompile(`(?m)^smtp +unix .*\n(?:  -o .*\n(?:    .*\n)*)+`).FindString(master)
	for _, c := range []struct{ in, text, line string }{
		// The last two words at DATA are the second lock behind the refusal at RCPT,
		// which TestSubmission shows. TestSessions shows what session does, and
		// TestSending what limits does.
		{"submissions inet", submissions, "  -o smtpd_sender_restrictions=" + session + ",reject_sender_login_mismatch"},
		{"submission inet", submission, "  -o smtpd_sender_restrictions=" + session + ",reject_sender_login_mismatch"},
		{"submissions inet", submissions, "  -o smtpd_data_restrictions=" + session + "," + limits + ",permit_sasl_authenticated,reject"},
		{"submission inet", submission, "  -o smtpd_data_restrictions=" + session + "," + limits + ",permit_sasl_authenticated,reject"},
		{"submissions inet", submissions, "  -o smtpd_end_of_data_restrictions=" + session},
		{"submission inet", submission, "  -o smtpd_end_of_data_restrictions=" + session},
		// TestWayOut and TestNoOpenRelay show what these do.
		{"submissions inet", submissions, "  -o { smtpd_recipient_restrictions = " + notInner + ", reject_unlisted_recipient, " + limits + " }"},
		{"submission inet", submission, "  -o { smtpd_recipient_restrictions = " + notInner + ", reject_unlisted_recipient, " + limits + " }"},
		{"submissions inet", submissions, "  -o cleanup_service_name=cleanup-user"},
		{"submission inet", submission, "  -o cleanup_service_name=cleanup-user"},
		{"submissions inet", submissions, "  -o virtual_alias_maps=$user_alias_maps"},
		{"submission inet", submission, "  -o virtual_alias_maps=$user_alias_maps"},
		{"submissions inet", submissions, "  -o smtpd_hide_client_session=yes"},
		{"submission inet", submission, "  -o smtpd_hide_client_session=yes"},
		// No way for a stranger to a report, and nuntius-queue relies on it too.
		{"smtp inet", smtp, "  -o smtpd_discard_ehlo_keywords=dsn,etrn"},
		{"submissions inet", submissions, "  -o smtpd_discard_ehlo_keywords=dsn,etrn"},
		{"submission inet", submission, "  -o smtpd_discard_ehlo_keywords=dsn,etrn"},
		// There is no service for it, and Postfix would complain about each mail.
		{"smtp unix", out, "  -o smtp_connection_cache_on_demand=no"},
		// The smtpd_tls_mandatory_* settings below count only with these.
		{"submissions inet", submissions, "  -o smtpd_tls_security_level=encrypt"},
		{"submission inet", submission, "  -o smtpd_tls_security_level=encrypt"},
		// No reload, because a new smtpd for each connection reads all files.
		{"edge-postfix", postfix, `      NUNTIUS_RELOAD_COMMAND: "true"`},
		{"smtp inet", smtp, "  -o max_use=1"},
		// TestForward and TestNoOpenRelay show what these do.
		{"smtp inet", smtp, "  -o smtpd_recipient_restrictions=" + limits + ",reject_unlisted_recipient"},
		{"smtp inet", smtp, "  -o smtpd_data_restrictions=" + limits + ",reject_unauth_destination,reject_unlisted_recipient"},
		{"127.0.0.1:10025 inet", second, "  -o smtpd_discard_ehlo_keywords=dsn,etrn,starttls"},
		{"127.0.0.1:10025 inet", second, "  -o smtpd_milters="},
		{"127.0.0.1:10025 inet", second, "  -o smtpd_hard_error_limit=1000"},
		{"127.0.0.1:10025 inet", second, "  -o smtpd_recipient_restrictions=" + limits + ",reject"},
		{"127.0.0.1:10025 inet", second, "  -o smtpd_data_restrictions=" + limits},
		// TestReceiving runs without this line.
		{"smtp inet", smtp, connectionRate},
		{"submissions inet", submissions, connectionRate},
		{"submission inet", submission, connectionRate},
		// Works only together with smtpd_per_request_deadline below.
		{"smtp inet", smtp, "  -o smtpd_min_data_rate=5000"},
		// An idle connection would hold one of edge Dovecot's places.
		{"lmtp unix", lmtp, "  -o lmtp_connection_cache_on_demand=no"},
		// TestMark shows what they do.
		{"cleanup unix", cleanup, "  -o { header_checks = regexp:{{/^X-Nuntius-Junk[[:space:]]*:/ IGNORE}} }"},
		{"cleanup unix", cleanup, "  -o nested_header_checks="},
		{"cleanup unix", cleanup, "  -o mime_header_checks="},
		// Other lines refuse foreign mail too, so "no relay" passes without these.
		{"main.cf", main, "      mynetworks ="},
		{"main.cf", main, "      smtpd_recipient_restrictions = reject_unlisted_recipient"},
		{"main.cf", main, "      default_transport = retry:4.7.1 sending to other servers is off for this domain"},
		{"main.cf", main, "      relay_transport = $$default_transport"},
		{"main.cf", main, "      smtp_dns_support_level = enabled"},
		{"main.cf", main, "      smtp_host_lookup = dns"},
		{"main.cf", main, "      smtp_tls_security_level = may"},
		{"main.cf", main, "      bounce_size_limit = 1"},
		{"edge-postfix", postfix, "      NUNTIUS_RESOLVER: ${NUNTIUS_SUBNET4:-172.29}.2.53"},
		{"main.cf", main, "      smtpd_client_ipv6_prefix_length = 64"},
		{"main.cf", main, "      smtpd_per_request_deadline = yes"},
		{"main.cf", main, "      smtpd_peername_lookup = no"},
		// The login ports. TestSubmission passes without these: other settings, or
		// OpenSSL itself, refuse the same clients.
		{"main.cf", main, "      smtpd_tls_auth_only = yes"},
		{"main.cf", main, "      smtpd_tls_protocols = >=TLSv1.2"},
		{"main.cf", main, "      smtpd_tls_mandatory_protocols = >=TLSv1.2"},
		{"main.cf", main, "      smtpd_sasl_security_options = noanonymous"},
		// The pause of a login port after an outage of nuntius-edge.
		{"main.cf", main, "      service_throttle_time = 5s"},
		{"main.cf", main, "      notify_classes ="},
		// No mail past the filter (pklnx/nuntius#160). TestFilter shows most of it. The
		// address is the edge gate's, whose places TestFilterLimits compares.
		{"main.cf", main, "      smtpd_milters = inet:${NUNTIUS_SUBNET4:-172.29}.2.20:7332"},
		{"main.cf", main, "      milter_default_action = tempfail"},
		{"main.cf", main, "      milter_protocol = 6"},
		{"main.cf", main, "      non_smtpd_milters ="},
	} {
		if !strings.Contains("\n"+c.text+"\n", "\n"+c.line+"\n") {
			t.Errorf("%s has no line %q", c.in, strings.TrimSpace(c.line))
		}
	}
}

// TestCleanups: each cleanup takes away the mark that only the filter may set, and
// proxymap serves every table that some service asks it for (pklnx/nuntius#163).
func TestCleanups(t *testing.T) {
	master := file(t, "deploy/edge/postfix/master.cf")
	const lines = "  -o { header_checks = regexp:{{/^X-Nuntius-Junk[[:space:]]*:/ IGNORE}} }\n  -o nested_header_checks=\n  -o mime_header_checks=\n"
	cleanups := regexp.MustCompile(`(?m)^(\S+) +unix .* cleanup\n(?:(?:  -o |    ).*\n)*`).FindAllString(master, -1)
	if len(cleanups) != 4 {
		t.Errorf("%d services with cleanup, want 4", len(cleanups))
	}
	for _, c := range cleanups {
		// The mail of the second pass went through `cleanup` before. This one refuses what
		// the filter does not want to leave, which TestForward shows.
		if strings.HasPrefix(c, "cleanup-forward ") {
			for _, line := range []string{"    {/^X-Nuntius-Stay[[:space:]]*:/ REJECT not forwarded: the filter has a doubt}\n", "  -o nested_header_checks=\n", "  -o mime_header_checks=\n"} {
				if !strings.Contains(c, line) {
					t.Errorf("cleanup-forward has no line %q", strings.TrimSpace(line))
				}
			}
			continue
		}
		if !strings.HasSuffix(c, lines) {
			t.Errorf("this cleanup has not the three lines:\n%s", c)
		}
	}
	// Every service that a line names is there.
	for _, m := range regexp.MustCompile(`cleanup_service_name=(\S+)`).FindAllStringSubmatch(master, -1) {
		if !strings.Contains(master, "\n"+m[1]+" ") {
			t.Errorf("no service %s", m[1])
		}
	}
	_, main, _ := strings.Cut(file(t, "docker-compose.yml"), "\n  edge-postfix-main:\n")
	main, _, _ = strings.Cut(main, "\n  edge-postfix-master:\n")
	if strings.Contains(main, "header_checks =") {
		t.Error("main.cf has header_checks: it would count for every cleanup without its own")
	}
	served := regexp.MustCompile(`(?m)^ +proxy_read_maps = .*\n(?:        \S.*\n)*`).FindString(main)
	for _, m := range regexp.MustCompile(`(?m)^ +(\w+) = proxy:\S+$`).FindAllStringSubmatch(main, -1) {
		if !regexp.MustCompile(`\$\$` + m[1] + `\s`).MatchString(served) {
			t.Errorf("proxy_read_maps has not $%s:\n%s", m[1], served)
		}
	}
	if strings.Contains(regexp.MustCompile(`(?m)^#.*$`).ReplaceAllString(master, ""), "proxy:") {
		t.Error("master.cf names a table with proxy: itself, where this test does not see it")
	}
}

// TestClientAddressIsReal: XCLIENT and the PROXY protocol let a client name
// another address. Both are off in Postfix unless a file sets them. An address
// decides about bans (pklnx/nuntius#161), so a client could otherwise get
// others banned and never be banned itself.
func TestClientAddressIsReal(t *testing.T) {
	_, main, found := strings.Cut(file(t, "docker-compose.yml"), "\n  edge-postfix-main:\n")
	main, _, end := strings.Cut(main, "\n  edge-postfix-master:\n")
	if !found || !end {
		t.Fatal("no main.cf in docker-compose.yml")
	}
	setting := regexp.MustCompile(`(?m)^[^#\n]*(?:smtpd_authorized_xclient_hosts|_upstream_proxy_protocol).*$`)
	for name, text := range map[string]string{"main.cf": main, "master.cf": file(t, "deploy/edge/postfix/master.cf")} {
		if line := setting.FindString(text); line != "" {
			t.Errorf("%s: %q lets clients name another address", name, strings.TrimSpace(line))
		}
	}
}
