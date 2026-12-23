package main

import (
	"strings"
	"testing"
)

// proxyKeys are the passdb fields that carry the store route and the master
// credential (R-PROXY-FIELDS-SCOPE).
var proxyKeys = []string{"proxy", "host", "hostip", "port", "master", "pass", "password", "nopassword"}

// TestDovecotService is plan test 2 with the real service and the pinned
// Dovecot: only canonical logins authenticate, protocol flags hold, the LMTP
// lookup authenticates nothing and never replies nopassword, SMTP replies
// carry no proxy credentials, stale and fresh generations.
func TestDovecotService(t *testing.T) {
	e := startEdgeService(t)
	e.wait("health", "waiting", "0")
	e.wait("status", "waiting", "0")
	p := startDovecot(t, e.authVol)
	// No identity and no replica: every login and lookup is temporary.
	for _, protocol := range []string{"imap", "pop3", "smtp"} {
		p.auth("test", protocol, "one@example.test", "short", 75)
	}
	p.auth("lookup", "lmtp", "one@example.test", "", 75)
	e.load("1")
	for _, protocol := range []string{"imap", "pop3", "smtp"} {
		for _, c := range []struct{ user, pw string }{{"one@example.test", "short"}, {"ONE@Example.Test", "short"}, {"unicode@example.test", "päss🔐"}, {"maximum@example.test", strings.Repeat("x", 1024)}} {
			out := p.auth("test", protocol, c.user, c.pw, 0)
			f := fields(out)
			for _, key := range proxyKeys {
				if _, found := f[key]; found && protocol == "smtp" {
					t.Fatalf("SMTP reply carries %q: %s", key, out)
				}
			}
			if protocol != "smtp" && (f["proxy"] != "y" || f["master"] != "nuntius-master" || len(f["pass"]) != 43 || f["hostip"] != "172.30.1.2") {
				t.Fatalf("%s reply without the route: %s", protocol, out)
			}
			if _, found := f["nopassword"]; found {
				t.Fatalf("nopassword in %s reply: %s", protocol, out)
			}
		}
		// Alias domain, explicit alias, catch-all-only name, disabled
		// mailbox, inactive domain, protocol flag off, wrong password.
		for _, user := range []string{"one@alias.test", "list@example.test", "catchall@example.test", "disabled@example.test", "one@inactive.test", "no" + protocol + "@example.test", "missing@example.test"} {
			p.auth("test", protocol, user, "short", 77)
		}
		p.auth("test", protocol, "one@example.test", "wrong", 77)
		p.auth("test", protocol, "unicode@example.test", "päss", 77)
		p.auth("test", protocol, "maximum@example.test", strings.Repeat("x", 1023), 77)
	}
	// SMTP SASL through the auth-client socket (PLAIN), as Postfix uses it.
	p.auth("login", "smtp", "one@example.test", "short", 0)
	p.auth("login", "smtp", "one@example.test", "wrong", 77)
	// The LMTP lookup is LMTP only and password-free; it authenticates
	// nothing on IMAP, POP3 or SMTP, and an LMTP password login is refused
	// before any request.
	out := p.auth("lookup", "lmtp", "one@example.test", "", 0)
	f := fields(out)
	if _, found := f["nopassword"]; found || f["fixture_credential"] != "plain-master" || f["port"] != "20002" {
		t.Fatalf("LMTP lookup reply: %s", out)
	}
	for _, protocol := range []string{"imap", "pop3", "smtp"} {
		p.auth("lookup", protocol, "one@example.test", "", 75)
	}
	p.auth("test", "lmtp", "one@example.test", "short", 75)
	// In-flight delivery to a disabled mailbox or an inactive domain still
	// routes; unknown and alias recipients stay temporary (never 5xx).
	p.auth("lookup", "lmtp", "disabled@example.test", "", 0)
	p.auth("lookup", "lmtp", "one@inactive.test", "", 0)
	for _, user := range []string{"missing@example.test", "list@example.test", "one@alias.test", "catchall@example.test"} {
		p.auth("lookup", "lmtp", user, "", 75)
	}
	// Plan test 5, idle service: five concurrent valid logins from one
	// source all succeed (no per-source queue share).
	results := make(chan int, 5)
	for range 5 {
		go func() {
			_, code := docker(t, "exec", p.name, "doveadm", "auth", "test", "-x", "service=imap", "-x", "rip=10.77.200.1", "one@example.test", "short")
			results <- code
		}()
	}
	for range 5 {
		if code := <-results; code != 0 {
			t.Fatalf("concurrent login from one source: exit %d", code)
		}
	}
	// Past the store deadline every login and lookup is temporary.
	e.load("2", "-stale")
	for _, protocol := range []string{"imap", "pop3", "smtp"} {
		p.auth("test", protocol, "one@example.test", "short", 75)
	}
	p.auth("lookup", "lmtp", "one@example.test", "", 75)
	p.auth("lookup", "lmtp", "disabled@example.test", "", 75)
	e.load("3")
	p.auth("test", "smtp", "one@example.test", "short", 0)
	p.auth("test", "imap", "one@example.test", "short", 0)
	p.auth("lookup", "lmtp", "disabled@example.test", "", 0)
	c := e.counters().read()
	if c.AuthOK == 0 || c.AuthFailed == 0 || c.AuthTempfail == 0 || c.ClosesServerIdle != 0 || c.QueueFull != 0 {
		t.Fatalf("status counters after the matrix: %+v", c)
	}
	t.Logf("status counters: %+v", c)
	e.checkNoRestart()
}
