package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

// Edge Dovecot's privilege split (pklnx/nuntius#49; edge-service.md,
// "Privileges"), native (scripts/edge-test.sh).

// doveconfBlocks is doveconf's service and listener settings:
// services[name][key] and listeners[service][kind+" "+name][key].
type doveconfBlocks struct {
	global    map[string]string
	services  map[string]map[string]string
	listeners map[string]map[string]map[string]string
}

func parseDoveconf(out string) doveconfBlocks {
	b := doveconfBlocks{global: map[string]string{}, services: map[string]map[string]string{}, listeners: map[string]map[string]map[string]string{}}
	var service, listener string
	depth := 0
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case line == "}":
			depth--
			if depth == 1 {
				listener = ""
			}
			if depth == 0 {
				service = ""
			}
		case strings.HasSuffix(line, "{"):
			head := strings.Fields(strings.TrimSuffix(line, "{"))
			depth++
			if depth == 1 && len(head) == 2 && head[0] == "service" {
				service = strings.Trim(head[1], `"`)
				if b.services[service] == nil {
					b.services[service] = map[string]string{}
					b.listeners[service] = map[string]map[string]string{}
				}
			} else if depth == 2 && service != "" && len(head) == 2 && strings.HasSuffix(head[0], "_listener") {
				listener = head[0] + " " + strings.Trim(head[1], `"`)
				if b.listeners[service][listener] == nil {
					b.listeners[service][listener] = map[string]string{}
				}
			}
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			switch {
			case depth == 0:
				b.global[k] = v
			case depth == 1 && service != "":
				b.services[service][k] = v
			case depth == 2 && listener != "":
				b.listeners[service][listener][k] = v
			}
		}
	}
	return b
}

// effective merges the production settings over the defaults.
func effective(defaults, prod doveconfBlocks) doveconfBlocks {
	e := doveconfBlocks{global: map[string]string{}, services: map[string]map[string]string{}, listeners: map[string]map[string]map[string]string{}}
	for k, v := range defaults.global {
		e.global[k] = v
	}
	for k, v := range prod.global {
		e.global[k] = v
	}
	for s, d := range defaults.services {
		e.services[s] = map[string]string{}
		for k, v := range d {
			e.services[s][k] = v
		}
		for k, v := range prod.services[s] {
			e.services[s][k] = v
		}
		e.listeners[s] = map[string]map[string]string{}
		// Listeners of the defaults and listeners only the production
		// file declares (lmtp's inet_listener).
		for _, ls := range []map[string]map[string]string{defaults.listeners[s], prod.listeners[s]} {
			for l := range ls {
				e.listeners[s][l] = map[string]string{}
				for k, v := range defaults.listeners[s][l] {
					e.listeners[s][l][k] = v
				}
				for k, v := range prod.listeners[s][l] {
					e.listeners[s][l][k] = v
				}
			}
		}
	}
	return e
}

// runDoveconf runs doveconf on the production configuration.
func runDoveconf(t *testing.T, config []byte, args ...string) string {
	t.Helper()
	image := dovecotImage(t)
	etc := t.TempDir()
	if err := os.Chmod(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"dovecot.conf": config, "nuntius.lua": productionFile(t, "nuntius.lua")} {
		if err := os.WriteFile(filepath.Join(etc, name), data, 0o644); err != nil { // #nosec G306 -- synthetic fixture configuration
			t.Fatal(err)
		}
	}
	return must(t, append([]string{"run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--user", "1000:1000", "--memory", "128m", "--pids-limit", "32", "--tmpfs", "/tmp:rw,noexec,nosuid,size=8m,mode=1777", "-e", "NUNTIUS_DOVECOT_LISTEN=127.0.0.1",
		"-v", etc + ":/etc/dovecot:ro", "--entrypoint", "doveconf", image, "-c", "/etc/dovecot/dovecot.conf"}, args...)...)
}

// rootKeeping are the services that keep root for the userdb's uid switch
// unless they have a user.
var rootKeeping = []string{"imap", "pop3", "submission", "lmtp"}

// checkListeners is TestEdgeDovecotListeners' static part on one
// configuration; it returns every violation.
func checkListeners(e doveconfBlocks) []string {
	var bad []string
	protocols := strings.Fields(e.global["protocols"])
	resolve := func(v string) string {
		if name, ok := strings.CutPrefix(v, "$SET:"); ok {
			return e.global[name]
		}
		return v
	}
	names := make([]string, 0, len(e.services))
	for s := range e.services {
		names = append(names, s)
	}
	slices.Sort(names)
	for _, s := range names {
		svc := e.services[s]
		// A service of a protocol that is off does not start.
		if p := svc["protocol"]; p != "" && !slices.Contains(protocols, p) {
			continue
		}
		live := []string{}
		for l, set := range e.listeners[s] {
			if strings.HasPrefix(l, "inet_listener") {
				if set["port"] != "" && set["port"] != "0" {
					live = append(live, l)
				}
			} else if set["mode"] != "0" {
				live = append(live, l)
			}
		}
		if len(live) == 0 {
			continue
		}
		user := resolve(svc["user"])
		root := user == "" || user == "root"
		if s == "config" || s == "doveadm" {
			// Root by design (the agent's reload needs doveadm as root),
			// reachable over unix sockets only: never an inet listener.
			for _, l := range live {
				if strings.HasPrefix(l, "inet_listener") {
					bad = append(bad, fmt.Sprintf("root service %s has an inet listener %s", s, l))
				}
			}
			continue
		}
		if root {
			bad = append(bad, fmt.Sprintf("service %s runs as root with live listeners %v", s, live))
		} else if slices.Contains(rootKeeping, s) && svc["user"] == "" {
			bad = append(bad, fmt.Sprintf("service %s keeps root with live listeners %v", s, live))
		}
	}
	if u := resolve(e.services["anvil"]["user"]); u != "vmail" {
		bad = append(bad, fmt.Sprintf("anvil runs as %q, want vmail", u))
	}
	for _, s := range []string{"imap-login", "pop3-login"} {
		svc := e.services[s]
		if n, err := strconv.Atoi(svc["client_limit"]); err != nil || n <= 1 {
			bad = append(bad, fmt.Sprintf("%s client_limit %q, want above 1 (kick type A)", s, svc["client_limit"]))
		}
		if svc["restart_request_count"] != "unlimited" {
			bad = append(bad, fmt.Sprintf("%s restart_request_count %q, want unlimited", s, svc["restart_request_count"]))
		}
		for l, set := range e.listeners[s] {
			if strings.HasPrefix(l, "unix_listener srv.") && (set["mode"] != "0600" || set["user"] != "" || set["group"] != "") {
				bad = append(bad, fmt.Sprintf("%s %s: mode %q user %q group %q, want 0600 and none", s, l, set["mode"], set["user"], set["group"]))
			}
		}
		if _, ok := e.listeners[s]["unix_listener srv."+s+"/%{pid}"]; !ok {
			bad = append(bad, fmt.Sprintf("%s has no per-pid admin listener", s))
		}
	}
	return bad
}

// TestEdgeDovecotListeners: every Dovecot service of the production
// configuration that has a live listener runs as a non-root user, except
// config and doveadm; anvil runs as vmail; the login services run
// client_limit > 1 with unlimited restarts (kick type A); the per-pid admin
// listeners stay root 0600; mail_max_userip_connections is above 0 for imap
// and pop3. The complete service and listener set comes from doveconf -d,
// the effective values from the production configuration. The reload
// fixture's login values equal the production ones. In a running container
// the sockets are exactly the expected ones plus one srv.imap-login/<pid>
// per imap-login process.
func TestEdgeDovecotListeners(t *testing.T) {
	prodConfig := productionFile(t, "dovecot.conf")
	defaults := parseDoveconf(runDoveconf(t, prodConfig, "-d"))
	prod := parseDoveconf(runDoveconf(t, prodConfig, "-a"))
	if len(defaults.services) < 20 {
		t.Fatalf("doveconf -d listed %d services", len(defaults.services))
	}
	for s := range prod.services {
		if _, ok := defaults.services[s]; !ok {
			t.Errorf("service %s is not in doveconf -d", s)
		}
	}
	if bad := checkListeners(effective(defaults, prod)); len(bad) > 0 {
		t.Errorf("production configuration:\n%s", strings.Join(bad, "\n"))
	}
	for _, proto := range []string{"imap", "pop3"} {
		v := strings.TrimSpace(runDoveconf(t, prodConfig, "-f", "protocol="+proto, "-h", "mail_max_userip_connections"))
		if n, err := strconv.Atoi(v); err != nil || n <= 0 {
			t.Errorf("mail_max_userip_connections for %s is %q, want above 0 (kick type A needs the login process's anvil connection)", proto, v)
		}
	}
	// The reload fixture (tools/dovecot-reload-probe, pklnx/nuntius#37) measured
	// the same login values.
	fixture, err := os.ReadFile("../../scripts/testdata/dovecot-reload/edge.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"imap-login", "pop3-login"} {
		for _, k := range []string{"restart_request_count", "client_limit", "process_limit", "process_min_avail"} {
			want := prod.services[s][k]
			re := regexp.MustCompile(`(?s)service ` + s + ` \{[^}]*?\n  ` + k + ` = (\S+)`)
			m := re.FindSubmatch(fixture)
			if m == nil || string(m[1]) != want {
				t.Errorf("reload fixture %s %s = %q, production %q", s, k, m, want)
			}
		}
	}

	// The running container's sockets.
	p := startEdgeDovecot(t, edgeDovecot{authVol: authVolume(t)})
	out := must(t, "exec", p.name, "sh", "-c", `for d in /proc/[0-9]*; do read -r n < "$d/comm" && echo "${d#/proc/} $n"; done; find /run/dovecot -type s`)
	want := []string{"anvil", "anvil-auth-penalty", "anvil-connect-limit", "auth-client", "auth-login", "auth-master", "auth-token", "auth-userdb", "auth-worker",
		"config", "dns-client", "doveadm-server", "log-errors", "login/dns-client", "login/login", "login/stats-writer", "master", "stats-reader", "stats-writer",
		"token-login/tokenlogin"}
	var got []string
	for _, line := range strings.Split(out, "\n") {
		if path, ok := strings.CutPrefix(line, "/run/dovecot/"); ok {
			got = append(got, path)
		} else if f := strings.Fields(line); len(f) == 2 && f[1] == "imap-login" {
			want = append(want, "srv.imap-login/"+f[0])
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("sockets under /run/dovecot:\n got %v\nwant %v", got, want)
	}
	t.Logf("sockets: %v", got)
}

// testPKI is a synthetic CA, the store's server leaf and the edge's client
// leaf, created at run time (PEM).
type testPKI struct {
	ca, serverCert, serverKey, clientCert, clientKey []byte
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	key := func() (*ecdsa.PrivateKey, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	now := time.Now()
	caKey, _ := key()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "nuntius-49 test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leaf := func(serial int64, name string, usage x509.ExtKeyUsage) ([]byte, []byte) {
		k, keyPEM := key()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM
	}
	var p testPKI
	p.ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	p.serverCert, p.serverKey = leaf(2, "s1.store.nuntius.internal", x509.ExtKeyUsageServerAuth)
	p.clientCert, p.clientKey = leaf(3, "edge.nuntius.internal", x509.ExtKeyUsageClientAuth)
	return p
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// storeConfig is a TLS store Dovecot that accepts the edge's master user:
// IMAP with immediate TLS on the route's port 20000.
const storeConfig = `dovecot_config_version = 2.4.3
dovecot_storage_version = 2.4.0
listen = @LISTEN@
base_dir = /run/dovecot
state_dir = /run/dovecot
log_path = /dev/stdout
default_internal_user = vmail
default_internal_group = vmail
default_login_user = vmail
protocols = imap
ssl = yes
ssl_server_cert_file = /fixture/store.crt
ssl_server_key_file = /fixture/store.key
auth_allow_cleartext = yes
mail_driver = maildir
mail_path = ~/Maildir
mail_home = /srv/vmail/%{user | username}
mail_uid = vmail
mail_gid = vmail
passdb master {
  driver = passwd-file
  master = yes
  passwd_file_path = /fixture/master
}
passdb users {
  driver = passwd-file
  passwd_file_path = /fixture/users
}
userdb users {
  driver = passwd-file
  passwd_file_path = /fixture/users
}
service imap-login {
  chroot =
  inet_listener imap {
    port = 0
  }
  inet_listener imaps {
    port = 20000
    ssl = yes
  }
}
service anvil {
  chroot =
}
service submission-login {
  chroot =
}
service pop3-login {
  chroot =
}
service managesieve-login {
  chroot =
}
`

// privilegesFixture is the doveadm listener in pklnx/nuntius#49's design 5
// form (root, group nuntius-dovecot-api, 0660, in a root:2528 0750
// directory) and #2's lifecycle setting, appended to the production file.
const privilegesFixture = `
# Fixture of TestEdgeDovecotPrivileges (never production).
shutdown_clients = no
doveadm_api_key = @KEY@
service doveadm {
  unix_listener /run/nuntius/dovecot-api/doveadm.sock {
    type = http
    user = root
    group = nuntius-dovecot-api
    mode = 0660
  }
}
`

// TestEdgeDovecotPrivileges runs the production configuration under the
// production runtime against the real nuntius-edge and a TLS store Dovecot
// that accepts the master user, with the agent's files (nuntius.conf with a
// greeting marker and the CA, the client key) and a doveadm socket in
// pklnx/nuntius#49's form on read-only and fixture mounts. It checks the
// process table and replays every process identity (-mode identities), the
// login chroot, the greeting marker, proxyKick of a session in the current
// and in the old generation, the listen address after a reload, and that a
// forged anvil CONNECT can neither kill the master nor anything outside
// anvil's uid (with anvil's own pid it restarts anvil).
func TestEdgeDovecotPrivileges(t *testing.T) {
	image := dovecotImage(t)
	e := startEdgeService(t)
	// nuntius-edge routes every store through the edge gate's address
	// (startEdgeService: 172.30.1.2); the TLS store stands in for the gate
	// there, on an internal network of the test.
	network := fixtureName("net")
	must(t, "network", "create", "--internal", "--subnet", "172.30.1.0/24", network)
	t.Cleanup(func() { _, _ = docker(t, "network", "rm", network) })
	storeIP, edgeIP := "172.30.1.2", "172.30.1.11"
	e.load("1")

	pki := newTestPKI(t)
	// The replica's master credential (edge-probe init-local).
	master := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("\x07", 32)))
	store := t.TempDir()
	if err := os.Chmod(store, 0o755); err != nil {
		t.Fatal(err)
	}
	unused := randomHex(t, 16)
	for name, data := range map[string][]byte{
		"dovecot.conf": []byte(strings.ReplaceAll(storeConfig, "@LISTEN@", storeIP)),
		"store.crt":    pki.serverCert, "store.key": pki.serverKey,
		"master": []byte("nuntius-master:{PLAIN}" + master + "\n"),
		"users":  []byte(fmt.Sprintf("one@example.test:{PLAIN}%s::::::\nunicode@example.test:{PLAIN}%s::::::\n", unused, unused)),
	} {
		if err := os.WriteFile(filepath.Join(store, name), data, 0o644); err != nil { // #nosec G306 -- synthetic test fixture
			t.Fatal(err)
		}
	}
	storeName := fixtureName("store")
	must(t, "run", "-d", "--pull", "never", "--name", storeName, "--network", network, "--ip", storeIP, "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--read-only", "--no-healthcheck", "--memory", "128m", "--pids-limit", "64", "--tmpfs", "/run/dovecot:uid=1000,gid=1000,mode=0755,size=16m", "--tmpfs", "/tmp:size=8m,mode=1777",
		"--tmpfs", "/srv/vmail:uid=1000,gid=1000,mode=0750,size=16m", "-v", store+":/fixture:ro", "--entrypoint", "dovecot", image, "-F", "-c", "/fixture/dovecot.conf")
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := docker(t, "logs", storeName)
			t.Log(out)
		}
		_, _ = docker(t, "rm", "-f", storeName)
	})
	waitLog(t, storeName, "starting up")

	marker := "nuntius-49-" + randomHex(t, 8)
	agent := newVolume(t, "agent")
	nuntiusConf := fmt.Sprintf("login_greeting = %s\nssl_client_ca_file = /var/lib/nuntius/edge-dovecot/ca.pem\nssl_client_cert_file = /var/lib/nuntius/edge-dovecot/client.crt\nssl_client_key_file = /var/lib/nuntius/edge-dovecot/client.key\n", marker)
	initVolume(t, agent, "65532:1000", "0750", map[string]fixtureFile{
		"nuntius.conf": {[]byte(nuntiusConf), "0640", "65532:1000"},
		"ca.pem":       {pki.ca, "0640", "65532:1000"},
		"client.crt":   {pki.clientCert, "0640", "65532:1000"},
		"client.key":   {pki.clientKey, "0640", "65532:1000"},
	})
	api := apiVolume(t)
	apiKey := randomHex(t, 16)
	config := append(productionFile(t, "dovecot.conf"), []byte(strings.ReplaceAll(privilegesFixture, "@KEY@", apiKey))...)
	p := startEdgeDovecot(t, edgeDovecot{config: config, authVol: e.authVol, agentVol: agent, apiVol: api, network: network, ip: edgeIP})
	start := time.Now()

	// An LMTP lookup starts an auth worker, so its identity is replayed too.
	if f := fields(p.auth("lookup", "lmtp", "one@example.test", "", 0)); f["port"] != "20002" {
		t.Fatalf("LMTP lookup through the auth worker: %v", f)
	}
	audit := func(when string) {
		t.Helper()
		out := must(t, "exec", p.name, "/probe", "-mode", "identities", "-user", "one@example.test", "-api-socket", "/run/nuntius/dovecot-api/doveadm.sock",
			"-api-key", base64.StdEncoding.EncodeToString([]byte(apiKey)))
		t.Logf("%s: %s", when, out)
		if !strings.Contains(out, "auth_workers_with_2526=") || strings.Contains(out, "auth_workers_with_2526=0 ") {
			t.Fatalf("%s: no auth worker was replayed: %s", when, out)
		}
	}
	audit("at start")

	pids := func(name string) []string {
		var out []string
		for _, line := range strings.Split(must(t, "exec", p.name, "sh", "-c", `for d in /proc/[0-9]*; do read -r n < "$d/comm" && echo "${d#/proc/} $n"; done`), "\n") {
			if f := strings.Fields(line); len(f) == 2 && f[1] == name {
				out = append(out, f[0])
			}
		}
		return out
	}
	// helper runs a test-only shell in edge Dovecot's pid namespace with
	// SYS_PTRACE (and DAC_OVERRIDE to open another process's pipe).
	helper := func(script string) string {
		return must(t, "run", "--rm", "--pull", "never", "--network", "none", "--pid", "container:"+p.name, "--user", "0:0", "--cap-drop", "ALL",
			"--cap-add", "SYS_PTRACE", "--cap-add", "DAC_OVERRIDE", "--security-opt", "no-new-privileges", "--entrypoint", "sh", image, "-c", script)
	}
	logins := pids("imap-login")
	if len(logins) == 0 {
		t.Fatal("no imap-login process")
	}
	for _, pid := range logins {
		if root := helper("readlink /proc/" + pid + "/root"); root != "/run/dovecot/login" {
			t.Errorf("imap-login %s has the root %q, want /run/dovecot/login", pid, root)
		}
	}

	// Two proxied IMAP sessions through the chrooted login processes to the
	// TLS store.
	probe := build(t, ".")
	session := func(user, password string) string {
		name := fixtureName("imap")
		must(t, "run", "-d", "--pull", "never", "--name", name, "--network", network, "--user", "65534:65534", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
			"--read-only", "--no-healthcheck", "--memory", "32m", "--pids-limit", "16", "-v", probe+":/probe:ro", "--entrypoint", "/probe", image,
			"-mode", "imap-keep", "-addr", edgeIP+":143", "-user", user, "-password-b64", base64.StdEncoding.EncodeToString([]byte(password)), "-hold", "300s")
		t.Cleanup(func() {
			if t.Failed() {
				out, _ := docker(t, "logs", name)
				t.Log(name + ": " + out)
			}
			_, _ = docker(t, "rm", "-f", name)
		})
		waitLog(t, name, "noop 1")
		return name
	}
	one := session("one@example.test", "short")
	two := session("unicode@example.test", "päss🔐")
	if logs := must(t, "logs", one); !regexp.MustCompile(`(?m)^greeting \* OK .*`+marker+`$`).MatchString(logs) || !strings.Contains(logs, "login a OK") {
		t.Fatalf("the greeting lacks nuntius.conf's marker or the login failed: %s", logs)
	}
	noops := func(name string) int {
		n := 0
		for _, line := range strings.Split(must(t, "logs", name), "\n") {
			if v, ok := strings.CutPrefix(line, "noop "); ok {
				n, _ = strconv.Atoi(v)
			}
		}
		return n
	}
	kick := func(user, ends, survives string) {
		t.Helper()
		at := time.Now()
		must(t, "exec", p.name, "doveadm", "proxy", "kick", user)
		if !waitLogWithin(t, ends, "ended", at, 5*time.Second) {
			t.Fatalf("proxy kick %s did not end its session within 5 s", user)
		}
		if survives != "" {
			n := noops(survives)
			waitLog(t, survives, fmt.Sprintf("noop %d", n+1))
			if strings.Contains(must(t, "logs", survives), "ended") {
				t.Fatalf("kicking %s ended another session", user)
			}
		}
	}
	kick("one@example.test", one, two)
	// Reload with shutdown_clients = no: two's session stays in the old
	// generation; the listen address comes from the imported environment.
	at := time.Now()
	must(t, "exec", p.name, "doveadm", "reload")
	if !waitLogWithin(t, p.name, "reloading configuration", at, 30*time.Second) {
		t.Fatal("no reload logged")
	}
	three := session("one@example.test", "short") // served by the new generation
	listening := must(t, "exec", p.name, "cat", "/proc/net/tcp")
	for _, port := range []int{143, 24} {
		want := fmt.Sprintf("%s:%04X", hexIPv4(edgeIP), port)
		if !regexp.MustCompile(`(?m)^\s*\d+: ` + want + ` 00000000:0000 0A `).MatchString(listening) {
			t.Errorf("after the reload nothing listens on %s:%d: %s", edgeIP, port, listening)
		}
	}
	kick("unicode@example.test", two, three)
	logs := must(t, "logs", "--since", start.UTC().Format(time.RFC3339Nano), p.name)
	if !strings.Contains(logs, "Kicked by admin") {
		t.Errorf("no session was logged as kicked by admin: %s", logs)
	}
	for _, bad := range []*regexp.Regexp{regexp.MustCompile(`kill\(\d+[^)]*\) failed`), regexp.MustCompile(`net_connect_unix\([^)]*srv\.imap-login`), regexp.MustCompile(`Panic`),
		regexp.MustCompile(`listen can't be set empty`), regexp.MustCompile(`(?i)fatal`)} {
		if m := bad.FindString(logs); m != "" {
			t.Errorf("edge Dovecot logged %q", m)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	// On a reload the master takes its settings from the config process,
	// which reads nuntius.conf: the whole audit again, on the processes of
	// the new generation (an LMTP lookup starts its auth worker).
	if f := fields(p.auth("lookup", "lmtp", "one@example.test", "", 0)); f["port"] != "20002" {
		t.Fatalf("LMTP lookup after the reload: %v", f)
	}
	audit("after the reload")

	// A forged CONNECT in a login process's anvil pipe (fd 3, as a compromised
	// login process could write it) names the master's pid; the next kick of
	// that user must not kill it: anvil runs as vmail.
	masterPID := strings.TrimSpace(must(t, "exec", p.name, "cat", "/run/dovecot/master.pid"))
	forge := func(pid, user string) {
		t.Helper()
		login := pids("imap-login")[0]
		helper(fmt.Sprintf(`printf 'CONNECT\t%s\t%s\t%s\timap-login\t\tS\n' > /proc/%s/fd/3`, randomHex(t, 16), pid, user, login))
		must(t, "exec", p.name, "doveadm", "kick", user)
	}
	at = time.Now()
	forge(masterPID, "forged@invalid")
	if !waitLogWithin(t, p.name, "kill("+masterPID+") failed: Operation not permitted", at, 10*time.Second) {
		t.Fatalf("a forged CONNECT with the master's pid %s was not refused with EPERM", masterPID)
	}
	if got := must(t, "inspect", "-f", "{{.State.Running}} {{.RestartCount}}", p.name); got != "true 0" {
		t.Fatalf("edge Dovecot after a forged CONNECT with the master's pid: %s", got)
	}
	if strings.TrimSpace(must(t, "exec", p.name, "cat", "/run/dovecot/master.pid")) != masterPID || len(pids("dovecot")) != 1 {
		t.Fatal("the master changed after a forged CONNECT")
	}
	// With anvil's own pid the kick restarts anvil (N18: who is emptied).
	anvil := pids("anvil")
	if len(anvil) != 1 {
		t.Fatalf("anvil processes: %v", anvil)
	}
	at = time.Now()
	forge(anvil[0], "forged-anvil@invalid")
	if !waitLogWithin(t, p.name, "anvil: Warning: Killed with signal 15 (by pid="+anvil[0]+" uid=1000", at, 10*time.Second) {
		t.Fatalf("a forged CONNECT with anvil's pid %s did not make anvil kill itself", anvil[0])
	}
	// The master starts a new anvil. Neither the master nor anvil logs
	// that, and the process table has no change notification: poll it on
	// a ticker, bounded by testwait.Limit.
	deadline := time.After(testwait.Limit(t))
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for now := pids("anvil"); len(now) != 1 || now[0] == anvil[0]; now = pids("anvil") {
		select {
		case <-deadline:
			t.Fatalf("no new anvil after the forged CONNECT with its own pid: %v, before %s", now, anvil[0])
		case <-tick.C:
		}
	}

	// A clean stop: KILL lets the master signal its children; the only
	// "Operation not permitted" is the forged CONNECT's.
	must(t, "stop", "-t", "20", p.name)
	if code := must(t, "inspect", "-f", "{{.State.ExitCode}}", p.name); code != "0" {
		t.Errorf("edge Dovecot exited %s after docker stop, want 0", code)
	}
	for _, line := range strings.Split(must(t, "logs", "--since", start.UTC().Format(time.RFC3339Nano), p.name), "\n") {
		if strings.Contains(line, "Operation not permitted") && !strings.Contains(line, "kill("+masterPID+")") {
			t.Errorf("edge Dovecot logged: %s", line)
		}
	}
}

// hexIPv4 is an IPv4 address as /proc/net/tcp writes it (little-endian hex).
func hexIPv4(ip string) string {
	var b [4]int
	_, _ = fmt.Sscanf(ip, "%d.%d.%d.%d", &b[0], &b[1], &b[2], &b[3])
	return fmt.Sprintf("%02X%02X%02X%02X", b[3], b[2], b[1], b[0])
}
