package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

func docker(t *testing.T, args ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if ctx.Err() != nil {
		t.Fatal("bounded Docker operation timed out")
	}
	if err == nil {
		return string(out), 0
	}
	var e *exec.ExitError
	if errors.As(err, &e) {
		return string(out), e.ExitCode()
	}
	t.Fatal(err)
	return "", -1
}

// build compiles a static binary from the source under test.
func build(t *testing.T, dir, name, pkg string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-o", path, pkg)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("static build of %s: %v %s", pkg, err, out)
	}
	if err := os.Chmod(path, 0o555); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestPostfixIntegration runs real Postfix against the real edge service
// (`nuntius edge` built from this source) over the private map socket,
// and with the source-built Dovecot (nuntius-dovecot) as its SASL server over the edge auth socket
// and the shipped nuntius.lua: postmap for all maps, unauthenticated
// RCPT and relay checks, SMTP SASL, the null sender and the deferral of
// authenticated external recipients (plan tests 1 and 3). Synthetic signed fixtures only; no DATA, no network
// (every container is network none), no database.
func TestPostfixIntegration(t *testing.T) {
	nuntius, postfix, dovecot := os.Getenv("NUNTIUS_EDGE_TEST_IMAGE"), os.Getenv("NUNTIUS_POSTFIX_TEST_IMAGE"), os.Getenv("NUNTIUS_DOVECOT_TEST_IMAGE")
	if nuntius == "" || postfix == "" || dovecot == "" {
		t.Skip("scripts/edge-postfix-test.sh supplies the verified images")
	}
	for _, id := range []string{nuntius, postfix, dovecot} {
		if !strings.HasPrefix(id, "sha256:") || len(id) != 71 {
			t.Fatal("verified immutable image IDs required")
		}
	}
	bin := t.TempDir()
	probe := build(t, bin, "edge-postfix-probe", ".")
	fixture := build(t, bin, "edge-probe", "../edge-probe")
	edge := build(t, bin, "nuntius", "../../cmd/nuntius")
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"main.cf", "master.cf", "dovecot.conf", "../../../deploy/edge/dovecot/nuntius.lua"} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		name = filepath.Base(name)
		if err = os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil { // #nosec G306 -- public fixture configuration
			t.Fatal(err)
		}
	}
	prefix := fmt.Sprintf("nuntius-edge-postfix-%d-%d", os.Getpid(), time.Now().UnixNano())
	replica, auth, maps, status, sasl := prefix+"-replica", prefix+"-auth", prefix+"-maps", prefix+"-status", prefix+"-sasl"
	must := func(args ...string) string {
		t.Helper()
		out, code := docker(t, args...)
		if code != 0 {
			t.Fatalf("docker %s: exit %d %s", args[0], code, out)
		}
		return strings.TrimSpace(out)
	}
	// Dovecot's /etc/group plus the name of group 2525, for its SASL
	// listener's group setting.
	groups := must("run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL", "-v", probe+":/probe:ro", "--entrypoint", "/probe", dovecot, "-mode", "groups")
	if err := os.WriteFile(filepath.Join(dir, "group"), []byte(groups+"\nnuntius-maps:x:2525:\n"), 0o644); err != nil { // #nosec G306 -- public fixture group names
		t.Fatal(err)
	}
	for _, volume := range []string{replica, auth, maps, status, sasl} {
		must("volume", "create", volume)
		t.Cleanup(func() {
			if out, code := docker(t, "volume", "rm", volume); code != 0 {
				t.Error(out)
			}
		})
	}
	// A fresh volume first mounted on the image's /var/lib/nuntius/kek takes
	// its owner 65532 and mode 0700 (part 3 gives the real mount points
	// these owners). The replica and status parents stay 65532 0700; the map
	// parent becomes 65532:2525 0750.
	seed := func(image, user, volume, path string, args ...string) {
		t.Helper()
		cmd := []string{"run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "128m", "--pids-limit", "32", "--user", user, "-v", fixture + ":/fixture-probe:ro", "-v", volume + ":" + path, "--entrypoint", "/fixture-probe", image}
		must(append(cmd, append(args, "-dir", path)...)...)
	}
	seed(nuntius, "65532:2526", auth, "/var/lib/nuntius/kek", "-mode", "init-ipc", "-dir-mode", "0750")
	seed(nuntius, "65532:2525", maps, "/var/lib/nuntius/kek", "-mode", "init-ipc", "-dir-mode", "0750")
	// The SASL socket parent takes Dovecot's owner 61143 from the image's
	// /srv/vmail and becomes 61143:2525 0750.
	seed(dovecot, "61143:2525", sasl, "/srv/vmail", "-mode", "init-ipc", "-dir-mode", "0750")
	seed(nuntius, "65532:65532", status, "/var/lib/nuntius/kek", "-mode", "init-ipc", "-dir-mode", "0700")
	seed(nuntius, "65532:65532", replica, "/var/lib/nuntius/kek", "-mode", "init-ipc", "-dir-mode", "0700")
	publish := func(generation string, extra ...string) {
		t.Helper()
		t.Log(must(append([]string{"run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "128m", "--pids-limit", "32", "--user", "65532:65532", "-v", fixture + ":/fixture-probe:ro", "-v", replica + ":/var/lib/nuntius/kek", "--entrypoint", "/fixture-probe", nuntius, "-mode", "init-local", "-dir", "/var/lib/nuntius/kek", "-generation", generation}, extra...)...))
	}
	start := func(name string, args ...string) {
		t.Helper()
		cmd := []string{"run", "-d", "--pull", "never", "--name", name, "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"}
		must(append(cmd, args...)...)
		t.Cleanup(func() {
			if t.Failed() {
				state, _ := docker(t, "inspect", "--format", "{{json .State}}", name)
				t.Log(state)
				out, _ := docker(t, "logs", name)
				t.Log(out)
			}
			_, _ = docker(t, "rm", "-f", "-v", name)
		})
	}
	edgeName, doveName, postName := prefix+"-edge", prefix+"-dovecot", prefix+"-postfix"
	start(edgeName, "--memory", "384m", "--cpus", "2", "--pids-limit", "128", "--user", "65532:65532", "--group-add", "2525", "--group-add", "2526", "-e", "GOMAXPROCS=2", "-e", "GOMEMLIMIT=256MiB",
		"-v", edge+":/nuntius:ro", "-v", fixture+":/fixture-probe:ro", "-v", replica+":/var/lib/nuntius-edge:ro", "-v", auth+":/run/nuntius-edge-auth", "-v", maps+":/run/nuntius-edge-maps", "-v", status+":/run/nuntius-edge-status",
		"--entrypoint", "/nuntius", nuntius, "edge", "--edge-gate-ip", "172.30.1.2")
	edgeCheck := func(mode, phase, generation string) {
		t.Helper()
		t.Log(must("exec", edgeName, "/fixture-probe", "-mode", mode, "-phase", phase, "-generation", generation))
	}
	edgeCheck("health", "waiting", "0")
	edgeCheck("status", "waiting", "0")
	start(doveName, "--memory", "128m", "--pids-limit", "64", "--cap-add", "SYS_CHROOT", "--user", "61143:61143", "--group-add", "2525", "--group-add", "2526",
		"--tmpfs", "/run/dovecot:uid=61143,gid=61143,mode=0700,size=16m", "--tmpfs", "/tmp:rw,noexec,nosuid,size=8m,mode=1777", "--tmpfs", "/srv/vmail:rw,noexec,nosuid,size=1m,uid=61143,gid=61143,mode=0700",
		"-v", probe+":/probe:ro", "-v", fixture+":/fixture-probe:ro", "-v", dir+":/fixture:ro", "-v", dir+"/group:/etc/group:ro", "-v", auth+":/run/nuntius-edge-auth:ro", "-v", sasl+":/run/nuntius-sasl",
		"--entrypoint", "dovecot", dovecot, "-F", "-c", "/fixture/dovecot.conf")
	start(postName, "--memory", "128m", "--pids-limit", "128", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER", "--cap-add", "SETUID", "--cap-add", "SETGID",
		"--tmpfs", "/var/spool/postfix:rw,nosuid,size=16m", "--tmpfs", "/var/lib/postfix:rw,nosuid,size=8m,uid=10025,gid=10025", "--tmpfs", "/run:rw,nosuid,size=8m",
		"-v", dir+"/main.cf:/etc/postfix/main.cf:ro", "-v", dir+"/master.cf:/etc/postfix/master.cf:ro", "-v", probe+":/probe:ro", "-v", maps+":/run/nuntius-edge-maps:ro", "-v", sasl+":/run/nuntius-sasl:ro",
		"--entrypoint", "/usr/bin/tini", postfix, "--", "/bin/sh", "-c", "postfix check && exec /usr/lib/postfix/sbin/master -d")
	t.Log(must("exec", postName, "/probe", "-mode", "ready"))
	t.Log(must("exec", doveName, "/probe", "-mode", "socket"))
	if id := must("exec", postName, "id", "postfix"); !strings.Contains(id, "uid=10025(") || !strings.Contains(id, "2525(") {
		t.Fatalf("Postfix caller identity: %s", id)
	}
	query := func(table, key, want string) {
		t.Helper()
		out, code := docker(t, "exec", postName, "postmap", "-q", key, "socketmap:unix:/run/nuntius-edge-maps/maps.sock:"+table)
		exit := 0
		if want == "" {
			exit = 1
		}
		if code != exit || !regexp.MustCompile("^"+want+"$").MatchString(strings.TrimSpace(out)) {
			t.Fatalf("postmap %s %s: exit %d output %q, want exit %d %q", table, key, code, out, exit, want)
		}
	}
	const session = `[0-9a-f]{8}/one@example\.test`
	// A temporary map failure is an error, never a silent NOTFOUND.
	queryTemp := func(table, key string) {
		t.Helper()
		out, code := docker(t, "exec", postName, "postmap", "-q", key, "socketmap:unix:/run/nuntius-edge-maps/maps.sock:"+table)
		if code == 0 || !strings.Contains(out, "fatal") {
			t.Fatalf("postmap %s %s: exit %d output %q, want a temporary failure", table, key, code, out)
		}
	}
	tempAll := func() {
		t.Helper()
		queryTemp("domains", "example.test")
		queryTemp("domains", "foreign.test")
		queryTemp("mailboxes", "one@example.test")
		queryTemp("aliases", "list@example.test")
		queryTemp("sender_logins", "send@example.test")
		queryTemp("smtp_session", "00000000/one@example.test")
		t.Log(must("exec", postName, "/probe", "-mode", "unavailable"))
	}
	// Without the service's replica Dovecot's SASL answer is temporary
	// (code=temp_fail); Postfix shows it as 535 (main.go, sasl-unavailable).
	saslUnavailable := func() {
		t.Helper()
		t.Log(must("exec", doveName, "/fixture-probe", "-mode", "sasl", "-phase", "tempfail"))
		t.Log(must("exec", postName, "/probe", "-mode", "sasl-unavailable"))
	}
	// Plan test 1: no identity and no replica.
	tempAll()
	saslUnavailable()
	publish("1")
	edgeCheck("health", "ready", "1")
	edgeCheck("status", "ready", "1")
	query("domains", "example.test", "1")
	query("domains", "alias.test", "1")
	query("domains", "inactive.test", "1")
	query("domains", "foreign.test", "")
	query("mailboxes", "one@example.test", "1")
	query("mailboxes", "disabled@example.test", "")
	query("mailboxes", "one@inactive.test", "")
	query("aliases", "list@example.test", "one@example.test")
	query("aliases", "inactive@example.test", "one@example.test")
	query("aliases", "empty@example.test", "")
	query("aliases", "disabled@example.test", "")
	query("aliases", "@example.test", "")
	query("aliases", "missing@other.test", "")
	query("sender_logins", "send@example.test", session)
	query("sender_logins", "list@example.test", "")
	query("sender_logins", "one@alias.test", session)
	query("smtp_session", "00000000/one@example.test", "421 4.7.0 Please log in again")
	t.Log(must("exec", postName, "/probe", "-mode", "recipients"))
	t.Log(must("exec", postName, "/probe", "-mode", "senders"))
	publish("2", "-partial-route")
	edgeCheck("health", "ready", "2")
	t.Log(must("exec", postName, "/probe", "-mode", "partial"))
	// Plan test 1: past the store deadline every map tempfails and status says expired.
	publish("3", "-stale")
	edgeCheck("health", "expired", "3")
	edgeCheck("status", "expired", "3")
	tempAll()
	saslUnavailable()
	publish("4")
	edgeCheck("health", "ready", "4")
	edgeCheck("status", "ready", "4")
	t.Log(must("exec", postName, "/probe", "-mode", "recipients"))
	must("stop", edgeName)
	t.Log(must("exec", postName, "/probe", "-mode", "unavailable"))
	saslUnavailable()
	must("start", edgeName)
	edgeCheck("health", "ready", "4")
	t.Log(must("exec", postName, "/probe", "-mode", "recipients"))
	t.Log(must("exec", postName, "/probe", "-mode", "senders"))
	for _, name := range []string{edgeName, doveName, postName} {
		if got := must("inspect", "--format", "{{.State.OOMKilled}} {{.RestartCount}}", name); got != "false 0" {
			t.Fatalf("fixture OOM/restart %s: %s", name, got)
		}
	}
	t.Log("Postfix maps, RCPT, relay, and SASL checks passed against the real edge service. No DATA sent.")
}
