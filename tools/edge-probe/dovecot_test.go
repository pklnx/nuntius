package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edge"
	"github.com/pklnx/nuntius/internal/testwait"
)

// Real-Dovecot tests (scripts/edge-test.sh): the source-built nuntius-dovecot
// image that Compose uses, by its verified image ID, the shipped nuntius.lua and, except in the adapter test,
// the real `nuntius edge` built from this checkout. Every container is
// network none; all records and passwords are synthetic.

// adapterConfig is a minimal Dovecot with the Lua passdb and a PLAIN SASL
// socket; it loads the shipped nuntius.lua from /fixture.
const adapterConfig = `dovecot_config_version = 2.4.3
dovecot_storage_version = 2.4.0
protocols =
base_dir = /run/dovecot
state_dir = /run/dovecot
log_path = /dev/stdout
default_internal_user = vmail
default_internal_group = vmail
default_login_user = vmail
ssl = no
auth_allow_cleartext = yes
auth_cache_size = 0
auth_mechanisms = plain
passdb lua {
  lua_file = /fixture/nuntius.lua
}
service auth {
  unix_listener auth-client {
    mode = 0600
  }
}
service anvil {
  chroot =
}
`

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

func must(t *testing.T, args ...string) string {
	t.Helper()
	out, code := docker(t, args...)
	if code != 0 {
		t.Fatalf("docker %s: exit %d %s", args[0], code, out)
	}
	return strings.TrimSpace(out)
}

// build compiles a static binary from the source under test.
func build(t *testing.T, pkg string) string {
	t.Helper()
	abs, err := filepath.Abs(pkg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), filepath.Base(abs))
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

func dovecotImage(t *testing.T) string {
	t.Helper()
	image := os.Getenv("NUNTIUS_DOVECOT_TEST_IMAGE")
	if image == "" {
		t.Skip("scripts/edge-test.sh supplies the verified nuntius-dovecot image")
	}
	if !strings.HasPrefix(image, "sha256:") || len(image) != 71 || strings.Trim(image[7:], "0123456789abcdef") != "" {
		t.Fatal("the verified nuntius-dovecot image ID (sha256:<64 hex>) is required")
	}
	return image
}

// productionLua is the shipped passdb script, read fresh for each fixture.
func productionLua(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/edge/dovecot/nuntius.lua")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type dovecotProbe struct {
	t    *testing.T
	name string
}

// credentialCheck is a fixture-only Lua suffix: doveadm shows a lookup's
// extra fields but not its password field, so the wrapper reports whether
// the production reply's password is exactly {PLAIN}<pass> and has no
// nopassword, as the extra field fixture_credential.
const credentialCheck = `
local production_lookup = auth_passdb_lookup
function auth_passdb_lookup(req)
  local code, reply = production_lookup(req)
  if type(reply) ~= "table" then return code, reply end
  local copy = {}
  for k, v in pairs(reply) do copy[k] = v end
  local plain = reply.nopassword == nil and type(reply.pass) == "string" and reply.password == "{PLAIN}" .. reply.pass
  copy.fixture_credential = plain and "plain-master" or "wrong"
  return code, copy
end
`

// startDovecot runs nuntius-dovecot with the shipped Lua (plus optional
// test-only suffixes and credentialCheck) and the adapter configuration; ipc is the volume or
// directory holding auth.sock, mounted read-only at the production path.
func startDovecot(t *testing.T, ipc string, suffix ...string) *dovecotProbe {
	t.Helper()
	raw := productionLua(t)
	for _, extra := range suffix {
		raw = append(raw, []byte(extra)...)
	}
	raw = append(raw, []byte(credentialCheck)...)
	return startDovecotWith(t, ipc, raw, adapterConfig, "2526")
}

// startDovecotWith runs the nuntius-dovecot image as its own user 61143 with
// the given supplementary groups (the dedicated auth group 2526 against the
// real service), Lua script and configuration.
func startDovecotWith(t *testing.T, ipc string, lua []byte, config string, groups ...string) *dovecotProbe {
	t.Helper()
	image := dovecotImage(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"nuntius.lua": lua, "dovecot.conf": []byte(config)} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil { // #nosec G306 -- synthetic fixture configuration
			t.Fatal(err)
		}
	}
	probe := build(t, ".")
	p := &dovecotProbe{t: t, name: fmt.Sprintf("nuntius-edge-dovecot-%d-%d", os.Getpid(), time.Now().UnixNano())}
	args := []string{"run", "-d", "--pull", "never", "--name", p.name, "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
		"--memory", "128m", "--pids-limit", "64", "--user", "61143:61143"}
	for _, g := range groups {
		args = append(args, "--group-add", g)
	}
	must(t, append(args, "--tmpfs", "/run/dovecot:uid=61143,gid=61143,mode=0700,size=16m", "--tmpfs", "/tmp:rw,noexec,nosuid,size=8m,mode=1777", "--tmpfs", "/srv/vmail:rw,noexec,nosuid,size=1m,uid=61143,gid=61143,mode=0700",
		"-v", dir+":/fixture:ro", "-v", probe+":/probe:ro", "-v", ipc+":/run/nuntius-edge-auth:ro", "--entrypoint", "dovecot", image, "-F", "-c", "/fixture/dovecot.conf")...)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := docker(t, "logs", p.name)
			t.Log(out)
		}
		_, _ = docker(t, "rm", "-f", "-v", p.name)
	})
	waitLog(t, p.name, "starting up")
	return p
}

// waitLog follows a container's log until a line contains want.
func waitLog(t *testing.T, name, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "logs", "--follow", name)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	scan := bufio.NewScanner(pipe)
	seen := false
	for scan.Scan() {
		if strings.Contains(scan.Text(), want) {
			seen = true
			break
		}
	}
	cancel()
	_ = cmd.Wait()
	if !seen {
		t.Fatalf("%s never logged %q", name, want)
	}
}

// auth runs doveadm auth test/login/lookup inside the Dovecot container and
// requires the exit code (0 ok, 77 refused, 75 temporary failure).
func (p *dovecotProbe) auth(kind, protocol, user, password string, code int, extra ...string) string {
	p.t.Helper()
	args := []string{"exec", "-u", "61143:61143", p.name, "doveadm", "auth", kind, "-x", "service=" + protocol}
	for _, e := range extra {
		args = append(args, "-x", e)
	}
	args = append(args, user)
	if kind != "lookup" {
		args = append(args, password)
	}
	out, got := docker(p.t, args...)
	if got != code {
		p.t.Fatalf("%s %s %s: exit %d, want %d, output %s", kind, protocol, user, got, code, out)
	}
	return out
}

// fields parses doveadm auth output into its passdb fields: "key : value"
// (or "key: value") lines of a lookup and the "key=value" or bare "key" lines under
// "extra fields:" of a test or login. Only the shape is parsed.
func fields(out string) map[string]string {
	f := map[string]string{}
	extra := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "extra fields:":
			extra = true
		case strings.HasPrefix(line, "passdb:") || strings.HasPrefix(line, "userdb:") || line == "":
		case extra:
			k, v, _ := strings.Cut(line, "=")
			f[k] = v
		default:
			if k, v, ok := strings.Cut(line, ":"); ok {
				f[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	return f
}

// edgeService is the real `nuntius edge` in a bounded network-none
// container with private replica, auth, map and status volumes. No
// database, agent or network.
type edgeService struct {
	t                                   *testing.T
	name, image, probe                  string
	replica, authVol, mapsVol, statusVo string
}

func startEdgeService(t *testing.T) *edgeService {
	t.Helper()
	image := os.Getenv("NUNTIUS_EDGE_TEST_IMAGE")
	if image == "" {
		t.Skip("scripts/edge-test.sh supplies the verified Nuntius image")
	}
	if !strings.HasPrefix(image, "sha256:") || len(image) != 71 {
		t.Fatal("verified immutable Nuntius image ID required")
	}
	dovecotImage(t)
	prefix := fmt.Sprintf("nuntius-edge-svc-%d-%d", os.Getpid(), time.Now().UnixNano())
	e := &edgeService{t: t, name: prefix, image: image, probe: build(t, "."), replica: prefix + "-replica", authVol: prefix + "-auth", mapsVol: prefix + "-maps", statusVo: prefix + "-status"}
	binary := build(t, "../../cmd/nuntius")
	for _, vol := range []string{e.replica, e.authVol, e.mapsVol, e.statusVo} {
		must(t, "volume", "create", vol)
		t.Cleanup(func() {
			if out, code := docker(t, "volume", "rm", vol); code != 0 {
				t.Error(out)
			}
		})
	}
	// A fresh volume first mounted on the image's /var/lib/nuntius/kek takes
	// its owner 65532 and mode 0700 (part 3 gives the real mount points
	// these owners). Auth parent 65532:2526 0750, maps 65532:2525 0750,
	// replica and status 65532 0700.
	e.run("65532:2526", e.authVol, "-mode", "init-ipc", "-dir-mode", "0750")
	e.run("65532:2525", e.mapsVol, "-mode", "init-ipc", "-dir-mode", "0750")
	e.run("65532:65532", e.statusVo, "-mode", "init-ipc", "-dir-mode", "0700")
	e.run("65532:65532", e.replica, "-mode", "init-ipc", "-dir-mode", "0700")
	must(t, "run", "-d", "--pull", "never", "--name", prefix, "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
		"--memory", "384m", "--memory-swap", "384m", "--cpus", "2", "--pids-limit", "128", "--user", "65532:65532", "--group-add", "2525", "--group-add", "2526", "-e", "GOMAXPROCS=2", "-e", "GOMEMLIMIT=256MiB",
		"-v", binary+":/nuntius:ro", "-v", e.probe+":/probe:ro", "-v", e.replica+":/var/lib/nuntius-edge:ro", "-v", e.authVol+":/run/nuntius-edge-auth", "-v", e.mapsVol+":/run/nuntius-edge-maps", "-v", e.statusVo+":/run/nuntius-edge-status",
		"--entrypoint", "/nuntius", image, "edge", "--edge-gate-ip", "172.30.1.2")
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := docker(t, "logs", prefix)
			t.Log(out)
		}
		_, _ = docker(t, "rm", "-f", prefix)
	})
	return e
}

// run executes the fixture probe once in a disposable container with one volume.
func (e *edgeService) run(user, vol string, args ...string) {
	e.t.Helper()
	cmd := []string{"run", "--rm", "--pull", "never", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--memory", "128m", "--pids-limit", "32", "--user", user,
		"-v", e.probe + ":/probe:ro", "-v", vol + ":/var/lib/nuntius/kek", "--entrypoint", "/probe", e.image}
	e.t.Log(must(e.t, append(cmd, append(args, "-dir", "/var/lib/nuntius/kek")...)...))
}

// wait checks the health or status phase inside the service container.
func (e *edgeService) wait(mode, phase, generation string) {
	e.t.Helper()
	e.t.Log(must(e.t, "exec", e.name, "/probe", "-mode", mode, "-phase", phase, "-generation", generation))
}

// load writes the synthetic signed replica and waits until it is served.
func (e *edgeService) load(generation string, extra ...string) {
	e.t.Helper()
	e.run("65532:65532", e.replica, append([]string{"-mode", "init-local", "-generation", generation}, extra...)...)
	phase := "ready"
	for _, x := range extra {
		if x == "-stale" {
			phase = "expired"
		}
	}
	e.wait("status", phase, generation)
}

func (e *edgeService) checkNoRestart() {
	e.t.Helper()
	if got := must(e.t, "inspect", "--format", "{{.State.OOMKilled}} {{.RestartCount}} {{.State.Running}}", e.name); got != "false 0 true" {
		e.t.Fatalf("edge service OOM, restart or exit: %s", got)
	}
}

// counterReader reads the status socket's counters through one long-lived
// probe process inside the service container.
type counterReader struct {
	t   *testing.T
	in  io.WriteCloser
	out *bufio.Scanner
}

func (e *edgeService) counters() *counterReader {
	e.t.Helper()
	cmd := exec.Command("docker", "exec", "-i", e.name, "/probe", "-mode", "counters")
	in, err := cmd.StdinPipe()
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		e.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	return &counterReader{t: e.t, in: in, out: bufio.NewScanner(out)}
}

func (r *counterReader) read() edge.Counters {
	r.t.Helper()
	if _, err := io.WriteString(r.in, "\n"); err != nil {
		r.t.Fatal(err)
	}
	if !r.out.Scan() {
		r.t.Fatalf("counters stream ended: %v", r.out.Err())
	}
	var c edge.Counters
	if err := json.Unmarshal(r.out.Bytes(), &c); err != nil {
		r.t.Fatal(err)
	}
	return c
}

func counterDelta(a, b edge.Counters) edge.Counters {
	return edge.Counters{AuthRequests: b.AuthRequests - a.AuthRequests, AuthOK: b.AuthOK - a.AuthOK, AuthFailed: b.AuthFailed - a.AuthFailed, AuthTempfail: b.AuthTempfail - a.AuthTempfail,
		ClosesClientFirst: b.ClosesClientFirst - a.ClosesClientFirst, ClosesServerIdle: b.ClosesServerIdle - a.ClosesServerIdle, QueueFull: b.QueueFull - a.QueueFull}
}
