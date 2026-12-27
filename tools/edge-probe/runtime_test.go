package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

// The production runtime of edge Dovecot (docker-compose.yml, edge-dovecot;
// pklnx/nuntius#49): uid 0 with exactly five capabilities, no supplementary
// group, no-new-privileges, a read-only root with the two tmpfs, read-only
// mounts, the listen address from the environment and the start check
// nuntius-dovecot-start edge as the command.
var edgeRuntime = []string{"--user", "0:0", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "KILL", "--cap-add", "SETGID", "--cap-add", "SETUID", "--cap-add", "SYS_CHROOT",
	"--security-opt", "no-new-privileges", "--read-only", "--no-healthcheck",
	"--sysctl", "net.ipv4.tcp_rmem=4096 131072 524288", "--sysctl", "net.ipv4.tcp_wmem=4096 16384 1048576",
	"--tmpfs", "/run/dovecot:rw,noexec,nosuid,nodev,size=32m,uid=0,gid=0,mode=0755", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777"}

// edgeDovecot describes one edge Dovecot under the production runtime.
type edgeDovecot struct {
	config   []byte // dovecot.conf (default: the production file)
	authVol  string // nuntius-edge's auth socket volume (65532:2526 0750)
	agentVol string // optional: the agent directory, read-only
	network  string // default none
	ip       string // the address on network, also the listen address (default 127.0.0.1)
	memory   string
	pids     string
	// outside is an optional second network, with the addresses for 993 and 995.
	outside, outside4, outside6 string
}

// productionFile is one file of deploy/edge/dovecot.
func productionFile(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("../../deploy/edge/dovecot", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// fixtureName is a unique Docker object name for this test process.
func fixtureName(kind string) string {
	return fmt.Sprintf("nuntius-edge-%s-%d-%d", kind, os.Getpid(), time.Now().UnixNano())
}

// newVolume creates a named volume that is removed after the test.
func newVolume(t *testing.T, kind string) string {
	t.Helper()
	vol := fixtureName(kind)
	must(t, "volume", "create", vol)
	t.Cleanup(func() { _, _ = docker(t, "volume", "rm", "-f", vol) })
	return vol
}

// apiVolume is pklnx/nuntius#44's doveadm socket directory as the start check
// wants it: a tmpfs volume, root:2528 0750, nosuid,nodev,noexec.
func apiVolume(t *testing.T) string {
	t.Helper()
	vol := fixtureName("api")
	must(t, "volume", "create", "--driver", "local", "--opt", "type=tmpfs", "--opt", "device=tmpfs", "--opt", "o=nosuid,nodev,noexec,size=1m,uid=0,gid=2528,mode=0750", vol)
	t.Cleanup(func() { _, _ = docker(t, "volume", "rm", "-f", vol) })
	return vol
}

// fixtureFile is one file a volume gets from initVolume.
type fixtureFile struct {
	data  []byte
	mode  string
	owner string
}

// initVolume gives a volume's root directory an owner and mode and writes
// files into it, from a disposable root container with CHOWN only.
func initVolume(t *testing.T, vol, owner, mode string, files map[string]fixtureFile) {
	t.Helper()
	image := dovecotImage(t)
	src := t.TempDir()
	if err := os.Chmod(src, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "set -eu\n"
	for name, f := range files {
		if err := os.WriteFile(filepath.Join(src, name), f.data, 0o644); err != nil { // #nosec G306 -- synthetic fixture copied into the volume
			t.Fatal(err)
		}
		script += fmt.Sprintf("cp /src/%s /v/%s\nchmod %s /v/%s\nchown %s /v/%s\n", name, name, f.mode, name, f.owner, name)
	}
	script += fmt.Sprintf("chmod %s /v\nchown %s /v\n", mode, owner)
	must(t, "run", "--rm", "--pull", "never", "--network", "none", "--user", "0:0", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--security-opt", "no-new-privileges",
		"-v", src+":/src:ro", "-v", vol+":/v", "--entrypoint", "sh", image, "-c", script)
}

// authVolume is a volume shaped like nuntius-edge's auth socket directory.
func authVolume(t *testing.T) string {
	t.Helper()
	vol := newVolume(t, "auth")
	initVolume(t, vol, "65532:2526", "0750", nil)
	return vol
}

// startEdgeDovecot runs nuntius-dovecot under the production runtime and waits
// until the master has started.
func startEdgeDovecot(t *testing.T, d edgeDovecot) *dovecotProbe {
	t.Helper()
	image := dovecotImage(t)
	if d.config == nil {
		d.config = productionFile(t, "dovecot.conf")
	}
	if d.ip == "" {
		d.ip = "127.0.0.1"
	}
	if d.network == "" {
		d.network = "none"
	}
	if d.memory == "" {
		d.memory = "384m"
	}
	if d.pids == "" {
		d.pids = "200"
	}
	etc := t.TempDir()
	if err := os.Chmod(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"dovecot.conf": d.config, "nuntius.lua": productionFile(t, "nuntius.lua")} {
		if err := os.WriteFile(filepath.Join(etc, name), data, 0o644); err != nil { // #nosec G306 -- synthetic fixture configuration
			t.Fatal(err)
		}
	}
	vmail := newVolume(t, "vmail")
	probe := build(t, ".")
	p := &dovecotProbe{t: t, name: fixtureName("dovecot")}
	public := d.ip + " ::1"
	if d.outside != "" {
		public = d.outside4 + " " + d.outside6
	}
	args := []string{"create", "--pull", "never", "--name", p.name, "--network", d.network}
	if d.network != "none" {
		args = append(args, "--ip", d.ip)
	}
	args = append(args, edgeRuntime...)
	args = append(args, "--memory", d.memory, "--memory-swap", d.memory, "--pids-limit", d.pids, "-e", "NUNTIUS_DOVECOT_LISTEN="+d.ip, "-e", "NUNTIUS_DOVECOT_PUBLIC="+public,
		"-v", vmail+":/srv/vmail:ro", "-v", d.authVol+":/run/nuntius-edge-auth:ro", "-v", probe+":/probe:ro",
		"-v", apiVolume(t)+":/run/nuntius/dovecot-api:nocopy", "-v", newVolume(t, "lmtp-temp")+":/var/lib/nuntius-lmtp-temp",
		"-v", filepath.Join(etc, "dovecot.conf")+":/etc/dovecot/dovecot.conf:ro", "-v", filepath.Join(etc, "nuntius.lua")+":/etc/dovecot/nuntius.lua:ro")
	if d.agentVol != "" {
		args = append(args, "-v", d.agentVol+":/var/lib/nuntius/edge-dovecot:ro")
	}
	must(t, append(args, image, "/usr/local/bin/nuntius-dovecot-start", "edge")...)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := docker(t, "logs", p.name)
			t.Log(out)
		}
		_, _ = docker(t, "rm", "-f", "-v", p.name)
	})
	if d.outside != "" {
		must(t, "network", "connect", "--ip", d.outside4, "--ip6", d.outside6, d.outside, p.name)
	}
	must(t, "start", p.name)
	waitLog(t, p.name, "starting up")
	return p
}

// waitLogWithin follows a container's log from since until a line contains
// want, at most limit; it returns whether one did.
func waitLogWithin(t *testing.T, name, want string, since time.Time, limit time.Duration) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), min(limit, testwait.Limit(t)))
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "logs", "--follow", "--since", since.UTC().Format(time.RFC3339Nano), name)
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
	return seen
}
