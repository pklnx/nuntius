package main

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// doveconf runs nuntius-dovecot's doveconf on the production
// dovecot.conf and nuntius.lua, with nuntius.conf (the agent-written include)
// when it is not empty.
func doveconf(t *testing.T, nuntiusConf string, args ...string) string {
	t.Helper()
	image := dovecotImage(t)
	etc, agent := t.TempDir(), t.TempDir()
	for _, dir := range []string{etc, agent} {
		if err := os.Chmod(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"dovecot.conf", "nuntius.lua"} {
		raw, err := os.ReadFile(filepath.Join("../../deploy/edge/dovecot", name))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(etc, name), raw, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if nuntiusConf != "" {
		if err := os.WriteFile(filepath.Join(agent, "nuntius.conf"), []byte(nuntiusConf), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	run := []string{"run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=8m,mode=1777",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "128m", "--pids-limit", "32", "--user", "61143:61143", "--group-add", strconv.Itoa(os.Getgid()), "-e", "NUNTIUS_DOVECOT_LISTEN=127.0.0.1",
		"-v", etc + ":/etc/dovecot:ro", "-v", agent + ":/var/lib/nuntius/edge-dovecot:ro", "--entrypoint", "doveconf", image}
	out, code := docker(t, append(run, args...)...)
	if code != 0 {
		t.Fatalf("doveconf %v: exit %d: %s", args, code, out)
	}
	return out
}

// TestDovecotConfiguration checks the production dovecot.conf with the
// nuntius-dovecot: the Lua passdb is the only passdb, the tempfail stub is
// gone, and the hardening after the include holds against a nuntius.conf
// with weaker global values (plan test 4, global scope only; pklnx/nuntius#2's
// typed writer restricts nuntius.conf to its named keys).
func TestDovecotConfiguration(t *testing.T) {
	base := doveconf(t, "", "-n")
	if !strings.Contains(base, "lua_file = /etc/dovecot/nuntius.lua") || strings.Contains(base, "nuntius-tempfail.lua") || strings.Count(base, "passdb ") != 1 {
		t.Fatalf("production passdb contract: %s", base)
	}
	keys := []string{"auth_cache_size", "ssl_client_require_valid_cert", "auth_mechanisms", "auth_failure_delay", "service/auth-worker/process_limit", "shutdown_clients"}
	want := strings.Fields(doveconf(t, "", append([]string{"-h"}, keys...)...))
	if strings.Join(want, " ") != "0 yes plain login 2 secs 16 no" {
		t.Fatalf("hardening values: %q", want)
	}
	weaker := "ssl_client_require_valid_cert = no\nauth_cache_size = 10M\nauth_mechanisms = plain login cram-md5 scram-sha-256\nauth_failure_delay = 0\nshutdown_clients = yes\ndoveadm_allowed_commands = fetch\nservice auth-worker {\n  process_limit = 64\n}\n"
	got := strings.Fields(doveconf(t, weaker, append([]string{"-h"}, keys...)...))
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("a weaker nuntius.conf changed the hardening: %q, want %q", got, want)
	}
	// Everything but the header comments (hostname) must be identical. The order of
	// the blocks may differ.
	settings := func(out string) string {
		var keep []string
		inside := false
		for _, line := range strings.Split(out, "\n") {
			switch {
			case strings.HasPrefix(line, "# "):
			case inside:
				keep[len(keep)-1] += "\n" + line
				inside = line != "}"
			default:
				keep = append(keep, line)
				inside = strings.HasSuffix(line, "{")
			}
		}
		slices.Sort(keep)
		return strings.Join(keep, "\n")
	}
	if weakened := doveconf(t, weaker, "-n"); settings(weakened) != settings(base) {
		t.Fatalf("a weaker nuntius.conf changed doveconf -n:\n%s\nwant:\n%s", weakened, base)
	}
}
