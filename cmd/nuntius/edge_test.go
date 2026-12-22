package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/testwait"
)

func TestEdgeCommandRegistrationAndLocalFlags(t *testing.T) {
	t.Setenv("NUNTIUS_DATABASE_URL", "invalid-database-must-not-be-opened")
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	out, stderr, err := execute(ctx, options{}, "edge", "--help")
	if err != nil || stderr != "" || !strings.Contains(out, "Serve the private edge authentication, mail maps and status") {
		t.Fatalf("edge registration: %q %q %v", out, stderr, err)
	}
	for _, flag := range []string{"--replica-dir", "--identity-file", "--edge-gate-ip", "--auth-socket", "--map-socket", "--status-socket", "--health-listen"} {
		if !strings.Contains(out, flag) {
			t.Fatalf("missing local flag %s", flag)
		}
	}
	// The rehash placeholder of the earlier branch is not taken over
	// (pklnx/nuntius#3 builds rehash): no agent socket flag.
	if strings.Contains(out, "--agent-socket") {
		t.Fatal("edge exposes an agent socket flag")
	}
	// All explicit paths are private/disjoint and intentionally absent. The real
	// service must validate this configuration then refuse the absent socket root,
	// never try a database connection or turn missing files into a healthy service.
	dir := t.TempDir()
	args := []string{"edge", "--replica-dir", filepath.Join(dir, "replica"), "--identity-file", filepath.Join(dir, "replica", "identity.json"), "--edge-gate-ip", "172.30.1.2", "--auth-socket", filepath.Join(dir, "auth", "auth.sock"), "--map-socket", filepath.Join(dir, "maps", "maps.sock"), "--status-socket", filepath.Join(dir, "status", "status.sock"), "--health-listen", "127.0.0.1:0"}
	out, stderr, err = execute(ctx, options{}, args...)
	code, msg := exitStatus(err)
	if code != exitFailed || out != "" || stderr != "" || msg != "private edge path unavailable" {
		t.Fatalf("local startup refusal: %d %q %q %q", code, out, stderr, msg)
	}
	for _, args := range [][]string{{"edge", "extra"}, {"edge", "--database-url", "anything"}, {"edge", "--edge-gate-ip"}, {"edge", "--agent-socket", "/run/x/rehash.sock"}} {
		_, _, err := execute(ctx, options{}, args...)
		code, _ := exitStatus(err)
		if code != exitUsage {
			t.Fatalf("unexpected edge argument accepted: %v", args)
		}
	}
}
