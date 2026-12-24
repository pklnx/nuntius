package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/testwait"
)

// Execute the real caller assignment and controller-create command with Docker
// replaced by a local argument recorder. This checks data flow, not native fit.
func TestAgentNativeControllerMemoryPropagation(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		raw, e := os.ReadFile(filepath.Join("..", "..", "scripts", name))
		if e != nil {
			t.Fatal(e)
		}
		return string(raw)
	}
	extract := func(source, start, end string) string {
		t.Helper()
		a := strings.Index(source, start)
		if a < 0 {
			t.Fatal("missing native contract start", start)
		}
		b := strings.Index(source[a:], end)
		if b < 0 {
			t.Fatal("missing native contract end", end)
		}
		return source[a : a+b+len(end)]
	}
	compose := read("compose-test.sh")
	fixture := read("agent-resource-test.sh")
	caller := extract(compose, "AGENT_IMAGE=", "bash scripts/agent-resource-test.sh")
	guard := strings.Split(fixture, "agent_tmp=$(mktemp -d)")[0]
	if guard == fixture {
		t.Fatal("missing native fixture setup boundary")
	}
	create := extract(fixture, `docker create --name "$controller"`, "-test.timeout=300s -test.v >/dev/null")
	controller := filepath.Join(t.TempDir(), "controller.sh")
	body := guard + `
controller=synthetic-controller
control_ip=10.20.0.2
control_mesh=10.21.0.2
edge_ip=10.22.0.2
store_mesh=10.21.0.3
mesh_net=10.21.0.0/24
edge_net=10.22.0.0/24
agent_tmp=/synthetic-test-files
agent_prefix=synthetic-agent
` + create + "\n"
	if e := os.WriteFile(controller, []byte(body), 0600); e != nil {
		t.Fatal(e)
	}
	for _, limit := range []string{"192MiB", "128MiB"} {
		t.Run(limit, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
			defer cancel()
			script := `set -euo pipefail
config=$CONFIG_FIXTURE
project=synthetic-project
docker() { for arg in "$@"; do case "$arg" in GOMEMLIMIT=*) printf '%s\n' "$arg" >&2;; esac; done; }
bash() { test "$1" = scripts/agent-resource-test.sh; source "$CONTRACT_CONTROLLER"; }
` + caller + "\n"
			cmd := exec.CommandContext(ctx, "bash", "--noprofile", "--norc", "-c", script, "scripts/agent-resource-test.sh")
			// The guard sources the real resource-sizes.sh next to $0. With a
			// size it neither starts $0 again nor exits; an early exit would
			// leave the output empty and fail below.
			cmd.Dir = filepath.Join("..", "..")
			cmd.Env = append(os.Environ(), "CONTROL_GOMEMLIMIT=", "NUNTIUS_RESOURCE_SIZE=target", "CONTRACT_CONTROLLER="+controller, "CONFIG_FIXTURE="+fmt.Sprintf(`{"services":{"nuntius":{"image":"synthetic-image","environment":{"GOMEMLIMIT":%q,"NUNTIUS_DATABASE_URL":"synthetic-database"}}}}`, limit))
			out, e := cmd.CombinedOutput()
			if e != nil || strings.TrimSpace(string(out)) != "GOMEMLIMIT="+limit {
				t.Fatalf("resolved Compose control target not propagated: %v %q", e, out)
			}
		})
	}
}
