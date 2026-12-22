package main

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/agent"
)

func TestAgentCommandIndependentConfiguration(t *testing.T) {
	previousLimit := debug.SetMemoryLimit(64 << 20)
	previousProcs := runtime.GOMAXPROCS(2)
	defer debug.SetMemoryLimit(previousLimit)
	defer runtime.GOMAXPROCS(previousProcs)
	configureAgentRuntime()
	if debug.SetMemoryLimit(-1) != 24<<20 || runtime.GOMAXPROCS(0) != 1 {
		t.Fatal("agent runtime budget not enforced")
	}
	debug.SetMemoryLimit(20 << 20)
	configureAgentRuntime()
	if debug.SetMemoryLimit(-1) != 20<<20 {
		t.Fatal("lower operator memory budget raised")
	}
	t.Setenv("NUNTIUS_DATABASE_URL", "")
	t.Setenv("NUNTIUS_KEK_FILE", "/missing/private/kek")
	for _, args := range [][]string{{"agent", "--help"}, {"agent", "--token", "synthetic-not-a-token"}} {
		cmd := newRootCmd(options{})
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		e := cmd.Execute()
		if args[1] == "--help" {
			if e != nil || !strings.Contains(out.String(), "without a database or KEK") {
				t.Fatal("agent command not available independently")
			}
		} else if e == nil {
			t.Fatal("agent accepted token argument")
		}
		if strings.Contains(out.String(), "synthetic-not-a-token") {
			t.Fatal("agent exposed token-like argument")
		}
	}
}

func TestAgentCommandRuntimeClamp(t *testing.T) {
	previousLimit := debug.SetMemoryLimit(-1)
	previousProcs := runtime.GOMAXPROCS(0)
	defer debug.SetMemoryLimit(previousLimit)
	defer runtime.GOMAXPROCS(previousProcs)
	for _, target := range []int64{64 << 20, 40 << 20, 32 << 20, 24 << 20, 20 << 20} {
		t.Run(fmt.Sprint(target), func(t *testing.T) {
			debug.SetMemoryLimit(target)
			runtime.GOMAXPROCS(2)
			cmd := newRootCmd(options{})
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			// Missing owned identity makes Open refuse before any network work;
			// the ordinary CLI path must already have applied its runtime ceiling.
			cmd.SetArgs([]string{"agent", "--name", "runtime-one", "--roles", "control", "--gates", "10.20.0.2", "--private-net", "10.20.0.0/24", "--identity-dir", filepath.Join(t.TempDir(), "missing")})
			if e := cmd.Execute(); !errors.Is(e, agent.ErrRecovery) {
				t.Fatalf("expected private identity refusal after configuration: %v", e)
			}
			want := min(target, 24<<20)
			if debug.SetMemoryLimit(-1) != want || runtime.GOMAXPROCS(0) != 1 {
				t.Fatal("actual agent command did not preserve the runtime ceiling/lower target")
			}
			marker := fmt.Sprintf("agent: runtime go_memory_limit=%d gomaxprocs=1", want)
			if !strings.Contains(out.String(), marker) {
				t.Fatal("actual runtime marker missing", out.String())
			}
		})
	}
}
