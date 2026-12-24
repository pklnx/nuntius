package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/agent"
	"github.com/pklnx/nuntius/internal/join"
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
			cmd.SetArgs([]string{"agent", "--name", "runtime-one", "--roles", "control", "--gates", "control=10.20.0.2", "--private-net", "10.20.0.0/24", "--identity-dir", filepath.Join(t.TempDir(), "missing")})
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

// TestAgentTokenCommand: the token comes from stdin only, and neither the
// command line nor its output ever holds it.
func TestAgentTokenCommand(t *testing.T) {
	dirs := [2]string{t.TempDir(), t.TempDir()}
	for _, d := range dirs {
		if e := os.Chmod(d, 0700); e != nil { // #nosec G302 -- a private directory.
			t.Fatal(e)
		}
	}
	file := filepath.Join(dirs[1], "token")
	run := func(stdin string, args ...string) (string, error) {
		cmd := newRootCmd(options{stdin: strings.NewReader(stdin)})
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append([]string{"agent", "token", "--identity-dir", dirs[0], "--token-file", file}, args...))
		e := cmd.Execute()
		return out.String(), e
	}
	token := join.Token{ID: [16]byte{1}, Secret: [32]byte{2}, Pin: [32]byte{3}}.String()
	if out, e := run("not-a-token\n"); !errors.Is(e, agent.ErrToken) || strings.Contains(out+e.Error(), "not-a-token") {
		t.Fatal("bad form: ", e, out)
	}
	if _, e := run("", token); e == nil {
		t.Fatal("a token in argv was accepted")
	}
	if _, e := os.Stat(file); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("a refused call wrote the file: ", e)
	}
	out, e := run(token + "\n")
	if e != nil || strings.Contains(out, token) {
		t.Fatal(e, out)
	}
	raw, e := os.ReadFile(file) // #nosec G304 -- the test's own directory.
	if e != nil || strings.TrimSpace(string(raw)) != token {
		t.Fatal("token not stored", e)
	}
}
