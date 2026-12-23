package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/testwait"
)

// Helpers use only this test process and temporary files, never the native
// executable, database, network or resource acceptance probe.
func TestSupervisorHelper(t *testing.T) {
	mode := os.Getenv("SUPERVISOR_HELPER")
	if mode == "" {
		return
	}
	switch mode {
	case "watchdog":
		reader, writer, err := os.Pipe()
		if err != nil {
			os.Exit(6)
		}
		defer func() { _ = reader.Close(); _ = writer.Close() }()
		fd := int(writer.Fd())
		if unix.SetNonblock(fd, true) != nil {
			os.Exit(7)
		}
		var buf [4096]byte
		full := false
		for n := 0; n < 1<<20; n += len(buf) {
			_, err = unix.Write(fd, buf[:])
			if errors.Is(err, unix.EAGAIN) {
				full = true
				break
			}
			if err != nil {
				os.Exit(8)
			}
		}
		if !full || unix.SetNonblock(fd, false) != nil {
			os.Exit(9)
		}
		os.Stderr = writer
		fmt.Println("watchdog-ready-stderr-full")
		_ = withDeadline(time.Millisecond, func(context.Context) error { select {} })
		os.Exit(0)
	case "refuse":
		os.Exit(1)
	case "ok":
		os.Exit(0)
	case "probe":
		if err := os.WriteFile(os.Getenv("SUPERVISOR_MARKER"), []byte("probed"), 0600); err != nil {
			os.Exit(3)
		}
		os.Exit(0)
	case "signal", "hang":
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGTERM)
		fmt.Println("ready")
		if mode == "signal" {
			sig := <-signals
			if sig != syscall.SIGTERM {
				os.Exit(5)
			}
			os.Exit(0)
		}
		// A cancelled command must be killed and reaped, not accepted as success.
		for {
			<-signals
		}
	default:
		os.Exit(4)
	}
}

func helper(ctx context.Context, mode, marker string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSupervisorHelper$")
	cmd.Env = append(os.Environ(), "SUPERVISOR_HELPER="+mode, "SUPERVISOR_MARKER="+marker)
	return cmd
}
func fixture(t *testing.T, phase string) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"agent-journal", "agent-staging", "edge-replica"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	pending := 0
	if phase == "refusal" {
		pending = 6
	} else {
		if err := os.WriteFile(filepath.Join(root, "edge-replica/replica.json"), []byte("synthetic replica"), 0400); err != nil {
			t.Fatal(err)
		}
	}
	raw := fmt.Sprintf(`{"highest_generation":6,"pending_generation":%d,"nonempty_history":true,"volumes":{"store-gate":{"reserved":6},"edge-gate":{"reserved":6}}}`, pending)
	if err := os.WriteFile(filepath.Join(root, "agent-journal/journal.json"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if phase == "cancel" || phase == "upgrade" {
		if err := os.WriteFile(filepath.Join(root, "agent-staging/edge.json.tmp"), []byte("partial"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}
func TestSupervisorLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name, phase, child, probe, action, want string
		observeError                            bool
	}{
		{name: "refusal", phase: "refusal", child: "refuse", probe: "probe"},
		{name: "restored", phase: "restored", child: "ok", probe: "probe"},
		{name: "partial-and-signal", phase: "cancel", child: "signal", probe: "probe", action: "signal"},
		{name: "upgrade-partial-and-signal", phase: "upgrade", child: "signal", probe: "probe", action: "signal"},
		{name: "unexpected-child-exit", phase: "restored", child: "refuse", probe: "probe", want: "child exit=1"},
		{name: "resource-probe-failure", phase: "restored", child: "ok", probe: "refuse", want: "exit status 1"},
		{name: "observer-failure", phase: "restored", child: "ok", probe: "probe", want: "observer failed", observeError: true},
		{name: "cancel-kills-and-reaps", phase: "restored", child: "hang", probe: "probe", action: "cancel", want: "context canceled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
			defer cancel()
			root := fixture(t, tc.phase)
			marker := filepath.Join(root, "probe-marker")
			cmd := helper(ctx, tc.child, marker)
			probe := helper(ctx, tc.probe, marker)
			signals := make(chan os.Signal, 2)
			var ready io.ReadCloser
			if tc.action != "" {
				var err error
				ready, err = cmd.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
			}
			result := make(chan error, 1)
			stopped := false
			observe := func(int) func() error {
				return func() error {
					stopped = true
					if tc.observeError {
						return errors.New("observer failed")
					}
					return nil
				}
			}
			go func() { result <- supervise(ctx, signals, tc.phase, root, cmd, probe, observe) }()
			if tc.action != "" {
				raw := make([]byte, 6)
				if _, err := io.ReadFull(ready, raw); err != nil || string(raw) != "ready\n" {
					t.Fatalf("helper readiness %q %v", raw, err)
				}
				if tc.action == "cancel" {
					cancel()
				} else {
					signals <- syscall.SIGUSR1
					signals <- syscall.SIGTERM
				}
			}
			select {
			case err := <-result:
				if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
					t.Fatalf("result=%v want=%q", err, tc.want)
				}
			case <-time.After(testwait.Limit(t)):
				t.Fatal("supervisor did not finish")
			}
			if cmd.ProcessState == nil {
				t.Fatal("child was not reaped")
			}
			if !stopped {
				t.Fatal("observer not stopped")
			}
			_, err := os.Stat(marker)
			if (err == nil) != (tc.want == "") {
				t.Fatalf("resource probe ran incorrectly: %v", err)
			}
		})
	}
}

func TestNativeAgentState(t *testing.T) {
	for _, tc := range []struct{ name, phase, file, data, want string }{
		{"missing-nonempty", "restored", "agent-journal/journal.json", `{"highest_generation":6}`, "lost durable"},
		{"pending-publication", "restored", "agent-journal/journal.json", `{"highest_generation":6,"nonempty_history":true,"pending_generation":6}`, "incomplete durable"},
		{"refusal-published-replica", "refusal", "edge-replica/replica.json", "replica", "refusal lost"},
		{"cancel-empty-stage", "cancel", "agent-staging/edge.json.tmp", "", "bounded partial"},
		{"upgrade-empty-stage", "upgrade", "agent-staging/edge.json.tmp", "", "bounded partial"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fixture(t, tc.phase)
			path := filepath.Join(root, tc.file)
			if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
				t.Fatal(err)
			}
			err := nativeAgentState(root, tc.phase)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("state error=%v want %q", err, tc.want)
			}
		})
	}
}

func TestNativePartialStage(t *testing.T) {
	root := fixture(t, "restored")
	if err := nativePartialStage(root, time.Now()); err == nil {
		t.Fatal("missing partial passed")
	}
	if err := os.WriteFile(filepath.Join(root, "agent-staging/edge.json.tmp"), []byte("progress"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := nativePartialStage(root, time.Now().Add(testwait.Limit(t))); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "agent-staging/edge.json.tmp"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := nativePartialStage(root, time.Now()); err == nil {
		t.Fatal("nonprivate partial passed")
	}
}

func TestSupervisorDeadlineDuringProbe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	root := fixture(t, "restored")
	child := helper(ctx, "ok", "")
	probe := helper(ctx, "hang", "")
	ready, err := probe.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	signals := make(chan os.Signal)
	result := make(chan error, 1)
	go func() {
		result <- supervise(ctx, signals, "restored", root, child, probe, func(int) func() error { return func() error { return nil } })
	}()
	line, err := bufio.NewReader(ready).ReadString('\n')
	if err != nil || line != "ready\n" {
		t.Fatalf("probe readiness: %q %v", line, err)
	}
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("cancelled probe accepted")
		}
	case <-time.After(testwait.Limit(t)):
		t.Fatal("probe deadline lost")
	}
	if child.ProcessState == nil || probe.ProcessState == nil {
		t.Fatal("process not reaped")
	}
}

func TestSupervisorHardDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), min(testwait.Limit(t), 3*time.Second))
	defer cancel()
	cmd := helper(ctx, "watchdog", "")
	raw, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(raw), "watchdog-ready-stderr-full") {
		t.Fatalf("hard deadline lost: %v %q", err, raw)
	}
}

func TestNativeInvocationValidation(t *testing.T) {
	for _, tc := range []struct{ name, key, value, want string }{
		{"dedicated", "NUNTIUS_AGENT_NATIVE", "0", "dedicated invocation"},
		{"phase", "AGENT_NATIVE_PHASE", "other", "invalid fixture phase"},
		{"address", "AGENT_EDGE_PRIVATE", "192.0.2.1", "invalid private edge address"},
		{"prefix", "AGENT_MESH_PREFIX", "10.40.0.0/16", "invalid private fixture prefix"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range map[string]string{"NUNTIUS_AGENT_NATIVE": "1", "AGENT_NATIVE_PHASE": "refusal", "AGENT_EDGE_PRIVATE": "10.20.0.2", "AGENT_CONTROL_PREFIX": "10.10.0.0/24", "AGENT_EDGE_PREFIX": "10.20.0.0/24", "AGENT_STORE_PREFIX": "10.30.0.0/24", "AGENT_MESH_PREFIX": "10.40.0.0/24"} {
				t.Setenv(k, v)
			}
			t.Setenv(tc.key, tc.value)
			ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
			defer cancel()
			err := run(ctx, make(chan os.Signal))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("invalid invocation result=%v want %q", err, tc.want)
			}
		})
	}
}
