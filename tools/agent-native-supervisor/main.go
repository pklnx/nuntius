// Command agent-native-supervisor runs only in the native acceptance fixture.
// It and every child remain charged to the actual agent's 96 MiB cgroup.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

const supervisorTimeout = 240 * time.Second

func main() {
	runtime.GOMAXPROCS(1)
	debug.SetMemoryLimit(8 << 20)

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGUSR1, os.Interrupt)
	defer signal.Stop(signals)
	err := withDeadline(supervisorTimeout, func(ctx context.Context) error {
		err := run(ctx, signals)
		if err != nil {
			fmt.Fprintln(os.Stderr, "FAIL agent native supervisor:", err)
		}
		return err
	})
	if err != nil {
		os.Exit(1)
	}
}

// Retain the Go test runner's hard process lifetime even if filesystem I/O or
// subprocess drainage cannot return. In the native fixture this is PID 1;
// container termination also removes its children, and cannot report success.
func withDeadline(limit time.Duration, work func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	// Do not write diagnostics here: a full log pipe must not block the exit.
	watchdog := time.AfterFunc(limit, func() { os.Exit(1) })
	defer watchdog.Stop()
	return work(ctx)
}

func run(ctx context.Context, signals <-chan os.Signal) error {
	if os.Getenv("NUNTIUS_AGENT_NATIVE") != "1" {
		return fmt.Errorf("native supervisor requires dedicated invocation")
	}
	phase := os.Getenv("AGENT_NATIVE_PHASE")
	if phase != "refusal" && phase != "cancel" && phase != "upgrade" && phase != "restored" {
		return fmt.Errorf("invalid fixture phase")
	}
	edge, err := netip.ParseAddr(os.Getenv("AGENT_EDGE_PRIVATE"))
	if err != nil || !edge.Is4() || !edge.IsPrivate() {
		return fmt.Errorf("invalid private edge address")
	}
	networks := []string{}
	for _, name := range []string{"AGENT_CONTROL_PREFIX", "AGENT_EDGE_PREFIX", "AGENT_STORE_PREFIX", "AGENT_MESH_PREFIX"} {
		prefix, e := netip.ParsePrefix(os.Getenv(name))
		if e != nil || !prefix.Addr().IsPrivate() || prefix.Bits() != 24 {
			return fmt.Errorf("invalid private fixture prefix")
		}
		networks = append(networks, prefix.String())
	}
	args := []string{"agent", "--name", "store-one", "--roles", "control,edge,store", "--gates", "control=" + edge.String() + ",edge=" + edge.String() + ",store=" + edge.String(), "--private-net", strings.Join(networks[:3], ","), "--mesh-net", networks[3], "--edge-gate-ipv4", edge.String(), "--token-file", "/var/lib/nuntius/agent-token/token"}
	cmd := exec.CommandContext(ctx, "/usr/local/bin/nuntius", args...) // #nosec G204 G702 -- fixed executable/flags; only validated fixture IPs and prefixes vary.
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	probe := exec.CommandContext(ctx, "/agent-resource-probe")
	probe.Stdout, probe.Stderr = os.Stdout, os.Stderr
	return supervise(ctx, signals, phase, "/var/lib/nuntius", cmd, probe, observeNativeMemory)
}

// CommandContext kills a hung child at the overall deadline. WaitDelay also
// bounds inherited-pipe drainage; every early return kills and reaps the child.
// A SIGTERM requested by the fixture is forwarded unchanged and must exit 0.
func supervise(ctx context.Context, signals <-chan os.Signal, phase, root string, cmd, probe *exec.Cmd, observe func(int) func() error) (resultErr error) {
	cmd.WaitDelay = 3 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	reaped := false
	defer func() {
		if !reaped {
			_ = cmd.Process.Kill()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				resultErr = fmt.Errorf("child drainage deadline")
			}
		}
	}()
	stopMemory := observe(cmd.Process.Pid)
	defer func() { _ = stopMemory() }()
	var result error
	waiting := true
	for waiting {
		select {
		case <-ctx.Done():
			return fmt.Errorf("native supervisor deadline: %w", ctx.Err())
		case sig := <-signals:
			if sig == syscall.SIGUSR1 {
				// testing.B has no Deadline method: the former testwait limit was 30 s.
				deadline := time.Now().Add(30 * time.Second)
				if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
					deadline = d
				}
				if err := nativePartialStage(root, deadline); err != nil {
					return err
				}
				fmt.Println("native-agent-partial-staged")
				continue
			}
			_ = cmd.Process.Signal(sig)
		case result = <-done:
			reaped = true
			waiting = false
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := stopMemory(); err != nil {
		return err
	}
	code := 0
	if result != nil {
		var exit *exec.ExitError
		if !errors.As(result, &exit) {
			return result
		}
		code = exit.ExitCode()
	}
	expected := 0
	if phase == "refusal" {
		expected = 1
	}
	if code != expected {
		return fmt.Errorf("phase %s child exit=%d want=%d", phase, code, expected)
	}
	if err := nativeAgentState(root, phase); err != nil {
		return err
	}
	probe.WaitDelay = 3 * time.Second
	if err := probe.Run(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fmt.Printf("agent native outcome: phase=%s child_exit=%d\n", phase, code)
	return nil
}
