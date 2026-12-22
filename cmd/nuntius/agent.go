package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"runtime"
	"runtime/debug"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/agent"
)

func newAgentCmd() *cobra.Command {
	return &cobra.Command{Use: "agent [flags]", Short: "Join and publish configuration through a local private gate", Long: "Run the local agent without a database or KEK. Required flags: --name, --roles, --gates, --private-net. Edge also needs --edge-gate-ipv4 and --mesh-net. Token input: --token-file (private file only). Identity, journal, staging and per-role directories must already have their documented ownership and modes.", DisableFlagParsing: true, RunE: func(cmd *cobra.Command, args []string) error {
		cfg, e := agent.ParseFlags(args, version)
		if errors.Is(e, flag.ErrHelp) {
			return cmd.Help()
		}
		if e != nil {
			return &usageError{e}
		}
		configureAgentRuntime()
		fmt.Fprintf(cmd.ErrOrStderr(), "agent: runtime go_memory_limit=%d gomaxprocs=%d\n", debug.SetMemoryLimit(-1), runtime.GOMAXPROCS(0))
		a, e := agent.Open(cfg, agent.Options{Log: slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil)), Result: func(err error) {
			if err != nil {
				fmt.Fprintln(cmd.ErrOrStderr(), "agent: not ready")
			}
		}})
		if e != nil {
			return e
		}
		defer func() { _ = a.Close() }()
		return a.Run(cmd.Context())
	}}
}

// Bound managed heap/runtime slack to leave room for staged/replacement file
// pages and the charged native observer inside the 64 MiB budget. This soft target
// is not a cgroup guarantee; the full native workload remains the acceptance gate.
// Respect a lower operator memory budget; exactly one Go worker is supported.
func configureAgentRuntime() {
	if debug.SetMemoryLimit(-1) > 24<<20 {
		debug.SetMemoryLimit(24 << 20)
	}
	runtime.GOMAXPROCS(1)
}
