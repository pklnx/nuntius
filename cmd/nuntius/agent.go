package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"runtime"
	"runtime/debug"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/agent"
)

func newAgentCmd(o options) *cobra.Command {
	cmd := &cobra.Command{Use: "agent [flags]", Short: "Join and publish configuration through a local private gate", Long: "Run the local agent without a database or KEK. Required flags: --gates, --private-net. Without --name, --roles or a token the agent waits and changes nothing. Edge also needs --edge-gate-ipv4 and --mesh-net. Token input: --token-file (private file only), filled by \"nuntius agent token\". Identity, journal, staging and per-role directories must already have their documented ownership and modes.", DisableFlagParsing: true, RunE: func(cmd *cobra.Command, args []string) error {
		cfg, e := agent.ParseFlags(args, version)
		if errors.Is(e, flag.ErrHelp) {
			return cmd.Help()
		}
		if e != nil {
			return &usageError{e}
		}
		configureAgentRuntime()
		fmt.Fprintf(cmd.ErrOrStderr(), "agent: runtime go_memory_limit=%d gomaxprocs=%d\n", debug.SetMemoryLimit(-1), runtime.GOMAXPROCS(0))
		ready, first := false, true
		a, e := agent.Open(cfg, agent.Options{Log: slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil)), Result: func(err error) {
			// Once per change: a server that waits for its token passes every
			// five seconds.
			if now := err == nil; first || now != ready {
				ready, first = now, false
				fmt.Fprintln(cmd.ErrOrStderr(), map[bool]string{true: "agent: ready", false: "agent: not ready"}[now])
			}
		}})
		if e != nil {
			return e
		}
		defer func() { _ = a.Close() }()
		ln, e := agent.ListenHealth(cfg.HealthListen)
		if e != nil {
			return fmt.Errorf("--health-listen: %w", e)
		}
		ctx, cancel := context.WithCancel(cmd.Context())
		served := make(chan struct{})
		go func() { defer close(served); a.ServeHealth(ctx, ln) }()
		defer func() { cancel(); <-served }()
		return a.Run(ctx)
	}}
	cmd.AddCommand(newAgentTokenCmd(o))
	return cmd
}

func newAgentTokenCmd(o options) *cobra.Command {
	var identityDir, tokenFile string
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Give the waiting agent the one-time token from standard input",
		Long: "Reads one token, as \"nuntius server add\" and \"nuntius server token\" print it, from standard input, checks its form and writes it into the agent's private volume. " +
			"The agent joins on its next pass. A second token replaces the first until the agent has sent one.",
		Example: "  docker compose exec -T agent nuntius agent token < token",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.tty().IsTerminal() && o.stdin == nil {
				return usagef("the token comes from standard input, for example from a file: nuntius agent token < token")
			}
			if e := agent.StoreToken(o.input(), identityDir, tokenFile); e != nil {
				return e
			}
			fmt.Fprintln(cmd.ErrOrStderr(), "token stored: the agent joins within a few seconds, see its log")
			return nil
		},
	}
	cmd.Flags().StringVar(&identityDir, "identity-dir", "/var/lib/nuntius/agent-identity", "the agent's identity directory")
	cmd.Flags().StringVar(&tokenFile, "token-file", "/var/lib/nuntius/agent-token/token", "the agent's token file")
	return cmd
}

// Bound managed heap/runtime slack to leave room for staged/replacement file
// pages and the charged native observer inside the 96 MiB budget. This soft target
// is not a cgroup guarantee; the full native workload remains the acceptance gate.
// Respect a lower operator memory budget; exactly one Go worker is supported.
func configureAgentRuntime() {
	if debug.SetMemoryLimit(-1) > 24<<20 {
		debug.SetMemoryLimit(24 << 20)
	}
	runtime.GOMAXPROCS(1)
}
