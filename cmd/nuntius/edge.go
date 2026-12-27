package main

import (
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/edge"
)

func newEdgeCmd(o options) *cobra.Command {
	cfg := edge.Config{}
	cmd := &cobra.Command{Use: "edge", Short: "Serve the private edge authentication, mail maps and status", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt := o.edgeOptions
			opt.Log = newLogger(cmd.OutOrStdout(), slog.LevelInfo)
			return edge.Run(cmd.Context(), cfg, opt)
		},
	}
	cmd.Flags().StringVar(&cfg.ReplicaDir, "replica-dir", "/var/lib/nuntius-edge", "Private agent-written replica directory")
	cmd.Flags().StringVar(&cfg.IdentityFile, "identity-file", "/var/lib/nuntius-edge/identity.json", "Agent-pinned edge identity")
	cmd.Flags().StringVar(&cfg.EdgeGateIP, "edge-gate-ip", "", "Configured edge-gate private IPv4 literal")
	cmd.Flags().StringVar(&cfg.AuthSocket, "auth-socket", "/run/nuntius-edge-auth/auth.sock", "Private Dovecot authentication socket")
	cmd.Flags().StringVar(&cfg.MapSocket, "map-socket", "/run/nuntius-edge-maps/maps.sock", "Private Postfix socketmap socket")
	cmd.Flags().StringVar(&cfg.StatusSocket, "status-socket", "/run/nuntius-edge-status/status.sock", "Private agent status socket")
	cmd.Flags().StringVar(&cfg.HealthListen, "health-listen", "127.0.0.1:8083", "Loopback-only health address")
	return cmd
}
