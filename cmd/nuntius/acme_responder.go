package main

import (
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/acmeresponder"
)

// defaultACMEStatusDir holds the responder's status socket.
const defaultACMEStatusDir = "/run/nuntius-acme-status"

func newACMEResponderCmd(o options) *cobra.Command {
	var cfg acmeresponder.Config
	var listen, published []string
	cmd := &cobra.Command{Use: "acme-responder", Short: "Answer the CA's TLS-ALPN-01 validations on port 443 while a challenge is open", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var err error
			if cfg.Listen, err = acmeresponder.ParseAddrs("listen", listen); err != nil {
				return &usageError{err}
			}
			if cfg.Published, err = acmeresponder.ParseAddrs("published", published); err != nil {
				return &usageError{err}
			}
			opt := o.acmeResponderOptions
			opt.Log = newLogger(cmd.OutOrStdout(), slog.LevelInfo)
			r, err := acmeresponder.New(cfg, opt)
			if err != nil {
				return &usageError{err}
			}
			return r.Run(cmd.Context())
		},
	}
	cmd.Flags().StringSliceVar(&listen, "listen", nil, "The container's own fixed IPv4 and IPv6 address (required; never a wildcard)")
	cmd.Flags().StringSliceVar(&published, "published", nil, "The host addresses that port 443 is published to (required; only checked, a wildcard is refused)")
	cmd.Flags().StringVar(&cfg.Dir, "dir", "/var/lib/nuntius/edge-acme", "Private directory with the challenge, written by the agent")
	cmd.Flags().StringVar(&cfg.StatusDir, "status-dir", defaultACMEStatusDir, "Private directory of the status socket")
	return cmd
}
