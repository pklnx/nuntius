package main

import (
	"log/slog"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/acmeresponder"
)

// defaultACMEStatusDir holds the front's status socket.
const defaultACMEStatusDir = "/run/nuntius-acme-status"

// frontProfile is the Compose profile that keeps the port open for the web pages.
const frontProfile = "front"

func newFrontCmd(o options) *cobra.Command {
	var cfg acmeresponder.Config
	var listen, published []string
	var profiles string
	cmd := &cobra.Command{Use: "front", Short: "Answer the CA's TLS-ALPN-01 validations on port 443 and pass web connections on", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var err error
			if cfg.Listen, err = acmeresponder.ParseAddrs("listen", listen); err != nil {
				return &usageError{err}
			}
			if cfg.Published, err = acmeresponder.ParseAddrs("published", published); err != nil {
				return &usageError{err}
			}
			cfg.Front = slices.ContainsFunc(strings.Split(profiles, ","), func(p string) bool { return strings.TrimSpace(p) == frontProfile })
			opt := o.frontOptions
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
	cmd.Flags().StringVar(&profiles, "profiles", "", "The server's Compose profiles; without front the port is open only while a challenge is, and nothing is passed on")
	cmd.Flags().StringVar(&cfg.Dir, "dir", "/var/lib/nuntius/edge-acme", "Private directory with the challenge, written by the agent")
	cmd.Flags().StringVar(&cfg.StatusDir, "status-dir", defaultACMEStatusDir, "Private directory of the status socket")
	return cmd
}
