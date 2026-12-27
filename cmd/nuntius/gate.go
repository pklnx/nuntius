package main

import (
	"errors"
	"flag"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
)

func newGateCmd(o options) *cobra.Command {
	return &cobra.Command{
		Use:   "gate --role <control|store|edge|filter> --private <IPs> --dir <directory> [flags]",
		Short: "Run a role's mesh gate",
		Long:  "Run the fixed listener table for a role. Flags: --role, --mesh, --private, --target, --control, --mesh-net, --dir, --status-dir, --max-conns. Addresses are IP literals; address and subnet lists are comma-separated.",
		// Keep validation in the same parser as the gate core. Cobra must
		// not consume or silently accept a flag that ParseFlags refuses.
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := gate.ParseFlags(args)
			if errors.Is(err, flag.ErrHelp) {
				return cmd.Help()
			}
			if err != nil {
				return &usageError{err}
			}
			opt := o.gateOptions
			opt.Log = newLogger(cmd.OutOrStdout(), slog.LevelInfo)
			opt.ReadGeneration = gatebundle.ReadGeneration
			opt.LoadBundle = loadGateBundle
			opt.DecodeClient = decodeGateClient
			g, err := gate.New(cfg, opt)
			if err != nil {
				return err
			}
			return g.Run(cmd.Context())
		},
	}
}

func loadGateBundle(dir string) (*gate.Bundle, error) {
	return gateBundle(gatebundle.Read(dir))
}

func decodeGateClient(pem []byte) (*gate.Bundle, error) {
	return gateBundle(gatebundle.DecodeClient(pem))
}

func gateBundle(b *gatebundle.Bundle, err error) (*gate.Bundle, error) {
	if err != nil {
		return nil, err
	}
	return &gate.Bundle{Chain: b.Chain, Key: b.Key, Anchors: b.Anchors, Lists: b.Lists}, nil
}
