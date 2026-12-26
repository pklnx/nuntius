package main

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/secrets"
)

func newSRSCmd(o options) *cobra.Command {
	cmd := &cobra.Command{Use: "srs", Short: "Change the key of the sender addresses of forwarded mail"}
	cmd.AddCommand(newSRSRotateCmd(o))
	return cmd
}

func newSRSRotateCmd(o options) *cobra.Command {
	var now bool
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Make a new SRS key; the one before still counts",
		Long: "Makes a new key for the sender addresses (SRS) of mail that aliases forward to outside addresses. The key before\n" +
			"still counts, so that notices for mail on its way come back. The next change can follow after 22 days.\n" +
			"--now is for a stolen key: only the new key counts, and notices for forwards of the last 21 days are lost.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			e, err := openCLI(ctx, o)
			if err != nil {
				return err
			}
			defer e.st.Close()
			if err := secrets.RotateSRSKey(ctx, e.st, e.secretsConfig(), now, time.Now()); err != nil {
				return err
			}
			text := "new SRS key made. The key before still counts for mail on its way"
			if now {
				text = "new SRS key made. Only this key counts: notices for forwards of the last 21 days do not come back"
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), text)
			return err
		},
	}
	cmd.Flags().BoolVar(&now, "now", false, "do not wait and keep only the new key, for a stolen one")
	return cmd
}
