package main

import (
	"errors"
	"io"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/secrets"
)

func newTLSCmd(o options) *cobra.Command {
	root := &cobra.Command{Use: "tls", Short: "Configure, import and inspect local public mail TLS state"}
	var names []string
	var edges, drop []int64
	var mode string
	var agree bool
	configure := &cobra.Command{Use: "configure", Args: cobra.NoArgs, Short: "Configure the single deployment mail TLS profile", RunE: func(cmd *cobra.Command, _ []string) error {
		// No current trusted terms metadata exists in this local-only part. Refuse
		// before opening the database; part 3 supplies the reviewed metadata source.
		if mode == "acme" && agree {
			return secrets.ErrTermsUnavailable
		}
		e, err := openCLI(cmd.Context(), o)
		if err != nil {
			return err
		}
		defer e.st.Close()
		return secrets.ConfigureTLS(cmd.Context(), e.st, e.secretsConfig(), secrets.TLSConfiguration{Mode: mode, Names: names, Edges: edges, DropEdges: drop, AgreeTerms: agree})
	}}
	configure.Flags().StringArrayVar(&names, "dns-name", nil, "canonical public DNS A-label (repeat for each name)")
	configure.Flags().Int64SliceVar(&edges, "edge", nil, "joined edge server id (repeat for each edge)")
	configure.Flags().Int64SliceVar(&drop, "drop-edge", nil, "server id of an edge that gives its certificate up and then offers no login over TLS (repeat for each edge)")
	configure.Flags().StringVar(&mode, "mode", "acme", "acme or imported; imported needs no ACME terms agreement")
	configure.Flags().BoolVar(&agree, "agree-terms", false, "agree to current reviewed issuer terms (metadata currently unavailable)")
	var file string
	imp := &cobra.Command{Use: "import", Args: cobra.NoArgs, Short: "Import a private regular PEM bundle file", RunE: func(cmd *cobra.Command, _ []string) error {
		bundle, err := readTLSBundle(file)
		if err != nil {
			return err
		}
		e, err := openCLI(cmd.Context(), o)
		if err != nil {
			return err
		}
		defer e.st.Close()
		return secrets.ImportTLS(cmd.Context(), e.st, e.secretsConfig(), bundle)
	}}
	imp.Flags().StringVar(&file, "bundle-file", "", "private regular file containing one key and a leaf-first chain (at most 64 KiB)")
	status := &cobra.Command{Use: "status", Args: cobra.NoArgs, Short: "Show public TLS state and observations without secret values", RunE: func(cmd *cobra.Command, _ []string) error {
		e, err := openCLI(cmd.Context(), o)
		if err != nil {
			return err
		}
		defer e.st.Close()
		text, err := secrets.TLSStatus(cmd.Context(), e.st, e.secretsConfig())
		if err != nil {
			return err
		}
		_, err = io.WriteString(cmd.OutOrStdout(), text)
		return err
	}}
	root.AddCommand(configure, imp, status)
	return root
}

var errTLSFile = errors.New("TLS bundle file refused: require an owned private regular file of at most 64 KiB")

func readTLSBundle(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errTLSFile
	}
	f := os.NewFile(uintptr(fd), "TLS bundle")
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || int64(st.Uid) != int64(os.Geteuid()) || st.Mode&0077 != 0 || st.Nlink != 1 || st.Size > publictls.MaxBundle {
		return nil, errTLSFile
	}
	b, err := io.ReadAll(io.LimitReader(f, publictls.MaxBundle+1))
	if err != nil || len(b) > publictls.MaxBundle {
		return nil, errTLSFile
	}
	return b, nil
}
