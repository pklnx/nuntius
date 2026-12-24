package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/acmeclient"
	"github.com/pklnx/nuntius/internal/config"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

// tlsIssuer is the way to the ACME issuer, nil when ACME is not active here.
func tlsIssuer(cfg config.Config, o options) (secrets.TLSIssuer, error) {
	if o.tlsIssuer != nil {
		return o.tlsIssuer, nil
	}
	resolver, err := cfg.ACMEResolverAddress()
	if err != nil || !resolver.IsValid() {
		return nil, err
	}
	return acmeclient.New(resolver)
}

func newTLSCmd(o options) *cobra.Command {
	root := &cobra.Command{Use: "tls", Short: "Configure, renew, import and inspect the public mail certificate"}
	var names []string
	var edges, drop []int64
	var mode, agree, contact string
	configure := &cobra.Command{Use: "configure", Args: cobra.NoArgs, Short: "Configure the single deployment mail TLS profile",
		Long: "Stores the mail names, the edges and the mode. In the mode acme it registers an account at Let's Encrypt,\n" +
			"and nuntius then gets and renews the certificate by itself. Read the terms that `tls terms` names first and\n" +
			"give their URL to --agree-terms. The certificate that is active stays until the new one is ready.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := openCLI(cmd.Context(), o)
			if err != nil {
				return err
			}
			defer e.st.Close()
			c := e.secretsConfig()
			if mode == "acme" {
				if c.Issuer, err = tlsIssuer(e.cfg, o); err != nil {
					return err
				}
			}
			return secrets.ConfigureTLS(cmd.Context(), e.st, c, secrets.TLSConfiguration{Mode: mode, Names: names, Edges: edges, DropEdges: drop, AgreeTerms: agree, Contact: contact})
		}}
	configure.Flags().StringArrayVar(&names, "dns-name", nil, "canonical public DNS A-label (repeat for each name)")
	configure.Flags().Int64SliceVar(&edges, "edge", nil, "joined edge server id (repeat for each edge)")
	configure.Flags().Int64SliceVar(&drop, "drop-edge", nil, "server id of an edge that gives its certificate up and then offers no login over TLS (repeat for each edge)")
	configure.Flags().StringVar(&mode, "mode", "acme", "acme or imported; imported needs no ACME terms agreement")
	configure.Flags().StringVar(&agree, "agree-terms", "", "URL of the issuer's current terms, which you have read and agree to (mode acme only)")
	configure.Flags().StringVar(&contact, "contact-email", "", "optional contact address for the issuer (mode acme only); nuntius does not store it. Let's Encrypt no longer keeps it and has sent no expiry mail since 2025-06-04")
	terms := &cobra.Command{Use: "terms", Args: cobra.NoArgs, Short: "Print the URL of the issuer's current terms", RunE: func(cmd *cobra.Command, _ []string) error {
		issuer, err := tlsIssuer(config.Load(os.Getenv), o)
		if err != nil {
			return err
		}
		if issuer == nil {
			return secrets.ErrNoTLSIssuer
		}
		url, err := issuer.Terms(cmd.Context())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), url)
		return err
	}}
	var newKey bool
	renew := &cobra.Command{Use: "renew", Args: cobra.NoArgs, Short: "Make the next try for a certificate due now",
		Long: "Makes the next try due now; serve takes it up within a minute. It keeps the distance of 56 hours between two\n" +
			"certificates for the same names, and it never orders while an issued certificate is waiting.\n" +
			"--new-key is for a leaked key: it orders with a new key at once, passes that distance, and discards an issued\n" +
			"certificate that is still waiting.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := openCLI(cmd.Context(), o)
			if err != nil {
				return err
			}
			defer e.st.Close()
			return secrets.RenewTLS(cmd.Context(), e.st, e.secretsConfig(), newKey)
		}}
	renew.Flags().BoolVar(&newKey, "new-key", false, "order with a new key at once and discard a waiting certificate")
	var file string
	var stdin bool
	imp := &cobra.Command{Use: "import", Args: cobra.NoArgs, Short: "Import a certificate chain and its private key as one PEM bundle", RunE: func(cmd *cobra.Command, _ []string) error {
		var bundle []byte
		var err error
		switch {
		case stdin == (file != ""):
			return usagef("give exactly one of --bundle-file and --bundle-stdin")
		case stdin:
			bundle, err = readTLSBundleStdin(o)
		default:
			bundle, err = readTLSBundle(file)
		}
		if err != nil {
			return err
		}
		e, err := openCLI(cmd.Context(), o)
		if err != nil {
			return err
		}
		defer e.st.Close()
		var r secrets.TLSImported
		if err := secrets.RetryTLSConflict(func() (err error) {
			r, err = secrets.ImportTLSReport(cmd.Context(), e.st, e.secretsConfig(), bundle)
			return err
		}); err != nil {
			return err
		}
		return printTLSImported(cmd, r)
	}}
	imp.Flags().StringVar(&file, "bundle-file", "", "private regular file containing one key and a leaf-first chain (at most 64 KiB)")
	imp.Flags().BoolVar(&stdin, "bundle-stdin", false, "read the same bundle from a pipe on stdin")
	restored := &cobra.Command{Use: "after-restore", Args: cobra.NoArgs, Short: "Let the edges take the answers of a restored database",
		Long: "After an older database was restored, every edge refuses control's answers about public TLS, because it has\n" +
			"seen newer ones. This command raises tls_sequence once above what the edges report. The edges then follow this\n" +
			"database, also where it is older: its certificate replaces theirs, unless it has expired. Nothing else changes.\n" +
			"First let every edge report: `tls status` then says which edge is ahead. The steps are in\n" +
			"docs/operations/tls.md, \"Restore a backup\".",
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := openCLI(cmd.Context(), o)
			if err != nil {
				return err
			}
			defer e.st.Close()
			var r store.TLSRaise
			if err := secrets.RetryTLSConflict(func() (err error) {
				r, err = secrets.RaiseTLSAfterRestore(cmd.Context(), e.st, e.secretsConfig())
				return err
			}); err != nil {
				return err
			}
			if r.To == r.From {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "nothing changed: no edge reports a newer state than tls_sequence %d\n", r.From)
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "tls_sequence raised from %d to %d, above the report of edge %d (%s)\n", r.From, r.To, r.Edge.ID, r.Edge.Name)
			return err
		}}
	var check bool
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
		if _, err = io.WriteString(cmd.OutOrStdout(), text); err != nil || !check {
			return err
		}
		return secrets.CheckTLS(cmd.Context(), e.st, e.secretsConfig())
	}}
	status.Flags().BoolVar(&check, "check", false, "exit 1 when no valid certificate is active, less than a quarter of its lifetime is left, or an edge has seen a newer state than this database")
	root.AddCommand(terms, configure, renew, imp, restored, status)
	return root
}

var errTLSFile = errors.New("TLS bundle file refused: require an owned private regular file of at most 64 KiB")

// printTLSImported says what was imported, and warns about what is allowed but
// often a mistake.
func printTLSImported(cmd *cobra.Command, r secrets.TLSImported) error {
	warn := cmd.ErrOrStderr()
	// A single certificate is never self-signed here: ParseBundle refuses that.
	if r.Certificates == 1 {
		fmt.Fprintln(warn, "warning: intermediate certificate missing: mail programs may not trust this server; use fullchain.pem")
	}
	if r.Sooner {
		fmt.Fprintln(warn, "warning: this certificate expires before the one it replaces")
	}
	if r.Same {
		fmt.Fprintln(warn, "warning: this certificate was active already: nothing is new")
	}
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "imported: names %s, expires %s, certificates %d, certificate_version %d\n",
		strings.Join(r.Names, ","), r.NotAfter.UTC().Format(time.RFC3339), r.Certificates, r.Version)
	return err
}

// readTLSBundleStdin reads the bundle from a pipe to its end, so that the key
// touches no file system of the container. Its errors never quote the input.
func readTLSBundleStdin(o options) ([]byte, error) {
	if o.tty().IsTerminal() {
		return nil, usagef("--bundle-stdin reads a pipe, not a terminal")
	}
	b, err := io.ReadAll(io.LimitReader(o.input(), publictls.MaxBundle+1))
	if err != nil {
		return nil, fmt.Errorf("read the TLS bundle from stdin: %w", err)
	}
	if len(b) > publictls.MaxBundle {
		return nil, usagef("the TLS bundle on stdin is larger than 64 KiB")
	}
	return b, nil
}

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
