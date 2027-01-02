// Command nuntius is Nuntius's service and command-line tool.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/acmeresponder"
	"github.com/pklnx/nuntius/internal/edge"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/webapi"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := newRootCmd(options{}).ExecuteContext(ctx)
	stop()
	code, msg := exitStatus(err)
	if msg != "" {
		fmt.Fprintln(os.Stderr, "error:", msg)
	}
	os.Exit(code)
}

// options are hooks for tests; main passes the zero value.
type options struct {
	// edgeOptions changes only the edge service's clock and ready hook.
	edgeOptions edge.Options
	// acmeResponderOptions changes only the ACME responder's clock, ticker and
	// listeners.
	acmeResponderOptions acmeresponder.Options
	// gateOptions changes only runtime dependencies in command tests;
	// the command always uses the real generation and bundle readers.
	gateOptions gate.Options
	// ready, when set, is called with the listen address once serve
	// listens.
	ready func(net.Addr)
	// storeOptions are added to every store.Open.
	storeOptions []store.Option
	// stdin is the commands' standard input (nil: the process's), and
	// terminal says whether it is a terminal and reads a password from it
	// without echo (nil: the process's standard input).
	stdin    io.Reader
	terminal terminal
	// gateTicks, when set, replaces serve's hourly ticker of the gate
	// writer.
	gateTicks <-chan time.Time
	// cleanInterval, when set, replaces the hour between two clean-ups of
	// refused mails.
	cleanInterval time.Duration
	// releaseWait, when set, replaces how long quarantine release waits for the
	// delivery.
	releaseWait time.Duration
	// tlsIssuer, when set, replaces the client of the ACME issuer.
	tlsIssuer secrets.TLSIssuer
	// webRoutes, when set, replaces the routes of the web pages.
	webRoutes []webapi.Route
}

func newRootCmd(o options) *cobra.Command {
	root := &cobra.Command{
		Use:           "nuntius",
		Short:         "Nuntius: service and command-line tool",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(
		newServeCmd(o),
		newMigrateCmd(o),
		newHealthcheckCmd(),
		newStatusCmd(o),
		newAdminCmd(o),
		newWebCmd(o),
		newGroupCmd(o),
		newDomainCmd(o),
		newAliasDomainCmd(o),
		newMailboxCmd(o),
		newAliasCmd(o),
		newSendAsCmd(o),
		newDKIMCmd(o),
		newSendingLimitCmd(o),
		newTrustedSenderCmd(o),
		newBanCmd(o),
		newQuarantineCmd(o),
		newSRSCmd(o),
		newServerCmd(o),
		newSecretsCmd(o),
		newTLSCmd(o),
		newGateCmd(o),
		newEdgeCmd(o),
		newACMEResponderCmd(o),
		newAgentCmd(o),
	)
	setUsageErrors(root)
	return root
}

// newLogger is the text logger on w at level.
func newLogger(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level}))
}
