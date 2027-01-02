package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/pklnx/nuntius/internal/agentapi"
	"github.com/pklnx/nuntius/internal/config"
	"github.com/pklnx/nuntius/internal/controlgate"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/quarantine"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/server"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/webapi"
)

func newServeCmd(o options) *cobra.Command {
	var listen string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Apply pending migrations, then serve HTTP (health endpoint /healthz)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := config.Load(os.Getenv)
			if cmd.Flags().Changed("listen") {
				cfg.Listen = listen
			}
			return runServe(cmd.Context(), cfg, cmd.ErrOrStderr(), o)
		},
	}
	cmd.Flags().StringVar(&listen, "listen", "", "listen address host:port (default $"+config.EnvListen+" or "+config.DefaultListen+")")
	return cmd
}

// runServe opens the store, applies the pending migrations under the
// migration lock, creates or loads the control secrets (bootstrapSecrets)
// and then serves until ctx is cancelled. The listener opens only after
// both: when the migrations fail, also when the migration lock is not free
// in time, or the bootstrap fails other than by a locked state, it returns
// the error and never listens. It logs to logw and never logs the database
// URL.
func runServe(ctx context.Context, cfg config.Config, logw io.Writer, o options) (retErr error) {
	level, err := config.ParseLogLevel(cfg.LogLevel)
	if err != nil {
		return err
	}
	if err := config.CheckListen(cfg.Listen); err != nil {
		return err
	}
	bind, peers, err := cfg.AgentAddresses()
	if err != nil {
		return err
	}
	dbURL, err := cfg.RequireDatabaseURL()
	if err != nil {
		return err
	}
	log := newLogger(logw, level)
	issuer, err := tlsIssuer(cfg, o)
	if err != nil {
		return err
	}

	st, err := store.Open(ctx, dbURL, append([]store.Option{store.ForMigrations()}, o.storeOptions...)...)
	if err != nil {
		return err
	}
	defer st.Close()
	applied, err := st.Migrate(ctx)
	if err != nil {
		if errors.Is(err, store.ErrMigrationLock) {
			log.Error("migration lock not acquired; not serving", "lock_id", store.MigrationLockID, "err", err)
		}
		return fmt.Errorf("migrate: %w", err)
	}
	for _, m := range applied {
		log.Info("applied migration", "migration", m)
	}
	storeMailName(ctx, st, cfg.MailName, log)
	kr, srvOpts, err := bootstrapSecrets(ctx, st, cfg, log)
	if err != nil {
		return fmt.Errorf("control secrets: %w", err)
	}

	// Refused mails go when they are due, also while the secrets are locked.
	cleaner, stopCleaner, err := startCleaner(ctx, dbURL, cmp.Or(o.cleanInterval, quarantine.Interval), log)
	if err != nil {
		return err
	}
	defer stopCleaner()

	// The gate writer (#96 CD34, C11): before serve listens, the lists
	// exist and the control gate's bundle is current; then one goroutine
	// keeps it so. Locked secrets have no anchors, so nothing is written.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	writerDone := make(chan struct{})
	close(writerDone)
	if kr != nil {
		if err := st.AlignTLSContent(ctx); err != nil {
			return fmt.Errorf("public TLS: %w", err)
		}
		w := &controlgate.Writer{Store: st, Anchors: kr, Dir: cfg.ControlGateDir, Log: log}
		if err := w.Start(ctx); err != nil {
			return err
		}
		mesh, err := parsePrefixes(cfg.MeshPrefixes)
		if err != nil {
			return err
		}
		edge, err := parsePrefixes(cfg.EdgePrivatePrefixes)
		if err != nil {
			return err
		}
		publisherStore, err := store.Open(ctx, dbURL, store.WithMaxConnections(1), store.WithLockTimeout(2*time.Second))
		if err != nil {
			return err
		}
		defer publisherStore.Close()
		notificationStore, err := store.Open(ctx, dbURL, store.WithMaxConnections(1))
		if err != nil {
			return err
		}
		defer notificationStore.Close()
		publisher := &desiredstate.Publisher{Store: publisherStore, Notifications: notificationStore, Keyring: kr, Mesh: mesh, EdgePrivate: edge, Log: log}
		if _, err := publisher.Publish(ctx, time.Now()); err != nil {
			log.Warn("desired state not ready", "code", "publication_invalid")
		}
		w.PublicationManaged = true
		publisherDone := make(chan struct{})
		go func() { defer close(publisherDone); _ = publisher.Run(ctx, nil, log) }()
		defer func() { cancel(); <-publisherDone }()
		if issuer != nil {
			workerStore, err := store.Open(ctx, dbURL, store.WithMaxConnections(1))
			if err != nil {
				return err
			}
			defer workerStore.Close()
			worker := &secrets.TLSWorker{Store: workerStore, Keyring: kr, Issuer: issuer, Log: log}
			workerDone := make(chan struct{})
			go func() { defer close(workerDone); worker.Run(ctx) }()
			defer func() { cancel(); <-workerDone }()
			log.Info("ACME worker started")
		}
		ticks := o.gateTicks
		if ticks == nil {
			t := time.NewTicker(controlgate.TickInterval)
			defer t.Stop()
			ticks = t.C
		}
		writerDone = make(chan struct{})
		go func() {
			defer close(writerDone)
			_ = w.Run(ctx, ticks)
		}()
	}
	defer func() { cancel(); <-writerDone }()

	// Refused mail comes in only with the key: a copy without it is not possible.
	if len(bind) > 0 && kr != nil {
		stop, err := startIntake(ctx, cancel, dbURL, kr, cleaner, bind, peers, log)
		if err != nil {
			return err
		}
		defer func() {
			if e := stop(); e != nil && retErr == nil {
				retErr = e
			}
		}()
	}

	// The web pages need the key of the TOTP secrets.
	if cfg.WebSocketDir != "" && kr != nil {
		stop, err := startWebAPI(ctx, cancel, dbURL, kr, cfg.WebSocketDir, o.webRoutes, log)
		if err != nil {
			return err
		}
		defer func() {
			if e := stop(); e != nil && retErr == nil {
				retErr = e
			}
		}()
	}

	var apiResult chan error
	if len(bind) > 0 {
		apiStore, err := store.Open(ctx, dbURL, store.WithMaxConnections(4), store.WithLockTimeout(2*time.Second), store.WithAuditActor("agent-api"))
		if err != nil {
			return err
		}
		defer apiStore.Close()
		api, err := agentapi.New(apiStore, kr, version)
		if err != nil {
			return err
		}
		api.Log = log
		done, err := api.Start(ctx, bind, peers)
		if err != nil {
			return err
		}
		apiResult = make(chan error, 1)
		go func() {
			e := <-done
			if e != nil {
				log.Error("agent API stopped", "code", "listener_failed")
			}
			apiResult <- e
			cancel()
		}()
		defer func() {
			cancel()
			if e := <-apiResult; e != nil && retErr == nil {
				retErr = errors.New("agent API listener failed")
			}
		}()
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return err
	}
	log.Info("listening", "addr", ln.Addr().String())
	if o.ready != nil {
		o.ready(ln.Addr())
	}
	return server.New(st, log, srvOpts...).Serve(ctx, ln)
}

// startCleaner starts the clean-up of refused mails on a connection of its own,
// because a VACUUM can take a while. stop ends it and waits for it.
func startCleaner(ctx context.Context, dbURL string, interval time.Duration, log *slog.Logger) (c *quarantine.Cleaner, stop func(), err error) {
	st, err := store.Open(ctx, dbURL, store.WithMaxConnections(1), store.WithAuditActor("clean-up"))
	if err != nil {
		return nil, nil, err
	}
	c = quarantine.NewCleaner(st, log)
	if err := c.Start(ctx); err != nil {
		st.Close()
		return nil, nil, fmt.Errorf("unfinished copies of refused mails: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	ticker := time.NewTicker(interval)
	done := make(chan struct{})
	go func() { defer close(done); c.Run(ctx, ticker.C) }()
	return c, func() { cancel(); <-done; ticker.Stop(); st.Close() }, nil
}

// startIntake takes the copies of refused mail from the filters on database
// connections of its own. If it fails later, it ends serve with cancel. stop ends
// it, waits for the uploads and gives its error.
func startIntake(ctx context.Context, cancel func(), dbURL string, kr *secrets.Keyring, cleaner *quarantine.Cleaner, bind, peers []netip.Addr, log *slog.Logger) (stop func() error, err error) {
	st, err := store.Open(ctx, dbURL, store.WithMaxConnections(quarantine.Uploads), store.WithLockTimeout(quarantine.LockWait), store.WithAuditActor("quarantine"))
	if err != nil {
		return nil, err
	}
	keeper := &quarantine.Keeper{Store: st, Key: kr.Quarantine(), Limits: quarantine.Limits, Log: log, Now: time.Now, Cleaner: cleaner}
	done, err := (&quarantine.Intake{Keeper: keeper, Store: st, Keys: kr}).Start(ctx, bind, peers)
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("the listener for refused mail: %w", err)
	}
	result := make(chan error, 1)
	go func() {
		err := <-done
		if err != nil {
			log.Error("the listener for refused mail stopped", "err", err)
			err = errors.New("the listener for refused mail failed")
		}
		result <- err
		cancel()
	}()
	return func() error { cancel(); defer st.Close(); return <-result }, nil
}

// startWebAPI offers the API of the web pages in dir, on database connections of its
// own: a flood of logins takes none from the agents and the health check. Like
// startIntake it ends serve with cancel if it fails later, and stop gives the error.
func startWebAPI(ctx context.Context, cancel func(), dbURL string, kr *secrets.Keyring, dir string, routes []webapi.Route, log *slog.Logger) (stop func() error, err error) {
	if routes == nil {
		routes = webapi.Routes()
	}
	st, err := store.Open(ctx, dbURL, store.WithMaxConnections(4), store.WithLockTimeout(2*time.Second), store.WithAuditActor("web-api"))
	if err != nil {
		return nil, err
	}
	api, err := webapi.New(st, kr.TOTP(), routes, log)
	if err != nil {
		st.Close()
		return nil, err
	}
	done, err := api.Start(ctx, dir)
	if err != nil {
		st.Close()
		return nil, err
	}
	result := make(chan error, 1)
	go func() {
		err := <-done
		if err != nil {
			log.Error("the API of the web pages stopped", "err", err)
			err = errors.New("the API of the web pages failed")
		}
		result <- err
		cancel()
	}()
	log.Info("the API of the web pages listens", "dir", dir)
	return func() error { cancel(); defer st.Close(); return <-result }, nil
}

// storeMailName stores the mail name of the environment. An empty or a wrong one
// leaves the stored name in place, and serve goes on: mail does not depend on it.
func storeMailName(ctx context.Context, st *store.Store, raw string, log *slog.Logger) {
	kept := func() string {
		m, err := st.MailSettings(ctx)
		if err != nil || m.MailName == "" {
			return "none"
		}
		return m.MailName
	}
	if raw == "" {
		if name := kept(); name != "none" {
			log.Warn(config.EnvMailName+" is empty: the stored mail name stays", "mail_name", name)
		}
		return
	}
	name := lowerASCII(raw)
	if !isDomain(name) {
		log.Error(config.EnvMailName+" is not a DNS name of two or more labels: the stored mail name stays; correct NUNTIUS_HOSTNAME in .env and start nuntius again", "value", raw, "mail_name", kept())
		return
	}
	old, err := st.SetMailName(ctx, name)
	switch {
	case err != nil:
		log.Error("the mail name was not stored: the one before stays", "value", name, "mail_name", kept(), "err", err)
	case old == "":
		log.Info("mail name stored", "mail_name", name)
	case old != name:
		log.Warn(fmt.Sprintf("the mail name changes from %s to %s: notices for forwards of the last 21 days do not come back", old, name))
	}
}

// kekWarning is the warning of CD28.
func kekWarning(kekFile string) string {
	return "the key-encryption key is " + kekFile + " on the volume nuntius-kek. " +
		"Losing it loses all mail (the mail_crypt key is sealed under it) and every certificate. " +
		"It is not in a database dump. " +
		"Run `./nuntius secrets export` now and keep the export and its passphrase apart from this server."
}

// bootstrapSecrets creates the control secrets at the first start and
// loads them at every later one (#96, CD6–CD8). It logs the first-start
// warning, and repeats it at every start while the secrets were never
// exported (CD28). A locked state (a missing or wrong KEK, for example) is
// logged once as an ERROR and gives the server option that makes /healthz
// answer 503 "secrets unavailable": serve stays up, so that commands can
// still run in its container. Any other error stops serve before it
// listens. It returns the keyring, nil when locked.
func bootstrapSecrets(ctx context.Context, st *store.Store, cfg config.Config, log *slog.Logger) (*secrets.Keyring, []server.Option, error) {
	res, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: cfg.KEKFile})
	var lockedErr *secrets.LockedError
	if errors.As(err, &lockedErr) {
		log.Error("control secrets locked: serving /healthz as 503 secrets unavailable until this is fixed and nuntius restarted", "err", lockedErr.Error())
		return nil, []server.Option{server.SecretsUnavailable()}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	kr := res.Keyring
	switch {
	case res.Created:
		log.Warn("control secrets created: "+kekWarning(cfg.KEKFile), "kek_id", kr.KEKID().String())
	case !kr.Exported():
		log.Warn("control secrets never exported: "+kekWarning(cfg.KEKFile), "kek_id", kr.KEKID().String())
	default:
		log.Info("control secrets loaded", "kek_id", kr.KEKID().String())
	}
	return kr, nil, nil
}
