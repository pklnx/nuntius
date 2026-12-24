package agentapi

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/store"
)

// activationLimit bounds one activation. It adds to the time of a status
// request, whose answer the agent awaits.
const activationLimit = 3 * time.Second

// The causes of an activation that did not take place, next to those of
// store.ActivateStore. They are fixed: a log line never carries an error text.
const (
	causeBusy        = "busy"         // no free database slot
	causeLockTimeout = "lock_timeout" // one lock was not granted in time
	causeTimeout     = "timeout"      // activationLimit passed
	causeCanceled    = "canceled"     // the agent closed the connection, or control stops
	causeForbidden   = "forbidden"    // the server was removed or lost its role
	causeFailed      = "failed"       // anything else, such as a lost database
)

// passing are the causes that the agent's next report can clear without an
// operator.
var passing = []string{store.ActivationNotCurrent, store.ActivationNotHealthy, store.ActivationAlreadyActive, causeBusy, causeLockTimeout, causeTimeout, causeCanceled}

// activationHooks are barriers for tests; nil in production.
type activationHooks struct {
	// afterObserve runs in the status transaction, after the report is written.
	afterObserve func()
	// before runs after the report is committed, before an activation.
	before func()
	// inside runs in the activation's transaction, after the store's update.
	inside func(context.Context)
	// after gets the cause of every attempt; "" is an activation.
	after func(cause string)
}

// activate sets the joining store of sv active if the committed observation
// still proves that it runs the current publication. It never fails the status
// request: the agent repeats its report, and that is the next attempt.
func (s *Service) activate(ctx context.Context, leaf *x509.Certificate, sv store.Server, reported int64) {
	if s.activation.before != nil {
		s.activation.before()
	}
	generation, cause := s.tryActivate(ctx, leaf)
	if generation == 0 {
		generation = reported
	}
	log := s.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	gate, _ := pki.GateName(sv.Name, "store")
	log = log.With("server", sv.Name, "gate", gate, "generation", generation)
	switch {
	case cause == "":
		log.Info("store activated")
	case slices.Contains(passing, cause):
		log.Info("store not activated", "cause", cause)
	default:
		log.Warn("store not activated", "cause", cause)
	}
	if s.activation.after != nil {
		s.activation.after(cause)
	}
}

// tryActivate is one bounded activation. The transaction of PKIWriteChanged
// takes the desired-state lock first; authorize then locks the servers row and
// checks the certificate again, as if the report arrived now.
func (s *Service) tryActivate(ctx context.Context, leaf *x509.Certificate) (generation int64, cause string) {
	if !take(s.db) {
		return 0, causeBusy
	}
	defer drop(s.db)
	ctx, cancel := context.WithTimeout(ctx, s.activateLimit)
	defer cancel()
	err := s.Store.PKIWriteChanged(ctx, "store.activate", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, bool, error) {
		sv, err := s.authorize(ctx, tx, leaf)
		if err != nil {
			return "", nil, false, err
		}
		if !slices.Contains(sv.Roles, "store") {
			return "", nil, false, errForbidden
		}
		gate, err := pki.GateName(sv.Name, "store")
		if err != nil {
			return "", nil, false, err
		}
		generation, cause, err = tx.ActivateStore(ctx, sv.ID, edgereplica.MaxStores)
		if err != nil || cause != "" {
			return "", nil, false, err
		}
		if s.activation.inside != nil {
			s.activation.inside(ctx)
		}
		return gate, map[string]any{"server": sv.Name, "generation": generation}, true, nil
	})
	switch {
	case err == nil:
		return generation, cause
	case errors.Is(err, store.ErrLockTimeout):
		return 0, causeLockTimeout
	// Before errForbidden: authorize reports its second check as forbidden,
	// also when only the time ran out.
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return 0, causeTimeout
	case ctx.Err() != nil:
		return 0, causeCanceled
	case errors.Is(err, errForbidden):
		return 0, causeForbidden
	default:
		return 0, causeFailed
	}
}
