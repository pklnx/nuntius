package store

import (
	"context"

	"github.com/pklnx/nuntius/internal/store/db"
)

// The fixed causes for which ActivateStore refuses.
const (
	// ActivationStoreRows: the server does not have exactly one store.
	ActivationStoreRows = "store_rows"
	// ActivationAlreadyActive: the store is active already.
	ActivationAlreadyActive = "already_active"
	// ActivationNoRoute: the store has no egress port or no gate address.
	ActivationNoRoute = "no_route"
	// ActivationNotCurrent: the source changed after the last publication.
	ActivationNotCurrent = "not_current"
	// ActivationNotHealthy: the stored report is not healthy at the published G.
	ActivationNotHealthy = "not_healthy"
	// ActivationComponentMissing: the store gate or Dovecot is not healthy, or
	// has not applied the published G.
	ActivationComponentMissing = "component_missing"
	// ActivationStoreLimit: a publication cannot carry one more active store.
	ActivationStoreLimit = "store_limit"
)

// ActivateStore sets the joining store of a server to active, if the last
// accepted report proves that it runs the current publication, and returns that
// G. Otherwise it returns the fixed cause and changes nothing. maxActive is the number of
// active stores a publication can carry.
//
// It belongs into a PKIWriteChanged callback, whose transaction holds the
// desired-state lock, after the caller has locked and authorized the server.
// Each query has a snapshot of its own, taken after those locks were granted.
// A report does not take the desired-state lock, but it needs the server row,
// so what is read here is still true at the commit.
func (t *PKITx) ActivateStore(ctx context.Context, serverID, maxActive int64) (generation int64, cause string, err error) {
	rows, err := t.q.LockServerStores(ctx, serverID)
	if err != nil {
		return 0, "", err
	}
	if len(rows) != 1 {
		return 0, ActivationStoreRows, nil
	}
	r := rows[0]
	if r.State != StoreJoining {
		return 0, ActivationAlreadyActive, nil
	}
	if r.EgressPort == nil || r.GateIpv4 == nil && r.GateIpv6 == nil {
		return 0, ActivationNoRoute, nil
	}
	e, err := t.q.StoreActivationEvidence(ctx, serverID)
	switch {
	case err != nil:
		return 0, "", err
	case !e.Current:
		return 0, ActivationNotCurrent, nil
	case !e.Healthy:
		return 0, ActivationNotHealthy, nil
	case e.Components != 2:
		return 0, ActivationComponentMissing, nil
	case e.ActiveStores >= maxActive:
		return 0, ActivationStoreLimit, nil
	}
	n, err := t.q.SetStoreState(ctx, db.SetStoreStateParams{GateName: r.GateName, State: StoreActive})
	if err != nil {
		return 0, "", err
	}
	if n != 1 {
		return 0, ActivationStoreRows, nil
	}
	return e.Generation, "", nil
}
