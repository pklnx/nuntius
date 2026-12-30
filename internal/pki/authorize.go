package pki

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/store"
)

// ErrForbidden is AuthorizeClient's refusal.
var ErrForbidden = errors.New("the client is not authorized")

// AuthorizeClient checks, behind the control gate and against the database, the
// certificate that the gate has verified: its anchor, its purpose, the current
// list, and that its server has joined and is not removed. It returns the server,
// locked until tx ends. anchor is that of the purpose.
func AuthorizeClient(ctx context.Context, tx *store.PKITx, leaf *x509.Certificate, anchor *Anchor, purpose Purpose, now func() time.Time) (store.Server, error) {
	id, err := verifyCurrent(ctx, tx, leaf, anchor, purpose, now)
	if err != nil {
		return store.Server{}, err
	}
	sv, err := tx.LockServerID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.Server{}, ErrForbidden
	}
	if err != nil {
		return store.Server{}, err
	}
	// READ COMMITTED rereads the current list after the row lock. A completed
	// removal or role change cannot be hidden by the first authentication read.
	id, err = verifyCurrent(ctx, tx, leaf, anchor, purpose, now)
	if err != nil || id != sv.ID || sv.JoinedAt == nil || sv.RemovedAt != nil {
		return store.Server{}, ErrForbidden
	}
	return sv, nil
}

func verifyCurrent(ctx context.Context, tx *store.PKITx, leaf *x509.Certificate, anchor *Anchor, purpose Purpose, now func() time.Time) (int64, error) {
	if leaf == nil || anchor == nil {
		return 0, ErrForbidden
	}
	lists, err := tx.AgentCRLs(ctx)
	if err != nil {
		return 0, err
	}
	i := slices.IndexFunc(lists, func(l store.CRLRow) bool { return l.Anchor == string(anchor.Name) })
	if i < 0 {
		return 0, ErrForbidden
	}
	crl, err := VerifyCRL(lists[i].DER, anchor.Cert, nil, now())
	if err != nil {
		return 0, ErrForbidden
	}
	id, err := VerifyClient([]*x509.Certificate{leaf}, anchor.Cert, []Purpose{purpose}, crl, now())
	if err != nil {
		return 0, ErrForbidden
	}
	return id.ServerID, nil
}
