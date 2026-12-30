package pki

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/store"
)

// ErrForbidden is the refusal of AuthorizeClient and CheckClient.
var ErrForbidden = errors.New("the client is not authorized")

// AuthorizeClient checks, behind the control gate and against the database, the
// certificate that the gate has verified: its anchor, its purpose, the current
// list, and that its server has joined and is not removed. It returns the server,
// locked until tx ends. anchor is that of the purpose.
func AuthorizeClient(ctx context.Context, tx *store.PKITx, leaf *x509.Certificate, anchor *Anchor, purpose Purpose, now func() time.Time) (store.Server, error) {
	return authorizeClient(ctx, tx, tx.LockServerID, leaf, anchor, purpose, now)
}

// CheckClient is AuthorizeClient without the lock, for a caller that ends tx
// before it acts. It writes nothing and waits for nobody. A removal, a revocation
// or a lost role that was committed before the check is always seen, and one that is
// committed during it is as if it came just after: the lock would end there as well.
func CheckClient(ctx context.Context, tx *store.PKITx, leaf *x509.Certificate, anchor *Anchor, purpose Purpose, now func() time.Time) (store.Server, error) {
	return authorizeClient(ctx, tx, tx.ServerByID, leaf, anchor, purpose, now)
}

func authorizeClient(ctx context.Context, tx *store.PKITx, server func(context.Context, int64) (store.Server, error), leaf *x509.Certificate, anchor *Anchor, purpose Purpose, now func() time.Time) (store.Server, error) {
	id, err := verifyCurrent(ctx, tx, leaf, anchor, purpose, now)
	if err != nil {
		return store.Server{}, err
	}
	sv, err := server(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.Server{}, ErrForbidden
	}
	if err != nil {
		return store.Server{}, err
	}
	// READ COMMITTED rereads the current list after the server. A completed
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
