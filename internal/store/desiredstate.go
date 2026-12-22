package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store/db"
)

// DesiredStateChannel carries wake-up hints; the durable head is authoritative.
const DesiredStateChannel = "nuntius_desired_state"

// ErrDesiredStateOverflow refuses advancement beyond the signed counter range.
var ErrDesiredStateOverflow = errors.New("desired state counter exhausted")

// ErrDesiredStateUnavailable reports a missing, dirty or incompatible source.
var ErrDesiredStateUnavailable = errors.New("desired state unavailable")

func lockDesiredState(ctx context.Context, q *db.Queries) error {
	return q.AdvisoryXactLock(ctx, db.AdvisoryXactLockParams{Class: LockClassDesiredState, Key: 0})
}
func dirtyDesiredState(ctx context.Context, q *db.Queries) error {
	n, err := q.DirtyDesiredState(ctx)
	if err != nil {
		return mapError(err)
	}
	if n != 1 {
		return ErrDesiredStateOverflow
	}
	return q.NotifyDesiredState(ctx)
}

// PublicationTx owns the global source lock. Its callback must not perform pool,
// filesystem, network or password-hashing work. Rows remain stable at READ COMMITTED.
type PublicationTx struct {
	Tx  pgx.Tx
	PKI *PKITx
}

// PublicationTransaction bounds a source-locked transaction to ten seconds.
func (s *Store) PublicationTransaction(ctx context.Context, fn func(context.Context, *PublicationTx) error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, readCommitted)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := db.New(tx)
	if err = q.SetLockTimeout(ctx, "2000ms"); err != nil {
		return mapError(err)
	}
	if err = lockDesiredState(ctx, q); err != nil {
		return mapError(err)
	}
	if err = fn(ctx, &PublicationTx{Tx: tx, PKI: &PKITx{q: q}}); err != nil {
		return mapError(err)
	}
	return mapError(tx.Commit(ctx))
}

// DesiredPublication is the one latest committed source, without hydrated secrets.
type DesiredPublication struct {
	Generation, Revision int64
	DeploymentID         string
	CreatedAt            time.Time
	Schema               int
	Source, Material     []byte
}

// DesiredPublication returns the current clean publication without hydration.
func (s *Store) DesiredPublication(ctx context.Context) (DesiredPublication, error) {
	var p DesiredPublication
	err := s.pool.QueryRow(ctx, `SELECT p.generation,p.source_revision,p.deployment_id,p.created_at,p.schema_version,p.source,p.public_material FROM desired_state_publication p JOIN desired_state_head h ON h.id=p.id WHERE h.generation=p.generation AND h.data_revision=h.published_revision`).Scan(&p.Generation, &p.Revision, &p.DeploymentID, &p.CreatedAt, &p.Schema, &p.Source, &p.Material)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrDesiredStateUnavailable
	}
	return p, err
}

// MasterHash returns the derived cache for exactly version, never a different version.
func (s *Store) MasterHash(ctx context.Context, version int) (string, error) {
	var h string
	err := s.pool.QueryRow(ctx, `SELECT password_hash FROM desired_master_hash WHERE name='store-master' AND version=$1`, version).Scan(&h)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return h, err
}

// InstallMasterHash preserves the first concurrent hash (and its salt). A version
// mismatch refuses installation; hashing itself has already released its leaf lock.
func (s *Store) InstallMasterHash(ctx context.Context, version int, hash string) (string, error) {
	var result string
	err := s.PublicationTransaction(ctx, func(ctx context.Context, t *PublicationTx) error {
		var current int
		if err := t.Tx.QueryRow(ctx, `SELECT max(version) FROM control_secrets WHERE name='store-master'`).Scan(&current); err != nil {
			return err
		}
		if current != version {
			return ErrDesiredStateUnavailable
		}
		if _, err := t.Tx.Exec(ctx, `INSERT INTO desired_master_hash(version,password_hash) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET version=excluded.version,password_hash=excluded.password_hash WHERE desired_master_hash.version <> excluded.version`, version, hash); err != nil {
			return err
		}
		return t.Tx.QueryRow(ctx, `SELECT password_hash FROM desired_master_hash WHERE name='store-master'`).Scan(&result)
	})
	return result, err
}

// ListenDesiredState supplies hints only. Durable head is reread on reconnect.
func (s *Store) ListenDesiredState(ctx context.Context) (*CRLListener, error) {
	pc, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn := pc.Hijack()
	if _, err = conn.Exec(ctx, "LISTEN "+DesiredStateChannel); err != nil {
		_ = conn.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	return &CRLListener{conn: conn}, nil
}
