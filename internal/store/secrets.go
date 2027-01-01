package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store/db"
)

// KeyringRow is the single row of secret_keyring.
type KeyringRow struct {
	KEKID        []byte
	DeploymentID []byte
	CreatedAt    time.Time
	// LastExportAt is nil until the first `secrets export`.
	LastExportAt *time.Time
}

// SecretRow is one row of control_secrets: a sealed secret. Sealed is
// ciphertext only; Public is the secret's public part (a certificate or a
// public key in DER), nil for a secret without one.
type SecretRow struct {
	Name    string
	Version int
	Public  []byte
	KEKID   []byte
	Sealed  []byte
}

// SecretsSession is a connection of its own that holds the bootstrap lock
// (LockClassBootstrap) as a session lock, exclusive or shared, until Close.
// It is taken out of the store's pool, so the lock lives exactly as long as
// the session: Close unlocks and closes the connection, and a process that
// dies loses the lock with its connection.
type SecretsSession struct {
	conn *pgx.Conn
	// actor is the audit_log actor of its writes, from the store that opened it.
	actor string
}

// LockSecrets opens a SecretsSession: a dedicated connection that takes
// the bootstrap lock, exclusively (serve's bootstrap) or shared (commands
// that only read the secrets), waiting at most lockTimeout. When the wait
// runs out, the error wraps ErrLockTimeout.
func (s *Store) LockSecrets(ctx context.Context, exclusive bool, lockTimeout time.Duration) (*SecretsSession, error) {
	pc, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("connect for the bootstrap lock: %w", err)
	}
	conn := pc.Hijack()
	fail := func(err error) (*SecretsSession, error) {
		_ = conn.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	ms := lockTimeout.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	if _, err := conn.Exec(ctx, "SELECT set_config('lock_timeout', $1, false)", fmt.Sprintf("%dms", ms)); err != nil {
		return fail(fmt.Errorf("set lock_timeout: %w", err))
	}
	fn := "pg_advisory_lock_shared"
	if exclusive {
		fn = "pg_advisory_lock"
	}
	if _, err := conn.Exec(ctx, "SELECT "+fn+"($1, 0)", LockClassBootstrap); err != nil {
		return fail(fmt.Errorf("take the bootstrap lock (PostgreSQL advisory lock %d, 0): %w", LockClassBootstrap, lockTimeoutErr(err)))
	}
	// The statements under the lock run without a lock timeout of their
	// own.
	if _, err := conn.Exec(ctx, "SELECT set_config('lock_timeout', '0', false)"); err != nil {
		return fail(fmt.Errorf("reset lock_timeout: %w", err))
	}
	return &SecretsSession{conn: conn, actor: s.actor}, nil
}

// Close releases the bootstrap lock and closes the session's connection.
// The lock is released by the close even when the unlock fails.
func (ss *SecretsSession) Close(ctx context.Context) {
	ctx = context.WithoutCancel(ctx)
	_, _ = ss.conn.Exec(ctx, "SELECT pg_advisory_unlock_all()")
	_ = ss.conn.Close(ctx)
}

// Keyring returns the keyring row, or nil when there is none (no secrets
// yet).
func (ss *SecretsSession) Keyring(ctx context.Context) (*KeyringRow, error) {
	var k KeyringRow
	err := ss.conn.QueryRow(ctx,
		`SELECT kek_id, deployment_id, created_at, last_export_at FROM secret_keyring`).
		Scan(&k.KEKID, &k.DeploymentID, &k.CreatedAt, &k.LastExportAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the keyring: %w", err)
	}
	return &k, nil
}

// Secrets returns exactly the six base names, selected explicitly in SQL.
// Unknown purposes remain a refusal rather than disappearing from the view. The
// DKIM and SRS keys are known, but not part of it: they change while serve runs.
func (ss *SecretsSession) Secrets(ctx context.Context) ([]SecretRow, error) {
	var unknown bool
	if err := ss.conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM control_secrets WHERE name NOT IN ('anchor/agent','anchor/groupware-client','anchor/service','anchor/store-client','mail-crypt','store-master','acme/account','acme/challenge','tls/edge','srs') AND name !~ '^dkim/[1-9][0-9]{0,18}$')`).Scan(&unknown); err != nil {
		return nil, err
	}
	if unknown {
		return nil, errors.New("unknown control secret purpose")
	}
	rows, err := ss.conn.Query(ctx,
		`SELECT DISTINCT ON (name) name, version,
    CASE WHEN COALESCE(octet_length(public),0)<=65536 THEN public END, kek_id,
    CASE WHEN COALESCE(octet_length(public),0)<=65536 AND octet_length(sealed)<=65536 THEN sealed END
     FROM control_secrets WHERE name IN ('anchor/agent','anchor/groupware-client','anchor/service','anchor/store-client','mail-crypt','store-master') ORDER BY name, version DESC`)
	if err != nil {
		return nil, fmt.Errorf("read the control secrets: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (SecretRow, error) {
		var s SecretRow
		err := r.Scan(&s.Name, &s.Version, &s.Public, &s.KEKID, &s.Sealed)
		return s, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the control secrets: %w", err)
	}
	return out, nil
}

// WalkSecrets reads immutable history in bounded pages from one consistent
// snapshot. Size admission happens in SQL before a bytea reaches the driver.
func (ss *SecretsSession) WalkSecrets(ctx context.Context, visit func(SecretRow) error) error {
	tx, err := ss.conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	name, version := "", 0
	for {
		rows, err := tx.Query(ctx, `SELECT name,version,
   CASE WHEN COALESCE(octet_length(public),0)<=65536 AND octet_length(sealed)<=65536 THEN public END,
   kek_id,
   CASE WHEN COALESCE(octet_length(public),0)<=65536 AND octet_length(sealed)<=65536 THEN sealed END
   FROM control_secrets WHERE (name,version)>($1,$2) ORDER BY name,version LIMIT 16`, name, version)
		if err != nil {
			return err
		}
		count := 0
		for rows.Next() {
			var r SecretRow
			if err := rows.Scan(&r.Name, &r.Version, &r.Public, &r.KEKID, &r.Sealed); err != nil {
				rows.Close()
				return err
			}
			if r.Sealed == nil {
				rows.Close()
				return errors.New("secret history exceeds export bound")
			}
			if err := visit(r); err != nil {
				rows.Close()
				return err
			}
			name, version = r.Name, r.Version
			count++
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if count < 16 {
			return tx.Commit(ctx)
		}
	}
}

// AllSecrets is retained for bounded callers. Export uses WalkSecrets to admit
// exact serialized bytes before accumulating history.
func (ss *SecretsSession) AllSecrets(ctx context.Context) ([]SecretRow, error) {
	var out []SecretRow
	total := 0
	err := ss.WalkSecrets(ctx, func(r SecretRow) error {
		total += len(r.Name) + len(r.Public) + len(r.KEKID) + len(r.Sealed) + 64
		if total > 704*1024 {
			return errors.New("secret history exceeds export bound")
		}
		out = append(out, r)
		return nil
	})
	return out, err
}

// SetLastExport sets the keyring's last_export_at to at (`secrets export`,
// #96 CD25).
func (ss *SecretsSession) SetLastExport(ctx context.Context, at time.Time) error {
	tag, err := ss.conn.Exec(ctx, `UPDATE secret_keyring SET last_export_at = $1`, at)
	if err != nil {
		return fmt.Errorf("record the export: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return errors.New("record the export: no keyring row")
	}
	return nil
}

// CreateSecrets inserts the keyring row and the sealed secrets in one
// transaction. beforeCommit, when not nil, runs inside the transaction
// right before the commit; its error rolls everything back (a test seam
// for a crash before the commit).
func (ss *SecretsSession) CreateSecrets(ctx context.Context, k KeyringRow, secrets []SecretRow, beforeCommit func() error) error {
	tx, err := ss.conn.BeginTx(ctx, readCommitted)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := db.New(tx)
	if err := lockDesiredState(ctx, q); err != nil {
		return mapError(err)
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO secret_keyring (kek_id, deployment_id) VALUES ($1, $2)`,
		k.KEKID, k.DeploymentID); err != nil {
		return fmt.Errorf("insert the keyring: %w", err)
	}
	for _, s := range secrets {
		if _, err := tx.Exec(ctx,
			`INSERT INTO control_secrets (name, version, public, kek_id, sealed) VALUES ($1, $2, $3, $4, $5)`,
			s.Name, s.Version, s.Public, s.KEKID, s.Sealed); err != nil {
			return fmt.Errorf("insert the control secret %s: %w", s.Name, err)
		}
	}
	if err := dirtyDesiredState(ctx, q); err != nil {
		return err
	}
	if beforeCommit != nil {
		if err := beforeCommit(); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit the control secrets: %w", err)
	}
	return nil
}

// OptionalSecrets reads at most the three typed latest keys. SQL bounds these
// fields before driver allocation; exact selected reads remain separate.
func (ss *SecretsSession) OptionalSecrets(ctx context.Context) ([]SecretRow, error) {
	rows, err := ss.conn.Query(ctx, `SELECT DISTINCT ON(name) name,version,public,kek_id,sealed FROM control_secrets WHERE name IN ('acme/account','acme/challenge','tls/edge') ORDER BY name,version DESC LIMIT 3`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (SecretRow, error) {
		var s SecretRow
		err := r.Scan(&s.Name, &s.Version, &s.Public, &s.KEKID, &s.Sealed)
		return s, err
	})
}
