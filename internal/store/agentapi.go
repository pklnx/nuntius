package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store/db"
)

// AgentTx permits bounded reads and observational status only. Its caller must
// lock and authorize the current server using PKI before selecting/writing rows.
// Unlike a source writer this takes no desired-state lock, audit or notification.
// Setting a store active is a source write: ActivateStore in a transaction of
// its own (PKIWriteChanged), never here.
type AgentTx struct {
	PKI *PKITx
	tx  pgx.Tx
}

// AgentTransaction owns short server locks and releases the pool connection
// before a handler renders or writes its response. No network work in fn.
func (s *Store) AgentTransaction(ctx context.Context, fn func(context.Context, *AgentTx) error) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, readCommitted)
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	q := db.New(tx)
	if err = q.SetLockTimeout(ctx, "2000ms"); err != nil {
		return mapError(err)
	}
	if err = fn(ctx, &AgentTx{PKI: &PKITx{q: q}, tx: tx}); err != nil {
		return mapError(err)
	}
	return mapError(tx.Commit(ctx))
}

// AgentCRLs bounds each DER value in SQL before transferring it to Go. Missing,
// oversized or unexpected lists are refused by the protocol's trust policy.
func (t *PKITx) AgentCRLs(ctx context.Context) ([]CRLRow, error) {
	rows, err := t.q.AgentCRLs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]CRLRow, 0, len(rows))
	for _, r := range rows {
		if len(r.Der) == 0 {
			return nil, ErrDesiredStateUnavailable
		}
		out = append(out, CRLRow{r.Anchor, r.Number, r.ThisUpdate.Time, r.NextUpdate.Time, r.Der})
	}
	if len(out) > 4 {
		return nil, ErrDesiredStateUnavailable
	}
	return out, nil
}

// Publication selects the latest clean committed bytes while authorization is
// locked. Source decoding and role projection happen after the transaction.
func (t *AgentTx) Publication(ctx context.Context) (DesiredPublication, error) {
	var p DesiredPublication
	err := t.tx.QueryRow(ctx, `SELECT p.generation,p.source_revision,p.deployment_id,p.created_at,p.schema_version,p.source,p.public_material FROM desired_state_publication p JOIN desired_state_head h ON h.id=p.id WHERE h.generation=p.generation AND h.data_revision=h.published_revision`).Scan(&p.Generation, &p.Revision, &p.DeploymentID, &p.CreatedAt, &p.Schema, &p.Source, &p.Material)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrDesiredStateUnavailable
	}
	return p, err
}

// CurrentGeneration rereads readiness in the final status transaction. The
// supplied digest must have been derived from these exact immutable bytes.
func (t *AgentTx) CurrentGeneration(ctx context.Context) (int64, error) {
	var n int64
	err := t.tx.QueryRow(ctx, `SELECT generation FROM desired_state_head WHERE id AND generation>0 AND data_revision=published_revision`).Scan(&n)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrDesiredStateUnavailable
	}
	return n, err
}

// CurrentCertificate is the newest still-valid unrevoked leaf for the same key
// and purpose. The policy layer verifies its exact SAN/role before reuse.
func (t *PKITx) CurrentCertificate(ctx context.Context, id int64, purpose string, spki []byte, now time.Time) ([]byte, error) {
	der, err := t.q.AgentCurrentCertificate(ctx, db.AgentCurrentCertificateParams{ServerID: &id, Purpose: purpose, SpkiSha256: spki, AtTime: tstz(now)})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err == nil && len(der) == 0 {
		return nil, ErrDesiredStateUnavailable
	}
	return der, err
}

// StoreJoining tells whether the server has a store that is still joining. It
// takes no lock: it only decides whether an activation is worth an attempt.
func (t *AgentTx) StoreJoining(ctx context.Context, serverID int64) (bool, error) {
	return t.PKI.q.ServerStoreJoining(ctx, serverID)
}

// PKIWriteChanged performs an agent's authenticated source write (issuance,
// store activation) with an idempotent no-change result. A false changed result
// rolls back and produces neither audit nor G.
func (s *Store) PKIWriteChanged(ctx context.Context, action string, fn func(context.Context, *PKITx) (string, map[string]any, bool, error)) error {
	return s.write(ctx, action, func(ctx context.Context, q *db.Queries) (audit, error) {
		object, details, changed, err := fn(ctx, &PKITx{q: q})
		if err != nil {
			return audit{}, err
		}
		if !changed {
			return audit{}, errNoChange
		}
		return audit{object: object, details: details}, nil
	})
}

// AgentObservation is already validated by the closed protocol schema. ServerID
// is the authenticated row identity, never a field from the request body.
type AgentObservation struct {
	ServerID, Generation int64
	Role                 string
	Digest               []byte
	Healthy              bool
	ErrorCode            string
	At                   time.Time
	Components           []AgentComponent
}

// AgentComponent keeps service-local counters distinct from publication G.
type AgentComponent struct {
	Name    string
	Written int64
	Applied *int64
	Counter uint64
	Digest  []byte
	Healthy bool
}

// Observe replaces a bounded role report without source invalidation. The
// server row serializes reports/removal. Counters and known applied/written G
// never regress; equal-counter retries cannot change the installed digest.
// Previously observed components must remain present, including when unhealthy,
// so an incomplete report cannot erase their monotonic history.
func (t *AgentTx) Observe(ctx context.Context, r AgentObservation) error {
	if r.ServerID <= 0 || r.Generation <= 0 || len(r.Components) == 0 || len(r.Components) > 8 {
		return ErrRefused
	}
	tag, err := t.tx.Exec(ctx, `INSERT INTO agent_status(server_id,role,received_at,generation,successful_generation,healthy,error_code,digest)
 VALUES($1,$2,$3,$4,CASE WHEN $5 THEN $4::bigint ELSE NULL END,$5,$6,$7)
 ON CONFLICT(server_id,role) DO UPDATE SET received_at=excluded.received_at,generation=excluded.generation,
 successful_generation=CASE WHEN excluded.healthy THEN excluded.generation ELSE agent_status.successful_generation END,
 healthy=excluded.healthy,error_code=excluded.error_code,digest=excluded.digest
 WHERE agent_status.generation<=excluded.generation`, r.ServerID, r.Role, r.At, r.Generation, r.Healthy, r.ErrorCode, r.Digest)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrRefused
	}
	names := make([]string, 0, len(r.Components))
	for _, c := range r.Components {
		names = append(names, c.Name)
		tag, err = t.tx.Exec(ctx, `INSERT INTO agent_component_status(server_id,role,component,written_generation,applied_generation,local_counter,digest,healthy)
 VALUES($1,$2,$3,$4,$5,$6::numeric,$7,$8)
 ON CONFLICT(server_id,role,component) DO UPDATE SET written_generation=excluded.written_generation,applied_generation=excluded.applied_generation,local_counter=excluded.local_counter,digest=excluded.digest,healthy=excluded.healthy
 WHERE agent_component_status.written_generation<=excluded.written_generation
 AND (agent_component_status.applied_generation IS NULL OR agent_component_status.applied_generation<=excluded.applied_generation)
 AND agent_component_status.local_counter<=excluded.local_counter
 AND (agent_component_status.local_counter<excluded.local_counter OR agent_component_status.digest=excluded.digest)`, r.ServerID, r.Role, c.Name, c.Written, c.Applied, strconv.FormatUint(c.Counter, 10), c.Digest, c.Healthy)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrRefused
		}
	}
	var omitted bool
	if err := t.tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agent_component_status WHERE server_id=$1 AND role=$2 AND NOT(component=ANY($3::text[])))`, r.ServerID, r.Role, names).Scan(&omitted); err != nil {
		return err
	}
	if omitted {
		return ErrRefused
	}
	return nil
}

// AgentRelease is the release that a server's agent last named. A server with a
// release that control does not support gets no change until its update.
type AgentRelease struct {
	Release    string
	Compatible bool
	SeenAt     time.Time
}

// RecordRelease stores the release of a server that the caller has authorized
// in this transaction. It is no source data, so nothing is published.
func (t *AgentTx) RecordRelease(ctx context.Context, serverID int64, r AgentRelease) error {
	return t.PKI.q.RecordAgentRelease(ctx, db.RecordAgentReleaseParams{ServerID: serverID, Release: r.Release, Compatible: r.Compatible, SeenAt: tstz(r.SeenAt)})
}

// AgentReleases are the known releases by server id.
func (s *Store) AgentReleases(ctx context.Context) (map[int64]AgentRelease, error) {
	rows, err := db.New(s.pool).ListAgentReleases(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]AgentRelease, len(rows))
	for _, r := range rows {
		out[r.ServerID] = AgentRelease{Release: r.Release, Compatible: r.Compatible, SeenAt: r.SeenAt.Time}
	}
	return out, nil
}

// OutdatedServer is a joined server whose release control does not support.
type OutdatedServer struct{ Name, Release string }

// OutdatedServers lists them by name.
func (s *Store) OutdatedServers(ctx context.Context) ([]OutdatedServer, error) {
	rows, err := db.New(s.pool).OutdatedServers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]OutdatedServer, 0, len(rows))
	for _, r := range rows {
		out = append(out, OutdatedServer{Name: r.Name, Release: r.Release})
	}
	return out, nil
}
