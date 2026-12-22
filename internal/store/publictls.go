package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store/db"
)

// ErrTLSConflict requires preflight against a fresh complete state snapshot.
var ErrTLSConflict = errors.New("public TLS state changed; retry with current configuration")

// TLSProfile is bounded local state. It does not activate a scheduler or egress.
type TLSProfile struct {
	Mode                          string
	Revision, Epoch, Sequence     int64
	Names                         []string
	TermsURL, TermsHash           *string
	AgreedAt                      *time.Time
	ActiveVersion                 *int
	NextDue, RetryAt, AttemptedAt *time.Time
	LastError                     *string
}

// TLSCertificate is immutable public metadata with an exact secret version.
type TLSCertificate struct {
	Version             int
	Chain               []byte
	Names               []string
	Fingerprint, Serial string
	NotBefore, NotAfter time.Time
}

// TLSState is one public snapshot used for preflight and a transaction fence.
// Order is bounded public metadata only; private keys remain sealed references.
type TLSState struct {
	Profile      *TLSProfile
	Edges        []int64
	Certificate  *TLSCertificate
	Order        json.RawMessage
	NextVersion  int
	DeploymentID []byte
}

func readTLS(ctx context.Context, tx pgx.Tx) (TLSState, error) {
	var s TLSState
	p := new(TLSProfile)
	err := tx.QueryRow(ctx, `SELECT mode,revision,epoch,tls_sequence,names,terms_url,terms_sha256,agreed_at,active_version,next_due,retry_at,attempted_at,last_error FROM public_tls_profile`).Scan(&p.Mode, &p.Revision, &p.Epoch, &p.Sequence, &p.Names, &p.TermsURL, &p.TermsHash, &p.AgreedAt, &p.ActiveVersion, &p.NextDue, &p.RetryAt, &p.AttemptedAt, &p.LastError)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return s, err
	}
	if err == nil {
		s.Profile = p
	}
	if err := tx.QueryRow(ctx, `SELECT deployment_id FROM secret_keyring`).Scan(&s.DeploymentID); err != nil {
		return s, err
	}
	edges, err := db.New(tx).PublicTLSEdges(ctx)
	if err != nil {
		return s, err
	}
	if len(edges) > publictls.MaxEdges {
		return s, publictls.ErrInvalid
	}
	s.Edges = edges
	v, err := db.New(tx).PublicTLSNextVersion(ctx, "tls/edge")
	if err != nil {
		return s, err
	}
	s.NextVersion = int(v) + 1
	if s.Profile != nil && p.ActiveVersion != nil {
		c := new(TLSCertificate)
		if err := tx.QueryRow(ctx, `SELECT version,chain_pem,names,fingerprint,serial,not_before,not_after FROM public_tls_certificate WHERE version=$1`, *p.ActiveVersion).Scan(&c.Version, &c.Chain, &c.Names, &c.Fingerprint, &c.Serial, &c.NotBefore, &c.NotAfter); err != nil {
			return s, err
		}
		s.Certificate = c
	}
	err = tx.QueryRow(ctx, `SELECT to_jsonb(o) FROM acme_order o`).Scan(&s.Order)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return s, err
	}
	return s, nil
}

// TLSState reads one consistent bounded snapshot without mutating it.
func (ss *SecretsSession) TLSState(ctx context.Context) (TLSState, error) {
	tx, err := ss.conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return TLSState{}, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	s, err := readTLS(ctx, tx)
	if err != nil {
		return s, err
	}
	return s, tx.Commit(ctx)
}

// OptionalSecret reads exactly the referenced version, never the newest one.
func (ss *SecretsSession) OptionalSecret(ctx context.Context, name string, version int) (SecretRow, error) {
	if version < 1 || version > math.MaxInt32 {
		return SecretRow{}, publictls.ErrInvalid
	}
	r, err := db.New(ss.conn).PublicTLSSecret(ctx, db.PublicTLSSecretParams{Name: name, Version: int32(version)})
	return SecretRow{Name: r.Name, Version: int(r.Version), Public: r.Public, KEKID: r.KekID, Sealed: r.Sealed}, err
}
func tlsEqual(a, b TLSState) bool {
	aa, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(aa, bb)
}

// TLSWrite keeps bootstrap(shared) -> 9801 -> rows on this same connection.
// The callback may perform local bounded validation only: never I/O or waits.
func (ss *SecretsSession) tlsWrite(ctx context.Context, expected TLSState, fn func(pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := ss.conn.BeginTx(ctx, readCommitted)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := db.New(tx)
	if err := q.SetLockTimeout(ctx, "10000ms"); err != nil {
		return err
	}
	if err := lockDesiredState(ctx, q); err != nil {
		return err
	}
	current, err := readTLS(ctx, tx)
	if err != nil {
		return err
	}
	if !tlsEqual(current, expected) {
		return ErrTLSConflict
	}
	if p := current.Profile; p != nil && (p.Sequence == math.MaxInt64 || p.Revision == math.MaxInt64 || p.Epoch == math.MaxInt64) {
		return publictls.ErrInvalid
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := q.PurgeAudit(ctx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func validTLSEdges(ctx context.Context, tx pgx.Tx, edges []int64) error {
	canonical, err := publictls.Edges(edges)
	if err != nil || !slices.Equal(canonical, edges) {
		return publictls.ErrInvalid
	}
	for _, id := range edges {
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT joined_at IS NOT NULL AND removed_at IS NULL AND 'edge'=ANY(roles) FROM servers WHERE id=$1 FOR SHARE`, id).Scan(&valid); err != nil || !valid {
			return publictls.ErrInvalid
		}
	}
	return nil
}
func tlsAudit(ctx context.Context, tx pgx.Tx, action string) error {
	return db.New(tx).InsertAudit(ctx, db.InsertAuditParams{Actor: "cli", Action: action, Object: "public-tls", Details: []byte(`{}`)})
}

// ConfigureTLS atomically retains active material while superseding pending
// work. A changed profile never dirties G or reissues internal CRLs.
func (ss *SecretsSession) ConfigureTLS(ctx context.Context, expected TLSState, p TLSProfile, edges []int64) error {
	return ss.tlsWrite(ctx, expected, func(tx pgx.Tx) error {
		if err := validTLSEdges(ctx, tx, edges); err != nil {
			return err
		}
		if expected.Profile == nil {
			_, err := tx.Exec(ctx, `INSERT INTO public_tls_profile(mode,revision,epoch,tls_sequence,names,terms_url,terms_sha256,agreed_at) VALUES($1,1,1,1,$2,$3,$4,$5)`, p.Mode, p.Names, p.TermsURL, p.TermsHash, p.AgreedAt)
			if err != nil {
				return err
			}
		} else {
			_, err := tx.Exec(ctx, `UPDATE public_tls_profile SET mode=$1,names=$2,terms_url=$3,terms_sha256=$4,agreed_at=$5,revision=revision+1,epoch=epoch+1,tls_sequence=tls_sequence+1,last_error=NULL`, p.Mode, p.Names, p.TermsURL, p.TermsHash, p.AgreedAt)
			if err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM acme_order`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM public_tls_edge WHERE NOT(server_id=ANY($1::bigint[]))`, edges); err != nil {
			return err
		}
		for _, id := range edges {
			if _, err := tx.Exec(ctx, `INSERT INTO public_tls_edge(server_id) VALUES($1) ON CONFLICT DO NOTHING`, id); err != nil {
				return err
			}
		}
		return tlsAudit(ctx, tx, "tls.configure")
	})
}

// TLSImport is a local immutable prepared candidate. Fingerprint binds all
// exact persisted bytes and the full supplied chain's validity interval after
// the producer's deliverability preflight. The interval is not leaf metadata
// and is only used for bounded commit-time validation, never persisted.
type TLSImport struct {
	Certificate           TLSCertificate
	Secret                SecretRow
	ValidFrom, ValidUntil time.Time
}

// Fingerprint binds all exact candidate bytes, including prepared validity.
func (c TLSImport) Fingerprint() [32]byte { b, _ := json.Marshal(c); return sha256.Sum256(b) }

// ImportTLS atomically selects the preflighted candidate after fencing.
func (ss *SecretsSession) ImportTLS(ctx context.Context, expected TLSState, c TLSImport, validated [32]byte, now func() time.Time) error {
	return ss.tlsWrite(ctx, expected, func(tx pgx.Tx) error {
		if expected.Profile == nil || expected.NextVersion > math.MaxInt32 || c.Certificate.Version != expected.NextVersion || c.Secret.Version != expected.NextVersion || c.Secret.Name != "tls/edge" || c.Fingerprint() != validated {
			return publictls.ErrInvalid
		}
		if err := validTLSEdges(ctx, tx, expected.Edges); err != nil {
			return err
		}
		// Sample after all fence and recipient locks, immediately before writes.
		at := now()
		if !c.ValidFrom.Before(c.ValidUntil) || at.Before(c.ValidFrom) || !at.Before(c.ValidUntil) {
			return publictls.ErrInvalid
		}
		if _, err := tx.Exec(ctx, `INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES($1,$2,$3,$4,$5)`, c.Secret.Name, c.Secret.Version, c.Secret.Public, c.Secret.KEKID, c.Secret.Sealed); err != nil {
			return err
		}
		a := c.Certificate
		if _, err := tx.Exec(ctx, `INSERT INTO public_tls_certificate(version,chain_pem,names,fingerprint,serial,not_before,not_after) VALUES($1,$2,$3,$4,$5,$6,$7)`, a.Version, a.Chain, a.Names, a.Fingerprint, a.Serial, a.NotBefore, a.NotAfter); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE public_tls_profile SET mode='imported',active_version=$1,epoch=epoch+1,tls_sequence=tls_sequence+1,next_due=NULL,retry_at=NULL,attempted_at=NULL,last_error=NULL`, a.Version); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM acme_order`); err != nil {
			return err
		}
		return tlsAudit(ctx, tx, "tls.import")
	})
}

// TLSObservations reads at most the configured 64 current observations, never
// arbitrary agent log text. Status owns no state transition.
func (ss *SecretsSession) TLSObservations(ctx context.Context) (string, error) {
	rows, err := ss.conn.Query(ctx, `SELECT e.server_id,s.tls_sequence,s.response_sha256,s.mail_sha256,s.outcome FROM public_tls_edge e LEFT JOIN public_tls_status s ON s.server_id=e.server_id ORDER BY e.server_id LIMIT 65`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	count := 0
	for rows.Next() {
		count++
		if count > publictls.MaxEdges {
			return "", publictls.ErrInvalid
		}
		var id int64
		var seq *int64
		var digest, mail, outcome *string
		if err := rows.Scan(&id, &seq, &digest, &mail, &outcome); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "edge %d", id)
		if seq == nil {
			b.WriteString(" observation none\n")
		} else {
			fmt.Fprintf(&b, " observed_T %d response_sha256 %s outcome %s", *seq, *digest, *outcome)
			if mail != nil {
				fmt.Fprintf(&b, " mail_sha256 %s", *mail)
			}
			b.WriteByte('\n')
		}
	}
	return b.String(), rows.Err()
}
