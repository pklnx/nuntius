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
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store/db"
)

// ErrTLSDropEdge refuses to leave out an edge that still exists: without its
// certificate it offers no login any more, so the operator must name it.
var ErrTLSDropEdge = errors.New("an assigned edge would lose its certificate; name it with --drop-edge")

// ErrTLSConflict requires preflight against a fresh complete state snapshot.
var ErrTLSConflict = errors.New("public TLS state changed; retry with current configuration")

// TLSProfile is bounded local state. It does not activate a scheduler or egress.
type TLSProfile struct {
	Mode                          string
	Revision, Epoch, Sequence     int64
	Names                         []string
	ContentVersion                int
	TermsURL                      *string
	AgreedAt                      *time.Time
	ActiveVersion                 *int
	NextDue, RetryAt, AttemptedAt *time.Time
	// Failures counts the ACME worker's failed tries in a row. LastErrorName and
	// LastProblem say more about LastError.
	Failures                              int
	LastError, LastErrorName, LastProblem *string
	// LastIssuedAt and LastIssuedNames are the issuance budget: when the issuer
	// last gave a certificate, and for which names.
	LastIssuedAt    *time.Time
	LastIssuedNames []string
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
	Profile *TLSProfile
	// Edges are assigned and Dropped lost their certificate by an operator's
	// word. Removed servers are in neither.
	Edges, Dropped []int64
	// DropSequences has the T of each drop, in the order of Dropped.
	DropSequences []int64
	Certificate   *TLSCertificate
	Order         json.RawMessage
	// Account is nil until an operator agreed to the issuer's terms.
	Account *TLSAccount
	// NextVersion is for the next mail key. UnusedVersion is the newest mail key
	// when no certificate was ever selected for it, else 0; a key of that version
	// exists for the challenge too, because only an order leaves one behind.
	NextVersion   int
	UnusedVersion int
	DeploymentID  []byte
}

// TLSAccount is the account at the ACME issuer; its key is sealed.
type TLSAccount struct {
	URL        string
	KeyVersion int
}

func readTLS(ctx context.Context, tx pgx.Tx) (TLSState, error) {
	var s TLSState
	p := new(TLSProfile)
	err := tx.QueryRow(ctx, `SELECT mode,revision,epoch,tls_sequence,names,content_version,terms_url,agreed_at,active_version,next_due,retry_at,attempted_at,last_error,failures,last_error_name,last_problem,last_issued_at,last_issued_names FROM public_tls_profile`).Scan(&p.Mode, &p.Revision, &p.Epoch, &p.Sequence, &p.Names, &p.ContentVersion, &p.TermsURL, &p.AgreedAt, &p.ActiveVersion, &p.NextDue, &p.RetryAt, &p.AttemptedAt, &p.LastError, &p.Failures, &p.LastErrorName, &p.LastProblem, &p.LastIssuedAt, &p.LastIssuedNames)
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
	dropped, err := db.New(tx).PublicTLSDroppedEdges(ctx)
	if err != nil {
		return s, err
	}
	if len(edges) > publictls.MaxEdges || len(dropped) > publictls.MaxEdges {
		return s, publictls.ErrInvalid
	}
	s.Edges = edges
	for _, d := range dropped {
		s.Dropped, s.DropSequences = append(s.Dropped, d.ServerID), append(s.DropSequences, d.DroppedSequence)
	}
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
	a := new(TLSAccount)
	err = tx.QueryRow(ctx, `SELECT kid,secret_version FROM acme_account`).Scan(&a.URL, &a.KeyVersion)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return s, err
	}
	if err == nil {
		s.Account = a
	}
	err = tx.QueryRow(ctx, `SELECT version FROM control_secrets s WHERE name='tls/edge' AND version=$1 AND NOT EXISTS(SELECT 1 FROM public_tls_certificate c WHERE c.version=s.version)`, s.NextVersion-1).Scan(&s.UnusedVersion)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return s, err
	}
	return s, nil
}

// TLSChallenge is the public part of the open order's challenge.
type TLSChallenge struct {
	// KeyVersion selects the sealed acme/challenge key.
	KeyVersion int
	publictls.Challenge
}

// Challenge is what the open order wants delivered, nil for nothing. Its
// deadline is delivered and not judged here: an answer that changed with the
// clock alone would change its content ID without a new T.
func (s TLSState) Challenge() (*TLSChallenge, error) {
	if len(s.Order) == 0 {
		return nil, nil
	}
	var o struct {
		Epoch      int64                            `json:"epoch"`
		KeyVersion int                              `json:"challenge_version"`
		Deadline   time.Time                        `json:"deadline"`
		Challenges []publictls.ChallengeCertificate `json:"challenges"`
	}
	if err := json.Unmarshal(s.Order, &o); err != nil {
		return nil, publictls.ErrInvalid
	}
	if len(o.Challenges) == 0 {
		return nil, nil
	}
	return &TLSChallenge{KeyVersion: o.KeyVersion, Challenge: publictls.Challenge{Epoch: o.Epoch, Expires: o.Deadline.UTC().Format(time.RFC3339), Certificates: o.Challenges}}, nil
}

// ContentID is the ID of everything the edges are told (publictls.Content).
func (s TLSState) ContentID() (string, error) {
	c := publictls.Content{Edges: s.Edges, Dropped: s.Dropped, DropSequences: s.DropSequences}
	if s.Profile == nil {
		return c.ID(), nil
	}
	c.Mode, c.Names = s.Profile.Mode, s.Profile.Names
	if s.Certificate != nil {
		c.CertificateVersion, c.Chain = s.Certificate.Version, s.Certificate.Chain
	}
	ch, err := s.Challenge()
	if err != nil {
		return "", err
	}
	if ch != nil {
		c.Challenge = &ch.Challenge
	}
	return c.ID(), nil
}

// Answer is the state control tells the edge id. Only a stored drop gives
// "dropped": an edge that is merely missing, as after a restore of an older
// database, is "not assigned" and keeps its certificate.
func (s TLSState) Answer(id int64) string {
	switch {
	case s.Profile == nil:
		return publictls.StateNone
	case slices.Contains(s.Dropped, id):
		return publictls.StateDropped
	case !slices.Contains(s.Edges, id):
		return publictls.StateNotAssigned
	case s.Certificate == nil:
		return publictls.StateNone
	default:
		return publictls.StateCertificate
	}
}

// TLSState reads one consistent bounded snapshot without mutating it.
func (ss *SecretsSession) TLSState(ctx context.Context) (TLSState, error) {
	return tlsState(ctx, ss.conn)
}

func tlsState(ctx context.Context, conn *pgx.Conn) (TLSState, error) {
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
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
	return optionalSecret(ctx, db.New(ss.conn), name, version)
}

func optionalSecret(ctx context.Context, q *db.Queries, name string, version int) (SecretRow, error) {
	if version < 1 || version > math.MaxInt32 {
		return SecretRow{}, publictls.ErrInvalid
	}
	r, err := q.PublicTLSSecret(ctx, db.PublicTLSSecretParams{Name: name, Version: int32(version)})
	return SecretRow{Name: r.Name, Version: int(r.Version), Public: r.Public, KEKID: r.KekID, Sealed: r.Sealed}, err
}
func tlsEqual(a, b TLSState) bool {
	aa, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(aa, bb)
}

// tlsWrite is the one write path of this state. It keeps bootstrap(shared) ->
// 9801 -> rows on this same connection. The callback may perform local bounded
// validation only: never I/O or waits. It does not touch T: tlsWrite compares
// the content ID before and after it and raises T itself when they differ, so
// no caller can forget it.
func (ss *SecretsSession) tlsWrite(ctx context.Context, expected TLSState, fn func(pgx.Tx) error) error {
	return tlsWrite(ctx, ss.conn, func(current TLSState) bool { return tlsEqual(current, expected) }, fn)
}

// tlsWrite writes only if unchanged says that the state the caller has seen
// still holds; otherwise the error is ErrTLSConflict.
func tlsWrite(ctx context.Context, conn *pgx.Conn, unchanged func(TLSState) bool, fn func(pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := conn.BeginTx(ctx, readCommitted)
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
	if !unchanged(current) {
		return ErrTLSConflict
	}
	if p := current.Profile; p != nil && (p.Sequence == math.MaxInt64 || p.Revision == math.MaxInt64 || p.Epoch == math.MaxInt64) {
		return publictls.ErrInvalid
	}
	// An order that cannot be read must not keep its own replacement out.
	before, beforeErr := current.ContentID()
	if err := fn(tx); err != nil {
		return err
	}
	if current.Profile != nil {
		next, err := readTLS(ctx, tx)
		if err != nil {
			return err
		}
		after, err := next.ContentID()
		if err != nil {
			return err
		}
		if beforeErr != nil || before != after || current.Profile.ContentVersion != publictls.ContentVersion {
			if err := q.RaisePublicTLS(ctx, publictls.ContentVersion); err != nil {
				return err
			}
		}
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
func tlsAudit(ctx context.Context, tx pgx.Tx, actor, action string) error {
	return db.New(tx).InsertAudit(ctx, db.InsertAuditParams{Actor: actor, Action: action, Object: "public-tls", Details: []byte(`{}`)})
}

// validTLSDrop checks the edges to drop: joined servers that still exist and
// are not assigned by the same request. The role is not checked, so a server
// that lost it can be dropped. An edge that is not assigned now is allowed: that
// is how an operator answers one that kept a certificate after a restore.
func validTLSDrop(ctx context.Context, tx pgx.Tx, state TLSState, edges, drop []int64) error {
	var missing []int64
	for _, id := range state.Edges {
		if !slices.Contains(edges, id) && !slices.Contains(drop, id) {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: %v", ErrTLSDropEdge, missing)
	}
	kept := 0
	for _, id := range state.Dropped {
		if !slices.Contains(edges, id) && !slices.Contains(drop, id) {
			kept++
		}
	}
	if len(drop) == 0 {
		return nil
	}
	canonical, err := publictls.Edges(drop)
	if err != nil || !slices.Equal(canonical, drop) || kept+len(drop) > publictls.MaxEdges {
		return publictls.ErrInvalid
	}
	for _, id := range drop {
		var valid bool
		if slices.Contains(edges, id) {
			return publictls.ErrInvalid
		}
		if err := tx.QueryRow(ctx, `SELECT joined_at IS NOT NULL AND removed_at IS NULL FROM servers WHERE id=$1 FOR SHARE`, id).Scan(&valid); err != nil || !valid {
			return publictls.ErrInvalid
		}
	}
	return nil
}

// ConfigureTLS atomically retains active material. Another mode or other names
// supersede the open order and make a certificate due at once; without either,
// the order goes on. Every configuration clears the waiting time and the failure
// count, never the issuance budget. It never dirties G or reissues internal CRLs.
// Edges in drop lose their certificate; that is stored with the T it gets, and it
// stays until the edge is assigned again. Naming a dropped edge again is a new
// drop.
//
// account is the account at the issuer, nil to leave the stored one alone. key
// is its new sealed key, nil when the account keeps the key it has.
func (ss *SecretsSession) ConfigureTLS(ctx context.Context, expected TLSState, p TLSProfile, edges, drop []int64, account *TLSAccount, key *SecretRow) error {
	return ss.tlsWrite(ctx, expected, func(tx pgx.Tx) error {
		if key != nil {
			if err := insertTLSSecret(ctx, tx, *key); err != nil {
				return err
			}
		}
		if account != nil {
			if _, err := tx.Exec(ctx, `INSERT INTO acme_account(issuer,kid,status,secret_version) VALUES('https://acme-v02.api.letsencrypt.org/directory',$1,'valid',$2) ON CONFLICT(id) DO UPDATE SET kid=excluded.kid,secret_version=excluded.secret_version`, account.URL, account.KeyVersion); err != nil {
				return err
			}
		}
		if err := validTLSEdges(ctx, tx, edges); err != nil {
			return err
		}
		if err := validTLSDrop(ctx, tx, expected, edges, drop); err != nil {
			return err
		}
		if expected.Profile == nil {
			_, err := tx.Exec(ctx, `INSERT INTO public_tls_profile(mode,revision,epoch,tls_sequence,content_version,names,terms_url,agreed_at) VALUES($1,1,1,1,$2,$3,$4,$5)`, p.Mode, publictls.ContentVersion, p.Names, p.TermsURL, p.AgreedAt)
			if err != nil {
				return err
			}
		} else {
			_, err := tx.Exec(ctx, `UPDATE public_tls_profile SET mode=$1,names=$2,terms_url=$3,agreed_at=$4,revision=revision+1,retry_at=NULL,failures=0,last_error=NULL,last_error_name=NULL,last_problem=NULL`, p.Mode, p.Names, p.TermsURL, p.AgreedAt)
			if err != nil {
				return err
			}
			if err := supersedeOrder(ctx, tx, *expected.Profile, p); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM public_tls_edge e USING servers s WHERE s.id=e.server_id AND s.removed_at IS NOT NULL`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public_tls_edge(server_id) SELECT unnest($1::bigint[]) ON CONFLICT(server_id) DO UPDATE SET dropped_at=NULL,dropped_sequence=NULL`, edges); err != nil {
			return err
		}
		// A drop changes the content, so tlsWrite raises T by one after this.
		sequence := int64(1)
		if expected.Profile != nil {
			sequence = expected.Profile.Sequence + 1
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public_tls_edge(server_id,dropped_at,dropped_sequence) SELECT unnest($1::bigint[]),now(),$2 ON CONFLICT(server_id) DO UPDATE SET dropped_at=excluded.dropped_at,dropped_sequence=excluded.dropped_sequence`, drop, sequence); err != nil {
			return err
		}
		return tlsAudit(ctx, tx, ss.actor, "tls.configure")
	})
}

// supersedeOrder ends the open order when mode or names change: its request is
// for the old names. Its keys stay for the next order (UnusedVersion). A new
// epoch discards what the ACME worker is still waiting for.
func supersedeOrder(ctx context.Context, tx pgx.Tx, old, p TLSProfile) error {
	if old.Mode == p.Mode && slices.Equal(old.Names, p.Names) {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE public_tls_profile SET epoch=epoch+1,next_due=NULL,attempted_at=NULL`); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM acme_order`)
	return err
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

func (c TLSImport) validAt(at time.Time) bool {
	return c.ValidFrom.Before(c.ValidUntil) && !at.Before(c.ValidFrom) && at.Before(c.ValidUntil)
}

func insertTLSSecret(ctx context.Context, tx pgx.Tx, r SecretRow) error {
	_, err := tx.Exec(ctx, `INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES($1,$2,$3,$4,$5)`, r.Name, r.Version, r.Public, r.KEKID, r.Sealed)
	return err
}

func insertTLSCertificate(ctx context.Context, tx pgx.Tx, a TLSCertificate) error {
	_, err := tx.Exec(ctx, `INSERT INTO public_tls_certificate(version,chain_pem,names,fingerprint,serial,not_before,not_after) VALUES($1,$2,$3,$4,$5,$6,$7)`, a.Version, a.Chain, a.Names, a.Fingerprint, a.Serial, a.NotBefore, a.NotAfter)
	return err
}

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
		if !c.validAt(now()) {
			return publictls.ErrInvalid
		}
		if err := insertTLSSecret(ctx, tx, c.Secret); err != nil {
			return err
		}
		a := c.Certificate
		if err := insertTLSCertificate(ctx, tx, a); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE public_tls_profile SET mode='imported',active_version=$1,epoch=epoch+1,next_due=NULL,retry_at=NULL,attempted_at=NULL,failures=0,last_error=NULL,last_error_name=NULL,last_problem=NULL`, a.Version); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM acme_order`); err != nil {
			return err
		}
		return tlsAudit(ctx, tx, ss.actor, "tls.import")
	})
}

// ErrTLSReport refuses to follow an edge's report to a T that no history of this
// deployment can have: T would be used up, and with it every later change.
var ErrTLSReport = errors.New("this server reports a tls_sequence that cannot be true; remove it with server remove, then repeat")

// maxTLSRaise is how far a restored T may be behind. A certificate and its
// challenge take a few steps every some weeks.
const maxTLSRaise = 1_000_000

// TLSRaise is what RaiseTLSAfterRestore did: from T to T, and the edge with the
// highest report. From and To are equal if no edge is ahead.
type TLSRaise struct {
	From, To int64
	Edge     TLSReporter
}

// TLSReporter is a server and the T that it reports; ID 0 is none.
type TLSReporter struct {
	ID       int64
	Name     string
	Sequence int64
}

// tlsAhead is the server whose report this database cannot explain, if any: it
// has seen a higher T, or other content under the same T. Only an older copy of
// the database makes that possible. The report and T are of one snapshot, so a
// write after s was read is no such case. With assigned only the edges that this
// database gives the certificate count.
func tlsAhead(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, s TLSState, assigned bool) (r TLSReporter, _ error) {
	if s.Profile == nil {
		return r, nil
	}
	content, err := s.ContentID()
	if err != nil {
		return r, err
	}
	err = q.QueryRow(ctx, `SELECT s.server_id,v.name,s.tls_sequence FROM public_tls_profile p CROSS JOIN public_tls_status s JOIN servers v ON v.id=s.server_id
 WHERE v.removed_at IS NULL AND (s.tls_sequence>p.tls_sequence OR s.tls_sequence=p.tls_sequence AND p.tls_sequence=$1 AND s.content_id<>$2)
 AND (NOT $3 OR EXISTS(SELECT 1 FROM public_tls_edge e WHERE e.server_id=v.id AND e.dropped_at IS NULL))
 ORDER BY s.tls_sequence DESC,s.server_id LIMIT 1`, s.Profile.Sequence, content, assigned).Scan(&r.ID, &r.Name, &r.Sequence)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, nil
	}
	return r, err
}

// TLSAhead is the server with the highest report that this database cannot
// explain, if any. RaiseTLSAfterRestore ends it.
func (ss *SecretsSession) TLSAhead(ctx context.Context, s TLSState) (TLSReporter, error) {
	return tlsAhead(ctx, ss.conn, s, false)
}

// RaiseTLSAfterRestore sets T above every T that an edge has reported, if one is
// ahead of this database (tlsAhead). The content, a drop's own T, the order and
// the worker's waits stay as they are.
func (ss *SecretsSession) RaiseTLSAfterRestore(ctx context.Context, expected TLSState) (TLSRaise, error) {
	var r TLSRaise
	err := ss.tlsWrite(ctx, expected, func(tx pgx.Tx) error {
		if expected.Profile == nil {
			return publictls.ErrInvalid
		}
		r.From, r.To = expected.Profile.Sequence, expected.Profile.Sequence
		edge, err := tlsAhead(ctx, tx, expected, false)
		if err != nil || edge.ID == 0 {
			return err
		}
		r.Edge = edge
		if edge.Sequence-r.From > maxTLSRaise {
			return fmt.Errorf("server %s, tls_sequence %d: %w", edge.Name, edge.Sequence, ErrTLSReport)
		}
		r.To = edge.Sequence + 1
		if _, err := tx.Exec(ctx, `UPDATE public_tls_profile SET tls_sequence=$1`, r.To); err != nil {
			return err
		}
		return tlsAudit(ctx, tx, ss.actor, "tls.after-restore")
	})
	return r, err
}

// AlignTLSContent raises T once when the stored state was last numbered by
// another version of the content ID's formula: the same T with the new ID would
// be a conflict on every edge. serve calls it before the agent API listens.
func (s *Store) AlignTLSContent(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, readCommitted)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := db.New(tx)
	if err := q.SetLockTimeout(ctx, "10000ms"); err != nil {
		return mapError(err)
	}
	if err := lockDesiredState(ctx, q); err != nil {
		return mapError(err)
	}
	var stored int
	err = tx.QueryRow(ctx, `SELECT content_version FROM public_tls_profile`).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && stored == publictls.ContentVersion {
		return nil
	}
	if err != nil {
		return err
	}
	if err := q.RaisePublicTLS(ctx, publictls.ContentVersion); err != nil {
		return mapError(err)
	}
	return mapError(tx.Commit(ctx))
}

// TLSDelivery is what one edge's answer is built from. The sealed keys are read
// only for an edge that gets them.
type TLSDelivery struct {
	State                     TLSState
	CertificateKey, Challenge *SecretRow
}

// TLSDelivery reads T, the content and the keys for the server id in one
// snapshot. T and content from two moments would look like a conflict. The
// caller has authorized the server.
func (s *Store) TLSDelivery(ctx context.Context, id int64) (TLSDelivery, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var d TLSDelivery
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return d, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if d.State, err = readTLS(ctx, tx); err != nil {
		return d, err
	}
	if d.State.Profile == nil || !slices.Contains(d.State.Edges, id) {
		return d, tx.Commit(ctx)
	}
	key := func(name string, version int) (*SecretRow, error) {
		r, err := optionalSecret(ctx, db.New(tx), name, version)
		return &r, err
	}
	if c := d.State.Certificate; c != nil {
		if d.CertificateKey, err = key("tls/edge", c.Version); err != nil {
			return d, err
		}
	}
	ch, err := d.State.Challenge()
	if err != nil {
		return d, err
	}
	if ch != nil {
		if d.Challenge, err = key("acme/challenge", ch.KeyVersion); err != nil {
			return d, err
		}
	}
	return d, tx.Commit(ctx)
}

// TLSObservation is one edge's report, already validated by the closed protocol
// schema. ServerID is the authenticated row identity, never a request field.
type TLSObservation struct {
	ServerID, Sequence             int64
	ContentID, ChallengeID         *string
	State, Conflict, Challenge     string
	ChallengeEpoch                 *int64
	PostfixVersion, DovecotVersion *int64
	At                             time.Time
}

// ObserveTLS replaces the edge's report. T may go back: an edge that joined
// again starts from nothing.
func (t *AgentTx) ObserveTLS(ctx context.Context, o TLSObservation) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO public_tls_status(server_id,tls_sequence,content_id,state,conflict,challenge,challenge_epoch,challenge_id,postfix_version,dovecot_version,observed_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
 ON CONFLICT(server_id) DO UPDATE SET tls_sequence=excluded.tls_sequence,content_id=excluded.content_id,state=excluded.state,conflict=excluded.conflict,challenge=excluded.challenge,challenge_epoch=excluded.challenge_epoch,challenge_id=excluded.challenge_id,postfix_version=excluded.postfix_version,dovecot_version=excluded.dovecot_version,observed_at=excluded.observed_at`,
		o.ServerID, o.Sequence, o.ContentID, o.State, o.Conflict, o.Challenge, o.ChallengeEpoch, o.ChallengeID, o.PostfixVersion, o.DovecotVersion, o.At)
	return err
}

// maxTLSObservations is every assigned and every dropped edge, and as many that
// are neither but reported.
const maxTLSObservations = 3 * publictls.MaxEdges

// tlsPublicationLate is ten reports of an agent that takes the publications.
const tlsPublicationLate = 5 * time.Minute

// TLSObservations reads the bounded current reports, never arbitrary agent log
// text: assigned edges first, then dropped ones, then others that reported.
// Status owns no state transition. An assigned edge whose services do not have the
// active certificate yet gets a second line, which also says since when the edge
// has not reported a publication: that is so while its G is above control's.
func (ss *SecretsSession) TLSObservations(ctx context.Context) (string, error) {
	rows, err := ss.conn.Query(ctx, `SELECT v.id,CASE WHEN e.server_id IS NULL THEN 'not_assigned' WHEN e.dropped_at IS NULL THEN 'assigned' ELSE 'dropped' END AS role,
 s.tls_sequence,s.state,s.conflict,s.challenge,s.postfix_version,s.dovecot_version,s.observed_at,
 (SELECT active_version FROM public_tls_profile),COALESCE(s.conflict<>'' OR s.tls_sequence>(SELECT tls_sequence FROM public_tls_profile),false),(SELECT max(received_at) FROM agent_status WHERE server_id=v.id AND role='edge')
 FROM servers v LEFT JOIN public_tls_edge e ON e.server_id=v.id LEFT JOIN public_tls_status s ON s.server_id=v.id
 WHERE v.removed_at IS NULL AND (e.server_id IS NOT NULL OR s.server_id IS NOT NULL)
 ORDER BY e.server_id IS NULL,e.dropped_at IS NOT NULL,v.id LIMIT $1`, maxTLSObservations+1)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	version := func(v *int32) string {
		if v == nil {
			return "none"
		}
		return strconv.Itoa(int(*v))
	}
	for count := 0; rows.Next(); count++ {
		if count == maxTLSObservations {
			b.WriteString("more edges omitted\n")
			break
		}
		var id int64
		var role string
		var seq *int64
		var state, conflict, challenge *string
		var postfix, dovecot, active *int32
		var at, published *time.Time
		var refuses bool
		if err := rows.Scan(&id, &role, &seq, &state, &conflict, &challenge, &postfix, &dovecot, &at, &active, &refuses, &published); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "edge %d %s", id, role)
		if seq == nil {
			b.WriteString(" observation none\n")
			continue
		}
		if *conflict == "" {
			*conflict = "none"
		}
		fmt.Fprintf(&b, " observed_T %d state %s conflict %s challenge %s postfix_version %s dovecot_version %s observed_at %s\n", *seq, *state, *conflict, *challenge, version(postfix), version(dovecot), at.UTC().Format(time.RFC3339))
		if role != "assigned" || active == nil {
			continue
		}
		// The version numbers of an edge that does not follow this database are its
		// own: the same number can be another certificate.
		var behind []string
		for _, service := range []struct {
			name string
			has  *int32
		}{{"Postfix", postfix}, {"Dovecot", dovecot}} {
			if refuses || service.has == nil || *service.has != *active {
				behind = append(behind, service.name)
			}
		}
		if len(behind) == 0 {
			continue
		}
		fmt.Fprintf(&b, "edge %d waiting: certificate_version %d is not in use yet in: %s", id, *active, strings.Join(behind, ", "))
		if published == nil {
			b.WriteString("; the edge has not reported a publication yet")
		} else if at.Sub(*published) > tlsPublicationLate {
			fmt.Fprintf(&b, "; the edge has reported no publication since %s, after a restore because its generation is higher than control's (control_rollback in the agent's log)", published.UTC().Format(time.RFC3339))
		}
		b.WriteByte('\n')
	}
	rows.Close()
	return b.String(), rows.Err()
}
