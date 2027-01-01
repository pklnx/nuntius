package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store/db"
)

// hexBytes is a bytea as to_jsonb shows it.
type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := hex.DecodeString(strings.TrimPrefix(s, `\x`))
	*h = v
	return err
}

// TLSOrder is the open order at the issuer.
type TLSOrder struct {
	Epoch            int64                            `json:"epoch"`
	Status           string                           `json:"status"`
	URL              string                           `json:"order_url"`
	LeafVersion      int                              `json:"leaf_version"`
	ChallengeVersion int                              `json:"challenge_version"`
	CSR              hexBytes                         `json:"csr"`
	Challenges       []publictls.ChallengeCertificate `json:"challenges"`
	Deadline         time.Time                        `json:"deadline"`
	Chain            hexBytes                         `json:"chain_pem"`
}

// OpenOrder is the open order, nil for none.
func (s TLSState) OpenOrder() (*TLSOrder, error) {
	if len(s.Order) == 0 {
		return nil, nil
	}
	o := new(TLSOrder)
	if err := json.Unmarshal(s.Order, o); err != nil {
		return nil, publictls.ErrInvalid
	}
	return o, nil
}

// ErrTLSWorkerRunning says that another process runs the ACME worker.
var ErrTLSWorkerRunning = errors.New("another ACME worker is running")

// TLSWorkerSession is the one database connection of the ACME worker. It holds
// the worker's session lock until Close, or until the connection ends.
type TLSWorkerSession struct{ conn *pgx.Conn }

// LockTLSWorker opens the worker's session, or returns ErrTLSWorkerRunning.
func (s *Store) LockTLSWorker(ctx context.Context) (*TLSWorkerSession, error) {
	pc, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("connect the ACME worker: %w", err)
	}
	w := &TLSWorkerSession{conn: pc.Hijack()}
	var locked bool
	err = w.conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1,0)`, LockClassTLSWorker).Scan(&locked)
	if err == nil && !locked {
		err = ErrTLSWorkerRunning
	}
	if err != nil {
		w.Close(ctx)
		return nil, err
	}
	return w, nil
}

// Close ends the connection, and the lock with it.
func (w *TLSWorkerSession) Close(ctx context.Context) { _ = w.conn.Close(context.WithoutCancel(ctx)) }

// State reads one consistent snapshot.
func (w *TLSWorkerSession) State(ctx context.Context) (TLSState, error) { return tlsState(ctx, w.conn) }

// Secret reads exactly the version of the optional secret name.
func (w *TLSWorkerSession) Secret(ctx context.Context, name string, version int) (SecretRow, error) {
	return optionalSecret(ctx, db.New(w.conn), name, version)
}

// change is the worker's tlsWrite. The network call before it took time: an
// import or a new configuration may have come in between, and then the epoch or
// the order is another one and the result is discarded. A change of the edges
// alone discards nothing.
func (w *TLSWorkerSession) change(ctx context.Context, seen TLSState, fn func(pgx.Tx) error) error {
	return tlsWrite(ctx, w.conn, func(current TLSState) bool {
		return seen.Profile != nil && current.Profile != nil && current.Profile.Mode == "acme" &&
			current.Profile.Epoch == seen.Profile.Epoch && bytes.Equal(current.Order, seen.Order)
	}, fn)
}

func (w *TLSWorkerSession) exec(ctx context.Context, seen TLSState, sql string, args ...any) error {
	return w.change(ctx, seen, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, sql, args...)
		return err
	})
}

// TLSStage is a new order before the issuer knows of it. Keys are its new sealed
// keys, none when it takes over the unused ones.
type TLSStage struct {
	Keys    []SecretRow
	Version int
	CSR     []byte
}

func (o TLSStage) insert(ctx context.Context, tx pgx.Tx) error {
	for _, k := range o.Keys {
		if err := insertTLSSecret(ctx, tx, k); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO acme_order(revision,epoch,status,leaf_version,challenge_version,csr,csr_sha256,deadline,attempts) SELECT revision,epoch,'staged',$1,$1,$2,sha256($2),now(),1 FROM public_tls_profile`, o.Version, o.CSR)
	return err
}

// Stage stores the keys and the request before anything goes to the issuer.
func (w *TLSWorkerSession) Stage(ctx context.Context, seen TLSState, o TLSStage) error {
	return w.change(ctx, seen, func(tx pgx.Tx) error { return o.insert(ctx, tx) })
}

// Ordered stores the URL of the new order. termsChanged says that the issuer
// shows other terms than the operator agreed to.
func (w *TLSWorkerSession) Ordered(ctx context.Context, seen TLSState, url string, termsChanged bool) error {
	return w.change(ctx, seen, func(tx pgx.Tx) error {
		if termsChanged {
			if _, err := tx.Exec(ctx, `UPDATE public_tls_profile SET last_error='terms_changed',last_error_name=NULL,last_problem=NULL`); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `UPDATE acme_order SET status='pending',order_url=$1,attempts=attempts+1`, url)
		return err
	})
}

// Challenge hands the challenge to the edges until deadline.
func (w *TLSWorkerSession) Challenge(ctx context.Context, seen TLSState, certificates []publictls.ChallengeCertificate, deadline time.Time) error {
	return w.exec(ctx, seen, `UPDATE acme_order SET challenges=$1,deadline=$2`, certificates, deadline)
}

// Attempted stores when the issuer was last asked to validate.
func (w *TLSWorkerSession) Attempted(ctx context.Context, seen TLSState, at time.Time) error {
	return w.exec(ctx, seen, `UPDATE public_tls_profile SET attempted_at=$1`, at)
}

// Authorized takes the challenge back and allows the request for a certificate.
func (w *TLSWorkerSession) Authorized(ctx context.Context, seen TLSState) error {
	return w.exec(ctx, seen, `UPDATE acme_order SET status='processing',challenges='[]'`)
}

// Issued stores the time of issue: from here on the budget counts.
func (w *TLSWorkerSession) Issued(ctx context.Context, seen TLSState, at time.Time) error {
	return w.change(ctx, seen, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE public_tls_profile SET last_issued_at=$1,last_issued_names=names`, at); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE acme_order SET status='valid',challenges='[]'`)
		return err
	})
}

// IssuedNow repairs a time of issue in the future: the clock was ahead then.
func (w *TLSWorkerSession) IssuedNow(ctx context.Context, seen TLSState, now time.Time) error {
	return w.exec(ctx, seen, `UPDATE public_tls_profile SET last_issued_at=$1`, now)
}

// Downloaded stores the chain as the issuer sent it, before any check.
func (w *TLSWorkerSession) Downloaded(ctx context.Context, seen TLSState, chain []byte) error {
	return w.exec(ctx, seen, `UPDATE acme_order SET chain_pem=$1`, chain)
}

// What a failure leaves of the open order.
const (
	// TLSKeepOrder goes on with it.
	TLSKeepOrder = iota
	// TLSDropChain downloads the chain again.
	TLSDropChain
	// TLSRestartOrder orders again with the same keys and request.
	TLSRestartOrder
)

// TLSFailure is one failed try.
type TLSFailure struct {
	Code          string
	Name, Problem *string
	RetryAt       time.Time
	Order         int
}

// Failed records a failure and when to try again.
func (w *TLSWorkerSession) Failed(ctx context.Context, seen TLSState, f TLSFailure) error {
	return w.change(ctx, seen, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE public_tls_profile SET failures=LEAST(failures,2147483646)+1,last_error=$1,last_error_name=$2,last_problem=$3,retry_at=$4`, f.Code, f.Name, f.Problem, f.RetryAt); err != nil {
			return err
		}
		var err error
		switch f.Order {
		case TLSDropChain:
			_, err = tx.Exec(ctx, `UPDATE acme_order SET chain_pem=NULL`)
		case TLSRestartOrder:
			_, err = tx.Exec(ctx, `UPDATE acme_order SET status='staged',order_url=NULL,challenges='[]',chain_pem=NULL`)
		}
		return err
	})
}

// Select makes the issued certificate the active one and ends the order, all or
// nothing. c has passed the same checks as an import; its key is stored since
// Stage.
func (w *TLSWorkerSession) Select(ctx context.Context, seen TLSState, c TLSImport, due time.Time, now func() time.Time) error {
	return w.change(ctx, seen, func(tx pgx.Tx) error {
		if !c.validAt(now()) {
			return publictls.ErrInvalid
		}
		if err := insertTLSCertificate(ctx, tx, c.Certificate); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE public_tls_profile SET active_version=$1,next_due=$2,retry_at=NULL,attempted_at=NULL,failures=0,last_error=CASE WHEN last_error='terms_changed' THEN last_error END,last_error_name=NULL,last_problem=NULL`, c.Certificate.Version, due); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM acme_order`); err != nil {
			return err
		}
		return tlsAudit(ctx, tx, "acme-worker", "tls.issue")
	})
}

// ReadyEdges are the assigned edges that answer the open challenge c.
func (w *TLSWorkerSession) ReadyEdges(ctx context.Context, c *publictls.Challenge) ([]int64, error) {
	return readyEdges(ctx, w.conn, c)
}

// Ahead is the assigned edge with the highest report that this database cannot
// explain, if any (tlsAhead). Another server cannot hold the worker up: a T that
// moves takes nothing away from a server that gets no certificate from here.
func (w *TLSWorkerSession) Ahead(ctx context.Context, s TLSState) (TLSReporter, error) {
	return tlsAhead(ctx, w.conn, s, true)
}

// Silent says that assigned edges have reported, but none of them since the time.
func (w *TLSWorkerSession) Silent(ctx context.Context, since time.Time) (silent bool, err error) {
	err = w.conn.QueryRow(ctx, `SELECT COALESCE(max(s.observed_at)<$1,false) FROM public_tls_status s JOIN public_tls_edge e USING(server_id) WHERE e.dropped_at IS NULL`, since).Scan(&silent)
	return silent, err
}

// ReadyEdges is the same for the status command.
func (ss *SecretsSession) ReadyEdges(ctx context.Context, c *publictls.Challenge) ([]int64, error) {
	return readyEdges(ctx, ss.conn, c)
}

func readyEdges(ctx context.Context, conn *pgx.Conn, c *publictls.Challenge) ([]int64, error) {
	rows, err := conn.Query(ctx, `SELECT s.server_id FROM public_tls_status s JOIN public_tls_edge e USING(server_id) JOIN servers v ON v.id=s.server_id WHERE e.dropped_at IS NULL AND v.removed_at IS NULL AND s.challenge='ready' AND s.challenge_epoch=$1 AND s.challenge_id=$2 ORDER BY s.server_id`, c.Epoch, c.ID())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// RenewTLS makes the next try due at now. With fresh it also drops the open
// order, a certificate that waits in it included, starts one with new keys and
// clears the issuance budget.
func (ss *SecretsSession) RenewTLS(ctx context.Context, expected TLSState, now time.Time, fresh *TLSStage) error {
	return ss.tlsWrite(ctx, expected, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE public_tls_profile SET next_due=$1,retry_at=NULL`, now); err != nil {
			return err
		}
		if fresh != nil {
			if _, err := tx.Exec(ctx, `UPDATE public_tls_profile SET epoch=epoch+1,last_issued_at=NULL,last_issued_names=NULL`); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM acme_order`); err != nil {
				return err
			}
			if err := fresh.insert(ctx, tx); err != nil {
				return err
			}
		}
		// Fixed, unlike the other writes of a SecretsSession: see TestNoFixedAuditActor.
		return tlsAudit(ctx, tx, "cli", "tls.renew")
	})
}
