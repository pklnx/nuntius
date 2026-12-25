package pki

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"time"

	"github.com/pklnx/nuntius/internal/store"
)

// ReissueAge is the age of the oldest current list at which
// ReissueIfDue reissues (C8): with hourly checks, no list is then older
// than 24 h.
const ReissueAge = 23 * time.Hour

// Reissue signs and stores a new list for each of the four anchors (CD16,
// CD36): at every generation (N4), after a revocation, and when a list is
// due (ReissueIfDue). It runs in one READ COMMITTED transaction:
//
//  1. SET LOCAL lock_timeout (the store's, 30 s by default);
//  2. the CRL lock (LockClassCRL, 0), before anything is read;
//  3. the numbers and the revoked, unexpired certificates of each anchor;
//  4. sign each list with number = old + 1 (1 for the first);
//  5. store them;
//  6. NOTIFY nuntius_crl;
//  7. COMMIT.
//
// Step 3 starts after the lock is granted, so it sees every revocation
// the previous holder committed, and no two lists of an anchor ever share
// a number.
func Reissue(ctx context.Context, st *store.Store, a AnchorKeys, now time.Time) error {
	h := hooksFrom(ctx)
	return st.PKITransaction(ctx, func(ctx context.Context, tx *store.PKITx) error {
		if err := tx.LockCRL(ctx); err != nil {
			return err
		}
		return reissueLocked(ctx, tx, a, now, h)
	})
}

// reissueLocked is Reissue's steps 3-6, in a transaction that holds the
// CRL lock.
func reissueLocked(ctx context.Context, tx *store.PKITx, a AnchorKeys, now time.Time, h *hooks) error {
	return reissueLockedWithReader(ctx, tx, a, now, h, tx.RevokedCertificates)
}

func reissueLockedWithReader(ctx context.Context, tx *store.PKITx, a AnchorKeys, now time.Time, h *hooks, read func(context.Context, string, time.Time) ([]store.RevokedRow, error)) error {
	rows, err := tx.CRLs(ctx)
	if err != nil {
		return err
	}
	numbers := map[string]int64{}
	for _, r := range rows {
		numbers[r.Anchor] = r.Number
	}
	revoked := map[AnchorName][]Revoked{}
	for _, name := range Anchors {
		rs, err := read(ctx, string(name), now)
		if err != nil {
			return err
		}
		for _, r := range rs {
			revoked[name] = append(revoked[name], Revoked{
				Serial: new(big.Int).SetBytes(r.Serial), RevokedAt: r.RevokedAt, Reason: int(r.Reason), NotAfter: r.NotAfter,
			})
		}
	}
	h.call(h.afterRead)
	if h.failReissue != nil {
		if err := h.failReissue(); err != nil {
			return err
		}
	}
	for _, name := range Anchors {
		anchor := a.Anchor(name)
		if anchor == nil {
			return fmt.Errorf("no anchor %s", name)
		}
		if numbers[string(name)] == math.MaxInt64 {
			return errors.New("CRL counter exhausted")
		}
		number := numbers[string(name)] + 1
		der, err := CreateCRL(anchor, number, revoked[name], now)
		if err != nil {
			return fmt.Errorf("sign the list of %s: %w", name, err)
		}
		this := now.UTC().Truncate(time.Second)
		if err := tx.UpsertCRL(ctx, store.CRLRow{Anchor: string(name), Number: number, ThisUpdate: this, NextUpdate: this.Add(CRLLifetime), DER: der}); err != nil {
			return err
		}
		if h.signed != nil {
			serials := make([]*big.Int, 0, len(revoked[name]))
			for _, r := range revoked[name] {
				if r.NotAfter.After(now) {
					serials = append(serials, r.Serial)
				}
			}
			h.signed(name, number, serials)
		}
	}
	return tx.NotifyCRL(ctx)
}

// ReissueIfDue reissues the lists (Reissue) when an anchor has none yet
// or the oldest current list is at least ReissueAge old at now, and
// tells whether it did. serve runs it at its start and at every hourly
// tick (CD16 with C8).
func ReissueIfDue(ctx context.Context, st *store.Store, a AnchorKeys, now time.Time) (bool, error) {
	rows, err := st.ListCRLs(ctx)
	if err != nil {
		return false, err
	}
	due := len(rows) < len(Anchors)
	for _, r := range rows {
		if !now.Before(r.ThisUpdate.Add(ReissueAge)) {
			due = true
		}
	}
	if !due {
		return false, nil
	}
	return true, Reissue(ctx, st, a, now)
}

// CurrentLists reads the stored list of each anchor (DER) and checks that
// all four exist.
func CurrentLists(ctx context.Context, st *store.Store) (map[AnchorName]store.CRLRow, error) {
	rows, err := st.ListCRLs(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[AnchorName]store.CRLRow, len(rows))
	for _, r := range rows {
		out[AnchorName(r.Anchor)] = r
	}
	for _, name := range Anchors {
		if _, ok := out[name]; !ok {
			return nil, fmt.Errorf("%w: no revocation list of %s yet", ErrNoLists, name)
		}
	}
	return out, nil
}

// ErrNoLists means the lists have not been issued yet (serve issues them
// at its start).
var ErrNoLists = errors.New("no revocation lists")

// hooks are test seams (export_test.go), carried in the context.
type hooks struct {
	// afterRead runs in Reissue and RevokeServer after step 3, while the
	// CRL lock is held (R4).
	afterRead func()
	// failReissue, when it returns an error, makes the reissue step fail
	// (I3: the revocation rolls back with its lists).
	failReissue func() error
	// signed sees every list as it is signed: anchor, number and serials.
	signed func(name AnchorName, number int64, serials []*big.Int)
	// afterMailboxCount runs in RevokeServer right after its mailbox
	// count, while it holds the server row and the CRL lock (C13).
	afterMailboxCount func()
}

type hooksKey struct{}

// hooksFrom returns ctx's hooks, or empty ones: never nil.
func hooksFrom(ctx context.Context) *hooks {
	if h, ok := ctx.Value(hooksKey{}).(*hooks); ok && h != nil {
		return h
	}
	return &hooks{}
}

func (h *hooks) call(f func()) {
	if f != nil {
		f()
	}
}

// MaxPublicationCRLEntries bounds one publication list before signing. Ordinary
// immediate revocation issuance retains its complete, untruncated list semantics.
const MaxPublicationCRLEntries = store.MaxCRLEntries

// MaxListBytes bounds one list (DER) wherever it is read: in a publication, by
// the agents, and by the agent API.
const MaxListBytes = 32 << 10

// maxListPairPEM bounds the two lists of one gate's bundle.pem, PEM-encoded: the
// file's 64 KiB (internal/gatebundle) less 5 KiB for the key, the leaf and the
// anchors, which need less than 4 KiB.
const maxListPairPEM = (64 - 5) << 10

// ErrListsTooLarge means that the lists are more than a publication or a gate can
// carry. The error that wraps it says who does not get them.
var ErrListsTooLarge = errors.New("the revocation lists are too large")

// CheckPublishable tells whether a publication and both kinds of gate can carry
// the lists: the control gate has those of agent and service, a store gate those
// of store-client and service. A publication is refused as a whole when one list or
// a store gate's file is too large. The control gate's file is not part of it: then
// the publication goes on, and only the control gate keeps its old lists.
func CheckPublishable(lists []store.CRLRow) error {
	encoded := map[AnchorName]int{}
	for _, l := range lists {
		rl, err := x509.ParseRevocationList(l.DER)
		if err != nil {
			return fmt.Errorf("the list of %s: %w", l.Anchor, err)
		}
		if n := len(rl.RevokedCertificateEntries); len(l.DER) > MaxListBytes || n > MaxPublicationCRLEntries {
			return fmt.Errorf("%w: the list of %s has %d certificates in %d bytes, so no server gets a change", ErrListsTooLarge, l.Anchor, n, len(l.DER))
		}
		encoded[AnchorName(l.Anchor)] = len(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: l.DER}))
	}
	for _, gate := range []struct {
		client AnchorName
		effect string
	}{
		{AnchorStoreClient, "a store gate's file, so no server gets a change while there is a store server"},
		{AnchorAgent, "the control gate's file, so the control gate keeps its old lists"},
	} {
		if n := encoded[gate.client] + encoded[AnchorService]; n > maxListPairPEM {
			return fmt.Errorf("%w: the lists of %s and %s are %d bytes together, too many for %s", ErrListsTooLarge, gate.client, AnchorService, n, gate.effect)
		}
	}
	return nil
}

// ErrPublicationCRLLimit refuses a candidate before any list is signed.
var ErrPublicationCRLLimit = errors.New("publication revocation entry limit exceeded")

// ReissueInPublication signs within the caller-owned source transaction. It never
// recursively starts a transaction or dirties the source revision. maxEntries is
// the remaining global source-record budget after all non-CRL rows were admitted.
// Each bounded query reads at most its allowance plus one sentinel; overflow
// refuses the whole candidate, never a truncated revocation list.
func ReissueInPublication(ctx context.Context, tx *store.PKITx, a AnchorKeys, now time.Time, maxEntries int) ([]store.CRLRow, error) {
	if maxEntries < 0 {
		return nil, ErrPublicationCRLLimit
	}
	if err := tx.LockCRL(ctx); err != nil {
		return nil, err
	}
	read := func(ctx context.Context, anchor string, at time.Time) ([]store.RevokedRow, error) {
		allowed := min(MaxPublicationCRLEntries, maxEntries)
		rows, err := tx.RevokedCertificatesLimit(ctx, anchor, at, int64(allowed)+1)
		if err != nil {
			return nil, err
		}
		if len(rows) > allowed {
			return nil, ErrPublicationCRLLimit
		}
		maxEntries -= len(rows)
		return rows, nil
	}
	if err := reissueLockedWithReader(ctx, tx, a, now, hooksFrom(ctx), read); err != nil {
		return nil, err
	}
	return tx.CRLs(ctx)
}
