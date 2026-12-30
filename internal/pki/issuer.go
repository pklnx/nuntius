package pki

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/store"
)

// AnchorKeys hands out the anchors with their keys; secrets.Keyring is
// one.
type AnchorKeys interface {
	Anchor(name AnchorName) *Anchor
}

// Refusals of IssueForServer and RevokeServer. Each is wrapped with the
// server's name.
var (
	// ErrServerRemoved: the server was removed; nothing is issued to it.
	ErrServerRemoved = errors.New("the server was removed")
	// ErrRemoveControl: the control server cannot be removed.
	ErrRemoveControl = errors.New("the control server cannot be removed")
	// ErrStoreHoldsMailboxes: a store server that still holds mailboxes
	// cannot be removed; moving mailboxes comes in 1.1.0 (CD23).
	ErrStoreHoldsMailboxes = errors.New("the server's stores still hold mailboxes")
	// ErrTooManyCertificates: the server has MaxNewCertificates unrevoked
	// certificates of the purpose, and for a gate of its role, that are younger
	// than RenewAfter.
	ErrTooManyCertificates = errors.New("the server has too many new certificates")
)

// MaxNewCertificates bounds the unrevoked certificates that one server gets for
// one purpose within RenewAfter (10 days). Its store gate and its filter gate
// count apart, so that neither uses up the other's. Without a bound, removing one server
// could put more serials on a revocation list than a publication or a gate's
// bundle can carry, and then no change reaches any server.
//
// An honest agent needs one: it renews at RenewAfter and asks again with the
// saved key when an answer is lost, which gives it the same certificate. The
// others are for a restored identity volume. A count over time, not of all
// valid certificates, lets every server out again by itself: the certificate
// in use still has 20 days when its renewal is due, and after 10 days without
// an issuance nothing counts any more, however many there are. A rejoin
// revokes all of them, so it always works at once.
const MaxNewCertificates = 4

// MaxServerCertificates is what follows for the unrevoked, unexpired
// certificates of one server and purpose or gate: LeafLifetime (30 days) touches
// at most four periods of RenewAfter less LeafBackdate. One removal or rejoin adds
// at most that to the lists of agent and store-client, and four times that to the
// list of service, which has both gates and the purposes edge and filter.
const MaxServerCertificates = 4 * MaxNewCertificates

// Purpose names in the certificates table: a Purpose, or this one for the
// control gate's certificate, which has no server (CD34).
const controlGatePurpose = "control-gate"

// IssueForServer issues a leaf of purpose for pub to the server
// serverName and records it, in one transaction that reads the server
// row FOR SHARE, so it waits for a concurrent `server remove` and then
// refuses (ErrServerRemoved). role is the gate's role for PurposeGate and
// ignored otherwise. The policy is CheckPolicy's: never the control
// gate's name or a purpose of a later release.
func IssueForServer(ctx context.Context, st *store.Store, a AnchorKeys, serverName string, purpose Purpose, role string, pub crypto.PublicKey, now time.Time) (*x509.Certificate, error) {
	var cert *x509.Certificate
	err := st.PKIWrite(ctx, "certificate.issue", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		sv, err := tx.LockServer(ctx, serverName, false)
		if err != nil {
			return "", nil, err
		}
		cert, err = IssueInTx(ctx, tx, a, sv, purpose, role, pub, now)
		if err != nil {
			return "", nil, err
		}
		return serverName, map[string]any{"purpose": string(purpose), "serial": fmt.Sprintf("%x", cert.SerialNumber)}, nil
	})
	return cert, err
}

// IssueInTx is IssueForServer inside a transaction that already locked
// the server row sv (a join's redeem, which locks it FOR UPDATE). It refuses a
// certificate beyond MaxNewCertificates. The desired-state lock, which every
// caller's transaction holds, keeps two issuances from counting at once.
func IssueInTx(ctx context.Context, tx *store.PKITx, a AnchorKeys, sv store.Server, purpose Purpose, role string, pub crypto.PublicKey, now time.Time) (*x509.Certificate, error) {
	if sv.RemovedAt != nil {
		return nil, fmt.Errorf("server %s: %w", sv.Name, ErrServerRemoved)
	}
	var (
		l   Leaf
		err error
	)
	if purpose == PurposeGate {
		l, err = GateLeaf(role, sv.Name, sv.ID)
	} else {
		l, err = ClientLeaf(purpose, sv.ID)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	if err := CheckPolicy(l, sv.Roles); err != nil {
		return nil, fmt.Errorf("server %s: %w", sv.Name, err)
	}
	anchorName, _ := l.Purpose.Anchor()
	anchor := a.Anchor(anchorName)
	if anchor == nil {
		return nil, fmt.Errorf("no anchor %s", anchorName)
	}
	n, err := tx.CountServerCertificates(ctx, sv.ID, string(l.Purpose), l.DNSName, now.Add(-RenewAfter))
	if err != nil {
		return nil, err
	}
	if n >= MaxNewCertificates {
		return nil, fmt.Errorf("server %s: %s: %w", sv.Name, l.Purpose, ErrTooManyCertificates)
	}
	cert, err := Issue(anchor, l, pub, now)
	if err != nil {
		return nil, err
	}
	if err := record(ctx, tx, anchorName, sv.ID, string(l.Purpose), l.DNSName, cert); err != nil {
		return nil, err
	}
	return cert, nil
}

// record inserts cert into the certificates table.
func record(ctx context.Context, tx *store.PKITx, anchor AnchorName, serverID int64, purpose, dnsName string, cert *x509.Certificate) error {
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return tx.InsertCertificate(ctx, store.CertificateRow{
		Serial: cert.SerialNumber.Bytes(), Anchor: string(anchor), ServerID: serverID, Purpose: purpose, DNSName: dnsName,
		SPKISHA256: spki[:], NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, DER: cert.Raw,
	})
}

// RevokeServer is `server remove` (CD23, CD36, C13, X3), in one READ
// COMMITTED transaction:
//
//  1. the servers row FOR UPDATE, so a concurrent mailbox insert (T7
//     reads it FOR SHARE) either commits first and is counted below, or
//     waits and then sees removed_at;
//  2. a control server, or one already removed, is refused;
//  3. the CRL lock (LockClassCRL);
//  4. the mailboxes on the server's stores are counted: a store that
//     still holds mailboxes is refused (ErrStoreHoldsMailboxes);
//  5. every certificate of the server is revoked (cessationOfOperation) and
//     all four lists are reissued (RevokeInTx). Lists that cannot be published
//     refuse the removal (ErrListsTooLarge);
//  6. its unused tokens are invalidated, and removed_at is set.
//
// Statement 4 runs after the row lock is granted, so under READ
// COMMITTED it sees a mailbox committed while it waited. A failure
// anywhere rolls back the revocation together with its lists. The row is
// kept, for the lists' entries.
func RevokeServer(ctx context.Context, st *store.Store, a AnchorKeys, serverName string, now time.Time) (revoked int, err error) {
	revoked, _, err = removeServer(ctx, st, a, serverName, false, now)
	return revoked, err
}

// ForceRevokeServer is RevokeServer that also commits lists that cannot be
// published. unpublished then says why, and who does not get them until enough
// revoked certificates have expired, at most LeafLifetime. A gate without new
// lists goes on with its old ones and stops when those expire.
func ForceRevokeServer(ctx context.Context, st *store.Store, a AnchorKeys, serverName string, now time.Time) (revoked int, unpublished, err error) {
	return removeServer(ctx, st, a, serverName, true, now)
}

func removeServer(ctx context.Context, st *store.Store, a AnchorKeys, serverName string, force bool, now time.Time) (revoked int, unpublished, err error) {
	h := hooksFrom(ctx)
	err = st.PKIWrite(ctx, "server.remove", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		sv, err := tx.LockServer(ctx, serverName, true)
		if err != nil {
			return "", nil, err
		}
		if sv.RemovedAt != nil {
			return "", nil, fmt.Errorf("server %s: %w", serverName, ErrServerRemoved)
		}
		if slices.Contains(sv.Roles, RoleControl) {
			return "", nil, fmt.Errorf("server %s: %w", serverName, ErrRemoveControl)
		}
		if err := tx.LockCRL(ctx); err != nil {
			return "", nil, err
		}
		n, err := tx.CountServerMailboxes(ctx, sv.ID)
		if err != nil {
			return "", nil, err
		}
		if n > 0 {
			return "", nil, fmt.Errorf("server %s: %w (%d)", serverName, ErrStoreHoldsMailboxes, n)
		}
		h.call(h.afterMailboxCount)
		if revoked, err = RevokeInTx(ctx, tx, a, sv.ID, ReasonCessationOfOperation, now); err != nil {
			if !force || !errors.Is(err, ErrListsTooLarge) {
				return "", nil, err
			}
			unpublished = err
		}
		tokens, err := tx.InvalidateServerTokens(ctx, sv.ID, now)
		if err != nil {
			return "", nil, err
		}
		if err := tx.SetServerRemoved(ctx, sv.ID, now); err != nil {
			return "", nil, err
		}
		return serverName, map[string]any{"revoked_certificates": revoked, "invalidated_tokens": tokens}, nil
	})
	if err != nil {
		return 0, nil, err
	}
	return revoked, unpublished, nil
}

// CheckRevocable tells whether the server's certificates could be revoked now
// with lists that can be published. It revokes them in a transaction that it
// rolls back; the lists it signs are dropped.
func CheckRevocable(ctx context.Context, st *store.Store, a AnchorKeys, serverName string, now time.Time) error {
	return st.PKIWriteChanged(ctx, "server.check", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, bool, error) {
		sv, err := tx.LockServer(ctx, serverName, true)
		if err != nil {
			return "", nil, false, err
		}
		if err := tx.LockCRL(ctx); err != nil {
			return "", nil, false, err
		}
		_, err = RevokeInTx(ctx, tx, a, sv.ID, ReasonSuperseded, now)
		return "", nil, false, err
	})
}

// RevokeInTx revokes every unrevoked certificate of the server and reissues
// all four lists (Reissue's steps 3-6). Its caller holds the server row FOR
// UPDATE and then the CRL lock, and commits or rolls back both together:
// `server remove` above, and the redeem of a rejoin. When the new lists cannot
// be published it returns the count and ErrListsTooLarge: a caller that commits
// all the same must say so.
func RevokeInTx(ctx context.Context, tx *store.PKITx, a AnchorKeys, serverID int64, reason int16, now time.Time) (int, error) {
	serials, err := tx.RevokeServerCertificates(ctx, serverID, now, reason)
	if err != nil {
		return 0, err
	}
	return reissueRevoked(ctx, tx, a, serials, now)
}

// RemoveFilterRole is `server roles --remove filter`: the server loses the role
// and the addresses of its filter gate, and in the same transaction the
// certificates of its filter are revoked and all four lists reissued. Its other
// certificates stay. Lists that cannot be published refuse it
// (ErrListsTooLarge). Without the role nothing changes.
func RemoveFilterRole(ctx context.Context, st *store.Store, a AnchorKeys, serverName string, now time.Time) (roles []string, revoked int, err error) {
	roles, err = st.RemoveFilterRole(ctx, serverName, func(ctx context.Context, tx *store.PKITx, sv store.Server) (int, error) {
		gate, err := GateName(sv.Name, RoleFilter)
		if err != nil {
			return 0, err
		}
		if err := tx.LockCRL(ctx); err != nil {
			return 0, err
		}
		serials, err := tx.RevokeFilterCertificates(ctx, sv.ID, gate, now, ReasonCessationOfOperation)
		if err != nil {
			return 0, err
		}
		revoked, err = reissueRevoked(ctx, tx, a, serials, now)
		return revoked, err
	})
	if err != nil {
		return nil, 0, err
	}
	return roles, revoked, nil
}

// reissueRevoked reissues the lists after a revocation and tells whether they can
// be published.
func reissueRevoked(ctx context.Context, tx *store.PKITx, a AnchorKeys, serials [][]byte, now time.Time) (int, error) {
	if err := reissueLocked(ctx, tx, a, now, hooksFrom(ctx)); err != nil {
		return 0, err
	}
	lists, err := tx.CRLs(ctx)
	if err != nil {
		return 0, err
	}
	return len(serials), CheckPublishable(lists)
}
