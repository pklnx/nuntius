// Package quarantine keeps the mail that the filter refused, encrypted
// (pklnx/nuntius#164): it stores a copy in pieces, reads it back for the
// operator and deletes it when it is due. Whether a copy is stored never
// changes the refusal.
package quarantine

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

// PieceSize is how much of a mail one piece holds. Never more than one piece of
// a mail is in memory.
const PieceSize = 1 << 20

// Limits are the limits for the size of one installation, about 50 active
// mailboxes. Tests take smaller ones. Dead is twice wakeAt, so the clean-up is awake long
// before it is used up.
var Limits = store.RefusedLimits{Copy: 25 << 20, Total: 2 << 30, Dead: 512 << 20, Mails: 50_000}

// The limits of the data about one mail. The parts together are below maxDetails
// without recipients, so leaving recipients out always helps.
const (
	maxDetails    = 8 << 10
	maxSubject    = 500 // characters
	maxAddress    = 320
	maxFinding    = 200
	maxRecipients = 20
)

// Details are the data about a refused mail that name a person.
type Details struct {
	From string `json:"from"`
	// To are the first recipients, and Recipients is how many there were.
	To         []string   `json:"to"`
	Recipients int        `json:"recipients"`
	Subject    string     `json:"subject"`
	Client     netip.Addr `json:"client"`
	// Finding is the name of the virus, the points or the rule.
	Finding string `json:"finding"`
}

// cut is s with at most limit characters. A wrong byte becomes U+FFFD.
func cut(s string, limit int) string {
	n := 0
	for i := range s {
		if n++; n > limit {
			s = s[:i]
			break
		}
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

// encode is d as JSON, cut to its limits.
func (d Details) encode() ([]byte, error) {
	d.Client = d.Client.WithZone("")
	d.Recipients = max(d.Recipients, len(d.To))
	d.From, d.Subject, d.Finding = cut(d.From, maxAddress), cut(d.Subject, maxSubject), cut(d.Finding, maxFinding)
	to := make([]string, 0, maxRecipients)
	for _, a := range d.To[:min(len(d.To), maxRecipients)] {
		to = append(to, cut(a, maxAddress))
	}
	for {
		d.To = to
		b, err := json.Marshal(d)
		if err != nil || len(b) <= maxDetails || len(to) == 0 {
			return b, err
		}
		to = to[:len(to)-1]
	}
}

// Mail is a refused mail as the filter gives it.
type Mail struct {
	ServerID int64
	Reason   string
	Size     int64 // of the whole mail, also without a copy
	Details  Details
}

// Keeper stores refused mails.
type Keeper struct {
	Store  *store.Store
	Key    *secrets.QuarantineKey
	Limits store.RefusedLimits
	Log    *slog.Logger
	Now    func() time.Time
	// Cleaner is woken when much space is not free again yet.
	Cleaner *Cleaner

	mu     sync.Mutex
	logged time.Time
}

var errSize = errors.New("the size of a mail cannot be negative")

// Keep stores the data about a refused mail and, if there is room, its copy: it
// reads body to its end, which must come after m.Size bytes. It returns the
// state of the copy (store.CopyKept, CopyTooLarge or CopyFull; with the last two
// it reads nothing). With store.ErrRefusedMailsFull nothing is stored.
func (k *Keeper) Keep(ctx context.Context, m Mail, body io.Reader) (string, error) {
	if m.Size < 0 {
		return "", errSize
	}
	details, err := m.Details.encode()
	if err != nil {
		return "", err
	}
	bound := secrets.RefusedMail{ReceivedAt: k.Now().Truncate(time.Microsecond), Size: m.Size, ServerID: m.ServerID, Reason: m.Reason}
	if _, err := rand.Read(bound.UID[:]); err != nil {
		return "", err
	}
	kek := k.Key.KEKID()
	id, state, use, err := k.Store.ReserveRefusedMail(ctx, store.RefusedMail{
		UID: bound.UID, KEKID: kek[:], ReceivedAt: bound.ReceivedAt, Size: m.Size, ServerID: m.ServerID, Reason: m.Reason,
		Details: k.Key.SealDetails(bound, details),
	}, k.Limits)
	k.Cleaner.wakeFor(use)
	if errors.Is(err, store.ErrRefusedMailsFull) {
		k.logFull()
	}
	if err != nil || state != store.CopyWriting {
		return state, err
	}
	if err := k.Store.WriteRefusedMail(ctx, id, k.pieces(bound, body)); err != nil {
		// Also when the sender went away, which ends ctx.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if use, useErr := k.Store.RefusedMailUse(ctx); useErr == nil {
			k.Cleaner.wakeFor(use)
		}
		return store.CopyFailed, err
	}
	return store.CopyKept, nil
}

// pieces reads body piece by piece and seals each. The size is known, so it also
// knows which piece is the last one.
func (k *Keeper) pieces(m secrets.RefusedMail, body io.Reader) func() ([]byte, error) {
	// The size of the mail comes from outside, so it does not set that of the buffers.
	plain := make([]byte, PieceSize)
	sealed := make([]byte, 0, PieceSize+secrets.SealedOverhead)
	n, count := 0, pieceCount(m.Size)
	left := m.Size
	return func() ([]byte, error) {
		if n == count {
			if _, err := io.ReadFull(body, make([]byte, 1)); !errors.Is(err, io.EOF) {
				return nil, errors.Join(errors.New("the mail is longer than its size"), err)
			}
			return nil, io.EOF
		}
		plain = plain[:min(left, PieceSize)]
		if _, err := io.ReadFull(body, plain); err != nil {
			return nil, fmt.Errorf("the mail ended early: %w", noEOF(err))
		}
		left -= int64(len(plain))
		sealed = k.Key.SealPiece(sealed[:0], m.UID, n, n == count-1, plain)
		n++
		return sealed, nil
	}
}

// noEOF keeps a missing end apart from the io.EOF of a good one.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// pieceCount is how many pieces a mail of this size has. An empty one has one.
func pieceCount(size int64) int { return int(max(1, (size+PieceSize-1)/PieceSize)) }

// logFull says at most once a minute that nothing is stored.
func (k *Keeper) logFull() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if now := k.Now(); now.Sub(k.logged) >= time.Minute || now.Before(k.logged) {
		k.logged = now
		k.Log.Warn("the list of refused mails is full: new ones are refused as before, but nothing about them is kept; delete old ones with `nuntius quarantine delete`", "mails", k.Limits.Mails)
	}
}
