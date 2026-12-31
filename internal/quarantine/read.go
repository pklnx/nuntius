package quarantine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"

	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

// The errors of a refused mail that cannot be read.
var (
	// ErrOtherKey: it was stored under another key-encryption key.
	ErrOtherKey = errors.New("made with another key")
	// ErrDamaged: a piece or a column was changed, is missing or is too many.
	ErrDamaged = errors.New("damaged or changed in the database")
	// ErrNoCopy: there is only the data about it.
	ErrNoCopy = errors.New("there is no copy of this mail")
)

// maxHeader is how much of a header Header returns.
const maxHeader = 64 << 10

func readable(err error) error {
	switch {
	case errors.Is(err, secrets.ErrWrongKEK):
		return ErrOtherKey
	case errors.Is(err, secrets.ErrTampered), errors.Is(err, store.ErrNotFound):
		return ErrDamaged
	}
	return err
}

// Open opens the data about m. It fails if a clear column was changed.
func Open(key *secrets.QuarantineKey, m store.RefusedMail) (Details, error) {
	var d Details
	raw, err := key.OpenDetails(secrets.RefusedMail{UID: m.UID, ReceivedAt: m.ReceivedAt, Size: m.Size, ServerID: m.ServerID, Reason: m.Reason}, m.KEKID, m.Details)
	if err != nil {
		return d, readable(err)
	}
	return d, json.Unmarshal(raw, &d)
}

// Missing says that the copy of m should be there and is not, or not all of it:
// the backup left the copies out.
func Missing(m store.RefusedMail) bool {
	return m.Copy == store.CopyKept && m.Pieces != int64(pieceCount(m.Size))
}

// Reader reads copies.
type Reader struct {
	Store *store.Store
	Key   *secrets.QuarantineKey
}

// piece is one opened piece of m. No transaction is open afterwards.
func (r Reader) piece(ctx context.Context, m store.RefusedMail, n int) ([]byte, error) {
	sealed, err := r.Store.RefusedMailPiece(ctx, m.ID, n)
	if err != nil {
		return nil, err
	}
	return r.Key.OpenPiece(m.UID, m.KEKID, n, n == LastPiece(m), sealed)
}

// LastPiece is the number of the last piece of m. They count from 0.
func LastPiece(m store.RefusedMail) int { return pieceCount(m.Size) - 1 }

// OpenPiece opens piece n of m, and checks that it has the size that belongs to it.
func OpenPiece(key *secrets.QuarantineKey, m store.RefusedMail, n int, sealed []byte) ([]byte, error) {
	p, err := key.OpenPiece(m.UID, m.KEKID, n, n == LastPiece(m), sealed)
	if err != nil {
		return nil, readable(err)
	}
	want := int64(PieceSize)
	if n == LastPiece(m) {
		want = m.Size - int64(n)*PieceSize
	}
	if int64(len(p)) != want {
		return nil, ErrDamaged
	}
	return p, nil
}

// Check opens every piece of the copy of m and compares their size.
func (r Reader) Check(ctx context.Context, m store.RefusedMail) error {
	if m.Copy != store.CopyKept || Missing(m) && m.Pieces == 0 {
		return ErrNoCopy
	}
	if Missing(m) {
		return ErrDamaged
	}
	var size int64
	for n := range pieceCount(m.Size) {
		p, err := r.piece(ctx, m, n)
		if err != nil {
			return readable(err)
		}
		size += int64(len(p))
	}
	if size != m.Size {
		return ErrDamaged
	}
	return nil
}

// Write writes the copy of m to w, after a successful Check. It opens each piece
// again: a piece never changes, but somebody can delete the mail meanwhile.
func (r Reader) Write(ctx context.Context, m store.RefusedMail, w io.Writer) error {
	for n := range pieceCount(m.Size) {
		p, err := r.piece(ctx, m, n)
		if errors.Is(err, store.ErrNotFound) {
			return errors.New("the mail was deleted meanwhile: the output is not complete")
		}
		if err != nil {
			return readable(err)
		}
		if _, err := w.Write(p); err != nil {
			return err
		}
	}
	return nil
}

// Header returns the header lines of the copy of m, ready to print, and whether
// there were more than fit. It never returns a line of the body: it ends at the
// first line that is neither a field nor the continuation of one.
func (r Reader) Header(ctx context.Context, m store.RefusedMail) (lines []string, more bool, err error) {
	if m.Copy != store.CopyKept || m.Pieces == 0 {
		return nil, false, ErrNoCopy
	}
	p, err := r.piece(ctx, m, 0)
	if err != nil {
		return nil, false, readable(err)
	}
	lines, more = headerLines(p)
	return lines, more, nil
}

func headerLines(mail []byte) (lines []string, more bool) {
	rest := mail[:min(len(mail), maxHeader)]
	for {
		// A lone CR ends a line too: a program may take it as one.
		i := bytes.IndexAny(rest, "\r\n")
		if i < 0 {
			more = len(mail) > maxHeader
			if !more && headerLine(rest, len(lines) > 0) {
				lines = append(lines, Printable(string(rest)))
			}
			return lines, more
		}
		line := rest[:i]
		if rest[i] == '\r' && i+1 < len(rest) && rest[i+1] == '\n' {
			i++
		}
		rest = rest[i+1:]
		if !headerLine(line, len(lines) > 0) {
			return lines, false
		}
		lines = append(lines, Printable(string(line)))
	}
}

// headerLine says whether line is a header field, or the continuation of one if
// there was a field before.
func headerLine(line []byte, after bool) bool {
	if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
		return after && len(bytes.TrimSpace(line)) > 0
	}
	name, _, ok := bytes.Cut(line, []byte(":"))
	name = bytes.TrimRight(name, " \t")
	return ok && len(name) > 0 && !bytes.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' })
}

// Printable is s for a terminal, on one line: spaces of every kind become a
// space, and everything that does not print, such as control characters and
// those that turn the direction of the text, becomes U+FFFD.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsPrint(r):
			return r
		case r == '\t' || unicode.Is(unicode.Zs, r):
			return ' '
		}
		return '\uFFFD'
	}, s)
}
