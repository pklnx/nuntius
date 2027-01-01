package secrets

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"time"
)

// SealedOverhead is how much longer a sealed value is: nonce and tag.
const SealedOverhead = 12 + 16

// Labels of the additional data. With two of them a piece never opens as
// details, and the other way round.
const (
	labelRefusedPiece   = "nuntius/v1/refused-piece"
	labelRefusedDetails = "nuntius/v1/refused-details"
)

// QuarantineKey seals and opens kept refused mails (pklnx/nuntius#164):
// AES-256-GCM with a random nonce per value, under a key derived from the KEK.
type QuarantineKey struct {
	id   KEKID
	aead cipher.AEAD
}

func (k *KEK) quarantine() (*QuarantineKey, error) {
	aead, err := k.derive(labelQuarantine)
	if err != nil {
		return nil, err
	}
	return &QuarantineKey{id: k.id, aead: aead}, nil
}

// KEKID is the id of the KEK that the key comes from.
func (q *QuarantineKey) KEKID() KEKID { return q.id }

// RefusedMail is what the details of a refused mail are bound to: the columns
// that are in clear. Nobody can change one of them unnoticed.
type RefusedMail struct {
	UID        [16]byte
	ReceivedAt time.Time // in microseconds, as PostgreSQL keeps it
	Size       int64
	ServerID   int64
	Reason     string
}

func (q *QuarantineKey) aad(label string, uid [16]byte) []byte {
	b := append(make([]byte, 0, 128), label...)
	b = append(b, 0)
	b = append(b, uid[:]...)
	return append(b, q.id[:]...)
}

// detailsAAD: the label, 0x00, uid, kek_id, then time, size and server with 8
// bytes each, and the reason at the end. So the encoding is unambiguous.
func (q *QuarantineKey) detailsAAD(m RefusedMail) []byte {
	b := q.aad(labelRefusedDetails, m.UID)
	for _, n := range []int64{m.ReceivedAt.UnixMicro(), m.Size, m.ServerID} {
		b = binary.BigEndian.AppendUint64(b, uint64(n)) //nolint:gosec // the bits count, not the value
	}
	return append(b, m.Reason...)
}

// pieceAAD: the label, 0x00, uid, kek_id, the number of the piece (8 bytes) and
// whether it is the last one (1 byte).
func (q *QuarantineKey) pieceAAD(uid [16]byte, n int, last bool) []byte {
	b := binary.BigEndian.AppendUint64(q.aad(labelRefusedPiece, uid), uint64(n)) //nolint:gosec // n >= 0
	if last {
		return append(b, 1)
	}
	return append(b, 0)
}

// SealDetails seals the details of m.
func (q *QuarantineKey) SealDetails(m RefusedMail, details []byte) []byte {
	return q.aead.Seal(nil, nil, details, q.detailsAAD(m)) //nolint:gosec // G407: the nonce is random (derive)
}

// OpenDetails opens the details of m that were sealed under the KEK kekID.
func (q *QuarantineKey) OpenDetails(m RefusedMail, kekID, sealed []byte) ([]byte, error) {
	return q.open(kekID, sealed, q.detailsAAD(m))
}

// SealPiece appends to dst piece n of the mail uid, sealed. last says that no
// piece follows.
func (q *QuarantineKey) SealPiece(dst []byte, uid [16]byte, n int, last bool, piece []byte) []byte {
	return q.aead.Seal(dst, nil, piece, q.pieceAAD(uid, n, last)) //nolint:gosec // G407: the nonce is random (derive)
}

// OpenPiece opens piece n of the mail uid. It opens only there.
func (q *QuarantineKey) OpenPiece(uid [16]byte, kekID []byte, n int, last bool, sealed []byte) ([]byte, error) {
	return q.open(kekID, sealed, q.pieceAAD(uid, n, last))
}

func (q *QuarantineKey) open(kekID, sealed, aad []byte) ([]byte, error) {
	return openUnder(q.id, q.aead, kekID, sealed, aad)
}

// openUnder opens a value with a key of the KEK id. It gives ErrWrongKEK for a
// value of another KEK, before it tries to open it, and ErrTampered for one that
// does not open.
func openUnder(id KEKID, aead cipher.AEAD, kekID, sealed, aad []byte) ([]byte, error) {
	if !bytes.Equal(kekID, id[:]) {
		return nil, fmt.Errorf("%w: sealed under the KEK %x, the KEK file is %s", ErrWrongKEK, kekID, id)
	}
	pt, err := aead.Open(nil, nil, sealed, aad)
	if err != nil {
		return nil, ErrTampered
	}
	return pt, nil
}
