package secrets

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func testQuarantineKey(t *testing.T) *QuarantineKey {
	t.Helper()
	q, err := testKEK(t).quarantine()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// The key is one of its own: a control secret does not open with it.
func TestQuarantineKeyIsItsOwn(t *testing.T) {
	k := testKEK(t)
	q, err := k.quarantine()
	if err != nil {
		t.Fatal(err)
	}
	s, err := newSealer(k)
	if err != nil {
		t.Fatal(err)
	}
	if q.KEKID() != k.ID() {
		t.Error("another id than the KEK's")
	}
	aad := []byte("the same")
	if _, err := s.aead.Open(nil, nil, q.aead.Seal(nil, nil, []byte("x"), aad), aad); err == nil {
		t.Error("the quarantine key is the key of the control secrets")
	}
}

func TestRefusedPieceIsBoundToItsPlace(t *testing.T) {
	q := testQuarantineKey(t)
	id := q.id[:]
	uid, other := [16]byte{1}, [16]byte{2}
	pt := []byte("a piece of a mail")
	sealed := q.SealPiece(nil, uid, 3, false, pt)
	if len(sealed) != len(pt)+SealedOverhead || bytes.Contains(sealed, pt) {
		t.Fatalf("%d sealed bytes", len(sealed))
	}
	if got, err := q.OpenPiece(uid, id, 3, false, sealed); err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("open: %q, %v", got, err)
	}
	flipped := bytes.Clone(sealed)
	flipped[len(flipped)/2] ^= 1
	for name, open := range map[string]func() ([]byte, error){
		"another mail":  func() ([]byte, error) { return q.OpenPiece(other, id, 3, false, sealed) },
		"another place": func() ([]byte, error) { return q.OpenPiece(uid, id, 2, false, sealed) },
		"as the last":   func() ([]byte, error) { return q.OpenPiece(uid, id, 3, true, sealed) },
		"one bit":       func() ([]byte, error) { return q.OpenPiece(uid, id, 3, false, flipped) },
		"cut":           func() ([]byte, error) { return q.OpenPiece(uid, id, 3, false, sealed[:5]) },
		"as details":    func() ([]byte, error) { return q.OpenDetails(RefusedMail{UID: uid}, id, sealed) },
	} {
		if got, err := open(); !errors.Is(err, ErrTampered) || got != nil {
			t.Errorf("%s: %q, %v, want ErrTampered", name, got, err)
		}
	}
}

func TestRefusedDetailsBindTheClearColumns(t *testing.T) {
	q := testQuarantineKey(t)
	m := RefusedMail{UID: [16]byte{1}, ReceivedAt: time.UnixMicro(1_798_000_000_000_001), Size: 9, ServerID: 4, Reason: "virus"}
	sealed := q.SealDetails(m, []byte("details"))
	if got, err := q.OpenDetails(m, q.id[:], sealed); err != nil || string(got) != "details" {
		t.Fatalf("open: %q, %v", got, err)
	}
	for name, change := range map[string]func(*RefusedMail){
		"uid":    func(m *RefusedMail) { m.UID[15]++ },
		"time":   func(m *RefusedMail) { m.ReceivedAt = m.ReceivedAt.Add(time.Microsecond) },
		"size":   func(m *RefusedMail) { m.Size++ },
		"server": func(m *RefusedMail) { m.ServerID++ },
		"reason": func(m *RefusedMail) { m.Reason = "spam" },
	} {
		c := m
		change(&c)
		if _, err := q.OpenDetails(c, q.id[:], sealed); !errors.Is(err, ErrTampered) {
			t.Errorf("%s changed: %v, want ErrTampered", name, err)
		}
	}
}

// A row of another KEK has its own error. A forged id does not help.
func TestRefusedMailOfAnotherKEK(t *testing.T) {
	a, b := testQuarantineKey(t), testQuarantineKey(t)
	sealed := a.SealPiece(nil, [16]byte{1}, 0, true, []byte("x"))
	if _, err := b.OpenPiece([16]byte{1}, a.id[:], 0, true, sealed); !errors.Is(err, ErrWrongKEK) {
		t.Errorf("another KEK: %v, want ErrWrongKEK", err)
	}
	if _, err := b.OpenPiece([16]byte{1}, b.id[:], 0, true, sealed); !errors.Is(err, ErrTampered) {
		t.Errorf("a forged id: %v, want ErrTampered", err)
	}
}
