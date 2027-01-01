package secrets

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

func testTOTP(t *testing.T) (*TOTPKey, AdminHandle, []byte) {
	t.Helper()
	k, err := testKEK(t).totp()
	if err != nil {
		t.Fatal(err)
	}
	var admin AdminHandle
	secret := make([]byte, 20)
	for _, b := range [][]byte{admin[:], secret} {
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
	}
	return k, admin, secret
}

// A sealed TOTP secret opens only for its administrator and under its KEK.
func TestTOTPSecretIsBoundToItsAdministrator(t *testing.T) {
	k, admin, secret := testTOTP(t)
	id := k.KEKID()
	sealed := k.Seal(admin, secret)
	if len(sealed) != len(secret)+SealedOverhead || bytes.Contains(sealed, secret) {
		t.Fatalf("%d sealed bytes", len(sealed))
	}
	if bytes.Equal(sealed, k.Seal(admin, secret)) {
		t.Error("the same bytes twice")
	}
	if got, err := k.Open(admin, id[:], sealed); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open: %v", err)
	}
	other := admin
	other[63] ^= 1
	flipped := bytes.Clone(sealed)
	flipped[len(flipped)/2] ^= 1
	foreign, _, _ := testTOTP(t)
	foreignID := foreign.KEKID()
	for name, c := range map[string]struct {
		open func() ([]byte, error)
		want error
	}{
		"another administrator": {func() ([]byte, error) { return k.Open(other, id[:], sealed) }, ErrTampered},
		"one bit":               {func() ([]byte, error) { return k.Open(admin, id[:], flipped) }, ErrTampered},
		"cut":                   {func() ([]byte, error) { return k.Open(admin, id[:], sealed[:5]) }, ErrTampered},
		"another KEK":           {func() ([]byte, error) { return foreign.Open(admin, id[:], sealed) }, ErrWrongKEK},
		"a forged KEK id":       {func() ([]byte, error) { return foreign.Open(admin, foreignID[:], sealed) }, ErrTampered},
	} {
		got, err := c.open()
		if !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), string(secret)) {
			t.Errorf("%s: the error has the secret", name)
		}
	}
}

// The key is one of its own, not the one of the control secrets or of the
// refused mails.
func TestTOTPKeyIsItsOwn(t *testing.T) {
	kek := testKEK(t)
	k, err := kek.totp()
	if err != nil {
		t.Fatal(err)
	}
	s, err := newSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	q, err := kek.quarantine()
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("the same")
	sealed := k.aead.Seal(nil, nil, []byte("x"), aad)
	if _, err := s.aead.Open(nil, nil, sealed, aad); err == nil {
		t.Error("it is the key of the control secrets")
	}
	if _, err := q.aead.Open(nil, nil, sealed, aad); err == nil {
		t.Error("it is the key of the refused mails")
	}
}
