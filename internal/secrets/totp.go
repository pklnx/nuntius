package secrets

import "crypto/cipher"

// labelTOTPSecret starts the additional data of a TOTP secret.
const labelTOTPSecret = "nuntius/v1/totp-secret" //nolint:gosec // G101: a label, not a credential

// AdminHandle is the random handle of an administrator (admins.handle).
type AdminHandle [64]byte

// TOTPKey seals and opens the TOTP secrets of the administrators
// (pklnx/nuntius#219): AES-256-GCM with a random nonce per value, under a key
// derived from the KEK. A dump of the database alone gives no second factor.
type TOTPKey struct {
	id   KEKID
	aead cipher.AEAD
}

func (k *KEK) totp() (*TOTPKey, error) {
	aead, err := k.derive(labelTOTP)
	if err != nil {
		return nil, err
	}
	return &TOTPKey{id: k.id, aead: aead}, nil
}

// KEKID is the id of the KEK that the key comes from (admins.totp_kek_id).
func (t *TOTPKey) KEKID() KEKID { return t.id }

// aad binds a secret to its administrator: the label, 0x00, the handle, kek_id.
func (t *TOTPKey) aad(admin AdminHandle) []byte {
	b := append(make([]byte, 0, 128), labelTOTPSecret...)
	b = append(b, 0)
	b = append(b, admin[:]...)
	return append(b, t.id[:]...)
}

// Seal seals the TOTP secret of admin.
func (t *TOTPKey) Seal(admin AdminHandle, secret []byte) []byte {
	return t.aead.Seal(nil, nil, secret, t.aad(admin)) //nolint:gosec // G407: the nonce is random (derive)
}

// Open opens the TOTP secret of admin that was sealed under the KEK kekID. It
// gives ErrWrongKEK or ErrTampered, and its errors never quote a value.
func (t *TOTPKey) Open(admin AdminHandle, kekID, sealed []byte) ([]byte, error) {
	return openUnder(t.id, t.aead, kekID, sealed, t.aad(admin))
}
