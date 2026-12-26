package secrets

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/store"
)

// The keys for sending to the internet (pklnx/nuntius#159). Each DKIM key is a
// secret of its own, dkim/<id> in version 1; the SRS key has versions. They are
// not part of the keyring, so a broken one does not lock control.
const (
	dkimBits   = 2048
	srsKeySize = 32
	// maxDKIMPublic is the longest public part, as the schema has it.
	maxDKIMPublic = 512
)

func dkimName(name string) bool { return strings.HasPrefix(name, "dkim/") }

func newDKIMKey() (public, private []byte, err error) {
	k, err := rsa.GenerateKey(rand.Reader, dkimBits)
	if err != nil {
		return nil, nil, err
	}
	if private, err = x509.MarshalPKCS8PrivateKey(k); err != nil {
		return nil, nil, err
	}
	public, err = x509.MarshalPKIXPublicKey(k.Public())
	return public, private, err
}

// AddDKIMKey makes a DKIM key for the domain or alias domain and stores it
// sealed, in the state new. The key is made before any lock is taken.
func AddDKIMKey(ctx context.Context, st *store.Store, c Config, domain, selector string) (store.DKIMKey, error) {
	public, private, err := newDKIMKey()
	if err != nil {
		return store.DKIMKey{}, err
	}
	ss, sl, err := tlsSession(ctx, st, c)
	if err != nil {
		return store.DKIMKey{}, err
	}
	defer ss.Close(ctx)
	return st.AddDKIMKey(ctx, domain, selector, func(name string) store.SecretRow {
		return sl.mailRow(name, 1, public, private)
	})
}

// RotateSRSKey adds a version of the SRS key; see store.RotateSRSKey.
func RotateSRSKey(ctx context.Context, st *store.Store, c Config, force bool, now time.Time) error {
	key := make([]byte, srsKeySize)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	ss, sl, err := tlsSession(ctx, st, c)
	if err != nil {
		return err
	}
	defer ss.Close(ctx)
	return st.RotateSRSKey(ctx, force, now, func(version int) store.SecretRow {
		return sl.mailRow(store.SRSSecretName, version, nil, key)
	})
}

// WithSRSKey calls change with a function that seals a fresh SRS key as version
// 1. store.CreateAlias and store.UpdateAlias use it if their first outside
// target needs the key, in their own transaction. The bootstrap lock is held
// until change returns.
func WithSRSKey(ctx context.Context, st *store.Store, c Config, change func(seal store.SealSRSKey) error) error {
	key := make([]byte, srsKeySize)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	ss, sl, err := tlsSession(ctx, st, c)
	if err != nil {
		return err
	}
	defer ss.Close(ctx)
	return change(func() store.SecretRow { return sl.mailRow(store.SRSSecretName, 1, nil, key) })
}

// OpenMailKey opens the sealed DKIM or SRS key r of a publication: PKCS#8 in DER
// or 32 bytes. The key leaves control only in the answer to a server that needs
// it. An error names the row, never its content.
func (k *Keyring) OpenMailKey(r store.SecretRow) ([]byte, error) {
	if !dkimName(r.Name) && r.Name != store.SRSSecretName {
		return nil, fmt.Errorf("%w: %s is no DKIM or SRS key", ErrSecretsIncomplete, r.Name)
	}
	return openMailKey(k.sealer, r)
}

func (s *sealer) mailRow(name string, version int, public, private []byte) store.SecretRow {
	return store.SecretRow{Name: name, Version: version, Public: public, KEKID: s.id[:], Sealed: s.seal(name, version, public, private)}
}

// openMailKey opens the DKIM or SRS key r and checks its form: a DKIM key is
// PKCS#8 of an RSA key with 2048 bits that belongs to the public part. An error
// names the row, never its content.
func openMailKey(s *sealer, r store.SecretRow) ([]byte, error) {
	malformed := fmt.Errorf("%w: %s v%d", ErrSecretsIncomplete, r.Name, r.Version)
	if dkimName(r.Name) && (r.Version != 1 || len(r.Public) > maxDKIMPublic) || !dkimName(r.Name) && (r.Version < 1 || r.Public != nil) {
		return nil, malformed
	}
	plain, err := s.open(r.Name, r.Version, r.Public, r.KEKID, r.Sealed)
	if err != nil {
		return nil, err
	}
	if !dkimName(r.Name) {
		if len(plain) != srsKeySize {
			return nil, malformed
		}
		return plain, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(plain)
	if err != nil {
		return nil, malformed
	}
	k, ok := parsed.(*rsa.PrivateKey)
	if !ok || k.N.BitLen() != dkimBits {
		return nil, malformed
	}
	public, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil || !bytes.Equal(public, r.Public) {
		return nil, malformed
	}
	again, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil || !bytes.Equal(again, plain) {
		return nil, malformed
	}
	return plain, nil
}
