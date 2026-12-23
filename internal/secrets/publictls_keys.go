package secrets

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"slices"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store"
)

// OptionalSecretName is a closed key-purpose vocabulary, separate from PKI.
type OptionalSecretName string

// Closed optional key purposes, never part of the base PKI version map.
const (
	NameACMEAccount   OptionalSecretName = "acme/account"
	NameACMEChallenge OptionalSecretName = "acme/challenge"
	NameEdgeTLS       OptionalSecretName = "tls/edge"
)

func optionalName(n string) bool {
	return n == string(NameACMEAccount) || n == string(NameACMEChallenge) || n == string(NameEdgeTLS)
}

func openOptional(s *sealer, r store.SecretRow) ([]byte, error) {
	if !optionalName(r.Name) || r.Version < 1 || len(r.Public) > 1024 || len(r.Sealed) > 8220 {
		return nil, ErrSecretsIncomplete
	}
	der, err := s.open(r.Name, r.Version, r.Public, r.KEKID, r.Sealed)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, ErrSecretsIncomplete
	}
	signer, err := publictls.SupportedKey(k)
	if err != nil {
		return nil, ErrSecretsIncomplete
	}
	if r.Name != string(NameEdgeTLS) {
		key, ok := k.(*ecdsa.PrivateKey)
		if !ok || key.Curve != elliptic.P256() {
			return nil, ErrSecretsIncomplete
		}
	}
	pub, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(pub, r.Public) {
		return nil, ErrSecretsIncomplete
	}
	canonical, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, ErrSecretsIncomplete
	}
	return der, nil
}

// baseRows authenticates every latest optional purpose, but never admits it to
// the base keyring/version map. Unknown names fail closed.
func baseRows(s *sealer, rows []store.SecretRow) ([]store.SecretRow, error) {
	var base []store.SecretRow
	for _, r := range rows {
		if slices.Contains(secretNames(), r.Name) {
			base = append(base, r)
			continue
		}
		if _, err := openOptional(s, r); err != nil {
			return nil, err
		}
	}
	return base, nil
}
