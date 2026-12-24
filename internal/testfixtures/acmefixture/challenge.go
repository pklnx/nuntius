// Package acmefixture makes synthetic TLS-ALPN-01 challenges with throwaway
// keys, for tests and test tools only.
package acmefixture

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/pklnx/nuntius/internal/publictls"
)

// Challenge builds one certificate per name, in the order given, with the
// library that control's ACME client is to use. It contacts nobody.
func Challenge(names []string, epoch int64, expires time.Time) (*publictls.Challenge, error) {
	account, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	c := &publictls.Challenge{Epoch: epoch, Expires: expires.UTC().Format(time.RFC3339), Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}
	client := &acme.Client{Key: account}
	for _, name := range names {
		cert, err := client.TLSALPN01ChallengeCert("synthetic-token", name, acme.WithKey(key))
		if err != nil {
			return nil, err
		}
		c.Certificates = append(c.Certificates, Certificate(name, cert.Certificate[0]))
	}
	return c, nil
}

// Certificate is the entry of a challenge for one DER certificate.
func Certificate(name string, der []byte) publictls.ChallengeCertificate {
	digest := sha256.Sum256(der)
	return publictls.ChallengeCertificate{Name: name, DER: base64.StdEncoding.EncodeToString(der), Digest: hex.EncodeToString(digest[:])}
}
