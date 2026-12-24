package publictls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"slices"
)

// The responder's volume holds ChallengeFile (0400), written first, and the
// decimal counter "generation" (0444), written last. No ChallengeFile means no
// challenge. The agent writes both, the responder only reads.
const (
	ChallengeFile = "challenge.json"
	// MaxChallengeFile holds MaxNames certificates of MaxChallengeDER bytes and
	// a key of MaxKey bytes, encoded.
	MaxChallengeFile = 80 << 10
	// ACMEProtocol is the one ALPN protocol of a TLS-ALPN-01 validation.
	ACMEProtocol = "acme-tls/1"
)

// acmeIdentifier is RFC 8737's certificate extension.
var acmeIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// Certs checks that the challenge is one for TLS-ALPN-01 (RFC 8737) and nothing
// else, and returns its certificates by name: one P-256 key for all; each
// certificate names exactly its own DNS name, has the critical acmeIdentifier
// extension with 32 bytes and is no CA. The dates of a certificate do not count;
// the challenge has its own deadline, which the caller judges.
func (c *Challenge) Certs() (map[string]*tls.Certificate, error) {
	if err := checkChallenge(c); err != nil {
		return nil, err
	}
	block, rest := pem.Decode([]byte(c.Key))
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(rest) != 0 {
		return nil, ErrInvalid
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, ErrInvalid
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, ErrInvalid
	}
	out := make(map[string]*tls.Certificate, len(c.Certificates))
	for _, v := range c.Certificates {
		names, err := Names([]string{v.Name})
		if err != nil || names[0] != v.Name {
			return nil, ErrInvalid
		}
		der, err := base64.StdEncoding.DecodeString(v.DER)
		if err != nil {
			return nil, ErrInvalid
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil || leaf.IsCA || !dnsOnlySAN(leaf) || !slices.Equal(leaf.DNSNames, names) || !key.PublicKey.Equal(leaf.PublicKey) || !hasACMEIdentifier(leaf) {
			return nil, ErrInvalid
		}
		out[v.Name] = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	}
	return out, nil
}

// hasACMEIdentifier requires the extension to be critical, to hold a DER octet
// string of 32 bytes, and to be the only critical one that x509 does not know.
func hasACMEIdentifier(leaf *x509.Certificate) bool {
	if len(leaf.UnhandledCriticalExtensions) != 1 || !leaf.UnhandledCriticalExtensions[0].Equal(acmeIdentifier) {
		return false
	}
	for _, e := range leaf.Extensions {
		if e.Id.Equal(acmeIdentifier) {
			return len(e.Value) == 34 && e.Value[0] == asn1.TagOctetString && e.Value[1] == 32
		}
	}
	return false
}

// EncodeChallenge gives the bytes of ChallengeFile for a challenge that Certs
// accepts.
func EncodeChallenge(c *Challenge) ([]byte, error) {
	if _, err := c.Certs(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return nil, ErrInvalid
	}
	if len(b) > MaxChallengeFile {
		return nil, ErrSize
	}
	return b, nil
}

// DecodeChallenge accepts exactly what EncodeChallenge gives.
func DecodeChallenge(b []byte) (*Challenge, map[string]*tls.Certificate, error) {
	if len(b) > MaxChallengeFile {
		return nil, nil, ErrSize
	}
	if err := admitJSON(b); err != nil {
		return nil, nil, err
	}
	c := new(Challenge)
	if err := json.Unmarshal(b, c); err != nil {
		return nil, nil, ErrInvalid
	}
	certs, err := c.Certs()
	if err != nil {
		return nil, nil, err
	}
	if again, err := json.Marshal(c); err != nil || !bytes.Equal(again, b) {
		return nil, nil, ErrInvalid
	}
	return c, certs, nil
}
