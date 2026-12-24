package edgereplica

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
)

type signedMaterial struct {
	anchor     *x509.Certificate
	list       *pki.CRL
	readyUntil time.Time
}

func boundedBase64(s string, limit int) ([]byte, error) {
	if len(s) > base64.StdEncoding.EncodedLen(limit) {
		return nil, errInvalid
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) == 0 || len(b) > limit || base64.StdEncoding.EncodeToString(b) != s {
		return nil, errInvalid
	}
	return b, nil
}

func materialEntries(m Material) (int, error) {
	der, err := boundedBase64(m.CRLDER, MaxCRLBytes)
	if err != nil {
		return 0, err
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil || len(list.RevokedCertificateEntries) > MaxCRLEntries {
		return 0, errInvalid
	}
	return len(list.RevokedCertificateEntries), nil
}

// verifyMaterial checks the signed bytes at the time now; nil is a baseline
// (Baseline), whose dates do not matter.
func verifyMaterial(m Material, id Identity, generation uint64, now *time.Time) (signedMaterial, int, error) {
	bad := func() (signedMaterial, int, error) { return signedMaterial{}, 0, errInvalid }
	if m.Generation != generation {
		return bad()
	}
	der, err := boundedBase64(m.AnchorDER, MaxAnchorBytes)
	if err != nil {
		return bad()
	}
	a, err := x509.ParseCertificate(der)
	if err != nil {
		return bad()
	}
	pub, ok := a.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() || !a.IsCA || !a.BasicConstraintsValid || !a.MaxPathLenZero || a.MaxPathLen != 0 ||
		a.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || a.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
		len(a.ExtKeyUsage) != 0 || len(a.UnknownExtKeyUsage) != 0 || len(a.UnhandledCriticalExtensions) != 0 || len(a.SubjectKeyId) != 20 ||
		a.SerialNumber.Sign() <= 0 || a.SerialNumber.BitLen() != 128 || a.NotAfter.Sub(a.NotBefore) != pki.AnchorLifetime ||
		len(a.DNSNames) != 0 || len(a.EmailAddresses) != 0 || len(a.IPAddresses) != 0 || len(a.URIs) != 0 ||
		a.Subject.CommonName != "Nuntius store-client anchor" || len(a.Subject.Organization) != 1 || a.Subject.Organization[0] != id.DeploymentID ||
		!bytes.Equal(a.RawSubject, a.RawIssuer) || a.CheckSignatureFrom(a) != nil || now != nil && (now.Before(a.NotBefore) || !now.Before(a.NotAfter)) {
		return bad()
	}
	pubDER, err := x509.MarshalPKIXPublicKey(a.PublicKey)
	if err != nil {
		return bad()
	}
	skid := sha256.Sum256(pubDER)
	if !bytes.Equal(a.SubjectKeyId, skid[:20]) {
		return bad()
	}
	criticalUsage, criticalConstraints := false, false
	for _, extension := range a.Extensions {
		if extension.Id.String() == "2.5.29.15" {
			criticalUsage = extension.Critical
		}
		if extension.Id.String() == "2.5.29.19" {
			criticalConstraints = extension.Critical
		}
	}
	if !criticalUsage || !criticalConstraints {
		return bad()
	}
	crlDER, err := boundedBase64(m.CRLDER, MaxCRLBytes)
	if err != nil {
		return bad()
	}
	parsed, err := x509.ParseRevocationList(crlDER)
	if err != nil || parsed.SignatureAlgorithm != x509.ECDSAWithSHA256 || !bytes.Equal(parsed.AuthorityKeyId, a.SubjectKeyId) || len(parsed.RevokedCertificateEntries) > MaxCRLEntries || parsed.NextUpdate.Sub(parsed.ThisUpdate) != pki.CRLLifetime {
		return bad()
	}
	at := parsed.ThisUpdate
	if now != nil {
		at = *now
	}
	list, err := pki.VerifyCRL(crlDER, a, nil, at)
	if err != nil {
		return bad()
	}
	return signedMaterial{a, list, list.ValidUntil().Add(-24 * time.Hour)}, len(parsed.RevokedCertificateEntries), nil
}

func materialAdvance(next, held signedMaterial, now time.Time) error {
	if !next.anchor.Equal(held.anchor) {
		return nil
	}
	if _, err := pki.VerifyCRL(next.list.Raw, next.anchor, held.list, now); err != nil {
		return errInvalid
	}
	// A higher logical publication requires a higher signed number, even when the
	// generic PKI verifier would accept an identical CRL idempotently.
	if next.list.Number.Cmp(held.list.Number) <= 0 {
		return errInvalid
	}
	return nil
}
