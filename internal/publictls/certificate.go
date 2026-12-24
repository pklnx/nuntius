package publictls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"slices"
	"time"
)

// Material is an immutable candidate by convention; callers must revalidate
// exact bytes at commit. SQL stores Chain and sealed KeyDER separately.
type Material struct {
	// Names are the leaf's canonical DNS names.
	Names       []string
	Chain       []byte
	KeyPEM      []byte
	KeyDER      []byte
	PublicDER   []byte
	Leaf        *x509.Certificate
	Fingerprint string
	// ValidFrom/ValidUntil intersect the validity of every supplied certificate,
	// including a supplied root. They do not replace the leaf's metadata.
	ValidFrom, ValidUntil time.Time
}

// SupportedKey returns the supported signer, never accepting encrypted keys.
func SupportedKey(k any) (crypto.Signer, error) {
	switch k := k.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return nil, ErrInvalid
		}
		return k, nil
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 || k.N.BitLen() > 4096 || k.Validate() != nil {
			return nil, ErrInvalid
		}
		return k, nil
	default:
		return nil, ErrInvalid
	}
}

// ParseBundle validates structure, names, signatures and time before producing
// canonical PEM. An omitted terminal root is allowed; import asserts no public
// trust path. Deliverability is a separate producer precommit check (Validate).
// Every supplied certificate must be valid at now: only import and issuance
// call it. Delivery never refuses a certificate because of its dates.
func ParseBundle(bundle []byte, names []string, now time.Time) (*Material, error) {
	if len(bundle) > MaxBundle {
		return nil, ErrSize
	}
	// `cat a b` joins two boundary lines when a has no final newline. Ten dashes
	// before BEGIN can mean nothing else: base64 has no dash.
	bundle = bytes.ReplaceAll(bundle, []byte("----------BEGIN "), []byte("-----\n-----BEGIN "))
	m, err := parseBundle(bundle, names)
	if err != nil {
		return nil, err
	}
	if now.Before(m.ValidFrom) {
		return nil, &NotYetValidError{From: m.ValidFrom}
	}
	if !now.Before(m.ValidUntil) {
		return nil, refused("expired")
	}
	return m, nil
}

// refused is an ErrInvalid that says what is wrong with a bundle. The reason is a
// fixed text: it never quotes the bundle, which holds a private key.
func refused(reason string) error { return fmt.Errorf("%w: %s", ErrInvalid, reason) }

// NotYetValidError is the one refusal that time alone repairs: everything else
// about the bundle is in order. It is an ErrInvalid.
type NotYetValidError struct{ From time.Time }

func (e *NotYetValidError) Error() string { return ErrInvalid.Error() + ": not valid yet" }
func (e *NotYetValidError) Unwrap() error { return ErrInvalid }

// parseBundle is ParseBundle without the clock.
func parseBundle(bundle []byte, names []string) (*Material, error) {
	if len(bundle) > MaxBundle {
		return nil, ErrSize
	}
	canonical, err := Names(names)
	if err != nil || !slices.Equal(canonical, names) {
		return nil, ErrInvalid
	}
	if len(bytes.TrimSpace(bundle)) == 0 {
		return nil, refused("the bundle is empty")
	}
	var certs []*x509.Certificate
	var key crypto.Signer
	for len(bytes.TrimSpace(bundle)) > 0 {
		bundle = bytes.TrimSpace(bundle)
		if !bytes.HasPrefix(bundle, []byte("-----BEGIN ")) {
			return nil, refused("the bundle has text outside its PEM blocks")
		}
		b, rest := pem.Decode(bundle)
		if b != nil && (b.Type == "ENCRYPTED PRIVATE KEY" || b.Headers["DEK-Info"] != "") {
			return nil, refused("the private key is encrypted; decrypt it first")
		}
		// pem.Decode may otherwise skip malformed leading PEM and find a later
		// block. Admit exactly the first BEGIN/END pair in the consumed prefix.
		consumed := bundle[:len(bundle)-len(rest)]
		if b == nil || len(b.Headers) != 0 || bytes.Count(consumed, []byte("-----BEGIN ")) != 1 || bytes.Count(consumed, []byte("-----END ")) != 1 {
			return nil, refused("a PEM block is cut off or damaged")
		}
		bundle = rest
		switch b.Type {
		case "CERTIFICATE":
			if len(certs) >= 5 {
				return nil, ErrInvalid
			}
			c, e := x509.ParseCertificate(b.Bytes)
			if e != nil {
				return nil, ErrInvalid
			}
			certs = append(certs, c)
		case "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY":
			if key != nil {
				return nil, refused("the bundle has more than one private key")
			}
			var k any
			var e error
			switch b.Type {
			case "PRIVATE KEY":
				k, e = x509.ParsePKCS8PrivateKey(b.Bytes)
			case "EC PRIVATE KEY":
				k, e = x509.ParseECPrivateKey(b.Bytes)
			case "RSA PRIVATE KEY":
				k, e = x509.ParsePKCS1PrivateKey(b.Bytes)
			}
			if e != nil {
				return nil, ErrInvalid
			}
			key, e = SupportedKey(k)
			if e != nil {
				return nil, refused("the key type is not supported: use ECDSA P-256 or P-384, or RSA with 2048 to 4096 bits")
			}
		case "EC PARAMETERS": // `openssl ecparam -genkey` writes it before the key, which names its curve itself
		default:
			return nil, ErrInvalid
		}
	}
	if key == nil {
		return nil, refused("the bundle has no private key")
	}
	if len(certs) == 0 {
		return nil, refused("the bundle has no certificate")
	}
	leaf := certs[0]
	if leaf.IsCA {
		return nil, refused("the first certificate is an issuer's; your own must come first")
	}
	if !dnsOnlySAN(leaf) {
		return nil, ErrInvalid
	}
	got, e := Names(leaf.DNSNames)
	if e != nil || !slices.Equal(got, names) {
		return nil, refused("the certificate's names are not exactly the configured ones")
	}
	if len(leaf.IPAddresses) > 0 || len(leaf.EmailAddresses) > 0 || len(leaf.URIs) > 0 || !leaf.BasicConstraintsValid || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || len(leaf.UnknownExtKeyUsage) > 0 {
		return nil, ErrInvalid
	}
	pub, e := x509.MarshalPKIXPublicKey(key.Public())
	if e != nil || !bytes.Equal(pub, leaf.RawSubjectPublicKeyInfo) {
		return nil, refused("the private key does not belong to the first certificate")
	}
	seen := map[[32]byte]bool{}
	for i, c := range certs {
		digest := sha256.Sum256(c.Raw)
		if seen[digest] || len(c.UnhandledCriticalExtensions) > 0 {
			return nil, ErrInvalid
		}
		seen[digest] = true
		if i > 0 {
			if !c.IsCA || !c.BasicConstraintsValid || c.KeyUsage&x509.KeyUsageCertSign == 0 || !bytes.Equal(certs[i-1].RawIssuer, c.RawSubject) || certs[i-1].CheckSignatureFrom(c) != nil {
				return nil, refused("a certificate is not the issuer of the one before it")
			}
			if c.MaxPathLen >= 0 && (c.MaxPathLen > 0 || c.MaxPathLenZero) && i-1 > c.MaxPathLen {
				return nil, ErrInvalid
			}
		}
		if i == len(certs)-1 && bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) != nil {
			return nil, ErrInvalid
		}
	}
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return nil, ErrInvalid
	}
	m := &Material{Names: got, KeyDER: der, KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), PublicDER: pub, Leaf: leaf}
	m.ValidFrom, m.ValidUntil = leaf.NotBefore, leaf.NotAfter
	for _, c := range certs {
		m.Chain = append(m.Chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		if c.NotBefore.After(m.ValidFrom) {
			m.ValidFrom = c.NotBefore
		}
		if c.NotAfter.Before(m.ValidUntil) {
			m.ValidUntil = c.NotAfter
		}
	}
	d := sha256.Sum256(leaf.Raw)
	m.Fingerprint = hex.EncodeToString(d[:])
	return m, nil
}

// dnsOnlySAN closes GeneralNames to primitive context-specific dNSName values.
// x509 exposes only some SAN alternatives in its parsed fields; inspecting those
// fields alone silently admits registeredID, otherName and directoryName. This
// check is leaf-only: issuer SANs are not constrained to the mail profile.
func dnsOnlySAN(leaf *x509.Certificate) bool {
	for _, extension := range leaf.Extensions {
		if !extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var sequence asn1.RawValue
		rest, err := asn1.Unmarshal(extension.Value, &sequence)
		if err != nil || len(rest) != 0 || sequence.Class != asn1.ClassUniversal || sequence.Tag != asn1.TagSequence || !sequence.IsCompound || len(sequence.Bytes) == 0 {
			return false
		}
		content := sequence.Bytes
		for len(content) > 0 {
			var name asn1.RawValue
			content, err = asn1.Unmarshal(content, &name)
			if err != nil || name.Class != asn1.ClassContextSpecific || name.Tag != 2 || name.IsCompound {
				return false
			}
		}
		return true
	}
	return false
}
