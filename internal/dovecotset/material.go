// Package dovecotset writes the agent's Dovecot material: versioned material
// sets under sets/<seq>/ and the typed nuntius.conf pointer that names one of
// them (plan of pklnx/nuntius#2, revision 2, designs 1 and 2). Every file name,
// path and setting is compiled here; wire data supplies only validated bytes
// and tokens. Material is validated before anything is written, because a
// Dovecot reload accepts readable but invalid material (dovecot-reload.md, M3e).
package dovecotset

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"time"
)

// Role is one Dovecot role the agent writes for.
type Role string

// The two Dovecot roles.
const (
	Edge  Role = "edge"
	Store Role = "store"
)

// ErrInvalid refuses material or a pointer before any write.
var ErrInvalid = errors.New("dovecot material refused")

// maxFile bounds every material file.
const maxFile = 16 << 10

// maxAnchors bounds the CA certificates in an edge trust file.
const maxAnchors = 4

// Material is one role's set content. Edge uses ClientPEM (PKCS#8 private key,
// then the leaf certificate) and TrustPEM (CA certificates for
// ssl_client_ca_file, no CRL). Store uses the mail_crypt pair.
type Material struct {
	Role            Role
	ClientPEM       []byte
	TrustPEM        []byte
	CryptPrivatePEM []byte
	CryptPublicPEM  []byte
}

type file struct {
	name string
	data []byte
}

// setNames are the compiled file names of one role's set, in digest order.
func setNames(r Role) []string {
	if r == Edge {
		return []string{"client.pem", "trust.pem"}
	}
	return []string{"mail-crypt-private.pem", "mail-crypt-public.pem"}
}

func (m Material) files() []file {
	if m.Role == Edge {
		return []file{{"client.pem", m.ClientPEM}, {"trust.pem", m.TrustPEM}}
	}
	return []file{{"mail-crypt-private.pem", m.CryptPrivatePEM}, {"mail-crypt-public.pem", m.CryptPublicPEM}}
}

// Trust is what the agent has verified before it validates edge material:
// Issuers are the accepted anchors that issue the edge-dovecot leaf (the
// store-client anchors), Anchors are the CA certificates trust.pem must hold
// (byte for byte the accepted ones, for ssl_client_ca_file), and Now is the
// time of the check. A store's material needs none of them.
type Trust struct {
	Issuers []*x509.Certificate
	Anchors []*x509.Certificate
	Now     time.Time
}

// Validate is the pre-write validation (plan, design 2, B4). Edge: both files
// are exactly the expected PEM blocks with nothing before, between or after
// them but whitespace; the key matches the leaf, the leaf chains to one of
// t.Issuers and is valid at t.Now; trust.pem holds exactly t.Anchors, byte-equal
// DER. Store: the mail_crypt private key matches its public key.
func (m Material) Validate(t Trust) error {
	_, err := m.Canonical(t)
	return err
}

// Canonical validates m and returns it with every file re-encoded from its
// validated blocks. WriteSet writes the canonical form, so the volume never
// holds bytes the validation did not parse.
func (m Material) Canonical(t Trust) (Material, error) {
	switch m.Role {
	case Edge:
		if len(m.CryptPrivatePEM) != 0 || len(m.CryptPublicPEM) != 0 {
			return Material{}, ErrInvalid
		}
		if err := validateEdge(m.ClientPEM, m.TrustPEM, t); err != nil {
			return Material{}, err
		}
	case Store:
		if len(m.ClientPEM) != 0 || len(m.TrustPEM) != 0 {
			return Material{}, ErrInvalid
		}
		if err := validateStore(m.CryptPrivatePEM, m.CryptPublicPEM); err != nil {
			return Material{}, err
		}
	default:
		return Material{}, ErrInvalid
	}
	return m.canonical()
}

// canonical re-encodes every file from its blocks (no validation beyond the
// strict block syntax). Digest uses it too, so the digest of material before
// WriteSet equals the digest of the set ReadSet returns.
func (m Material) canonical() (Material, error) {
	out := Material{Role: m.Role}
	dst := []*[]byte{&out.ClientPEM, &out.TrustPEM}
	if m.Role == Store {
		dst = []*[]byte{&out.CryptPrivatePEM, &out.CryptPublicPEM}
	}
	for i, f := range m.files() {
		bs, err := blocks(f.data, maxAnchors+1)
		if err != nil {
			return Material{}, err
		}
		var b bytes.Buffer
		for _, blk := range bs {
			if pem.Encode(&b, blk) != nil {
				return Material{}, ErrInvalid
			}
		}
		*dst[i] = b.Bytes()
	}
	return out, nil
}

var pemBegin = []byte("-----BEGIN ")

// blocks decodes a bounded file of PEM blocks with nothing but whitespace
// around them. pem.Decode skips text before a block and skips a block it
// cannot decode, so each step must start at "-----BEGIN " and consume exactly
// one block.
func blocks(raw []byte, limit int) ([]*pem.Block, error) {
	if len(raw) == 0 || len(raw) > maxFile {
		return nil, ErrInvalid
	}
	var out []*pem.Block
	rest := bytes.TrimLeft(raw, " \t\r\n")
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, pemBegin) || len(out) == limit {
			return nil, ErrInvalid
		}
		b, next := pem.Decode(rest)
		if b == nil || len(b.Headers) != 0 || bytes.Count(rest[:len(rest)-len(next)], pemBegin) != 1 {
			return nil, ErrInvalid
		}
		out = append(out, b)
		rest = bytes.TrimLeft(next, " \t\r\n")
	}
	return out, nil
}

func ecKey(der []byte) (*ecdsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, ErrInvalid
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, ErrInvalid
	}
	return ec, nil
}

func validateEdge(client, trust []byte, t Trust) error {
	bs, err := blocks(client, 2)
	if err != nil || len(bs) != 2 || bs[0].Type != "PRIVATE KEY" || bs[1].Type != "CERTIFICATE" {
		return ErrInvalid
	}
	key, err := ecKey(bs[0].Bytes)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(bs[1].Bytes)
	if err != nil || leaf.IsCA || !key.PublicKey.Equal(leaf.PublicKey) {
		return ErrInvalid
	}
	if len(t.Issuers) == 0 {
		return ErrInvalid
	}
	roots := x509.NewCertPool()
	for _, a := range t.Issuers {
		if a == nil || !a.IsCA {
			return ErrInvalid
		}
		roots.AddCert(a)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: t.Now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return ErrInvalid
	}
	// trust.pem is exactly the accepted anchors, byte-equal DER, each once.
	if len(t.Anchors) == 0 || len(t.Anchors) > maxAnchors {
		return ErrInvalid
	}
	ts, err := blocks(trust, maxAnchors)
	if err != nil || len(ts) != len(t.Anchors) {
		return ErrInvalid
	}
	seen := make([]bool, len(t.Anchors))
	for _, b := range ts {
		if b.Type != "CERTIFICATE" {
			return ErrInvalid
		}
		i := slices.IndexFunc(t.Anchors, func(a *x509.Certificate) bool { return a != nil && bytes.Equal(a.Raw, b.Bytes) })
		if i < 0 || seen[i] {
			return ErrInvalid
		}
		seen[i] = true
		c := t.Anchors[i]
		if !c.IsCA || t.Now.Before(c.NotBefore) || t.Now.After(c.NotAfter) {
			return ErrInvalid
		}
	}
	return nil
}

func validateStore(private, public []byte) error {
	pr, err := blocks(private, 1)
	if err != nil || len(pr) != 1 || pr[0].Type != "PRIVATE KEY" {
		return ErrInvalid
	}
	pu, err := blocks(public, 1)
	if err != nil || len(pu) != 1 || pu[0].Type != "PUBLIC KEY" {
		return ErrInvalid
	}
	key, err := ecKey(pr[0].Bytes)
	if err != nil {
		return err
	}
	pub, err := x509.ParsePKIXPublicKey(pu[0].Bytes)
	if err != nil || !key.PublicKey.Equal(pub) {
		return ErrInvalid
	}
	return nil
}
