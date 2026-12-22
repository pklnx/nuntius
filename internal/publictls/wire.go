package publictls

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// Envelope is the version-one extension contract, independent of core G.
// No key-bearing envelope is persisted in SQL.
type Envelope struct {
	Version      int        `json:"version"`
	DeploymentID string     `json:"deployment_id"`
	ServerID     int64      `json:"server_id"`
	Sequence     int64      `json:"tls_sequence"`
	Revision     int64      `json:"configuration_revision"`
	Mode         string     `json:"mode"`
	Names        []string   `json:"names"`
	Active       *Active    `json:"active"`
	Challenge    *Challenge `json:"challenge"`
	Digest       string     `json:"payload_sha256"`
}

// Active selects one immutable mail certificate and canonical key.
type Active struct {
	CertificateVersion int    `json:"certificate_version"`
	Chain              string `json:"chain_pem"`
	Key                string `json:"private_key_pem"`
	Fingerprint        string `json:"sha256"`
	NotBefore          string `json:"not_before"`
	NotAfter           string `json:"not_after"`
}

// Challenge carries bounded order material, independent of active mail TLS.
type Challenge struct {
	Epoch        int64                  `json:"order_epoch"`
	Expires      string                 `json:"expires_at"`
	Key          string                 `json:"private_key_pem"`
	Certificates []ChallengeCertificate `json:"certificates"`
}

// ChallengeCertificate contains public challenge bytes only.
type ChallengeCertificate struct {
	Name   string `json:"dns_name"`
	DER    string `json:"certificate_der_b64"`
	Digest string `json:"sha256"`
}

// CheckLengths is the exact byte-layer predicate, independent of parsing.
func CheckLengths(chain, key, combined, selector, response int) error {
	for _, p := range [][2]int{{chain, MaxChain}, {key, MaxKey}, {combined, MaxCombined}, {selector, MaxSelector}, {response, MaxResponse}} {
		if p[0] < 0 || p[0] > p[1] {
			return ErrSize
		}
	}
	return nil
}

// NativeFiles uses fixed selectors only; neither paths nor directives come from
// the peer. Slot is the separate current/staged storage slot, not T or core G.
func NativeFiles(a *Active, slot int) (combined, postfix, dovecot []byte, err error) {
	if a == nil || slot < 0 || slot > 1 {
		return nil, nil, nil, ErrInvalid
	}
	if err = CheckLengths(len(a.Chain), len(a.Key), len(a.Chain)+len(a.Key), 0, 0); err != nil {
		return
	}
	combined = []byte(a.Key + a.Chain)
	postfix = fmt.Appendf(nil, "smtpd_tls_chain_files = /var/lib/nuntius/public-tls/slot%d.pem\n", slot)
	dovecot = fmt.Appendf(nil, "ssl_server_cert_file = /var/lib/nuntius/public-tls/slot%d-chain.pem\nssl_server_key_file = /var/lib/nuntius/public-tls/slot%d-key.pem\n", slot, slot)
	err = CheckLengths(len(a.Chain), len(a.Key), len(combined), max(len(postfix), len(dovecot)), 0)
	return
}

func hash(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
func validHash(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func validTime(s string) bool {
	t, e := time.Parse(time.RFC3339, s)
	return e == nil && t.UTC().Format(time.RFC3339) == s
}

// encode checks field admission before JSON allocation. Its schema has no
// unbounded fields; the final encoded byte check is still authoritative.
func encode(e Envelope) ([]byte, error) {
	if e.Version != 1 || len(e.DeploymentID) != 32 || e.ServerID < 1 || e.Sequence < 1 || e.Revision < 1 || e.Mode != "acme" && e.Mode != "imported" {
		return nil, ErrInvalid
	}
	d, err := hex.DecodeString(e.DeploymentID)
	if err != nil || len(d) != 16 {
		return nil, ErrInvalid
	}
	n, err := Names(e.Names)
	if err != nil || !slices.Equal(n, e.Names) {
		return nil, ErrInvalid
	}
	if e.Active != nil {
		a := e.Active
		if a.CertificateVersion < 1 || a.CertificateVersion > math.MaxInt32 || !validHash(a.Fingerprint) || !validTime(a.NotBefore) || !validTime(a.NotAfter) {
			return nil, ErrInvalid
		}
		if _, _, _, err := NativeFiles(a, 0); err != nil {
			return nil, err
		}
	}
	if c := e.Challenge; c != nil {
		if c.Epoch < 1 || !validTime(c.Expires) || len(c.Key) > MaxKey || len(c.Certificates) < 1 || len(c.Certificates) > MaxNames {
			return nil, ErrInvalid
		}
		for i, v := range c.Certificates {
			if !slices.Contains(n, v.Name) || i > 0 && c.Certificates[i-1].Name >= v.Name || len(v.DER) > base64.StdEncoding.EncodedLen(MaxChallengeDER) || !validHash(v.Digest) {
				return nil, ErrInvalid
			}
			b, err := base64.StdEncoding.Strict().DecodeString(v.DER)
			if err != nil || len(b) > MaxChallengeDER || base64.StdEncoding.EncodeToString(b) != v.DER || hash(b) != v.Digest {
				return nil, ErrInvalid
			}
		}
	}
	e.Digest = ""
	payload, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	// The digest excludes its own field, rather than hashing an empty hash.
	const hashSuffix = `,"payload_sha256":""}`
	if !bytes.HasSuffix(payload, []byte(hashSuffix)) {
		return nil, ErrInvalid
	}
	payload = append(payload[:len(payload)-len(hashSuffix)], '}')
	e.Digest = hash(payload)
	out, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	if err := CheckLengths(0, 0, 0, 0, len(out)); err != nil {
		return nil, err
	}
	return out, nil
}

// Validate checks canonical active material and exact native/response encoding.
// Challenge semantic RFC8737 validation is supplied by part 2 before delivery;
// part 1 owns its exact structural/encoded reserve contract only.
func Validate(e Envelope, now time.Time) ([]byte, error) {
	out, err := encode(e)
	if err != nil {
		return nil, err
	}
	if a := e.Active; a != nil {
		m, err := ParseBundle([]byte(a.Key+a.Chain), e.Names, now)
		if err != nil || !bytes.Equal(m.Chain, []byte(a.Chain)) || !bytes.Equal(m.KeyPEM, []byte(a.Key)) || m.Fingerprint != a.Fingerprint || m.Leaf.NotBefore.UTC().Format(time.RFC3339) != a.NotBefore || m.Leaf.NotAfter.UTC().Format(time.RFC3339) != a.NotAfter {
			return nil, ErrInvalid
		}
	}
	return out, nil
}

// Decode is deliberately canonical: re-encoding rejects duplicate/unknown/null,
// omitted fields and alternative integer/escaping forms before any consumer write.
func Decode(b []byte, now time.Time) (Envelope, error) {
	var e Envelope
	if len(b) > MaxResponse {
		return e, ErrSize
	}
	if err := admitJSON(b); err != nil {
		return e, err
	}
	if err := json.Unmarshal(b, &e); err != nil {
		return e, ErrInvalid
	}
	out, err := Validate(e, now)
	if err != nil {
		return e, err
	}
	if !bytes.Equal(out, b) {
		return e, ErrInvalid
	}
	return e, nil
}

// Preflight reserves the exact maximum future metadata/challenge shape using
// the same encoder, then validates the actual recipient. Work is one envelope
// at a time, never a hydrated list of all assigned edges.
func Preflight(e Envelope, now time.Time) ([]byte, error) {
	out, err := Validate(e, now)
	if err != nil {
		return nil, err
	}
	reserve := e
	reserve.ServerID = math.MaxInt64
	reserve.Sequence = math.MaxInt64
	reserve.Revision = math.MaxInt64
	reserve.Mode = "imported"
	reserve.Names = make([]string, MaxNames)
	for i := range reserve.Names {
		reserve.Names[i] = fmt.Sprintf("%d%s.%s.%s.%s", i, strings.Repeat("a", 62), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 61))
	}
	reserve.Challenge = &Challenge{Epoch: math.MaxInt64, Expires: "9999-12-31T23:59:59Z", Key: strings.Repeat("\n", MaxKey), Certificates: make([]ChallengeCertificate, MaxNames)}
	der := make([]byte, MaxChallengeDER)
	for i := range reserve.Challenge.Certificates {
		reserve.Challenge.Certificates[i] = ChallengeCertificate{Name: reserve.Names[i], DER: base64.StdEncoding.EncodeToString(der), Digest: hash(der)}
	}
	if reserve.Active != nil {
		a := *reserve.Active
		a.CertificateVersion = math.MaxInt32
		reserve.Active = &a
	}
	if _, err := encode(reserve); err != nil {
		return nil, err
	}
	return out, nil
}

// NewActive copies only the canonical immutable candidate's delivery fields.
func NewActive(m *Material, version int) *Active {
	return &Active{CertificateVersion: version, Chain: string(m.Chain), Key: string(m.KeyPEM), Fingerprint: m.Fingerprint, NotBefore: m.Leaf.NotBefore.UTC().Format(time.RFC3339), NotAfter: m.Leaf.NotAfter.UTC().Format(time.RFC3339)}
}
