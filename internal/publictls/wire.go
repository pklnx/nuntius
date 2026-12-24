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

// The answers control gives one edge. Each is explicit: an answer that is
// missing, refused or older than the last accepted one is none of them.
const (
	// StateCertificate carries the certificate to install.
	StateCertificate = "certificate"
	// StateNone: there is no profile, or no certificate yet. It takes nothing
	// away from an edge that holds a certificate.
	StateNone = "none"
	// StateNotAssigned: the profile does not name this edge. It takes nothing
	// away either, because a restored database can say it by mistake.
	StateNotAssigned = "not_assigned"
	// StateDropped: an operator took the certificate away from this edge with
	// --drop-edge. It is the only answer that does so, and only if the drop is
	// newer than the certificate (Envelope.DroppedSequence).
	StateDropped = "dropped"
)

// Envelope is the version-one extension contract, independent of core G.
// No key-bearing envelope is persisted in SQL. ContentID covers every field
// that can change for one edge, so two envelopes with one Sequence and one
// ContentID say the same, however they are encoded.
type Envelope struct {
	Version      int    `json:"version"`
	DeploymentID string `json:"deployment_id"`
	ServerID     int64  `json:"server_id"`
	// Sequence is T. It is 0 only while no profile exists.
	Sequence  int64  `json:"tls_sequence"`
	ContentID string `json:"content_id"`
	State     string `json:"state"`
	// DroppedSequence is the T of the operator's drop, 0 in every other state. An
	// edge obeys only a drop with a higher T than that of the last answer that
	// gave it a certificate. After a restore the stored drop can be one that the
	// operator had already taken back, and Sequence alone does not show that.
	DroppedSequence int64 `json:"dropped_sequence"`
	// Mode and Names are the configured ones. They are empty without a profile
	// and for an edge the profile does not serve.
	Mode      string     `json:"mode"`
	Names     []string   `json:"names"`
	Active    *Active    `json:"active"`
	Challenge *Challenge `json:"challenge"`
	Digest    string     `json:"payload_sha256"`
}

// Active selects one immutable mail certificate and canonical key. Names are
// the certificate's own: after a configuration with other names it is still the
// one to serve until its replacement is ready.
type Active struct {
	CertificateVersion int      `json:"certificate_version"`
	Names              []string `json:"names"`
	Chain              string   `json:"chain_pem"`
	Key                string   `json:"private_key_pem"`
	Fingerprint        string   `json:"sha256"`
	NotBefore          string   `json:"not_before"`
	NotAfter           string   `json:"not_after"`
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
func CheckLengths(chain, key, combined, response int) error {
	for _, p := range [][2]int{{chain, MaxChain}, {key, MaxKey}, {combined, MaxCombined}, {response, MaxResponse}} {
		if p[0] < 0 || p[0] > p[1] {
			return ErrSize
		}
	}
	return nil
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

// checkState binds the answer to what may travel with it. An edge that the
// profile does not serve gets no configuration, key or challenge.
func checkState(e Envelope) error {
	configured := e.Mode == "acme" || e.Mode == "imported"
	if configured {
		n, err := Names(e.Names)
		if err != nil || !slices.Equal(n, e.Names) {
			return ErrInvalid
		}
	} else if e.Mode != "" || e.Names == nil || len(e.Names) != 0 || e.Active != nil || e.Challenge != nil {
		return ErrInvalid
	}
	ok := false
	switch e.State {
	case StateCertificate:
		ok = configured && e.Sequence > 0 && e.Active != nil
	case StateNone:
		ok = e.Active == nil && configured == (e.Sequence > 0)
	case StateNotAssigned, StateDropped:
		ok = !configured && e.Sequence > 0
	}
	if dropped := e.State == StateDropped; !ok || dropped != (e.DroppedSequence > 0) || e.DroppedSequence < 0 || e.DroppedSequence > e.Sequence {
		return ErrInvalid
	}
	return nil
}

// checkChallenge admits the fields of a challenge by size and form. What its
// certificates say is the agent's and the responder's check (Challenge.Certs).
func checkChallenge(c *Challenge) error {
	if c.Epoch < 1 || !validTime(c.Expires) || len(c.Key) > MaxKey || len(c.Certificates) < 1 || len(c.Certificates) > MaxNames {
		return ErrInvalid
	}
	for i, v := range c.Certificates {
		if i > 0 && c.Certificates[i-1].Name >= v.Name || len(v.DER) > base64.StdEncoding.EncodedLen(MaxChallengeDER) || !validHash(v.Digest) {
			return ErrInvalid
		}
		b, err := base64.StdEncoding.Strict().DecodeString(v.DER)
		if err != nil || len(b) > MaxChallengeDER || base64.StdEncoding.EncodeToString(b) != v.DER || hash(b) != v.Digest {
			return ErrInvalid
		}
	}
	return nil
}

// checkActive admits the fields of a certificate by size and form.
func checkActive(a *Active) error {
	n, err := Names(a.Names)
	if err != nil || !slices.Equal(n, a.Names) || a.CertificateVersion < 1 || a.CertificateVersion > math.MaxInt32 || !validHash(a.Fingerprint) || !validTime(a.NotBefore) || !validTime(a.NotAfter) {
		return ErrInvalid
	}
	return CheckLengths(len(a.Chain), len(a.Key), len(a.Chain)+len(a.Key), 0)
}

// Check verifies the certificate on its own: canonical chain and key that belong
// together, and metadata that is the leaf's. Like Validate it has no clock.
func (a *Active) Check() error {
	if err := checkActive(a); err != nil {
		return err
	}
	m, err := parseBundle([]byte(a.Key+a.Chain), a.Names)
	if err != nil || !bytes.Equal(m.Chain, []byte(a.Chain)) || !bytes.Equal(m.KeyPEM, []byte(a.Key)) || m.Fingerprint != a.Fingerprint || m.Leaf.NotBefore.UTC().Format(time.RFC3339) != a.NotBefore || m.Leaf.NotAfter.UTC().Format(time.RFC3339) != a.NotAfter {
		return ErrInvalid
	}
	return nil
}

// checkChallenge admits the fields of a challenge by size and form. What its
// certificates say is the agent's and the responder's check (Challenge.Certs).
func checkChallenge(c *Challenge) error {
	if c.Epoch < 1 || !validTime(c.Expires) || len(c.Key) > MaxKey || len(c.Certificates) < 1 || len(c.Certificates) > MaxNames {
		return ErrInvalid
	}
	for i, v := range c.Certificates {
		if i > 0 && c.Certificates[i-1].Name >= v.Name || len(v.DER) > base64.StdEncoding.EncodedLen(MaxChallengeDER) || !validHash(v.Digest) {
			return ErrInvalid
		}
		b, err := base64.StdEncoding.Strict().DecodeString(v.DER)
		if err != nil || len(b) > MaxChallengeDER || base64.StdEncoding.EncodeToString(b) != v.DER || hash(b) != v.Digest {
			return ErrInvalid
		}
	}
	return nil
}

// encode checks field admission before JSON allocation. Its schema has no
// unbounded fields; the final encoded byte check is still authoritative.
func encode(e Envelope) ([]byte, error) {
	if e.Version != 1 || len(e.DeploymentID) != 32 || e.ServerID < 1 || e.Sequence < 0 || !validHash(e.ContentID) {
		return nil, ErrInvalid
	}
	d, err := hex.DecodeString(e.DeploymentID)
	if err != nil || len(d) != 16 {
		return nil, ErrInvalid
	}
	if err := checkState(e); err != nil {
		return nil, err
	}
	if a := e.Active; a != nil {
		if err := checkActive(a); err != nil {
			return nil, err
		}
	}
	if c := e.Challenge; c != nil {
		if err := checkChallenge(c); err != nil {
			return nil, err
		}
		for _, v := range c.Certificates {
			if !slices.Contains(e.Names, v.Name) {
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
	if err := CheckLengths(0, 0, 0, len(out)); err != nil {
		return nil, err
	}
	return out, nil
}

// Validate checks canonical active material and the exact response encoding. It
// has no clock: an expired certificate stays deliverable, or the challenge that
// repairs it could not travel, and an edge whose clock is wrong would refuse all
// of the answer. Challenge certificates are checked structurally only; their
// RFC 8737 semantics belong to the agent and the responder.
func Validate(e Envelope) ([]byte, error) {
	out, err := encode(e)
	if err != nil {
		return nil, err
	}
	if a := e.Active; a != nil && a.Check() != nil {
		return nil, ErrInvalid
	}
	return out, nil
}

// Decode is deliberately canonical: re-encoding rejects duplicate/unknown/null,
// omitted fields and alternative integer/escaping forms before any consumer write.
func Decode(b []byte) (Envelope, error) {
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
	out, err := Validate(e)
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
// at a time, never a hydrated list of all assigned edges. It is for an edge the
// profile serves: only those answers carry anything of variable size.
func Preflight(e Envelope) ([]byte, error) {
	out, err := Validate(e)
	if err != nil {
		return nil, err
	}
	reserve := e
	reserve.ServerID = math.MaxInt64
	reserve.Sequence = math.MaxInt64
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
		a.Names = reserve.Names
		reserve.Active = &a
	}
	if _, err := encode(reserve); err != nil {
		return nil, err
	}
	return out, nil
}

// NewActive copies only the canonical immutable candidate's delivery fields.
func NewActive(m *Material, version int) *Active {
	return &Active{CertificateVersion: version, Names: slices.Clone(m.Names), Chain: string(m.Chain), Key: string(m.KeyPEM), Fingerprint: m.Fingerprint, NotBefore: m.Leaf.NotBefore.UTC().Format(time.RFC3339), NotAfter: m.Leaf.NotAfter.UTC().Format(time.RFC3339)}
}
