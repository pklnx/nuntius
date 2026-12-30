package desiredstate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/pki"
)

// Counts describes the complete store payload.
type Counts struct {
	Users        int `json:"users"`
	Certificates int `json:"certificates"`
	Anchors      int `json:"anchors"`
	CRLEntries   int `json:"crl_entries"`
}

// TLSCounts describes a role TLS payload.
type TLSCounts struct {
	Certificates int `json:"certificates"`
	Anchors      int `json:"anchors"`
	CRLEntries   int `json:"crl_entries"`
}

// Certificate carries a public role certificate and its key fingerprint.
type Certificate struct {
	Purpose string `json:"purpose"`
	Role    string `json:"role"`
	LeafDER string `json:"leaf_der_b64"`
	SPKI    string `json:"spki_sha256"`
}

// Trust binds signed public trust material to one logical publication.
type Trust struct {
	Anchor     string `json:"anchor"`
	AnchorDER  string `json:"anchor_der_b64"`
	CRLDER     string `json:"crl_der_b64"`
	Generation int64  `json:"generation"`
}

// User is one canonical mailbox assigned to this store.
type User struct {
	ID           int64  `json:"id"`
	Address      string `json:"address"`
	Quota        int64  `json:"quota_bytes"`
	State        string `json:"state"`
	DomainActive bool   `json:"domain_active"`
}

// StorePayload contains only the addressed store's users and role secrets.
type StorePayload struct {
	GateName         string        `json:"gate_name"`
	GateIPv4         *string       `json:"gate_ipv4"`
	GateIPv6         *string       `json:"gate_ipv6"`
	EgressPort       *int          `json:"egress_port"`
	Users            []User        `json:"users"`
	MasterUser       string        `json:"master_user"`
	MasterHash       string        `json:"master_hash"`
	MailCryptPrivate string        `json:"mail_crypt_private_pem"`
	MailCryptPublic  string        `json:"mail_crypt_public_pem"`
	Certificates     []Certificate `json:"certificates"`
	Trust            []Trust       `json:"trust"`
}

// StoreEnvelope frames the bounded version-one store projection.
type StoreEnvelope struct {
	Version       int             `json:"version"`
	DeploymentID  string          `json:"deployment_id"`
	ServerID      int64           `json:"server_id"`
	StoreID       int64           `json:"store_id"`
	Generation    int64           `json:"generation"`
	PayloadBytes  int             `json:"payload_bytes"`
	PayloadSHA256 string          `json:"payload_sha256"`
	Counts        Counts          `json:"counts"`
	Payload       json.RawMessage `json:"payload"`
}

// TLSPayload contains public certificates and the role's allowed anchors.
type TLSPayload struct {
	Certificates []Certificate `json:"certificates"`
	Trust        []Trust       `json:"trust"`
}

// KindEdgeGate is the bundle with the edge gate's client certificate of the
// purpose edge, for its way to the filter gates.
const KindEdgeGate = "edge-gate"

// tlsAnchors are the kinds of a TLSEnvelope and the anchors that each has.
var tlsAnchors = map[string][]string{
	"agent":        {"agent", "service"},
	"edge-dovecot": {"service", "store-client"},
	KindEdgeGate:   {"service"},
}

// TLSEnvelope frames a version-one agent, edge Dovecot or edge gate TLS projection.
type TLSEnvelope struct {
	Version       int             `json:"version"`
	DeploymentID  string          `json:"deployment_id"`
	ServerID      int64           `json:"server_id"`
	Generation    int64           `json:"generation"`
	Role          string          `json:"role"`
	PayloadBytes  int             `json:"payload_bytes"`
	PayloadSHA256 string          `json:"payload_sha256"`
	Counts        TLSCounts       `json:"counts"`
	Payload       json.RawMessage `json:"payload"`
}

func digest(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

var deploymentPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func boundedDER(s string, n int) ([]byte, error) {
	if len(s) > base64.StdEncoding.EncodedLen(n) {
		return nil, ErrInvalid
	}
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) == 0 || len(b) > n || base64.StdEncoding.EncodeToString(b) != s {
		return nil, ErrInvalid
	}
	return b, nil
}
func validateTrust(trust []Trust, dep string, g int64, allowed []string, now time.Time) (int, error) {
	if len(trust) != len(allowed) || len(trust) > 4 {
		return 0, ErrInvalid
	}
	entries := 0
	last := ""
	for _, t := range trust {
		if t.Anchor <= last || !slices.Contains(allowed, t.Anchor) || t.Generation != g {
			return 0, ErrInvalid
		}
		last = t.Anchor
		der, e := boundedDER(t.AnchorDER, 4096)
		if e != nil {
			return 0, e
		}
		a, e := x509.ParseCertificate(der)
		if e != nil || len(a.Subject.Organization) != 1 || a.Subject.Organization[0] != dep || a.Subject.CommonName != "Nuntius "+t.Anchor+" anchor" || a.CheckSignatureFrom(a) != nil || now.Before(a.NotBefore) || !now.Before(a.NotAfter) {
			return 0, ErrInvalid
		}
		der, e = boundedDER(t.CRLDER, 32768)
		if e != nil {
			return 0, e
		}
		l, e := x509.ParseRevocationList(der)
		if e != nil || len(l.RevokedCertificateEntries) > pki.MaxPublicationCRLEntries || l.NextUpdate.Sub(l.ThisUpdate) != pki.CRLLifetime {
			return 0, ErrInvalid
		}
		if _, e = pki.VerifyCRL(der, a, nil, now); e != nil {
			return 0, ErrInvalid
		}
		entries += len(l.RevokedCertificateEntries)
	}
	return entries, nil
}
func validateCerts(certs []Certificate, trust []Trust, server int64, role, gateName string, now time.Time) error {
	if len(certs) > 4 {
		return ErrInvalid
	}
	last := ""
	for _, c := range certs {
		key := c.Purpose + "/" + c.Role
		if key <= last || c.Role != role {
			return ErrInvalid
		}
		last = key
		der, e := boundedDER(c.LeafDER, 4096)
		if e != nil {
			return e
		}
		leaf, e := x509.ParseCertificate(der)
		if e != nil || digest(leaf.RawSubjectPublicKeyInfo) != c.SPKI {
			return ErrInvalid
		}
		anchor := ""
		switch {
		case role == "agent" && c.Purpose == "agent":
			anchor = "agent"
		case role == "store" && c.Purpose == "gate":
			anchor = "service"
		case role == "edge-dovecot" && c.Purpose == "edge-dovecot":
			anchor = "store-client"
		case role == KindEdgeGate && c.Purpose == "edge":
			anchor = "service"
		case role == "filter" && (c.Purpose == "gate" || c.Purpose == "filter"):
			anchor = "service"
		default:
			return ErrInvalid
		}
		var a *x509.Certificate
		var list *pki.CRL
		for _, t := range trust {
			if t.Anchor == anchor {
				d, _ := boundedDER(t.AnchorDER, 4096)
				a, _ = x509.ParseCertificate(d)
				d, _ = boundedDER(t.CRLDER, 32768)
				list, _ = pki.VerifyCRL(d, a, nil, now)
			}
		}
		if a == nil || list == nil {
			return ErrInvalid
		}
		if c.Purpose == "gate" {
			if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != gateName || pki.VerifyServer([]*x509.Certificate{leaf}, a, gateName, list, now) != nil {
				return ErrInvalid
			}
		} else {
			id, e := pki.VerifyClient([]*x509.Certificate{leaf}, a, []pki.Purpose{pki.Purpose(c.Purpose)}, list, now)
			if e != nil || id.ServerID != server {
				return ErrInvalid
			}
		}
	}
	return nil
}

// ValidateStore checks a complete store projection against its pinned identity.
func ValidateStore(data []byte, dep string, server, storeID, g int64, now time.Time) error {
	_, err := DecodeStore(data, dep, server, storeID, g, now)
	return err
}

// DecodeStore returns the owned payload only after the complete shared validation.
// Consumers can render that payload without decoding the same large body again.
// The caller keeps data unchanged until return. Only the transient envelope
// borrows it; every returned payload field is owned.
func DecodeStore(data []byte, dep string, server, storeID, g int64, now time.Time) (StorePayload, error) {
	if len(data) > 8<<20 {
		return StorePayload{}, ErrInvalid
	}
	var e StoreEnvelope
	if storeEnvelopeView(data, &e) != nil {
		return StorePayload{}, ErrInvalid
	}
	if e.Version != 1 || !deploymentPattern.MatchString(dep) || e.DeploymentID != dep || e.ServerID != server || server <= 0 || e.StoreID != storeID || storeID <= 0 || e.Generation != g || g <= 0 || e.PayloadBytes != len(e.Payload) || e.PayloadSHA256 != digest(e.Payload) {
		return StorePayload{}, ErrInvalid
	}
	var p StorePayload
	if strictJSON(e.Payload, &p) != nil {
		return StorePayload{}, ErrInvalid
	}
	if len(p.Users) > 20000 || p.MasterUser != "nuntius-master" {
		return StorePayload{}, ErrInvalid
	}
	serverName, ok := strings.CutSuffix(p.GateName, ".store."+pki.InternalDomain)
	expectedName, nameErr := pki.GateName(serverName, "store")
	if !ok || nameErr != nil || expectedName != p.GateName {
		return StorePayload{}, ErrInvalid
	}
	scheme, err := password.ValidateStored(p.MasterHash)
	if err != nil || scheme != password.SchemeArgon2ID {
		return StorePayload{}, ErrInvalid
	}
	if len(p.MailCryptPrivate) > 4096 || len(p.MailCryptPublic) > 4096 {
		return StorePayload{}, ErrInvalid
	}
	pr, rest := pem.Decode([]byte(p.MailCryptPrivate))
	if pr == nil || pr.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return StorePayload{}, ErrInvalid
	}
	pu, rest := pem.Decode([]byte(p.MailCryptPublic))
	if pu == nil || pu.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return StorePayload{}, ErrInvalid
	}
	key, err := x509.ParsePKCS8PrivateKey(pr.Bytes)
	if err != nil {
		return StorePayload{}, ErrInvalid
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return StorePayload{}, ErrInvalid
	}
	pub, err := x509.ParsePKIXPublicKey(pu.Bytes)
	if err != nil || !ec.PublicKey.Equal(pub) {
		return StorePayload{}, ErrInvalid
	}
	if p.EgressPort != nil && (*p.EgressPort < 20000 || *p.EgressPort > 29996 || *p.EgressPort%4 != 0) {
		return StorePayload{}, ErrInvalid
	}
	for i, a := range []*string{p.GateIPv4, p.GateIPv6} {
		if a == nil {
			continue
		}
		ip, err := netip.ParseAddr(*a)
		if err != nil || ip.String() != *a || ip.Is4() != (i == 0) || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.Zone() != "" {
			return StorePayload{}, ErrInvalid
		}
	}
	var last int64
	addresses := make(map[string]bool, len(p.Users))
	for _, u := range p.Users {
		if u.ID <= last || u.Quota < 0 || !edgereplica.ValidMailboxAddress(u.Address) || addresses[u.Address] || (u.State != "active" && u.State != "disabled") {
			return StorePayload{}, ErrInvalid
		}
		last = u.ID
		addresses[u.Address] = true
	}
	entries, err := validateTrust(p.Trust, dep, g, []string{"service", "store-client"}, now)
	if err != nil {
		return StorePayload{}, err
	}
	if validateCerts(p.Certificates, p.Trust, server, "store", p.GateName, now) != nil {
		return StorePayload{}, ErrInvalid
	}
	if err := validateStoreGateSize(p.Certificates, p.Trust); err != nil {
		return StorePayload{}, err
	}
	if e.Counts != (Counts{len(p.Users), len(p.Certificates), len(p.Trust), entries}) {
		return StorePayload{}, ErrInvalid
	}
	return p, nil
}

// ValidateTLS checks the public TLS projection for an agent, edge Dovecot or edge gate.
func ValidateTLS(data []byte, dep string, server, g int64, role string, now time.Time) error {
	if len(data) > MaxMetadataBytes {
		return ErrInvalid
	}
	var e TLSEnvelope
	if strictJSON(data, &e) != nil {
		return ErrInvalid
	}
	if e.Version != 1 || e.DeploymentID != dep || !deploymentPattern.MatchString(dep) || e.ServerID != server || server <= 0 || e.Generation != g || g <= 0 || e.Role != role || e.PayloadBytes != len(e.Payload) || e.PayloadSHA256 != digest(e.Payload) {
		return ErrInvalid
	}
	allowed, known := tlsAnchors[role]
	if !known {
		return ErrInvalid
	}
	var p TLSPayload
	if strictJSON(e.Payload, &p) != nil {
		return ErrInvalid
	}
	entries, err := validateTrust(p.Trust, dep, g, allowed, now)
	if err != nil {
		return err
	}
	if validateCerts(p.Certificates, p.Trust, server, role, "", now) != nil {
		return ErrInvalid
	}
	if e.Counts != (TLSCounts{len(p.Certificates), len(p.Trust), entries}) {
		return ErrInvalid
	}
	return nil
}
