package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
)

// Identity material has a separate private volume, never the journal or a gate.
// Each purpose retains at most one active and one pending locally generated key.
type localKey struct {
	Kind        string `json:"kind"`
	Current     []byte `json:"current"`
	Certificate []byte `json:"certificate"`
	Pending     []byte `json:"pending"`
	CSR         []byte `json:"csr"`
}
type heldTrust struct {
	Name   string `json:"name"`
	Anchor []byte `json:"anchor"`
	List   []byte `json:"list"`
}
type identityState struct {
	Version      int         `json:"version"`
	DeploymentID string      `json:"deployment_id"`
	ServerID     int64       `json:"server_id"`
	StoreID      int64       `json:"store_id"`
	EdgeIP       string      `json:"edge_gate_ipv4"`
	Name         string      `json:"name"`
	Roles        []string    `json:"roles"`
	Pin          string      `json:"pin"`
	JoinSent     bool        `json:"join_sent"`
	Keys         []localKey  `json:"keys"`
	Trust        []heldTrust `json:"trust"`
}
type identity struct {
	dir    *privatefile.Dir
	state  identityState
	failed bool
}

// keyKinds are the kinds of keys a server can have, one of each. edge-gate is the
// edge gate's client key for the filter, filter-gate the filter gate's server key.
var keyKinds = []string{"agent", "store-gate", "edge-dovecot", agentprotocol.KindEdgeGate, string(FilterGate), filterClient}

// maxIdentity bounds identity.json.
const maxIdentity = 256 << 10

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// openIdentity locks and reads the stored identity, or starts an empty one.
func openIdentity(path string) (*identity, error) {
	d, e := privatefile.Open(path)
	if e != nil {
		return nil, ErrRecovery
	}
	ok := false
	defer func() {
		if !ok {
			_ = d.Close()
		}
	}()
	if d.Lock() != nil || d.CheckNames([]string{"identity.json", "identity.json.tmp", "initialized", "initialized.tmp"}) != nil {
		return nil, ErrRecovery
	}
	i := &identity{dir: d}
	raw, e := d.Read("identity.json", maxIdentity, 0600)
	if errors.Is(e, fs.ErrNotExist) {
		if !errors.Is(d.Check("initialized", 0600), fs.ErrNotExist) || !errors.Is(d.Check("identity.json.tmp", 0600), fs.ErrNotExist) {
			return nil, ErrRecovery
		}
		i.state = identityState{Version: 1, Roles: []string{}, Keys: []localKey{}, Trust: []heldTrust{}}
		if d.Write("initialized", nil, 0600) != nil || i.save() != nil {
			return nil, ErrRecovery
		}
	} else if e != nil || json.Unmarshal(raw, &i.state) != nil {
		return nil, ErrRecovery
	} else {
		canonical, _ := json.Marshal(i.state)
		if !bytes.Equal(raw, canonical) || i.state.Version != 1 || d.Check("initialized", 0600) != nil {
			return nil, ErrRecovery
		}
	}
	if i.validate() != nil {
		return nil, ErrRecovery
	}
	ok = true
	return i, nil
}
func (i *identity) validate() error {
	s := i.state
	if s.Keys == nil || len(s.Keys) > len(keyKinds) || s.Trust == nil || len(s.Trust) > 4 || s.ServerID < 0 || s.StoreID < 0 || s.StoreID > 0 && !slices.Contains(s.Roles, "store") || (s.ServerID > 0 && !deploymentID(s.DeploymentID)) || (s.ServerID == 0 && s.DeploymentID != "") {
		return ErrRecovery
	}
	seen := map[string]bool{}
	for _, k := range s.Keys {
		if !slices.Contains(keyKinds, k.Kind) || seen[k.Kind] {
			return ErrRecovery
		}
		seen[k.Kind] = true
		for _, raw := range [][]byte{k.Current, k.Pending} {
			if len(raw) > 0 {
				if _, e := parseKey(raw); e != nil {
					return e
				}
			}
		}
		if len(k.Pending) == 0 && len(k.CSR) != 0 || len(k.Pending) != 0 && len(k.CSR) == 0 {
			return ErrRecovery
		}
		if len(k.Pending) != 0 {
			key, _ := parseKey(k.Pending)
			pub, e := pki.CSRPublicKey(k.CSR)
			if e != nil || !key.PublicKey.Equal(pub) {
				return ErrRecovery
			}
		}
		if len(k.Current) != 0 {
			key, _ := parseKey(k.Current)
			cert, e := x509.ParseCertificate(k.Certificate)
			if e != nil || !key.PublicKey.Equal(cert.PublicKey) {
				return ErrRecovery
			}
		}
	}
	if s.ServerID > 0 && (i.key("agent") == nil || len(i.key("agent").Current) == 0) {
		return ErrRecovery
	}
	seen = map[string]bool{}
	for _, tr := range s.Trust {
		if seen[tr.Name] || !slices.Contains(pki.Anchors, pki.AnchorName(tr.Name)) {
			return ErrRecovery
		}
		seen[tr.Name] = true
		if _, _, e := parseTrust(tr, time.Time{}); e != nil {
			return e
		}
	}
	return nil
}
func (i *identity) save() error {
	if i.failed {
		return ErrRecovery
	}
	raw, e := json.Marshal(i.state)
	if e != nil || len(raw) > maxIdentity {
		return ErrRecovery
	}
	if i.dir.Write("identity.json", raw, 0600) != nil {
		i.failed = true
		return ErrRecovery
	}
	return nil
}
func (i *identity) key(kind string) *localKey {
	for n := range i.state.Keys {
		if i.state.Keys[n].Kind == kind {
			return &i.state.Keys[n]
		}
	}
	return nil
}
func parseKey(raw []byte) (*ecdsa.PrivateKey, error) {
	k, e := x509.ParsePKCS8PrivateKey(raw)
	if e != nil {
		return nil, ErrRecovery
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, ErrRecovery
	}
	return key, nil
}
func (i *identity) prepareKey(kind string) (*localKey, error) {
	k := i.key(kind)
	if k == nil {
		i.state.Keys = append(i.state.Keys, localKey{Kind: kind})
		k = i.key(kind)
	}
	if len(k.Pending) > 0 {
		return k, nil
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, ErrRecovery
	}
	k.Pending, e = x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return nil, ErrRecovery
	}
	k.CSR, e = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if e != nil {
		return nil, ErrRecovery
	}
	if i.save() != nil {
		return nil, ErrRecovery
	}
	return k, nil
}

// Recovery accepts an expired held list only at its signed ThisUpdate, to recover
// its authenticated number/DER. Actual transport always verifies at the real now.
func parseTrust(t heldTrust, now time.Time) (*x509.Certificate, *pki.CRL, error) {
	if len(t.Anchor) > 4096 || len(t.List) > 32768 {
		return nil, nil, ErrRecovery
	}
	a, e := x509.ParseCertificate(t.Anchor)
	if e != nil {
		return nil, nil, ErrRecovery
	}
	l, e := x509.ParseRevocationList(t.List)
	if e != nil || l.Number == nil || !l.Number.IsInt64() || len(l.RevokedCertificateEntries) > pki.MaxPublicationCRLEntries || l.NextUpdate.Sub(l.ThisUpdate) != pki.CRLLifetime {
		return nil, nil, ErrRecovery
	}
	if now.IsZero() {
		now = l.ThisUpdate
	}
	crl, e := pki.VerifyCRL(t.List, a, nil, now)
	if e != nil {
		return nil, nil, ErrRecovery
	}
	return a, crl, nil
}
func (i *identity) trust(name string) (heldTrust, bool) {
	for _, tr := range i.state.Trust {
		if tr.Name == name {
			return tr, true
		}
	}
	return heldTrust{}, false
}

// revoked tells whether a certificate of a gate is on the service list that this
// agent has accepted.
func (i *identity) revoked(leaf *x509.Certificate) bool {
	held, ok := i.trust("service")
	if !ok {
		return false
	}
	_, list, e := parseTrust(held, time.Time{})
	return e == nil && list.IsRevoked(leaf.SerialNumber)
}

func trustReceipts(trust []heldTrust) ([]TrustReceipt, error) {
	rs := make([]TrustReceipt, 0, len(trust))
	for _, tr := range trust {
		a, l, e := parseTrust(tr, time.Time{})
		if e != nil {
			return nil, e
		}
		rs = append(rs, TrustReceipt{tr.Name, sum(a.Raw), sum(l.Raw), l.Number.Int64()})
	}
	slices.SortFunc(rs, func(a, b TrustReceipt) int { return stringsCompare(a.Anchor, b.Anchor) })
	return rs, nil
}
func stringsCompare(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
