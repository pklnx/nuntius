package desiredstate

import (
	"bytes"
	"cmp"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

// MaxFilterBytes bounds the filter's bundle, like the one of a store.
const MaxFilterBytes = 8 << 20

// FilterDomain is a domain; the filter signs its mail and knows it as an own one.
type FilterDomain struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Active bool   `json:"active"`
	// Sending counts only while Active. Without a key in DKIMKeys the mail of a
	// domain that sends waits: control could not open the key.
	Sending bool `json:"sending"`
}

// FilterAliasDomain is another name of a domain. Sending counts only while it
// and its domain are Active.
type FilterAliasDomain struct {
	Name     string `json:"name"`
	DomainID int64  `json:"domain_id"`
	Active   bool   `json:"active"`
	Sending  bool   `json:"sending"`
}

// DKIMKey is the key in use of a domain or an alias domain.
type DKIMKey struct {
	Domain   string `json:"domain"`
	Selector string `json:"selector"`
	// PrivateKey is an RSA key with 2048 bits, PKCS#8 in PEM.
	PrivateKey string `json:"private_key"`
}

// ExternalAlias is an active alias that leads outside, not where it leads.
type ExternalAlias struct {
	DomainID  int64  `json:"domain_id"`
	LocalPart string `json:"local_part"`
}

// TrustedSender is a network whose mail as an address of the domain is no
// forgery.
type TrustedSender struct {
	DomainID int64  `json:"domain_id"`
	Network  string `json:"network"`
}

// FilterPayload is what a server with the role filter needs. It is the only
// bundle with private DKIM keys.
type FilterPayload struct {
	GateName string `json:"gate_name"`
	// MailName is the name of the mail server, "" while control does not know it.
	MailName        string              `json:"mail_name"`
	Domains         []FilterDomain      `json:"domains"`
	AliasDomains    []FilterAliasDomain `json:"alias_domains"`
	DKIMKeys        []DKIMKey           `json:"dkim_keys"`
	ExternalAliases []ExternalAlias     `json:"external_aliases"`
	TrustedSenders  []TrustedSender     `json:"trusted_senders"`
	// Certificates are the gate's server certificate, and later the client
	// certificate of the purpose filter: nothing uses it yet, so control issues
	// none (pklnx/nuntius#165).
	Certificates []Certificate `json:"certificates"`
	Trust        []Trust       `json:"trust"`
}

// FilterCounts describes the complete filter payload.
type FilterCounts struct {
	Domains         int `json:"domains"`
	AliasDomains    int `json:"alias_domains"`
	DKIMKeys        int `json:"dkim_keys"`
	ExternalAliases int `json:"external_aliases"`
	TrustedSenders  int `json:"trusted_senders"`
	Certificates    int `json:"certificates"`
	Anchors         int `json:"anchors"`
	CRLEntries      int `json:"crl_entries"`
}

// FilterEnvelope frames the bounded version-one filter projection.
type FilterEnvelope struct {
	Version       int             `json:"version"`
	DeploymentID  string          `json:"deployment_id"`
	ServerID      int64           `json:"server_id"`
	Generation    int64           `json:"generation"`
	PayloadBytes  int             `json:"payload_bytes"`
	PayloadSHA256 string          `json:"payload_sha256"`
	Counts        FilterCounts    `json:"counts"`
	Payload       json.RawMessage `json:"payload"`
}

func (p FilterPayload) counts(entries int) FilterCounts {
	return FilterCounts{len(p.Domains), len(p.AliasDomains), len(p.DKIMKeys), len(p.ExternalAliases), len(p.TrustedSenders), len(p.Certificates), len(p.Trust), entries}
}

// filterBundle builds the bundle of a server that has the role filter in this
// publication. An error names no key.
func (p *Publication) filterBundle(sv *sourceServer, kr *secrets.Keyring, now time.Time) ([]byte, error) {
	s := p.source
	tls := p.roleTLS(sv.ID, "filter")
	payload := FilterPayload{
		GateName: filterGate(sv.Name), MailName: s.Settings.MailName,
		Domains: make([]FilterDomain, 0, len(s.Domains)), AliasDomains: make([]FilterAliasDomain, 0, len(s.AliasDomains)),
		DKIMKeys: make([]DKIMKey, 0, len(s.DKIMKeys)), ExternalAliases: []ExternalAlias{}, TrustedSenders: make([]TrustedSender, 0, len(s.TrustedSenders)),
		Certificates: tls.Certificates, Trust: tls.Trust,
	}
	for _, d := range s.Domains {
		payload.Domains = append(payload.Domains, FilterDomain{d.ID, d.Name, d.Active, d.Sending})
	}
	for _, a := range s.AliasDomains {
		payload.AliasDomains = append(payload.AliasDomains, FilterAliasDomain{a.Name, a.DomainID, a.Active, a.Sending})
	}
	slices.SortFunc(payload.AliasDomains, func(a, b FilterAliasDomain) int { return cmp.Compare(a.Name, b.Name) })
	for _, k := range s.DKIMKeys {
		der, err := kr.OpenMailKey(k.Key.row())
		if err != nil {
			return nil, ErrInvalid
		}
		payload.DKIMKeys = append(payload.DKIMKeys, DKIMKey{k.Domain, k.Selector, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	}
	outside := make(map[int64]bool, len(s.ExternalTargets))
	for _, t := range s.ExternalTargets {
		outside[t.AliasID] = true
	}
	for _, a := range s.Aliases {
		if a.Active && a.LocalPart != nil && outside[a.ID] {
			payload.ExternalAliases = append(payload.ExternalAliases, ExternalAlias{a.DomainID, *a.LocalPart})
		}
	}
	slices.SortFunc(payload.ExternalAliases, compareExternalAlias)
	for _, t := range s.TrustedSenders {
		// PostgreSQL can write an IPv6 network in another way than netip.
		if n, ok := edgereplica.ParseNetwork(t.Network); ok {
			t.Network = n.String()
		}
		payload.TrustedSenders = append(payload.TrustedSenders, t)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, ErrInvalid
	}
	entries, err := validateTrust(tls.Trust, p.DeploymentID, p.Generation, []string{"service"}, now)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(FilterEnvelope{1, p.DeploymentID, sv.ID, p.Generation, len(raw), digest(raw), payload.counts(entries), raw})
	if err != nil {
		return nil, ErrInvalid
	}
	if _, err := DecodeFilter(out, p.DeploymentID, sv.ID, p.Generation, now); err != nil {
		return nil, err
	}
	return out, nil
}

func compareExternalAlias(a, b ExternalAlias) int {
	return cmp.Or(cmp.Compare(a.DomainID, b.DomainID), cmp.Compare(a.LocalPart, b.LocalPart))
}

// ValidTrustedNetwork is the rule of nuntius_is_trusted_network in the database:
// IPv4 from /16, IPv6 from /32.
func ValidTrustedNetwork(s string) (netip.Prefix, bool) {
	n, ok := edgereplica.ParseNetwork(s)
	return n, ok && (n.Addr().Is4() && n.Bits() >= 16 || n.Addr().Is6() && n.Bits() >= 32)
}

var selectorPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validDKIMKey(text string) bool {
	if len(text) > 4096 {
		return false
	}
	block, rest := pem.Decode([]byte(text))
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(block), []byte(text)) {
		return false
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	return err == nil && ok && key.N.BitLen() == 2048
}

// DecodeFilter returns the owned payload after the complete validation, which
// the producer and the consumer share.
func DecodeFilter(data []byte, dep string, server, g int64, now time.Time) (FilterPayload, error) {
	refused := FilterPayload{}
	if len(data) > MaxFilterBytes {
		return refused, ErrInvalid
	}
	var e FilterEnvelope
	if strictJSON(data, &e) != nil || e.Version != 1 || !deploymentPattern.MatchString(dep) || e.DeploymentID != dep || e.ServerID != server || server <= 0 || e.Generation != g || g <= 0 || e.PayloadBytes != len(e.Payload) || e.PayloadSHA256 != digest(e.Payload) {
		return refused, ErrInvalid
	}
	var p FilterPayload
	if strictJSON(e.Payload, &p) != nil {
		return refused, ErrInvalid
	}
	name, ok := strings.CutSuffix(p.GateName, ".filter."+pki.InternalDomain)
	if !ok || !pki.ValidServerName(name) || p.MailName != "" && !edgereplica.ValidDomain(p.MailName) {
		return refused, ErrInvalid
	}
	domains, names := make(map[int64]string, len(p.Domains)), make(map[string]bool, len(p.Domains)+len(p.AliasDomains))
	last := int64(0)
	for _, d := range p.Domains {
		if d.ID <= last || !edgereplica.ValidDomain(d.Name) || names[d.Name] {
			return refused, ErrInvalid
		}
		last = d.ID
		domains[d.ID], names[d.Name] = d.Name, true
	}
	previous := ""
	for _, a := range p.AliasDomains {
		if a.Name <= previous || !edgereplica.ValidDomain(a.Name) || names[a.Name] || domains[a.DomainID] == "" {
			return refused, ErrInvalid
		}
		previous = a.Name
		names[a.Name] = true
	}
	if len(p.DKIMKeys) > store.MaxDKIMKeys || len(p.TrustedSenders) > store.MaxTrustedSenders || len(p.ExternalAliases) > store.MaxExternalTargets || len(p.Certificates) > 2 {
		return refused, ErrInvalid
	}
	previous = ""
	for _, k := range p.DKIMKeys {
		if k.Domain <= previous || !names[k.Domain] || !selectorPattern.MatchString(k.Selector) || !validDKIMKey(k.PrivateKey) {
			return refused, ErrInvalid
		}
		previous = k.Domain
	}
	for i, a := range p.ExternalAliases {
		if domain := domains[a.DomainID]; domain == "" || !edgereplica.ValidMailboxAddress(a.LocalPart+"@"+domain) || i > 0 && compareExternalAlias(p.ExternalAliases[i-1], a) >= 0 {
			return refused, ErrInvalid
		}
	}
	type trusted struct {
		domain  int64
		network netip.Prefix
	}
	seen := make(map[trusted]bool, len(p.TrustedSenders))
	for _, t := range p.TrustedSenders {
		n, ok := ValidTrustedNetwork(t.Network)
		if key := (trusted{t.DomainID, n}); !ok || domains[t.DomainID] == "" || seen[key] {
			return refused, ErrInvalid
		} else {
			seen[key] = true
		}
	}
	entries, err := validateTrust(p.Trust, dep, g, []string{"service"}, now)
	if err != nil {
		return refused, err
	}
	if validateCerts(p.Certificates, p.Trust, server, "filter", p.GateName, now) != nil || e.Counts != p.counts(entries) {
		return refused, ErrInvalid
	}
	return p, nil
}
