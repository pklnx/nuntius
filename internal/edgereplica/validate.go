package edgereplica

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/password"
)

type snapshot struct {
	generation   uint64
	digest       [32]byte
	payload      Payload
	material     signedMaterial
	groups       map[int64]Group
	domains      map[int64]Domain
	domainNames  map[string]int64
	aliasDomains map[string]AliasDomain
	stores       map[int64]Store
	mailboxes    map[int64]int
	addresses    map[addressKey]int64
	aliases      map[addressKey]int
}

// Validated domain IDs uniquely name canonical domains. Locals share the owned
// payload strings, instead of expanding the domain name into every index key.
// Empty local is reserved for a nil alias/SendAs wildcard: nonnil empty locals
// fail validAddress. Neither key changes wire identity or normalizes input.
type addressKey struct {
	domain int64
	local  string
}

type sendAsKey struct {
	mailbox int64
	addressKey
}

// Row indexes are position+1 in this snapshot's immutable owned payload. Zero
// preserves map lookup's absent-row semantics; sparse IDs are never positions.
// Public lookups still clone results before releasing the snapshot.
func (s *snapshot) mailbox(id int64) Mailbox {
	if n := s.mailboxes[id]; n != 0 {
		return s.payload.Mailboxes[n-1]
	}
	return Mailbox{}
}

func (s *snapshot) alias(key addressKey) Alias {
	if n := s.aliases[key]; n != 0 {
		return s.payload.Aliases[n-1]
	}
	return Alias{}
}

var (
	labelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	localPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)
)

func validHost(s string, domain bool) bool {
	if len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	if domain && len(labels) < 2 {
		return false
	}
	nonNumeric := false
	for _, l := range labels {
		if !labelPattern.MatchString(l) {
			return false
		}
		for _, c := range l {
			if c < '0' || c > '9' {
				nonNumeric = true
			}
		}
	}
	return nonNumeric
}
func validLocal(s string) bool              { return localPattern.MatchString(s) && !strings.Contains(s, "..") }
func address(d Domain, local string) string { return local + "@" + d.Name }
func validAddress(d Domain, local string) bool {
	return validLocal(local) && len(local)+1+len(d.Name) <= 254
}

// ValidMailboxAddress checks the canonical domain and mailbox rules shared by
// edge and store projections. It does not normalize input.
func ValidMailboxAddress(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	return ok && validHost(domain, true) && validAddress(Domain{Name: domain}, local)
}

func validIP(s string, v4 bool) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Zone() == "" && ip.Is4() == v4 && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsLoopback() && ip.String() == s
}
func validIdentity(id Identity) bool {
	b, err := hex.DecodeString(id.DeploymentID)
	return err == nil && len(b) == 16 && hex.EncodeToString(b) == id.DeploymentID && id.EdgeServerID > 0 && validIP(id.EdgeGateIP, true) && netip.MustParseAddr(id.EdgeGateIP).IsPrivate()
}

// The caller keeps data unchanged until return. The envelope view is transient;
// all snapshot fields and indexes own their decoded values.
func decode(data []byte, id Identity, now time.Time) (*snapshot, error) {
	return decodeAt(data, id, &now)
}

// decodeAt is decode; a nil now leaves the dates of the signed material out.
func decodeAt(data []byte, id Identity, now *time.Time) (*snapshot, error) {
	if len(data) == 0 || len(data) > MaxBytes || !validIdentity(id) {
		return nil, errInvalid
	}
	var e Envelope
	if envelopeView(data, &e) != nil || e.Version != Version || e.Generation == 0 || e.DeploymentID != id.DeploymentID || e.EdgeServerID != id.EdgeServerID || e.PayloadBytes != len(e.Payload) {
		return nil, errInvalid
	}
	sum := sha256.Sum256(e.Payload)
	if e.PayloadSHA256 != hex.EncodeToString(sum[:]) {
		return nil, errInvalid
	}
	p, err := payloadForCounts(e.Counts, len(e.Payload))
	if err != nil || strictJSON(e.Payload, &p) != nil {
		return nil, errInvalid
	}
	material, entries, err := verifyMaterial(p.Role.StoreClientMaterial, id, e.Generation, now)
	if err != nil {
		return nil, err
	}
	c := count(p, entries)
	if c != e.Counts || c.Mailboxes > MaxMailboxes || c.Aliases > MaxAliases || c.Groups+c.Domains+c.AliasDomains+c.Stores+c.Mailboxes+c.Aliases+c.Targets+c.SendAs+c.CRLEntries > MaxRecords {
		return nil, errInvalid
	}
	credential, err := base64.RawURLEncoding.Strict().DecodeString(p.Role.MasterPassword)
	if err != nil || len(credential) != 32 || len(p.Role.MasterPassword) != 43 || p.Role.MasterUser != "nuntius-master" || p.Role.EdgeGateIPv4 != id.EdgeGateIP {
		return nil, errInvalid
	}
	s := rowSnapshot(p)
	s.generation, s.digest, s.material = e.Generation, sha256.Sum256(data), material
	if s.validate() != nil {
		return nil, errInvalid
	}
	return s, nil
}

// payloadForCounts reserves the declared row storage only after checking every
// untrusted count. Exact counts and all row/material rules still follow decoding.
func payloadForCounts(c Counts, payloadBytes int) (Payload, error) {
	if c.Mailboxes > MaxMailboxes || c.Aliases > MaxAliases || c.CRLEntries > MaxCRLEntries {
		return Payload{}, errInvalid
	}
	total := 0
	for _, n := range [...]int{c.Groups, c.Domains, c.AliasDomains, c.Stores, c.Mailboxes, c.Aliases, c.Targets, c.SendAs, c.CRLEntries} {
		if n < 0 || n > MaxRecords-total {
			return Payload{}, errInvalid
		}
		total += n
	}
	// Every JSON row needs at least two braces; each target needs at least
	// one digit and its separating comma/array delimiters. CRL entries live
	// inside signed binary material and are excluded from this lower bound.
	if total-c.CRLEntries > payloadBytes/2 {
		return Payload{}, errInvalid
	}
	return Payload{
		Groups: make([]Group, 0, c.Groups), Domains: make([]Domain, 0, c.Domains),
		AliasDomains: make([]AliasDomain, 0, c.AliasDomains), Stores: make([]Store, 0, c.Stores),
		Mailboxes: make([]Mailbox, 0, c.Mailboxes), Aliases: make([]Alias, 0, c.Aliases),
		SendAs: make([]SendAs, 0, c.SendAs),
	}, nil
}

// ValidateRows checks the complete control source even before an edge has joined.
// It shares the replica's entity, reference and count rules, including disabled
// rows. It does not validate delivery identity, secrets, signed material or the
// final encoded size; Encode remains mandatory for every edge projection.
func ValidateRows(p Payload) error {
	if p.Groups == nil || p.Domains == nil || p.AliasDomains == nil || p.Stores == nil || p.Mailboxes == nil || p.Aliases == nil || p.SendAs == nil {
		return errInvalid
	}
	c := count(p, 0)
	if c.Mailboxes > MaxMailboxes || c.Aliases > MaxAliases || c.Groups+c.Domains+c.AliasDomains+c.Stores+c.Mailboxes+c.Aliases+c.Targets+c.SendAs > MaxRecords {
		return errInvalid
	}
	return rowSnapshot(p).validate()
}

func rowSnapshot(p Payload) *snapshot {
	// Both callers check record bounds before constructing these indexes. Their
	// final sizes are known, so avoid repeatedly growing and copying large maps
	// while validating the same bounded source for each recipient.
	return &snapshot{payload: p,
		groups:       make(map[int64]Group, len(p.Groups)),
		domains:      make(map[int64]Domain, len(p.Domains)),
		domainNames:  make(map[string]int64, len(p.Domains)+len(p.AliasDomains)),
		aliasDomains: make(map[string]AliasDomain, len(p.AliasDomains)),
		stores:       make(map[int64]Store, len(p.Stores)),
		mailboxes:    make(map[int64]int, len(p.Mailboxes)),
		addresses:    make(map[addressKey]int64, len(p.Mailboxes)),
		aliases:      make(map[addressKey]int, len(p.Aliases)),
	}
}

// Arrays are strictly sorted by their own positive IDs. Names and references use
// their schema namespaces, never a global ID registry shared by unrelated types.
func (s *snapshot) validate() error {
	p := s.payload
	last := int64(0)
	names := map[string]bool{}
	for _, g := range p.Groups {
		if g.ID <= last || !labelPattern.MatchString(g.Name) || names[g.Name] {
			return errInvalid
		}
		last = g.ID
		names[g.Name] = true
		s.groups[g.ID] = g
	}
	last = 0
	for _, d := range p.Domains {
		if d.ID <= last || s.groups[d.GroupID].ID == 0 || !validHost(d.Name, true) || s.domainNames[d.Name] != 0 {
			return errInvalid
		}
		last = d.ID
		s.domains[d.ID] = d
		s.domainNames[d.Name] = d.ID
	}
	last = 0
	for _, a := range p.AliasDomains {
		if a.ID <= last || s.domains[a.DomainID].ID == 0 || !validHost(a.Name, true) || s.domainNames[a.Name] != 0 || s.aliasDomains[a.Name].ID != 0 {
			return errInvalid
		}
		last = a.ID
		s.aliasDomains[a.Name] = a
	}
	last = 0
	names = map[string]bool{}
	ports := map[int]bool{}
	routed := 0
	for _, st := range p.Stores {
		if st.ID <= last || st.ServerID <= 0 || !validHost(st.GateName, false) || names[st.GateName] || (st.State != "joining" && st.State != "active") {
			return errInvalid
		}
		if st.GateIPv4 != nil && !validIP(*st.GateIPv4, true) || st.GateIPv6 != nil && !validIP(*st.GateIPv6, false) {
			return errInvalid
		}
		if st.EgressPort != nil {
			port := *st.EgressPort
			if port < 20000 || port > 29996 || port%4 != 0 || ports[port] {
				return errInvalid
			}
			ports[port] = true
		}
		if st.State == "active" {
			if st.EgressPort == nil || (st.GateIPv4 == nil && st.GateIPv6 == nil) {
				return errInvalid
			}
			if !st.Removed {
				routed++
			}
		}
		last = st.ID
		names[st.GateName] = true
		s.stores[st.ID] = st
	}
	if routed > MaxStores {
		return errInvalid
	}
	last = 0
	for i, m := range p.Mailboxes {
		d := s.domains[m.DomainID]
		a := addressKey{d.ID, m.LocalPart}
		if m.ID <= last || d.ID == 0 || s.stores[m.StoreID].ID == 0 || !validAddress(d, m.LocalPart) || s.addresses[a] != 0 || (m.State != "active" && m.State != "disabled") {
			return errInvalid
		}
		if _, err := password.ValidateStored(m.PasswordHash); err != nil {
			return errInvalid
		}
		last = m.ID
		s.mailboxes[m.ID] = i + 1
		s.addresses[a] = m.ID
	}
	last = 0
	for i, a := range p.Aliases {
		d := s.domains[a.DomainID]
		key := addressKey{domain: d.ID}
		if a.LocalPart != nil {
			if !validAddress(d, *a.LocalPart) {
				return errInvalid
			}
			key.local = *a.LocalPart
		}
		if a.ID <= last || d.ID == 0 || s.aliases[key] != 0 || s.addresses[key] != 0 || len(a.Targets) == 0 || len(a.Targets) > MaxTargets {
			return errInvalid
		}
		prev := int64(0)
		for _, target := range a.Targets {
			m := s.mailbox(target)
			if target <= prev || m.ID == 0 || s.domains[m.DomainID].GroupID != d.GroupID {
				return errInvalid
			}
			prev = target
		}
		last = a.ID
		s.aliases[key] = i + 1
	}
	last = 0
	grants := map[sendAsKey]bool{}
	for _, g := range p.SendAs {
		d := s.domains[g.DomainID]
		m := s.mailbox(g.MailboxID)
		local := ""
		if g.LocalPart != nil {
			local = *g.LocalPart
			if !validAddress(d, local) {
				return errInvalid
			}
		}
		// Earlier checks make mailbox addresses and canonical domain names
		// unique. Their IDs preserve the same grant identity without copying
		// those expanded addresses into a second set of owned strings.
		key := sendAsKey{m.ID, addressKey{d.ID, local}}
		if g.ID <= last || m.ID == 0 || d.ID == 0 || s.domains[m.DomainID].GroupID != d.GroupID || grants[key] {
			return errInvalid
		}
		last = g.ID
		grants[key] = true
	}
	return nil
}
