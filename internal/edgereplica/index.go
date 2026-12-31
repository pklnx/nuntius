package edgereplica

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/pklnx/nuntius/internal/password"
)

// Status distinguishes deliberate absence from a backend failure. Consumers must
// never translate Temporary to an unknown-recipient/permanent auth response.
type Status string

const (
	// Found means a complete valid result.
	Found Status = "found"
	// Absent includes deliberately disabled identities.
	Absent Status = "absent"
	// Temporary means retry; no partial result or credentials accompany it.
	Temporary Status = "temporary"
)

// Route is the complete local edge-gate route, not a direct store connection.
type Route struct {
	Host           string
	HostIP         string
	Port           int
	MasterUser     string
	MasterPassword string
}

// Result contains only copied data. It never retains an immutable snapshot.
type Result struct {
	Status     Status
	Generation uint64
	User       string
	Recipients []string
	Route      *Route
}

// AuthCandidate is a bounded copy, safe to retain while password work blocks.
// Its private fields prevent a wire caller from constructing a different grant.
type AuthCandidate struct {
	generation uint64
	mailboxID  int64
	protocol   string
	hash       string
}

// StoredHash returns the already cloned hash; it contains no snapshot reference.
func (a AuthCandidate) StoredHash() string { return a.hash }

func parseAddress(input string) (string, string, bool) {
	if len(input) > 254 {
		return "", "", false
	}
	// ASCII case normalization only: do not Unicode-fold a different identity.
	normalized, ascii := asciiLower(input)
	if !ascii {
		return "", "", false
	}
	local, domain, ok := strings.Cut(normalized, "@")
	return local, domain, ok && validLocal(local) && validHost(domain, true)
}

// LoginName is the form of a user name in which BeginAuth looks for a mailbox. ok
// is false for a name that no mailbox can have.
func LoginName(input string) (name string, ok bool) {
	local, domain, ok := parseAddress(input)
	if !ok {
		return "", false
	}
	return local + "@" + domain, true
}

// parseRecipient is parseAddress for the address of a new mail: name+word is
// name, so base is local up to its first plus. A name must be there; the word
// can be empty, and holds only what needs no quotes in an address (RFC 5321
// Dot-string). Postfix asks `mailboxes` without quotes but `aliases` with them,
// so a word that needs them would be accepted here and never be rewritten.
func parseRecipient(input string) (local, base, domain string, ok bool) {
	normalized, ascii := asciiLower(input)
	if len(input) > 254 || !ascii {
		return "", "", "", false
	}
	local, domain, ok = strings.Cut(normalized, "@")
	base, word, _ := strings.Cut(local, "+")
	for _, c := range []byte(word) {
		if c <= ' ' || c == 127 || strings.IndexByte("()<>[]:;@\\,\"", c) >= 0 {
			return "", "", "", false
		}
	}
	if strings.HasSuffix(word, ".") || strings.Contains(word, "..") {
		return "", "", "", false
	}
	return local, base, domain, ok && validLocal(base) && validHost(domain, true)
}
func asciiLower(input string) (string, bool) {
	b := []byte(input)
	for i, c := range b {
		if c > 127 {
			return "", false
		}
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b), true
}

func (s *snapshot) recipientDomain(name string) (Domain, bool) {
	if id := s.domainNames[name]; id != 0 {
		d := s.domains[id]
		return d, d.Active
	}
	if a, ok := s.aliasDomains[name]; ok {
		d := s.domains[a.DomainID]
		return d, a.Active && d.Active
	}
	return Domain{}, false
}
func (s *snapshot) eligible(m Mailbox) bool {
	return m.ID != 0 && m.State == "active" && s.domains[m.DomainID].Active
}
func (s *snapshot) routable(m Mailbox) bool {
	st := s.stores[m.StoreID]
	return st.ID != 0 && st.State == "active" && !st.Removed && st.EgressPort != nil && (st.GateIPv4 != nil || st.GateIPv6 != nil)
}
func result(status Status, g uint64) Result { return Result{Status: status, Generation: g} }

// begin takes a short lease; every exported lookup releases it before returning.
func (l *Loader) begin() (*snapshot, bool) {
	l.mu.Lock()
	l.latchLocked()
	return l.current, l.current != nil && !l.closed
}

// Domain reports known canonical AND alias domains, including inactive ones, and the mail
// name: return addresses of forwarded mail are there (forward.go).
// Domain metadata is independent of store freshness.
func (l *Loader) Domain(input string) Result {
	s, ok := l.begin()
	defer l.mu.Unlock()
	if !ok {
		return result(Temporary, 0)
	}
	name, ascii := asciiLower(input)
	if !ascii || !validHost(name, true) {
		return result(Absent, s.generation)
	}
	if s.domainNames[name] != 0 || s.aliasDomains[name].ID != 0 || name == s.payload.MailName {
		return result(Found, s.generation)
	}
	return result(Absent, s.generation)
}

// Resolve applies recipient precedence and returns a complete deduplicated list. An alias
// that leads outside is Temporary: only its rewrites (Aliases) say where its mail goes.
func (l *Loader) Resolve(input string) Result {
	s, ok := l.begin()
	defer l.mu.Unlock()
	if !ok {
		return result(Temporary, 0)
	}
	r, _ := l.resolveLocked(s, input, nil)
	return r
}

// find returns the domain of a recipient and what takes its mail: a mailbox, also a
// disabled one, with its name, or an active alias. Both are 0 if nothing does.
func (s *snapshot) find(input string) (d Domain, local string, mailbox int64, a Alias) {
	local, base, name, valid := parseRecipient(input)
	if !valid {
		return Domain{}, "", 0, Alias{}
	}
	d, active := s.recipientDomain(name)
	if !active {
		return Domain{}, "", 0, Alias{}
	}
	// A mailbox or alias that has the plus in its own name comes first. No such
	// name is valid today (validLocal).
	key := addressKey{d.ID, local}
	if s.addresses[key] == 0 && s.alias(key).ID == 0 {
		local = base
		key.local = base
	}
	if id := s.addresses[key]; id != 0 {
		return d, local, id, Alias{}
	}
	a = s.alias(key)
	// Inactive exact alias is absent and may fall through. An ACTIVE alias with
	// zero eligible targets stops below and may not be rescued by the catch-all.
	if a.ID == 0 || !a.Active {
		a = s.alias(addressKey{domain: d.ID})
	}
	if !a.Active {
		a = Alias{}
	}
	return d, local, 0, a
}

// resolveLocked with outside also gives the targets of an alias outside this
// installation, each in the form that outside makes, and their number. Without it the
// mail of such an alias waits: a delivery to the targets inside alone would lose the others.
func (l *Loader) resolveLocked(s *snapshot, input string, outside func(string) string) (Result, int) {
	d, local, id, a := s.find(input)
	if id != 0 {
		m := s.mailbox(id)
		if !s.eligible(m) {
			return result(Absent, s.generation), 0
		}
		if !s.routable(m) || !l.readyLocked() {
			return result(Temporary, s.generation), 0
		}
		return Result{Status: Found, Generation: s.generation, Recipients: []string{strings.Clone(address(d, local))}}, 0
	}
	if a.ID == 0 {
		return result(Absent, s.generation), 0
	}
	external := s.external(a.ID)
	if len(external) > 0 && outside == nil {
		return result(Temporary, s.generation), 0
	}
	recipients := make([]string, 0, len(a.Targets)+len(external))
	n := 0
	unroutable := false
	for _, id := range a.Targets {
		m := s.mailbox(id)
		if !s.eligible(m) {
			continue
		}
		if !s.routable(m) {
			unroutable = true
		}
		value := address(s.domains[m.DomainID], m.LocalPart)
		n += len(value) + 1
		if n > MaxResultBytes {
			return result(Temporary, s.generation), 0
		}
		recipients = append(recipients, strings.Clone(value))
	}
	for _, t := range external {
		value := outside(t.Address)
		if n += len(value) + 1; n > MaxResultBytes {
			return result(Temporary, s.generation), 0
		}
		recipients = append(recipients, strings.Clone(value))
	}
	if len(recipients) == 0 {
		return result(Absent, s.generation), 0
	}
	if unroutable || !l.readyLocked() {
		return result(Temporary, s.generation), 0
	}
	slices.Sort(recipients)
	return Result{Status: Found, Generation: s.generation, Recipients: recipients}, len(external)
}

// Aliases returns only rewrites after complete recipient validation. A bare @domain is
// never a fallback answer; canonical mailboxes need no rewrite. An alias that leads outside
// is Temporary: a Postfix that asks this knows no second pass (0.2.0, during an update).
func (l *Loader) Aliases(input string) Result {
	r, _ := l.aliases(input, func(*snapshot) func(string) string { return nil })
	return r
}

// ForwardAliases is Aliases for mail from outside. A target outside has the form of the
// second pass, and the whole alias is Temporary while it cannot be forwarded. A return address of forwarded mail leads to the first sender.
func (l *Loader) ForwardAliases(input string) Result {
	r, _ := l.aliases(input, func(s *snapshot) func(string) string { return s.secondPass(input) })
	return r
}

// UserAliases is Aliases for the mail of our own users and for Postfix's own notices: the
// targets outside are as they are. outside says how many of the recipients these are.
func (l *Loader) UserAliases(input string) (r Result, outside int) {
	return l.aliases(input, func(*snapshot) func(string) string { return func(target string) string { return target } })
}

func (l *Loader) aliases(input string, outside func(*snapshot) func(string) string) (Result, int) {
	s, ok := l.begin()
	defer l.mu.Unlock()
	if !ok {
		return result(Temporary, 0), 0
	}
	if first, form, status := s.returnAddress(input, l.clock.Now()); form {
		if status != Found {
			return result(status, s.generation), 0
		}
		return Result{Status: Found, Generation: s.generation, Recipients: []string{first}}, 1
	}
	r, n := l.resolveLocked(s, input, outside(s))
	if r.Status != Found {
		return r, 0
	}
	// Compared with the whole address: one+word@ needs the rewrite to one@,
	// because LookupLMTP knows only the name.
	local, _, name, _ := parseRecipient(input)
	if len(r.Recipients) == 1 && r.Recipients[0] == local+"@"+name {
		return result(Absent, s.generation), 0
	}
	return r, n
}

// SenderLogins returns canonical SMTP identities owning this envelope sender.
// Alias targets do not implicitly own the alias. No store-ready check applies.
func (l *Loader) SenderLogins(input string) Result {
	s, ok := l.begin()
	defer l.mu.Unlock()
	if !ok {
		return result(Temporary, 0)
	}
	local, name, valid := parseAddress(input)
	if !valid {
		return result(Absent, s.generation)
	}
	d, active := s.recipientDomain(name)
	if !active {
		return result(Absent, s.generation)
	}
	owners := map[int64]bool{}
	if id := s.addresses[addressKey{d.ID, local}]; id != 0 {
		owners[id] = true
	}
	for _, g := range s.payload.SendAs {
		if g.Active && g.DomainID == d.ID && (g.LocalPart == nil || *g.LocalPart == local) {
			owners[g.MailboxID] = true
		}
	}
	recipients := []string{}
	n := 0
	for id := range owners {
		m := s.mailbox(id)
		if !s.eligible(m) || !m.SMTP {
			continue
		}
		value := address(s.domains[m.DomainID], m.LocalPart)
		n += len(value) + 1
		if n > MaxResultBytes {
			return result(Temporary, s.generation)
		}
		recipients = append(recipients, strings.Clone(value))
	}
	if len(recipients) == 0 {
		return result(Absent, s.generation)
	}
	slices.Sort(recipients)
	return Result{Status: Found, Generation: s.generation, Recipients: recipients}
}
func protocolEnabled(m Mailbox, protocol string) bool {
	switch protocol {
	case "imap":
		return m.IMAP
	case "pop3":
		return m.POP3
	case "smtp":
		return m.SMTP
	}
	return false
}

// BanExempt reports whether the address, in its plain form (netip.Addr.Unmap, no
// zone), is in a network that the operator never wants banned.
func (l *Loader) BanExempt(a netip.Addr) bool {
	s, ok := l.begin()
	defer l.mu.Unlock()
	return ok && slices.ContainsFunc(s.neverBanned, func(n netip.Prefix) bool { return n.Contains(a) })
}

// BeginAuth accepts only an actual mailbox on its own canonical domain. It does
// NOT invoke recipient alias-domain, explicit-alias or catch-all expansion.
func (l *Loader) BeginAuth(input, protocol string) (AuthCandidate, Status) {
	s, ok := l.begin()
	defer l.mu.Unlock()
	if !ok {
		return AuthCandidate{}, Temporary
	}
	local, name, valid := parseAddress(input)
	if !valid {
		return AuthCandidate{}, Absent
	}
	m := s.mailbox(s.addresses[addressKey{s.domainNames[name], local}])
	if !s.eligible(m) || !protocolEnabled(m, protocol) {
		return AuthCandidate{}, Absent
	}
	if !s.routable(m) || !l.readyLocked() {
		return AuthCandidate{}, Temporary
	}
	return AuthCandidate{s.generation, m.ID, strings.Clone(protocol), strings.Clone(m.PasswordHash)}, Found
}

// FinishAuth checks readiness AGAIN after expensive verification. A reload
// invalidates an outstanding grant, avoiding retained material/index leases.
// SMTP success has no proxy or master fields.
func (l *Loader) FinishAuth(a AuthCandidate, verified bool) Result {
	s, ok := l.begin()
	defer l.mu.Unlock()
	if !ok {
		return result(Temporary, 0)
	}
	if a.generation == 0 {
		return result(Absent, s.generation)
	}
	if a.generation != s.generation {
		return result(Temporary, s.generation)
	}
	if !verified {
		return result(Absent, s.generation)
	}
	m := s.mailbox(a.mailboxID)
	if !s.eligible(m) || !protocolEnabled(m, a.protocol) {
		return result(Absent, s.generation)
	}
	if !s.routable(m) || !l.readyLocked() {
		return result(Temporary, s.generation)
	}
	r := Result{Status: Found, Generation: s.generation, User: strings.Clone(address(s.domains[m.DomainID], m.LocalPart))}
	if a.protocol != "smtp" {
		offset := 0
		if a.protocol == "pop3" {
			offset = 1
		}
		r.Route = s.route(m, offset)
	}
	return r
}

// VerifyAuth is a convenience for callers already holding expensive-work
// admission. It releases the read lease before calling the password verifier.
func (l *Loader) VerifyAuth(input, protocol string, pw []byte) Result {
	a, status := l.BeginAuth(input, protocol)
	if status != Found {
		return Result{Status: status}
	}
	good, err := password.Verify(a.hash, pw)
	if err != nil {
		good = false
	}
	return l.FinishAuth(a, good)
}
func (s *snapshot) route(m Mailbox, offset int) *Route {
	st := s.stores[m.StoreID]
	return &Route{strings.Clone(st.GateName), strings.Clone(s.payload.Role.EdgeGateIPv4), *st.EgressPort + offset, strings.Clone(s.payload.Role.MasterUser), strings.Clone(s.payload.Role.MasterPassword)}
}

// LookupLMTP routes ONLY an already accepted canonical mailbox, even if now
// disabled or its domain is inactive. Unknown/unroutable always means retry.
func (l *Loader) LookupLMTP(input string) Result {
	s, ok := l.begin()
	defer l.mu.Unlock()
	if !ok {
		return result(Temporary, 0)
	}
	local, name, valid := parseAddress(input)
	m := s.mailbox(s.addresses[addressKey{s.domainNames[name], local}])
	if !valid || m.ID == 0 || !s.routable(m) || !l.readyLocked() {
		return result(Temporary, s.generation)
	}
	return Result{Status: Found, Generation: s.generation, User: strings.Clone(address(s.domains[m.DomainID], m.LocalPart)), Route: s.route(m, 2)}
}
