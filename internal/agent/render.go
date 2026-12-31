package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
	"github.com/pklnx/nuntius/internal/publictls"
)

type renderedFile struct {
	stage, name string
	volume      Volume
	// obsolete stage names of the flat writer stay in staging's closed set
	// for removal only (pklnx/nuntius#40, design 11): set material stays in
	// memory, only users and master are staged.
	obsolete bool
}

// Names are compiled; no wire string is ever used as a file path.
var renderedFiles = []renderedFile{
	{"store-users", "users", StoreDovecot, false}, {"store-master", "master", StoreDovecot, false},
	{"store-crypt-private", "", StoreDovecot, true}, {"store-crypt-public", "", StoreDovecot, true},
	{"store-trust", "", StoreDovecot, true}, {"store-config", "", StoreDovecot, true},
	{"edge-tls", "", EdgeDovecot, true}, {"edge-trust", "", EdgeDovecot, true}, {"edge-config", "", EdgeDovecot, true},
}

func stageName(kind string) (string, bool) {
	switch kind {
	case "agent":
		return "agent.json", true
	case "edge":
		return "edge.json", true
	case "edge-dovecot":
		return "edge-dovecot.json", true
	case "store":
		return "store.json", true
	case agentprotocol.KindEdgeGate:
		return "edge-gate.json", true
	case agentprotocol.KindFilter:
		return "filter.json", true
	}
	return "", false
}
func stageNames() []string {
	names := []string{}
	for _, k := range agentprotocol.Kinds(pki.Roles) {
		n, _ := stageName(k)
		names = append(names, n, n+".tmp")
	}
	for _, f := range renderedFiles {
		names = append(names, f.stage, f.stage+".tmp")
	}
	return names
}

type candidate struct {
	manifest     agentprotocol.Manifest
	trust        []heldTrust
	certificates map[string][]byte
	gateBundle   *gatebundle.Bundle
	// routes is egress.json, built from stores, filters and edgeGate once every
	// role is validated.
	routes  []byte
	stores  []edgereplica.Store
	filters []edgereplica.Filter
	// edgeGate is the edge gate's certificate for the filter, nil without one.
	edgeGate *gatebundle.Bundle
	// filter is the filter gate's bundle once this pass has validated it, and
	// filterCause why the filter is not healthy.
	filter *gatebundle.Bundle
	// filterClient is the filter gate's client certificate for control; nil when
	// there is none.
	filterClient   *gatebundle.Bundle
	filterCause    string
	routeDigest    string
	materialDigest string
	nonempty       bool
	storeID        int64
	// Dovecot set material, in memory (each file at most 16 KiB).
	storeSet  *dovecotset.Material
	edgeLeaf  *x509.Certificate
	edgeKey   *ecdsa.PrivateKey
	edgeSet   *dovecotset.Material
	edgeTrust dovecotset.Trust
	edgeNeeds needInput
	// public is the public mail certificate this edge holds, nil without one.
	public *publictls.Active
	// postfixSet is the Postfix volume's file set, in list order.
	postfixSet []postfixContent
	// storeFiles are the digests of G's users and master, in renderedFiles'
	// order; the report compares the volume with them.
	storeFiles [][32]byte
	// users is the user index of G's replica; publishReplica compares it with
	// the replica it replaces.
	users *edgereplica.UserIndex
	// observed holds the gates observed in this pass.
	observed map[Volume]bool
}

// bundleSHA256 is the manifest's digest of one role bundle.
func (c *candidate) bundleSHA256(kind string) string {
	for _, b := range c.manifest.Bundles {
		if b.Kind == kind {
			return b.SHA256
		}
	}
	return ""
}

// storeFilesOf is what a Dovecot volume holds beside its set: nothing on the
// edge, users and master on the store.
func (c *candidate) storeFilesOf(v Volume) [][32]byte {
	if v == StoreDovecot {
		return c.storeFiles
	}
	return nil
}

// serverPEM is the public certificate as both consumers read it: the key, then
// the chain, in one file. nil without one.
func (c *candidate) serverPEM() []byte {
	if c.public == nil {
		return nil
	}
	return []byte(c.public.Key + c.public.Chain)
}

// buildEdgeSet renders the edge set once every role is validated (design 2):
// client.pem is the PKCS#8 key, then the leaf; trust.pem holds only the
// service anchor, which issues the store gates' server certificates. The
// store-client anchor issues the edge leaf and verifies nothing for it.
// server.pem is the public certificate, already checked when it was accepted.
func (c *candidate) buildEdgeSet(now time.Time) error {
	if c.edgeLeaf == nil {
		return nil
	}
	client, e := keyPEM(c.edgeKey)
	if e != nil {
		return e
	}
	client = append(client, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.edgeLeaf.Raw})...)
	var service, issuer *x509.Certificate
	var list *pki.CRL
	for _, tr := range c.trust {
		cert, e := x509.ParseCertificate(tr.Anchor)
		if e != nil {
			return ErrPublication
		}
		switch tr.Name {
		case "service":
			service = cert
		case "store-client":
			issuer = cert
			// acceptTrust verified the list for this G; its dates do not
			// matter for a revoked serial.
			if _, list, e = parseTrust(tr, time.Time{}); e != nil {
				return ErrPublication
			}
		}
	}
	if service == nil || issuer == nil {
		return ErrPublication
	}
	c.edgeSet = &dovecotset.Material{Role: dovecotset.Edge, ClientPEM: client, TrustPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: service.Raw}), ServerPEM: c.serverPEM()}
	c.edgeTrust = dovecotset.Trust{Issuers: []*x509.Certificate{issuer}, Anchors: []*x509.Certificate{service}, Now: now}
	c.edgeNeeds = needInput{service: service, issuer: issuer, list: list}
	if c.public != nil {
		if c.edgeNeeds.server, e = firstCertificate(c.edgeSet.ServerPEM); e != nil {
			return ErrPublication
		}
	}
	if c.edgeSet.Validate(c.edgeTrust) != nil {
		return ErrPublication
	}
	return nil
}

func checkBundle(b agentprotocol.Bundle) error {
	limit := agentprotocol.MaxRoleResponse
	if b.Kind == "agent" || b.Kind == "edge-dovecot" || b.Kind == agentprotocol.KindEdgeGate {
		limit = desiredstate.MaxMetadataBytes
	}
	if b.Bytes <= 0 || b.Bytes > limit {
		return ErrPublication
	}
	if _, e := agentprotocol.Digest(b.SHA256); e != nil {
		return ErrPublication
	}
	return nil
}

func (a *Agent) validateManifest(raw []byte) (agentprotocol.Manifest, error) {
	var m agentprotocol.Manifest
	if len(raw) > agentprotocol.MaxManifest || desiredstate.DecodeJSON(raw, &m) != nil || m.Version != 1 || m.DeploymentID != a.id.state.DeploymentID || m.ServerID != a.id.state.ServerID || m.Generation <= 0 || !agentprotocol.Supports(m.Release, a.cfg.Release, "1") || !slices.Equal(m.CompatibleReleases, agentprotocol.Compatible(m.Release)) {
		return m, ErrPublication
	}
	if a.kindsDiffer(m) {
		return m, errRoles
	}
	seen := map[string]bool{}
	for _, b := range m.Bundles {
		if e := checkBundle(b); e != nil {
			return m, e
		}
		if seen[b.Kind] {
			return m, ErrPublication
		}
		seen[b.Kind] = true
	}
	s := a.journal.State()
	if m.Generation < s.HighestGeneration || m.Generation == s.HighestGeneration && !sameDigests(s.Digests, noted(s, m)) {
		return m, a.journal.rejectRollback()
	}
	a.filterRole(seen[agentprotocol.KindFilter])
	return m, nil
}
func (a *Agent) validateRole(c *candidate, b agentprotocol.Bundle, raw []byte) error {
	if len(raw) != b.Bytes || sum(raw) != b.SHA256 {
		return ErrPublication
	}
	dep, sid, g := a.id.state.DeploymentID, a.id.state.ServerID, c.manifest.Generation
	switch b.Kind {
	case "agent", "edge-dovecot", agentprotocol.KindEdgeGate:
		if desiredstate.ValidateTLS(raw, dep, sid, g, b.Kind, a.now()) != nil {
			return ErrPublication
		}
		var env desiredstate.TLSEnvelope
		var p desiredstate.TLSPayload
		if json.Unmarshal(raw, &env) != nil || json.Unmarshal(env.Payload, &p) != nil {
			return ErrPublication
		}
		if e := a.acceptTrust(c, p.Trust); e != nil {
			return e
		}
		kind := b.Kind
		if kind == agentprotocol.KindEdgeGate {
			a.acceptEdgeGate(c, p)
			return nil
		}
		leaf, key, e := a.matchCertificate(kind, p.Certificates)
		if e != nil {
			return e
		}
		c.certificates[kind] = leaf.Raw
		if kind == "edge-dovecot" {
			c.edgeLeaf, c.edgeKey = leaf, key
		}
	case "store":
		// Read only the store selector before shared validation; do not retain
		// another full RawMessage while that validator decodes the bounded body.
		// This preliminary read grants nothing: the exact closed validator below
		// rejects duplicates/unknown fields and checks every identity/reference.
		var selector struct {
			StoreID int64 `json:"store_id"`
		}
		if json.Unmarshal(raw, &selector) != nil {
			return ErrPublication
		}
		if a.id.state.StoreID > 0 && selector.StoreID != a.id.state.StoreID {
			return ErrPublication
		}
		c.storeID = selector.StoreID
		p, e := desiredstate.DecodeStore(raw, dep, sid, selector.StoreID, g, a.now())
		if e != nil {
			return ErrPublication
		}
		name, e := pki.GateName(a.cfg.Name, "store")
		if e != nil || p.GateName != name {
			a.notice(slog.LevelError, fmt.Sprintf("control knows this server by another name than %s: the name in \"server add\" and NUNTIUS_SERVER_NAME must be the same", a.cfg.Name))
			return ErrPublication
		}
		if e = a.acceptTrust(c, p.Trust); e != nil {
			return e
		}
		leaf, key, e := a.matchCertificate("store-gate", p.Certificates)
		if e != nil {
			return e
		}
		c.certificates["store-gate"] = leaf.Raw
		bundle, e := makeBundle(leaf, key, p.Trust)
		if e != nil {
			return e
		}
		c.gateBundle = bundle
		c.materialDigest = materialDigest(bundle)
		if e := a.stageUsers(p.Users); e != nil {
			return e
		}
		set := dovecotset.Material{Role: dovecotset.Store, CryptPrivatePEM: []byte(p.MailCryptPrivate), CryptPublicPEM: []byte(p.MailCryptPublic)}
		if set.Validate(dovecotset.Trust{Now: a.now()}) != nil {
			return ErrPublication
		}
		c.storeSet = &set
		return a.stageFiles(map[string][]byte{"store-master": []byte(p.MasterUser + ":" + p.MasterHash + "\n")})
	case "edge":
		info, e := edgereplica.Inspect(raw, edgereplica.Identity{DeploymentID: dep, EdgeServerID: sid, EdgeGateIP: a.cfg.EdgeGateIP}, a.now())
		if e != nil || info.Generation != uint64(g) { // #nosec G115 -- manifest validates positive signed G.
			return ErrPublication
		}
		c.nonempty, c.users = info.Mailboxes > 0, info.Users
		if a.journal.State().NonemptyHistory && !c.nonempty {
			return ErrRecovery
		}
		tr := desiredstate.Trust{Anchor: "store-client", AnchorDER: info.Material.AnchorDER, CRLDER: info.Material.CRLDER, Generation: g}
		if e = a.acceptTrust(c, []desiredstate.Trust{tr}); e != nil {
			return e
		}
		a.warnRoutes(info.Stores)
		c.stores, c.filters = info.Stores, info.Filters
	default:
		return ErrPublication
	}
	return nil
}
func (a *Agent) stageFiles(files map[string][]byte) error {
	for name, raw := range files {
		allowed := false
		for _, f := range renderedFiles {
			if name == f.stage {
				allowed = true
			}
		}
		if !allowed || a.staging.Write(name, raw, 0600) != nil {
			return ErrPublication
		}
	}
	return nil
}
func (a *Agent) acceptTrust(c *candidate, trust []desiredstate.Trust) error {
	for _, tr := range trust {
		if tr.Generation != c.manifest.Generation {
			return ErrPublication
		}
		ad, e := decodeDER(tr.AnchorDER, 4096)
		if e != nil {
			return e
		}
		ld, e := decodeDER(tr.CRLDER, 32768)
		if e != nil {
			return e
		}
		n := heldTrust{tr.Anchor, ad, ld}
		anchor, list, e := parseTrust(n, a.now())
		if e != nil || !anchorIdentity(anchor, a.id.state.DeploymentID, tr.Anchor) {
			return ErrPublication
		}
		for _, existing := range c.trust {
			if existing.Name == tr.Anchor {
				if !bytes.Equal(existing.Anchor, ad) || !bytes.Equal(existing.List, ld) {
					return ErrPublication
				}
				goto next
			}
		}
		if held, ok := a.id.trust(tr.Anchor); ok {
			ha, hl, e := parseTrust(held, time.Time{})
			if e != nil || !bytes.Equal(ha.Raw, anchor.Raw) {
				return ErrRecovery
			}
			if _, e = pki.VerifyCRL(ld, anchor, hl, a.now()); e != nil {
				if listRollback(e) {
					return a.journal.rejectRollback()
				}
				return ErrRecovery
			}
		}
		for _, held := range a.journal.State().Trust {
			if held.Anchor == tr.Anchor && held.AnchorSHA256 != sum(ad) {
				return ErrRecovery
			}
		}
		if a.journal.trustRegressed([]TrustReceipt{{Anchor: tr.Anchor, AnchorSHA256: sum(ad), Number: list.Number.Int64(), ListSHA256: sum(ld)}}) {
			return a.journal.rejectRollback()
		}
		c.trust = append(c.trust, n)
	next:
	}
	return nil
}
func (a *Agent) matchCertificate(kind string, certs []desiredstate.Certificate) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	if len(certs) != 1 {
		return nil, nil, ErrNotReady
	}
	k := a.id.key(kind)
	if k == nil {
		return nil, nil, ErrRecovery
	}
	der, e := decodeDER(certs[0].LeafDER, 4096)
	if e != nil {
		return nil, nil, e
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		return nil, nil, ErrPublication
	}
	for i, raw := range [][]byte{k.Pending, k.Current} {
		if len(raw) == 0 {
			continue
		}
		key, e := parseKey(raw)
		if e == nil && key.PublicKey.Equal(leaf.PublicKey) {
			if i == 0 {
				if a.pendingSeen == nil {
					a.pendingSeen = map[string]string{}
				}
				a.pendingSeen[kind] = sum(raw)
			}
			return leaf, key, nil
		}
	}
	return nil, nil, ErrPublication
}
func keyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return nil, ErrPublication
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
func makeBundle(leaf *x509.Certificate, key *ecdsa.PrivateKey, trust []desiredstate.Trust) (*gatebundle.Bundle, error) {
	b := &gatebundle.Bundle{Key: key, Anchors: map[pki.AnchorName]*x509.Certificate{}, Lists: map[pki.AnchorName][]byte{}}
	for _, t := range trust {
		ad, _ := decodeDER(t.AnchorDER, 4096)
		a, e := x509.ParseCertificate(ad)
		if e != nil {
			return nil, ErrPublication
		}
		ld, _ := decodeDER(t.CRLDER, 32768)
		b.Anchors[pki.AnchorName(t.Anchor)] = a
		b.Lists[pki.AnchorName(t.Anchor)] = ld
	}
	b.Chain = []*x509.Certificate{leaf, b.Anchors[pki.AnchorService]}
	if gatebundle.CheckPublicSize(b) != nil {
		return nil, ErrPublication
	}
	return b, nil
}
func materialDigest(b *gatebundle.Bundle) string {
	tr := []gate.StatusTrust{}
	for n, anchor := range b.Anchors {
		l, _ := x509.ParseRevocationList(b.Lists[n])
		tr = append(tr, gate.StatusTrust{Anchor: string(n), AnchorSHA256: sum(anchor.Raw), ListSHA256: sum(l.Raw), Number: l.Number.String()})
	}
	slices.SortFunc(tr, func(a, b gate.StatusTrust) int { return stringsCompare(a.Anchor, b.Anchor) })
	raw, _ := json.Marshal(struct {
		Leaf  string             `json:"leaf_sha256"`
		Trust []gate.StatusTrust `json:"trust"`
	}{sum(b.Leaf().Raw), tr})
	return sum(raw)
}

// egressFilter is the filter part of egress.json.
type egressFilter struct {
	Gates  []egressGate `json:"gates"`
	Bundle string       `json:"bundle"`
}
type egressGate struct {
	Name   string `json:"name"`
	Remote string `json:"remote"`
}

// renderRoutes writes egress.json and returns the digest of its routes. Without a
// filter it is version 1, which an edge gate of 0.2.0 reads too.
func renderRoutes(stores []edgereplica.Store, filter *egressFilter, mesh []netip.Prefix) (raw []byte, digest string, _ error) {
	type entry struct {
		Port   int    `json:"port"`
		Remote string `json:"remote"`
		Store  string `json:"store"`
	}
	entries := []entry{}
	active := 0
	for _, s := range stores {
		if s.Removed || s.State != "active" {
			continue
		}
		active++
		if active > 64 || s.EgressPort == nil || *s.EgressPort < 20000 || *s.EgressPort > 29996 || *s.EgressPort%4 != 0 {
			return nil, "", ErrPublication
		}
		var ip netip.Addr
		for _, p := range []*string{s.GateIPv4, s.GateIPv6} {
			if p != nil && !ip.IsValid() {
				var e error
				ip, e = netip.ParseAddr(*p)
				if e != nil {
					return nil, "", ErrPublication
				}
			}
		}
		for offset, port := range []uint16{7143, 7110, 7024} {
			entries = append(entries, entry{*s.EgressPort + offset, netip.AddrPortFrom(ip, port).String(), s.GateName})
		}
	}
	slices.SortFunc(entries, func(a, b entry) int { return a.Port - b.Port })
	version := 1
	if filter != nil {
		version = 2
	}
	raw, e := json.Marshal(struct {
		Version   int           `json:"version"`
		Listeners []entry       `json:"listeners"`
		Filter    *egressFilter `json:"filter,omitempty"`
	}{version, entries, filter})
	if e != nil {
		return nil, "", ErrPublication
	}
	routes, e := gate.ValidateEgress(raw, mesh, decodeGateClient)
	if e != nil {
		return nil, "", ErrPublication
	}
	return raw, gate.RouteDigest(routes), nil
}
func readStage(d *privatefile.Dir, kind string) ([]byte, error) {
	n, ok := stageName(kind)
	if !ok {
		return nil, ErrPublication
	}
	return d.Read(n, agentprotocol.MaxRoleResponse, 0600)
}
