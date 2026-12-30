package desiredstate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

// schemaVersion is the version of the stored source. Version 1 is of 0.2.0 and
// has nothing for sending, version 2 no bundle edge-gate: Publish replaces them,
// and nothing is served from them. So a new kind never comes at a generation that
// the agents already know.
const schemaVersion = 3

type certificateRecord struct {
	ServerID    int64       `json:"server_id"`
	Certificate Certificate `json:"certificate"`
}
type publicMaterial struct {
	Trust        []Trust             `json:"trust"`
	Certificates []certificateRecord `json:"certificates"`
}

// Publication binds one candidate or committed source to its captured material.
// Current returns only committed publications; serving never substitutes CurrentLists.
type Publication struct {
	Generation   int64
	DeploymentID string
	CreatedAt    time.Time
	source       source
	material     publicMaterial
}

// Publisher builds coherent publications using the loaded immutable keyring.
type Publisher struct {
	// Notifications uses a separate one-connection pool in serve. Nil keeps
	// standalone publishers compatible with their caller-owned Store.
	Notifications *store.Store
	Store         *store.Store
	Keyring       *secrets.Keyring
	Mesh          []netip.Prefix
	EdgePrivate   []netip.Prefix
	// Log gets what the publication leaves out; nil logs nothing.
	Log *slog.Logger
	// Now is the pull-readiness clock; nil uses time.Now.
	Now func() time.Time
	// Instance-local fault seam for producer provenance tests. Set before Publish;
	// it can be called concurrently for two different servers.
	project func(*Publication, string, int64, *secrets.Keyring, time.Time) ([]byte, error)
}

func (p *Publisher) prepareHash(ctx context.Context) (string, error) {
	version := p.Keyring.Versions()[secrets.NameStoreMaster]
	if version <= 0 {
		return "", ErrInvalid
	}
	h, err := p.Store.MasterHash(ctx, version)
	if err != nil || h != "" {
		return h, err
	}
	err = p.Store.WithHashLock(ctx, func() error { var err error; h, err = password.Hash(p.Keyring.MasterPassword()); return err })
	if err != nil {
		return "", err
	}
	return p.Store.InstallMasterHash(ctx, version, h)
}

// Publish builds at most one G. Duplicate notifications do no work, and daily
// renewal is based on the committed publication's timestamp, not notification age.
func (p *Publisher) Publish(ctx context.Context, now time.Time) (bool, error) {
	hash, err := p.prepareHash(ctx)
	if err != nil {
		return false, err
	}
	changed := false
	err = p.Store.PublicationTransaction(ctx, func(ctx context.Context, t *store.PublicationTx) error {
		var rev, pubRev, g int64
		var schema int
		var at *time.Time
		if err := t.Tx.QueryRow(ctx, `SELECT data_revision,published_revision,generation,published_at,coalesce((SELECT schema_version FROM desired_state_publication WHERE id),0) FROM desired_state_head WHERE id`).Scan(&rev, &pubRev, &g, &at, &schema); err != nil {
			return err
		}
		if g > 0 && rev == pubRev && schema == schemaVersion && at != nil && now.Before(at.Add(pki.ReissueAge)) {
			return nil
		}
		if g == math.MaxInt64 {
			return store.ErrDesiredStateOverflow
		}
		if g > 0 {
			var deployment string
			var raw []byte
			if err := t.Tx.QueryRow(ctx, `SELECT deployment_id,public_material FROM desired_state_publication WHERE id`).Scan(&deployment, &raw); err != nil {
				return err
			}
			var previous publicMaterial
			if len(raw) > MaxMetadataBytes || json.Unmarshal(raw, &previous) != nil || deployment != hex.EncodeToString(p.Keyring.DeploymentID()) || len(previous.Trust) != len(pki.Anchors) {
				return ErrInvalid
			}
			if err := validateAnchorContinuity(previous, p.Keyring); err != nil {
				return err
			}
		}
		s, err := readSource(ctx, t, hash)
		if err != nil {
			return err
		}
		if err := p.validateSource(s); err != nil {
			return err
		}
		if !maps.Equal(s.Versions, p.Keyring.Versions()) {
			return store.ErrDesiredStateUnavailable
		}
		p.leaveOut(&s)
		pub := &Publication{Generation: g + 1, DeploymentID: hex.EncodeToString(p.Keyring.DeploymentID()), CreatedAt: now.UTC(), source: s}
		pub.material.Certificates = make([]certificateRecord, 0)
		rows, err := t.Tx.Query(ctx, `SELECT DISTINCT ON(server_id,purpose,dns_name) server_id,purpose,coalesce(dns_name,''),der,spki_sha256 FROM certificates WHERE server_id IS NOT NULL AND revoked_at IS NULL AND not_before <= $1 AND not_after > $1 ORDER BY server_id,purpose,dns_name,not_before DESC,serial`, now)
		if err != nil {
			return err
		}
		metadataBytes := 0
		for rows.Next() {
			var sid int64
			var purpose, dnsName string
			var der, spki []byte
			if err := rows.Scan(&sid, &purpose, &dnsName, &der, &spki); err != nil {
				rows.Close()
				return err
			}
			metadataBytes += len(der)*2 + 256
			if metadataBytes > MaxMetadataBytes || len(der) > 4096 {
				rows.Close()
				return ErrInvalid
			}
			role := purpose
			switch purpose {
			case "gate":
				role = gateRole(dnsName)
			case "edge":
				role = KindEdgeGate
			}
			pub.material.Certificates = append(pub.material.Certificates, certificateRecord{sid, Certificate{purpose, role, base64.StdEncoding.EncodeToString(der), hex.EncodeToString(spki)}})
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		lists, err := pki.ReissueInPublication(ctx, t.PKI, p.Keyring, now, edgereplica.MaxRecords-s.recordCount())
		if err != nil {
			return err
		}
		pub.material.Trust = make([]Trust, 0, 4)
		for _, l := range lists {
			anchor := p.Keyring.Anchor(pki.AnchorName(l.Anchor))
			if anchor == nil || len(anchor.Cert.Raw) > 4096 || len(l.DER) > 32768 {
				return ErrInvalid
			}
			pub.material.Trust = append(pub.material.Trust, Trust{l.Anchor, base64.StdEncoding.EncodeToString(anchor.Cert.Raw), base64.StdEncoding.EncodeToString(l.DER), g + 1})
		}
		allowed := make([]string, 0, len(pki.Anchors))
		for _, name := range pki.Anchors {
			allowed = append(allowed, string(name))
		}
		entries, err := validateTrust(pub.material.Trust, pub.DeploymentID, pub.Generation, allowed, now)
		if err != nil || s.recordCount()+entries > edgereplica.MaxRecords {
			return ErrInvalid
		}
		// Exact producer binding: verify each projected trust byte against the actual
		// result of this transaction, rather than treating equal G labels as provenance.
		for _, l := range lists {
			tr := pub.trust(l.Anchor)
			der, e := base64.StdEncoding.DecodeString(tr.CRLDER)
			if e != nil || !bytes.Equal(der, l.DER) {
				return ErrInvalid
			}
		}
		if _, err = pub.Routes(p.Mesh); err != nil {
			return err
		}
		if err := p.validateProjections(ctx, pub, lists, now); err != nil {
			return err
		}
		raw, err := json.Marshal(s)
		if err != nil || len(raw) > MaxSourceBytes {
			return ErrInvalid
		}
		material, err := json.Marshal(pub.material)
		if err != nil || len(material) > MaxMetadataBytes {
			return ErrInvalid
		}
		if _, err = t.Tx.Exec(ctx, `INSERT INTO desired_state_publication(generation,source_revision,deployment_id,created_at,schema_version,source,public_material) VALUES($1,$2,$3,$4,$7,$5,$6) ON CONFLICT(id) DO UPDATE SET generation=excluded.generation,source_revision=excluded.source_revision,deployment_id=excluded.deployment_id,created_at=excluded.created_at,schema_version=excluded.schema_version,source=excluded.source,public_material=excluded.public_material`, g+1, rev, pub.DeploymentID, pub.CreatedAt, raw, material, schemaVersion); err != nil {
			return err
		}
		if _, err = t.Tx.Exec(ctx, `UPDATE desired_state_head SET generation=$1,published_revision=$2,published_at=$3 WHERE id`, g+1, rev, pub.CreatedAt); err != nil {
			return err
		}
		// Every configured edge is captured in the source, including joining
		// servers. Freeze only identities included in this committed publication.
		if _, err = t.Tx.Exec(ctx, `UPDATE server_desired_config SET edge_identity_published=true WHERE edge_gate_ipv4 IS NOT NULL AND NOT edge_identity_published`); err != nil {
			return err
		}
		if _, err = t.Tx.Exec(ctx, `NOTIFY nuntius_desired_state`); err != nil {
			return err
		}
		changed = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return changed, nil
}

// Current loads the latest committed publication only while its source is clean.
func (p *Publisher) Current(ctx context.Context) (*Publication, error) {
	raw, err := p.Store.DesiredPublication(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if p.Now != nil {
		now = p.Now()
	}
	return FromStored(raw, p.Keyring, now)
}

// FromStored hydrates a publication selected under the caller's current server
// authorization lock, after that transaction has released its connection.
func FromStored(raw store.DesiredPublication, kr *secrets.Keyring, now time.Time) (*Publication, error) {
	if !now.Before(raw.CreatedAt.Add(pki.ReissueAge)) {
		return nil, store.ErrDesiredStateUnavailable
	}
	pub := &Publication{Generation: raw.Generation, DeploymentID: raw.DeploymentID, CreatedAt: raw.CreatedAt}
	if raw.Schema != schemaVersion || json.Unmarshal(raw.Source, &pub.source) != nil || json.Unmarshal(raw.Material, &pub.material) != nil || !maps.Equal(pub.source.Versions, kr.Versions()) || pub.DeploymentID != hex.EncodeToString(kr.DeploymentID()) || validateAnchorContinuity(pub.material, kr) != nil {
		return nil, ErrInvalid
	}
	return pub, nil
}

// gateRole is the role of a gate by its name, <server>.<role>.nuntius.internal.
// A certificate goes only to the bundle of its role.
func gateRole(dnsName string) string {
	_, rest, _ := strings.Cut(dnsName, ".")
	return strings.TrimSuffix(rest, "."+pki.InternalDomain)
}

// leaveOut takes out of the source what would stop the publication for every
// server though it concerns only a part: a DKIM or SRS key that does not open.
// Mail that needs the key waits, everything else goes on.
func (p *Publisher) leaveOut(s *source) {
	report := func(level slog.Level, text string, args ...any) {
		if p.Log != nil {
			p.Log.Log(context.Background(), level, text, args...)
		}
	}
	s.DKIMKeys = slices.DeleteFunc(s.DKIMKeys, func(k sourceDKIM) bool {
		_, err := p.Keyring.OpenMailKey(k.Key.row())
		if err != nil {
			report(slog.LevelError, "a DKIM key does not open and is not published: mail from this domain to the internet waits; make a new key with nuntius dkim add", "domain", k.Domain, "selector", k.Selector, "key", k.Key.Name, "err", err)
		}
		return err != nil
	})
	s.SRSKeys = slices.DeleteFunc(s.SRSKeys, func(k sourceSecret) bool {
		_, err := p.Keyring.OpenMailKey(k.row())
		if err != nil {
			report(slog.LevelError, "an SRS key does not open and is not published: make a new one with nuntius srs rotate --now", "key", k.Name, "version", k.Version, "err", err)
		}
		return err != nil
	})
	if n := len(s.filterServers()); n > edgereplica.MaxFilters {
		report(slog.LevelWarn, "more servers have the role filter than an edge can use: it gets the first ones by age", "servers", n, "used", edgereplica.MaxFilters)
	}
}

func (p *Publication) trust(name string) Trust {
	for _, t := range p.material.Trust {
		if t.Anchor == name {
			return t
		}
	}
	return Trust{}
}
func (p *Publication) roleTLS(server int64, kind string) TLSPayload {
	out := TLSPayload{Certificates: []Certificate{}, Trust: []Trust{}}
	allowed := []string{"agent", "service"}
	switch kind {
	case "agent":
	case "filter", KindEdgeGate:
		allowed = []string{"service"}
	default:
		allowed = []string{"service", "store-client"}
	}
	for _, c := range p.material.Certificates {
		if c.ServerID == server && c.Certificate.Role == kind {
			out.Certificates = append(out.Certificates, c.Certificate)
		}
	}
	for _, t := range p.material.Trust {
		if slices.Contains(allowed, t.Anchor) {
			out.Trust = append(out.Trust, t)
		}
	}
	return out
}

// Bundle hydrates exactly this publication's immutable versions. Callers must
// still authorize the current server row for every request in part 2.
func (p *Publication) Bundle(kind string, server int64, kr *secrets.Keyring, now time.Time) ([]byte, error) {
	if p.Generation <= 0 {
		return nil, ErrInvalid
	}
	if !maps.Equal(p.source.Versions, kr.Versions()) || hex.EncodeToString(kr.DeploymentID()) != p.DeploymentID || validateAnchorContinuity(p.material, kr) != nil {
		return nil, ErrInvalid
	}
	var sv *sourceServer
	for i := range p.source.Servers {
		if p.source.Servers[i].ID == server {
			sv = &p.source.Servers[i]
			break
		}
	}
	if sv == nil || sv.Removed || !sv.Joined {
		return nil, ErrConfiguration
	}
	switch kind {
	case "edge":
		if !slices.Contains(sv.Roles, "edge") || sv.EdgeIP == nil {
			return nil, ErrConfiguration
		}
		rows := p.source.edgeRows()
		t := p.trust("store-client")
		rows.Role = edgereplica.Role{EdgeGateIPv4: *sv.EdgeIP, MasterUser: secrets.MasterUser, MasterPassword: kr.MasterPassword(), StoreClientMaterial: edgereplica.Material{Generation: uint64(p.Generation), AnchorDER: t.AnchorDER, CRLDER: t.CRLDER}, SRSKeys: make([]string, 0, len(p.source.SRSKeys))}
		for _, k := range p.source.SRSKeys {
			key, err := kr.OpenMailKey(k.row())
			if err != nil {
				return nil, ErrInvalid
			}
			rows.Role.SRSKeys = append(rows.Role.SRSKeys, base64.RawURLEncoding.EncodeToString(key))
		}
		return edgereplica.Encode(edgereplica.Identity{DeploymentID: p.DeploymentID, EdgeServerID: server, EdgeGateIP: *sv.EdgeIP}, uint64(p.Generation), rows, now)
	case "store":
		if !slices.Contains(sv.Roles, "store") {
			return nil, ErrConfiguration
		}
		var ms *edgereplica.Store
		for i := range p.source.Stores {
			if p.source.Stores[i].ServerID == server {
				if ms != nil {
					return nil, ErrInvalid
				}
				ms = &p.source.Stores[i]
			}
		}
		if ms == nil || ms.EgressPort == nil || (ms.GateIPv4 == nil && ms.GateIPv6 == nil) {
			return nil, ErrConfiguration
		}
		tls := p.roleTLS(server, kind)
		priv, pub, err := kr.MailCrypt()
		if err != nil {
			return nil, ErrInvalid
		}
		payload := StorePayload{GateName: ms.GateName, GateIPv4: ms.GateIPv4, GateIPv6: ms.GateIPv6, EgressPort: ms.EgressPort, Users: []User{}, MasterUser: secrets.MasterUser, MasterHash: p.source.MasterHash, MailCryptPrivate: string(priv), MailCryptPublic: string(pub), Certificates: tls.Certificates, Trust: tls.Trust}
		domains := map[int64]edgereplica.Domain{}
		for _, d := range p.source.Domains {
			domains[d.ID] = d
		}
		for _, m := range p.source.Mailboxes {
			if m.StoreID == ms.ID {
				d, ok := domains[m.DomainID]
				if !ok {
					return nil, ErrInvalid
				}
				payload.Users = append(payload.Users, User{m.ID, m.LocalPart + "@" + d.Name, m.Quota, m.State, d.Active})
			}
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, ErrInvalid
		}
		entries, err := validateTrust(tls.Trust, p.DeploymentID, p.Generation, []string{"service", "store-client"}, now)
		if err != nil {
			return nil, err
		}
		e := StoreEnvelope{1, p.DeploymentID, server, ms.ID, p.Generation, len(raw), digest(raw), Counts{len(payload.Users), len(tls.Certificates), len(tls.Trust), entries}, raw}
		out, err := json.Marshal(e)
		if err != nil {
			return nil, ErrInvalid
		}
		return out, ValidateStore(out, p.DeploymentID, server, ms.ID, p.Generation, now)
	case "filter":
		if !slices.Contains(sv.Roles, "filter") {
			return nil, ErrConfiguration
		}
		return p.filterBundle(sv, kr, now)
	case "agent", "edge-dovecot", KindEdgeGate:
		if kind != "agent" && !slices.Contains(sv.Roles, "edge") {
			return nil, ErrConfiguration
		}
		payload := p.roleTLS(server, kind)
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, ErrInvalid
		}
		entries, err := validateTrust(payload.Trust, p.DeploymentID, p.Generation, tlsAnchors[kind], now)
		if err != nil {
			return nil, err
		}
		e := TLSEnvelope{1, p.DeploymentID, server, p.Generation, kind, len(raw), digest(raw), TLSCounts{len(payload.Certificates), len(payload.Trust), entries}, raw}
		out, err := json.Marshal(e)
		if err != nil {
			return nil, ErrInvalid
		}
		return out, ValidateTLS(out, p.DeploymentID, server, p.Generation, kind, now)
	}
	return nil, ErrInvalid
}

// Routes projects active store routes and applies the gate's shared validator.
func (p *Publication) Routes(mesh []netip.Prefix) ([]byte, error) {
	type entry struct {
		Port   int    `json:"port"`
		Remote string `json:"remote"`
		Store  string `json:"store"`
	}
	entries := []entry{}
	active := 0
	for _, s := range p.source.Stores {
		var sv *sourceServer
		for i := range p.source.Servers {
			if p.source.Servers[i].ID == s.ServerID {
				sv = &p.source.Servers[i]
				break
			}
		}
		if sv == nil {
			return nil, ErrInvalid
		}
		name, err := pki.GateName(sv.Name, "store")
		if err != nil || name != s.GateName {
			return nil, ErrInvalid
		}
		if s.State != "active" || s.Removed {
			continue
		}
		active++
		if active > 64 || s.EgressPort == nil {
			return nil, ErrInvalid
		}
		var ip netip.Addr
		for _, v := range []*string{s.GateIPv4, s.GateIPv6} {
			if v != nil && !ip.IsValid() {
				ip, err = netip.ParseAddr(*v)
				if err != nil {
					return nil, ErrInvalid
				}
			}
		}
		for i, port := range []uint16{7143, 7110, 7024} {
			entries = append(entries, entry{*s.EgressPort + i, netip.AddrPortFrom(ip, port).String(), name})
		}
	}
	slices.SortFunc(entries, func(a, b entry) int { return a.Port - b.Port })
	raw, err := json.Marshal(struct {
		Version   int     `json:"version"`
		Listeners []entry `json:"listeners"`
	}{1, entries})
	if err != nil {
		return nil, ErrInvalid
	}
	if _, err = gate.ValidateEgress(raw, mesh, nil); err != nil {
		return nil, ErrInvalid
	}
	return raw, nil
}
