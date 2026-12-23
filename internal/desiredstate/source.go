// Package desiredstate publishes coherent, bounded control snapshots. A stored
// publication contains public data and immutable secret references, not plaintext.
package desiredstate

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/store"
)

// MaxSourceBytes bounds the serialized durable source before hydration.
const MaxSourceBytes = 12 << 20

// MaxMetadataBytes bounds public certificate and trust metadata.
const MaxMetadataBytes = 256 << 10

// ErrInvalid reports a sanitized source or projection validation failure.
var ErrInvalid = errors.New("publication_invalid")

// ErrConfiguration reports an incomplete role configuration.
var ErrConfiguration = errors.New("configuration_incomplete")

type sourceServer struct {
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	Roles   []string `json:"roles"`
	Joined  bool     `json:"joined"`
	Removed bool     `json:"removed"`
	EdgeIP  *string  `json:"edge_ip"`
}
type sourceMailbox struct {
	edgereplica.Mailbox
	Quota int64 `json:"quota_bytes"`
}
type source struct {
	Groups       []edgereplica.Group       `json:"groups"`
	Domains      []edgereplica.Domain      `json:"domains"`
	AliasDomains []edgereplica.AliasDomain `json:"alias_domains"`
	Stores       []edgereplica.Store       `json:"stores"`
	Mailboxes    []sourceMailbox           `json:"mailboxes"`
	Aliases      []edgereplica.Alias       `json:"aliases"`
	SendAs       []edgereplica.SendAs      `json:"send_as"`
	Servers      []sourceServer            `json:"servers"`
	Versions     map[string]int            `json:"versions"`
	MasterHash   string                    `json:"master_hash"`
}
type sourceBudget struct{ bytes, rows int }

func (s source) recordCount() int {
	n := len(s.Groups) + len(s.Domains) + len(s.AliasDomains) + len(s.Stores) + len(s.Mailboxes) + len(s.Aliases) + len(s.SendAs) + len(s.Servers)
	for _, alias := range s.Aliases {
		n += len(alias.Targets)
	}
	return n
}

func (s source) edgeRows() edgereplica.Payload {
	rows := edgereplica.Payload{Groups: s.Groups, Domains: s.Domains, AliasDomains: s.AliasDomains, Stores: s.Stores, Mailboxes: make([]edgereplica.Mailbox, 0, len(s.Mailboxes)), Aliases: s.Aliases, SendAs: s.SendAs}
	for _, m := range s.Mailboxes {
		rows.Mailboxes = append(rows.Mailboxes, m.Mailbox)
	}
	return rows
}

func (s source) validateRows() error {
	if edgereplica.ValidateRows(s.edgeRows()) != nil {
		return ErrInvalid
	}
	for _, m := range s.Mailboxes {
		if m.Quota < 0 {
			return ErrInvalid
		}
	}
	return nil
}

// Configuration remains operator-owned even for joining or removed servers.
// Validate it before filtering recipients, so an absent edge cannot hide it.
func (p *Publisher) validateSource(s source) error {
	if err := s.validateRows(); err != nil {
		return err
	}
	servers := make(map[int64]sourceServer, len(s.Servers))
	names, edgeIPs := map[string]bool{}, map[string]bool{}
	var last int64
	for _, sv := range s.Servers {
		if sv.ID <= last || !pki.ValidServerName(sv.Name) || names[sv.Name] || len(sv.Roles) == 0 || len(sv.Roles) > len(pki.Roles) {
			return ErrInvalid
		}
		last = sv.ID
		names[sv.Name] = true
		roles := map[string]bool{}
		for _, role := range sv.Roles {
			if !slices.Contains(pki.Roles, role) || roles[role] {
				return ErrInvalid
			}
			roles[role] = true
		}
		if sv.EdgeIP != nil {
			ip, err := netip.ParseAddr(*sv.EdgeIP)
			if err != nil || !ip.Is4() || !ip.IsPrivate() || ip.String() != *sv.EdgeIP || !roles["edge"] || edgeIPs[*sv.EdgeIP] || !inPrefixes(ip, p.EdgePrivate) {
				return ErrInvalid
			}
			edgeIPs[*sv.EdgeIP] = true
		}
		servers[sv.ID] = sv
	}
	storeIPs := map[string]bool{}
	for _, st := range s.Stores {
		sv, ok := servers[st.ServerID]
		name, err := pki.GateName(sv.Name, "store")
		if !ok || err != nil || name != st.GateName || !slices.Contains(sv.Roles, "store") || st.Removed != sv.Removed {
			return ErrInvalid
		}
		for _, raw := range []*string{st.GateIPv4, st.GateIPv6} {
			if raw == nil {
				continue
			}
			ip, err := netip.ParseAddr(*raw)
			if err != nil || !inPrefixes(ip, p.Mesh) || storeIPs[*raw] {
				return ErrInvalid
			}
			storeIPs[*raw] = true
		}
	}
	return nil
}

func inPrefixes(ip netip.Addr, prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.IsValid() && prefix == prefix.Masked() && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// Each row is admitted before appending; SQL never aggregates an unbounded table.
func readRows[T any](ctx context.Context, tx pgx.Tx, query string, budget *sourceBudget) ([]T, error) {
	rows, err := tx.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]T, 0)
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		budget.bytes += len(raw) + 1
		budget.rows++
		if budget.bytes > MaxSourceBytes || budget.rows > edgereplica.MaxRecords {
			return nil, ErrInvalid
		}
		var v T
		if json.Unmarshal(raw, &v) != nil {
			return nil, ErrInvalid
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func readSource(ctx context.Context, t *store.PublicationTx, hash string) (source, error) {
	s := source{Versions: map[string]int{}, MasterHash: hash}
	b := &sourceBudget{}
	var err error
	if s.Groups, err = readRows[edgereplica.Group](ctx, t.Tx, `SELECT row_to_json(r) FROM (SELECT id,name FROM customer_groups ORDER BY id) r`, b); err != nil {
		return s, err
	}
	if s.Domains, err = readRows[edgereplica.Domain](ctx, t.Tx, `SELECT row_to_json(r) FROM (SELECT id,group_id,name,active FROM domains ORDER BY id) r`, b); err != nil {
		return s, err
	}
	if s.AliasDomains, err = readRows[edgereplica.AliasDomain](ctx, t.Tx, `SELECT row_to_json(r) FROM (SELECT id,name,domain_id,active FROM alias_domains ORDER BY id) r`, b); err != nil {
		return s, err
	}
	if s.Stores, err = readRows[edgereplica.Store](ctx, t.Tx, `SELECT row_to_json(r) FROM (SELECT s.id,s.server_id,sv.removed_at IS NOT NULL AS removed,s.gate_name,host(s.gate_ipv4) AS gate_ipv4,host(s.gate_ipv6) AS gate_ipv6,s.egress_port,s.state FROM stores s JOIN servers sv ON sv.id=s.server_id ORDER BY s.id) r`, b); err != nil {
		return s, err
	}
	if s.Mailboxes, err = readRows[sourceMailbox](ctx, t.Tx, `SELECT row_to_json(r) FROM (SELECT id,domain_id,local_part,store_id,password_hash,imap_access AS imap,pop3_access AS pop3,smtp_access AS smtp,state,quota_bytes FROM mailboxes ORDER BY id) r`, b); err != nil {
		return s, err
	}
	if len(s.Mailboxes) > edgereplica.MaxMailboxes {
		return s, ErrInvalid
	}
	if s.Aliases, err = readRows[edgereplica.Alias](ctx, t.Tx, `SELECT row_to_json(r) FROM (SELECT id,domain_id,local_part,active FROM aliases ORDER BY id) r`, b); err != nil {
		return s, err
	}
	if len(s.Aliases) > edgereplica.MaxAliases {
		return s, ErrInvalid
	}
	type target struct {
		AliasID   int64 `json:"alias_id"`
		MailboxID int64 `json:"mailbox_id"`
	}
	targets, err := readRows[target](ctx, t.Tx, `SELECT row_to_json(r) FROM (SELECT alias_id,mailbox_id FROM alias_targets ORDER BY alias_id,mailbox_id) r`, b)
	if err != nil {
		return s, err
	}
	ai := 0
	for _, v := range targets {
		for ai < len(s.Aliases) && s.Aliases[ai].ID < v.AliasID {
			ai++
		}
		if ai == len(s.Aliases) || s.Aliases[ai].ID != v.AliasID {
			return s, ErrInvalid
		}
		a := &s.Aliases[ai]
		a.Targets = append(a.Targets, v.MailboxID)
		if len(a.Targets) > edgereplica.MaxTargets {
			return s, ErrInvalid
		}
	}
	if s.SendAs, err = readRows[edgereplica.SendAs](ctx, t.Tx, `SELECT row_to_json(r) FROM (SELECT id,mailbox_id,domain_id,local_part,active FROM send_as ORDER BY id) r`, b); err != nil {
		return s, err
	}
	if s.Servers, err = readRows[sourceServer](ctx, t.Tx, `SELECT row_to_json(r) FROM (SELECT s.id,s.name,s.roles,s.joined_at IS NOT NULL AS joined,s.removed_at IS NOT NULL AS removed,host(c.edge_gate_ipv4) AS edge_ip FROM servers s LEFT JOIN server_desired_config c ON c.server_id=s.id ORDER BY s.id) r`, b); err != nil {
		return s, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT DISTINCT ON(name) name,version FROM control_secrets WHERE name IN ('anchor/agent','anchor/store-client','anchor/groupware-client','anchor/service','mail-crypt','store-master') ORDER BY name,version DESC`)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		var v int
		if err := rows.Scan(&n, &v); err != nil {
			return s, err
		}
		if len(s.Versions) >= 6 {
			return s, ErrInvalid
		}
		s.Versions[n] = v
	}
	return s, rows.Err()
}
