// Package edgereplica defines the bounded, versioned agent-to-edge replica.
// Checksums detect incomplete publication; authenticated agent delivery and the
// private read-only volume, not this checksum, authorize its contents.
package edgereplica

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/pklnx/nuntius/internal/store"
)

// Admission bounds include the entire encoded file and all referenced targets.
// Control checks the counts of internal/store before it accepts a change.
const (
	Version        = 1
	MaxBytes       = 8 << 20
	MaxRecords     = store.MaxRecords
	MaxMailboxes   = store.MaxMailboxes
	MaxAliases     = store.MaxAliases
	MaxTargets     = store.MaxTargets
	MaxStores      = 64
	MaxResultBytes = 64 << 10
	MaxAnchorBytes = 4 << 10
	MaxCRLBytes    = 32 << 10
	MaxCRLEntries  = store.MaxCRLEntries
)

// Identity is pinned by the trusted local agent before the first load. EdgeGateIP
// is the edge's configured private IPv4; it is never selected by a lookup.
type Identity struct {
	DeploymentID string
	EdgeServerID int64
	EdgeGateIP   string
}

// Envelope is the wire v1 object. Payload bytes are checksummed without reencoding.
type Envelope struct {
	Version       int             `json:"version"`
	DeploymentID  string          `json:"deployment_id"`
	EdgeServerID  int64           `json:"edge_server_id"`
	Generation    uint64          `json:"generation"`
	PayloadBytes  int             `json:"payload_bytes"`
	PayloadSHA256 string          `json:"payload_sha256"`
	Counts        Counts          `json:"counts"`
	Payload       json.RawMessage `json:"payload"`
}

// Counts must exactly describe the arrays and the decoded signed revocation list.
type Counts struct {
	Groups       int `json:"groups"`
	Domains      int `json:"domains"`
	AliasDomains int `json:"alias_domains"`
	Stores       int `json:"stores"`
	Mailboxes    int `json:"mailboxes"`
	Aliases      int `json:"aliases"`
	Targets      int `json:"targets"`
	SendAs       int `json:"send_as"`
	CRLEntries   int `json:"crl_entries"`
}

// Payload contains complete arrays, including inactive and disabled rows.
type Payload struct {
	Groups       []Group       `json:"groups"`
	Domains      []Domain      `json:"domains"`
	AliasDomains []AliasDomain `json:"alias_domains"`
	Stores       []Store       `json:"stores"`
	Mailboxes    []Mailbox     `json:"mailboxes"`
	Aliases      []Alias       `json:"aliases"`
	SendAs       []SendAs      `json:"send_as"`
	Role         Role          `json:"role"`
}

// Group is one customer group. IDs are unique within each entity type only.
type Group struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// Domain is a canonical domain in a group.
type Domain struct {
	ID      int64  `json:"id"`
	GroupID int64  `json:"group_id"`
	Name    string `json:"name"`
	Active  bool   `json:"active"`
}

// AliasDomain maps directly to a canonical domain, never another alias domain.
type AliasDomain struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	DomainID int64  `json:"domain_id"`
	Active   bool   `json:"active"`
}

// Store is one backing route. Joining stores may have nullable route fields.
type Store struct {
	ID         int64   `json:"id"`
	ServerID   int64   `json:"server_id"`
	Removed    bool    `json:"removed"`
	GateName   string  `json:"gate_name"`
	GateIPv4   *string `json:"gate_ipv4"`
	GateIPv6   *string `json:"gate_ipv6"`
	EgressPort *int    `json:"egress_port"`
	State      string  `json:"state"`
}

// Mailbox is an immutable canonical identity with its imported password hash.
type Mailbox struct {
	ID           int64  `json:"id"`
	DomainID     int64  `json:"domain_id"`
	LocalPart    string `json:"local_part"`
	StoreID      int64  `json:"store_id"`
	PasswordHash string `json:"password_hash"`
	IMAP         bool   `json:"imap"`
	POP3         bool   `json:"pop3"`
	SMTP         bool   `json:"smtp"`
	State        string `json:"state"`
}

// Alias contains complete, nonrecursive targets; nil LocalPart is a catch-all.
type Alias struct {
	ID        int64   `json:"id"`
	DomainID  int64   `json:"domain_id"`
	LocalPart *string `json:"local_part"`
	Active    bool    `json:"active"`
	Targets   []int64 `json:"targets"`
}

// SendAs is an explicit same-group grant; nil LocalPart grants a whole domain.
type SendAs struct {
	ID        int64   `json:"id"`
	MailboxID int64   `json:"mailbox_id"`
	DomainID  int64   `json:"domain_id"`
	LocalPart *string `json:"local_part"`
	Active    bool    `json:"active"`
}

// Role contains only the edge's required role material, never a private key.
type Role struct {
	EdgeGateIPv4        string   `json:"edge_gate_ipv4"`
	MasterUser          string   `json:"master_user"`
	MasterPassword      string   `json:"master_password"`
	StoreClientMaterial Material `json:"store_client_material"`
}

// Material links the public signed bytes to one logical control publication.
// The producer must obtain rows and material from that SAME immutable publication;
// equality of this integer alone cannot prove their provenance.
type Material struct {
	Generation uint64 `json:"generation"`
	AnchorDER  string `json:"anchor_der_b64"`
	CRLDER     string `json:"crl_der_b64"`
}

var errInvalid = errors.New("invalid edge replica")

// errAbsent is a missing replica.json in a valid private directory: no candidate.
var errAbsent = errors.New("edge replica absent")

// Encode serializes a complete publication and applies the consumer's validator.
// Callers supply sorted arrays and the signed material of that same publication.
// It does not write a file, allocate a generation or fetch material independently.
func Encode(id Identity, generation uint64, p Payload, now time.Time) ([]byte, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, errInvalid
	}
	entries, err := materialEntries(p.Role.StoreClientMaterial)
	if err != nil {
		return nil, errInvalid
	}
	sum := sha256.Sum256(raw)
	e := Envelope{Version: Version, DeploymentID: id.DeploymentID, EdgeServerID: id.EdgeServerID, Generation: generation, PayloadBytes: len(raw), PayloadSHA256: hex.EncodeToString(sum[:]), Counts: count(p, entries), Payload: raw}
	data, err := json.Marshal(e)
	if err != nil {
		return nil, errInvalid
	}
	if err := Validate(data, id, now); err != nil {
		return nil, err
	}
	return data, nil
}

// Validate is shared by the producer and consumer. It validates a standalone
// publication; live monotonicity and empty-regression checks belong to Loader.
func Validate(data []byte, id Identity, now time.Time) error {
	_, err := decode(data, id, now)
	return err
}

func count(p Payload, entries int) Counts {
	n := 0
	for _, a := range p.Aliases {
		n += len(a.Targets)
	}
	return Counts{len(p.Groups), len(p.Domains), len(p.AliasDomains), len(p.Stores), len(p.Mailboxes), len(p.Aliases), n, len(p.SendAs), entries}
}
