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

	"github.com/pklnx/nuntius/internal/banlist"
	"github.com/pklnx/nuntius/internal/store"
)

// Admission bounds include the entire encoded file and all referenced targets.
// Control checks the counts of internal/store before it accepts a change.
const (
	Version        = 2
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
	MaxLimit       = store.MaxSendingLimit
	MaxFilters     = store.MaxFilterServers
	MaxBanExempt   = banlist.MaxAllowed
	MaxSRSKeys     = 2
)

// Identity is pinned by the trusted local agent before the first load. EdgeGateIP
// is the edge's configured private IPv4; it is never selected by a lookup.
type Identity struct {
	DeploymentID string
	EdgeServerID int64
	EdgeGateIP   string
}

// Envelope is the outer wire object, the same in both versions. Payload bytes are checksummed without reencoding.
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

// Payload is the content of version 2 (v1.go reads the older one). It contains
// complete arrays, including inactive and disabled rows. The numbers of
// Counts.Targets are the targets of both kinds; the other new lists are bounded
// by the rows that they refer to or by a constant above.
type Payload struct {
	Groups       []Group       `json:"groups"`
	Domains      []Domain      `json:"domains"`
	AliasDomains []AliasDomain `json:"alias_domains"`
	Stores       []Store       `json:"stores"`
	Mailboxes    []Mailbox     `json:"mailboxes"`
	Aliases      []Alias       `json:"aliases"`
	SendAs       []SendAs      `json:"send_as"`
	// MailboxLimits has only the mailboxes with a limit of their own.
	MailboxLimits []MailboxLimit `json:"mailbox_limits"`
	// ExternalTargets has the targets outside this installation. Only an alias
	// with a row here can have empty Targets.
	ExternalTargets []ExternalTarget `json:"external_targets"`
	SendingLimits   SendingLimits    `json:"sending_limits"`
	// MailName is the name of the mail server, the domain of rewritten senders;
	// "" while control does not know it.
	MailName string `json:"mail_name"`
	// BanExempt lists networks that are never banned.
	BanExempt []string `json:"ban_exempt"`
	Filters   []Filter `json:"filters"`
	Role      Role     `json:"role"`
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
	// Sending allows mail to the internet; it counts only while Active.
	Sending bool `json:"sending"`
}

// AliasDomain maps directly to a canonical domain, never another alias domain.
type AliasDomain struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	DomainID int64  `json:"domain_id"`
	Active   bool   `json:"active"`
	// Sending counts only while this name and its domain are Active.
	Sending bool `json:"sending"`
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

// MailboxLimit is a mailbox's own limit, in recipients; nil is the default of
// SendingLimits. At least one of the two is set. The names are short because
// every mailbox can have a row: with longer ones the largest file does not fit
// into MaxBytes (TestSendingMaximumSize).
type MailboxLimit struct {
	MailboxID int64 `json:"id"`
	Hour      *int  `json:"h"`
	Day       *int  `json:"d"`
}

// ExternalTarget is one address outside to which an alias leads.
type ExternalTarget struct {
	AliasID int64  `json:"alias_id"`
	Address string `json:"address"`
}

// SendingLimits are the recipients that a mailbox without a limit of its own
// reaches in an hour and in a day, and all mailboxes of one edge in an hour.
type SendingLimits struct {
	MailboxHour int `json:"mailbox_hour"`
	MailboxDay  int `json:"mailbox_day"`
	EdgeHour    int `json:"edge_hour"`
}

// Filter is the gate of a server with the role filter; an address is nil until
// the operator has configured it.
type Filter struct {
	ServerID int64   `json:"server_id"`
	GateName string  `json:"gate_name"`
	GateIPv4 *string `json:"gate_ipv4"`
	GateIPv6 *string `json:"gate_ipv6"`
}

// Role contains only the edge's required role material, never a private key.
type Role struct {
	EdgeGateIPv4        string   `json:"edge_gate_ipv4"`
	MasterUser          string   `json:"master_user"`
	MasterPassword      string   `json:"master_password"`
	StoreClientMaterial Material `json:"store_client_material"`
	// SRSKeys sign the rewritten senders of forwarded mail: 32 bytes each in
	// base64url, the newest first. The first one signs, all of them count.
	SRSKeys []string `json:"srs_keys"`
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
	n := len(p.ExternalTargets)
	for _, a := range p.Aliases {
		n += len(a.Targets)
	}
	return Counts{len(p.Groups), len(p.Domains), len(p.AliasDomains), len(p.Stores), len(p.Mailboxes), len(p.Aliases), n, len(p.SendAs), entries}
}
