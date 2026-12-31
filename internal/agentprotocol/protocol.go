// Package agentprotocol defines the original desired-state API, independent of
// agent installation or activation. Release compatibility is separate from v1.
package agentprotocol

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/pklnx/nuntius/internal/banlist"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/publictls"
)

// Wire and admission sizes are shared by the control and future agent client.
const (
	Version                   = 1
	MaxRequest                = 16 << 10
	MaxManifest               = 16 << 10
	MaxSmallResponse          = 256 << 10
	MaxRoleResponse           = 8 << 20
	MaxCounter         uint64 = 9999999999999999999
	ReleaseHeader             = "Nuntius-Agent-Release"
	SchemaHeader              = "Nuntius-Agent-Schema"
	DevelopmentRelease        = "dev"
	UnknownRelease            = "unknown"
)

// ErrInvalid deliberately includes no input excerpts.
var ErrInvalid = errors.New("invalid agent message")

// Compatible is the table of releases that work together: which agents a control
// of this release serves. A release without a line here does not start, neither
// as control nor as an agent. 0.3.0 works only with itself: an edge of 0.2.0
// knows neither the switches for sending nor version 2 of its file. Development
// is a fixed fixture identity, not a wildcard for arbitrary builds or releases.
func Compatible(release string) []string {
	switch release {
	case DevelopmentRelease, "0.3.0":
		return []string{release}
	default:
		return nil
	}
}

// Supports checks both the release identity and the independent API schema.
func Supports(server, client, schema string) bool {
	return schema == "1" && slices.Contains(Compatible(server), client)
}

// maxRelease is the longest release name that is recorded.
const maxRelease = 32

// CleanRelease is what is recorded and shown of a request's release headers: the
// one value if it has only a-z, 0-9, '.' and '-', else UnknownRelease.
func CleanRelease(values []string) string {
	if len(values) != 1 || values[0] == "" || len(values[0]) > maxRelease {
		return UnknownRelease
	}
	for _, c := range []byte(values[0]) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' {
			return UnknownRelease
		}
	}
	return values[0]
}

// KindFilter is the bundle of a server with the role filter. It has the private
// DKIM keys, so only such a server gets it.
const KindFilter = "filter"

// KindEdgeGate is the bundle with the edge gate's certificate for the filter gates.
// No component reports it: the edge gate's row is in the report of the kind edge.
const KindEdgeGate = desiredstate.KindEdgeGate

// Bundle describes complete bytes from one immutable generation.
type Bundle struct {
	Kind   string `json:"kind"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Manifest contains no role secret; its sorted descriptors pin each role fetch.
type Manifest struct {
	Version            int      `json:"version"`
	DeploymentID       string   `json:"deployment_id"`
	ServerID           int64    `json:"server_id"`
	Generation         int64    `json:"generation"`
	Release            string   `json:"release"`
	CompatibleReleases []string `json:"compatible_releases"`
	Bundles            []Bundle `json:"bundles"`
}

// RedeemRequest carries the one-use token only in the bounded JSON body.
type RedeemRequest struct {
	Version int    `json:"version"`
	Token   string `json:"token"`
	CSR     string `json:"csr_der_b64"`
}

// RedeemResponse binds the issued public leaf and both public trust domains.
type RedeemResponse struct {
	Version       int    `json:"version"`
	DeploymentID  string `json:"deployment_id"`
	ServerID      int64  `json:"server_id"`
	AgentCert     string `json:"agent_cert_der_b64"`
	AgentAnchor   string `json:"agent_anchor_der_b64"`
	AgentCRL      string `json:"agent_crl_der_b64"`
	ServiceAnchor string `json:"service_anchor_der_b64"`
	ServiceCRL    string `json:"service_crl_der_b64"`
}

// CertificateRequest asks for a public leaf for a locally generated key.
type CertificateRequest struct {
	Version int    `json:"version"`
	Purpose string `json:"purpose"`
	Role    string `json:"role"`
	CSR     string `json:"csr_der_b64"`
}

// CertificateResponse is staging material until its publication is received.
type CertificateResponse struct {
	Version      int    `json:"version"`
	DeploymentID string `json:"deployment_id"`
	ServerID     int64  `json:"server_id"`
	Purpose      string `json:"purpose"`
	Role         string `json:"role"`
	LeafDER      string `json:"leaf_der_b64"`
	SPKISHA256   string `json:"spki_sha256"`
}

// RoleDigest identifies one authorized bundle without accepting a body server ID.
type RoleDigest struct {
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
}

// Component is observed state, never proof of activation. Watchers can report
// written state and protocol health but must use applied_generation=null.
type Component struct {
	Name    string `json:"component"`
	Written int64  `json:"written_generation"`
	Applied *int64 `json:"applied_generation"`
	Counter uint64 `json:"local_counter"`
	SHA256  string `json:"sha256"`
	Healthy bool   `json:"healthy"`
}

// StatusRequest has the approved closed top-level set and at most eight rows.
type StatusRequest struct {
	Version    int         `json:"version"`
	Generation int64       `json:"generation"`
	RoleDigest RoleDigest  `json:"role_digest"`
	Components []Component `json:"components"`
	Healthy    bool        `json:"healthy"`
	ErrorCode  string      `json:"error_code"`
}

// StatusResponse acknowledges observation; it never claims store activation.
type StatusResponse struct {
	Version            int   `json:"version"`
	AcceptedGeneration int64 `json:"accepted_generation"`
	DesiredGeneration  int64 `json:"desired_generation"`
}

// What an edge reports about public TLS beside control's answers.
const (
	// TLSUnknown: no usable answer. The edge goes on with the last one it took.
	TLSUnknown = "unknown"

	// TLSRollback: the answer had a lower T, or the same T with another content
	// ID, so the edge refused it.
	TLSRollback = "control_rollback"
	// TLSCertificateKept: the answer has no certificate, but the edge holds one
	// and keeps it. Only a "dropped" that is newer than it takes it away.
	TLSCertificateKept = "certificate_kept"

	// TLSChallengeNone: no challenge to answer.
	TLSChallengeNone = "none"
	// TLSChallengeWaiting: the responder does not show the challenge yet.
	TLSChallengeWaiting = "waiting"
	// TLSChallengeReady: the responder listens with this challenge.
	TLSChallengeReady = "ready"
	// TLSChallengeNoResponder: no responder runs on this edge.
	TLSChallengeNoResponder = "no_responder"
	// TLSChallengeExpired: by the edge's own clock the deadline has passed.
	TLSChallengeExpired = "expired"
)

// TLSStatusRequest is an edge's report on public TLS. TLSSequence and ContentID
// are those of the last accepted answer, 0 and null without one. The versions
// are those of the certificate each service has, null for none or while that
// is not known: one that only reached the edge is never reported as applied.
// Postfix is a watcher, so its version is the one handed over for the reload.
type TLSStatusRequest struct {
	Version        int     `json:"version"`
	TLSSequence    int64   `json:"tls_sequence"`
	ContentID      *string `json:"content_id"`
	State          string  `json:"state"`
	Conflict       string  `json:"conflict"`
	Challenge      string  `json:"challenge"`
	ChallengeEpoch *int64  `json:"challenge_epoch"`
	ChallengeID    *string `json:"challenge_id"`
	PostfixVersion *int64  `json:"postfix_version"`
	DovecotVersion *int64  `json:"dovecot_version"`
}

// TLSStatusResponse acknowledges the observation.
type TLSStatusResponse struct {
	Version int `json:"version"`
}

// BansRequest has the bans that an edge made itself and control did not take
// yet, at most banlist.MaxReports of them.
type BansRequest struct {
	Version int              `json:"version"`
	Reports []banlist.Report `json:"reports"`
}

// BansResponse has the ids of the reports that control took, and the bans of
// all edges that are not over.
type BansResponse struct {
	Version int           `json:"version"`
	Taken   []string      `json:"taken"`
	Bans    []banlist.Ban `json:"bans"`
}

// ValidateBans checks a request of an edge.
func ValidateBans(r BansRequest) error {
	if r.Version != Version || banlist.ValidReports(r.Reports) != nil {
		return ErrInvalid
	}
	return nil
}

// ValidateTLSStatus refuses reports that cannot be true.
func ValidateTLSStatus(r TLSStatusRequest) error {
	if r.Version != Version || r.TLSSequence < 0 {
		return ErrInvalid
	}
	if r.ContentID != nil {
		if _, err := Digest(*r.ContentID); err != nil {
			return err
		}
	} else if r.TLSSequence != 0 || r.State != TLSUnknown {
		return ErrInvalid
	}
	served := true
	switch r.State {
	case publictls.StateCertificate:
		served = r.TLSSequence > 0
	case publictls.StateNone, TLSUnknown:
	case publictls.StateNotAssigned, publictls.StateDropped:
		served = r.TLSSequence > 0 && r.Challenge == TLSChallengeNone
	default:
		return ErrInvalid
	}
	if !served {
		return ErrInvalid
	}
	switch r.Conflict {
	case "":
	case TLSRollback:
		if r.State != TLSUnknown || r.ContentID == nil {
			return ErrInvalid
		}
	case TLSCertificateKept:
		if r.State == publictls.StateCertificate || r.State == TLSUnknown {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	if !slices.Contains([]string{TLSChallengeNone, TLSChallengeWaiting, TLSChallengeReady, TLSChallengeNoResponder, TLSChallengeExpired}, r.Challenge) {
		return ErrInvalid
	}
	if none := r.Challenge == TLSChallengeNone; none != (r.ChallengeEpoch == nil) || none != (r.ChallengeID == nil) {
		return ErrInvalid
	}
	if r.ChallengeEpoch != nil && *r.ChallengeEpoch < 1 {
		return ErrInvalid
	}
	if r.ChallengeID != nil {
		if _, err := Digest(*r.ChallengeID); err != nil {
			return err
		}
	}
	for _, v := range []*int64{r.PostfixVersion, r.DovecotVersion} {
		if v != nil && (*v < 1 || *v > math.MaxInt32) {
			return ErrInvalid
		}
	}
	return nil
}

// Decode checks bounded bytes and the complete exact typed field set.
func Decode(data []byte, value any) error {
	if len(data) == 0 || len(data) > MaxRequest || desiredstate.DecodeJSON(data, value) != nil {
		return ErrInvalid
	}
	return nil
}

// CSR decodes only canonical standard base64 and bounds DER before PKI parsing.
func CSR(s string) ([]byte, error) {
	if len(s) > base64.StdEncoding.EncodedLen(4096) || strings.ContainsAny(s, "\r\n") {
		return nil, ErrInvalid
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) == 0 || len(b) > 4096 || base64.StdEncoding.EncodeToString(b) != s {
		return nil, ErrInvalid
	}
	return b, nil
}

// Generation accepts only the positive canonical decimal signed-int64 range.
func Generation(s string) (int64, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != s {
		return 0, ErrInvalid
	}
	return n, nil
}

// Digest accepts exactly lowercase hexadecimal SHA-256 bytes.
func Digest(s string) ([]byte, error) {
	if len(s) != 64 || strings.ToLower(s) != s {
		return nil, ErrInvalid
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, ErrInvalid
	}
	return b, nil
}

// Kinds derives exact supported bundle names from the current locked roles.
func Kinds(roles []string) []string {
	out := []string{"agent"}
	if slices.Contains(roles, "edge") {
		out = append(out, "edge", "edge-dovecot", KindEdgeGate)
	}
	if slices.Contains(roles, "store") {
		out = append(out, "store")
	}
	if slices.Contains(roles, "filter") {
		out = append(out, KindFilter)
	}
	return out
}

// ValidateStatus enforces the bounded per-role component vocabulary and counters.
func ValidateStatus(r StatusRequest) error {
	if r.Version != Version || r.Generation <= 0 || len(r.Components) == 0 || len(r.Components) > 8 {
		return ErrInvalid
	}
	if _, err := Digest(r.RoleDigest.SHA256); err != nil {
		return err
	}
	var allowed []string
	switch r.RoleDigest.Kind {
	case "agent":
		allowed = []string{"agent", "tls"}
	case "edge":
		allowed = []string{"edge", "edge-gate", "postfix", "unbound"}
	case "edge-dovecot":
		allowed = []string{"dovecot", "tls"}
	case "store":
		allowed = []string{"store-gate", "dovecot", "tls", "unbound"}
	case KindFilter:
		allowed = []string{"filter-gate"}
	default:
		return ErrInvalid
	}
	if !slices.Contains([]string{"", "configuration_incomplete", "publication_invalid", "apply_failed", "not_ready", "control_rollback"}, r.ErrorCode) || r.Healthy && r.ErrorCode != "" {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, c := range r.Components {
		watcher := c.Name == "postfix" || c.Name == "unbound"
		if !slices.Contains(allowed, c.Name) || seen[c.Name] || c.Written <= 0 || c.Written > r.Generation || c.Counter == 0 || c.Counter > MaxCounter {
			return ErrInvalid
		}
		seen[c.Name] = true
		if _, err := Digest(c.SHA256); err != nil {
			return err
		}
		if watcher != (c.Applied == nil) {
			return ErrInvalid
		}
		if c.Applied != nil && (*c.Applied <= 0 || *c.Applied > c.Written) {
			return ErrInvalid
		}
		if r.Healthy && (!c.Healthy || c.Written != r.Generation || c.Applied != nil && *c.Applied != r.Generation) {
			return ErrInvalid
		}
	}
	return nil
}

// MailGroup is one group of the waiting mail of an edge.
type MailGroup struct {
	Mails  int   `json:"mails"`
	Oldest int64 `json:"oldest_age_seconds"` // at the count; 0 without mail
}

// MailQueue is what the health check of the edge's Postfix counted
// (images/postfix/nuntius-queue). A mail to recipients of both kinds is in both
// groups.
type MailQueue struct {
	Age     int64     `json:"age_seconds"` // of the count
	Here    MailGroup `json:"here"`        // for mailboxes of this installation
	Outside MailGroup `json:"outside"`     // for other servers
	Untried MailGroup `json:"untried"`     // no reason yet why it waits
	// NoConnection is how many of Outside got no connection at all, and Servers to
	// how many different servers there was none.
	NoConnection int `json:"no_connection"`
	Servers      int `json:"servers"`
}

// Signatures is what clamd says about the virus signatures that it uses
// (deploy/filter/clamav/nuntius-clamd).
type Signatures struct {
	Age int64 `json:"age_seconds"` // of this answer
	// Number and Made are 0 if clamd names none.
	Number int   `json:"number"`
	Made   int64 `json:"made_age_seconds"` // at the answer
	// NewestFail: the newest ones do not load, and older ones are in use.
	NewestFail bool `json:"newest_fail"`
	// FirstDay: the filter is new, and the first ones are still to be fetched.
	FirstDay bool `json:"first_day"`
}

// What a block list says about our questions.
const (
	ListOK      = "ok"
	ListRefused = "refused" // we may not ask
	ListSilent  = "silent"  // no answer for an hour
)

// BlockList is one list of others that the operator has switched on.
type BlockList struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// FilterChecks is what rspamd writes (deploy/filter/rspamd/status.lua).
type FilterChecks struct {
	Age int64 `json:"age_seconds"`
	// How many mails of each kind are learned.
	Spam   int `json:"spam"`
	Normal int `json:"normal"`
	// ValkeyDown is for how long filter-valkey has not answered, null if it does.
	ValkeyDown *int64      `json:"valkey_down_seconds"`
	Lists      []BlockList `json:"lists"`
}

// MailStatusRequest says how mail goes at a server with the role edge or filter:
// numbers and times, never an address. Queue and DataAge are null without the role
// edge, Signatures and Checks without the role filter, and each when it is not known.
type MailStatusRequest struct {
	Version int        `json:"version"`
	Queue   *MailQueue `json:"queue"`
	// DataAge is the age of the signed data that the edge works with.
	DataAge *int64 `json:"data_age_seconds"`
	// FilterOpen: the way of mail to the filter, and the own filter gate.
	FilterOpen bool          `json:"filter_open"`
	Signatures *Signatures   `json:"signatures"`
	Checks     *FilterChecks `json:"checks"`
}

// MailStatusResponse acknowledges the report.
type MailStatusResponse struct {
	Version int `json:"version"`
}

// Far above what can be, but every sum with it still fits.
const (
	maxMails = 100_000_000
	// MaxMailAge is the highest age in a report, in seconds: 10 years.
	MaxMailAge = 10 * 365 * 24 * 60 * 60
	maxLists   = 16
)

var listName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func validFilter(s *Signatures, c *FilterChecks, age func(int64) bool) bool {
	if s != nil && (!age(s.Age) || !age(s.Made) || s.Number < 0 || s.Number > maxMails || s.Number == 0 && s.Made != 0) {
		return false
	}
	if c == nil {
		return true
	}
	if !age(c.Age) || c.Spam < 0 || c.Spam > maxMails || c.Normal < 0 || c.Normal > maxMails || c.ValkeyDown != nil && !age(*c.ValkeyDown) || c.Lists == nil || len(c.Lists) > maxLists {
		return false
	}
	for i, l := range c.Lists {
		if !listName.MatchString(l.Name) || l.State != ListOK && l.State != ListRefused && l.State != ListSilent ||
			slices.ContainsFunc(c.Lists[:i], func(o BlockList) bool { return o.Name == l.Name }) {
			return false
		}
	}
	return true
}

// ValidateMailStatus checks a report on the mail of a server.
func ValidateMailStatus(r MailStatusRequest) error {
	age := func(n int64) bool { return n >= 0 && n <= MaxMailAge }
	if r.Version != Version || r.DataAge != nil && !age(*r.DataAge) || !validFilter(r.Signatures, r.Checks, age) {
		return ErrInvalid
	}
	q := r.Queue
	if q == nil {
		return nil
	}
	for _, g := range []MailGroup{q.Here, q.Outside, q.Untried} {
		if g.Mails < 0 || g.Mails > maxMails || !age(g.Oldest) || g.Mails == 0 && g.Oldest != 0 {
			return ErrInvalid
		}
	}
	if !age(q.Age) || q.NoConnection < 0 || q.NoConnection > q.Outside.Mails || q.Servers < 0 || q.Servers > maxMails || q.NoConnection > 0 && q.Servers == 0 {
		return ErrInvalid
	}
	return nil
}
