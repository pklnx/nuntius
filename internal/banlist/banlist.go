// Package banlist holds what nuntius-edge, the agent and control must agree on
// about bans (edge-service.md, "Bans"): the sizes, the lengths, the addresses
// that are never banned, and the messages on the edge's status socket. The
// messages to control are in internal/agentprotocol and use the same types.
package banlist

import (
	"errors"
	"net/netip"
	"time"
)

const (
	// Version of the messages on the status socket.
	Version = 1
	// MaxReports is how many bans one exchange reports.
	MaxReports = 100
	// MaxOwn is how many bans one edge makes that are not over: it holds no
	// more, and control takes no more from it.
	MaxOwn = 1000
	// MaxActive is how many bans that are not over control has, of all edges
	// together. All of them are in the list that every edge gets.
	MaxActive = 2000
	// MaxAllowed is how many networks of the operator are never banned.
	MaxAllowed = 1000

	// First is the length of a ban, and of every ban that an edge makes alone.
	First = time.Hour
	// Second is the length that control gives to a network whose last ban ended
	// less than Again ago.
	Second = 4 * time.Hour
	// Longest is the length if that last ban was already longer than First.
	Longest = 24 * time.Hour
	// Again is how long after its end a ban makes the next one longer.
	Again = 24 * time.Hour

	// MinGuesses is the least number of guesses of a report.
	MinGuesses = 10
	// MaxGuesses is the highest.
	MaxGuesses = 100

	// MaxReportBytes bounds the edge's answer to GET /bans.
	MaxReportBytes = 16 << 10
	// MaxListBytes bounds the body of PUT /bans.
	MaxListBytes = 256 << 10
)

// ErrInvalid deliberately includes no input.
var ErrInvalid = errors.New("invalid ban message")

// Report is a ban that an edge made itself. The age is in full seconds, rounded
// up: the two servers need not have the same time of day.
type Report struct {
	ID       string `json:"id"` // random, 32 hexadecimal digits
	Network  string `json:"network"`
	Protocol string `json:"protocol"`
	Guesses  int    `json:"guesses"`
	Age      int    `json:"age_seconds"`
}

// Ban is a ban that is not over, for every edge.
type Ban struct {
	Network string `json:"network"`
	Left    int    `json:"seconds_left"`
}

// Reports is the edge's answer to GET /bans.
type Reports struct {
	Version int      `json:"version"`
	Bans    []Report `json:"bans"`
}

// List is the body of PUT /bans. It replaces control's list, and the edge drops
// its own bans that control took.
type List struct {
	Version int      `json:"version"`
	Taken   []string `json:"taken"`
	Bans    []Ban    `json:"bans"`
}

// ParseNetwork reads what a ban is about: one IPv4 address as a /32, or an IPv6
// /64, in the one usual spelling.
func ParseNetwork(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.String() != s || p != p.Masked() || p.Addr().Is4In6() || (p.Addr().Is4() && p.Bits() != 32) || (p.Addr().Is6() && p.Bits() != 64) {
		return netip.Prefix{}, ErrInvalid
	}
	return p, nil
}

// ValidID tells whether s can be the id of a report.
func ValidID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ValidReports checks the form of reports. Whether a network may be banned is
// control's decision for each of them.
func ValidReports(reports []Report) error {
	if reports == nil || len(reports) > MaxReports {
		return ErrInvalid
	}
	seen := make(map[string]bool, len(reports))
	for _, r := range reports {
		if _, err := ParseNetwork(r.Network); err != nil {
			return err
		}
		if !ValidID(r.ID) || seen[r.ID] || (r.Protocol != "imap" && r.Protocol != "pop3" && r.Protocol != "smtp") || r.Guesses < MinGuesses || r.Guesses > MaxGuesses || r.Age < 0 || r.Age > int(First/time.Second) {
			return ErrInvalid
		}
		seen[r.ID] = true
	}
	return nil
}

// ValidList checks what control answers.
func ValidList(taken []string, bans []Ban) error {
	if taken == nil || bans == nil || len(taken) > MaxReports || len(bans) > MaxActive {
		return ErrInvalid
	}
	for _, id := range taken {
		if !ValidID(id) {
			return ErrInvalid
		}
	}
	for _, b := range bans {
		if _, err := ParseNetwork(b.Network); err != nil {
			return err
		}
		if b.Left < 1 || b.Left > int(Longest/time.Second) {
			return ErrInvalid
		}
	}
	return nil
}

// sharedAddresses is RFC 6598: private overlay networks use it, and nobody
// comes from there over the internet.
var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// Never is true for a missing address, where the fault would be ours, and for
// the addresses of private networks, the edge gate's included.
func Never(a netip.Addr) bool {
	return !a.IsValid() || a.IsUnspecified() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || sharedAddresses.Contains(a)
}
