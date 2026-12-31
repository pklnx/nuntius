package agentprotocol

import (
	"encoding/hex"
	"strconv"
	"strings"
)

// The release of refused mail (pklnx/nuntius#167): an edge asks whether there is a mail to
// deliver, gets it piece by piece, and reports what became of it for each mailbox.

const (
	// RefusedPiece is the size of every piece of a refused mail but its last one.
	RefusedPiece = 1 << 20
	// MaxRefusedMail and MaxRefusedMailboxes bound one mail.
	MaxRefusedMail = 25 << 20
	// MaxRefusedMailboxes bounds one try.
	MaxRefusedMailboxes = 100
	maxRefusedSender    = 320
)

// RefusedClaimRequest asks for a mail to deliver.
type RefusedClaimRequest struct {
	Version int `json:"version"`
}

// RefusedClaimResponse has the mail that waits longest, or null.
type RefusedClaimResponse struct {
	Version int         `json:"version"`
	Try     *RefusedTry `json:"try"`
}

// RefusedTry is a mail that belongs to one edge for ten minutes. Claim is the secret name
// of this try, for the pieces and the report.
type RefusedTry struct {
	Claim string `json:"claim"`
	Mail  int64  `json:"mail"`
	// Sender is the envelope sender that the mail had, or empty if there was none or it is
	// not a PlainAddress.
	Sender    string           `json:"sender"`
	Size      int64            `json:"size"`
	Mailboxes []RefusedMailbox `json:"mailboxes"`
}

// Pieces is how many pieces the mail has. An empty one has one.
func (t RefusedTry) Pieces() int { return int(max(1, (t.Size+RefusedPiece-1)/RefusedPiece)) }

// RefusedMailbox is a mailbox here, with its own address.
type RefusedMailbox struct {
	ID      int64  `json:"id"`
	Address string `json:"address"`
}

// The results of a try for one mailbox.
const (
	RefusedStored = "stored"
	RefusedFailed = "failed"
	// RefusedUnknown: the mail went out, and no answer came.
	RefusedUnknown = "unknown"
)

// RefusedResult is what became of a try for one mailbox. Cause belongs to RefusedFailed:
// full, store, refused or edge.
type RefusedResult struct {
	Mailbox int64  `json:"mailbox"`
	Result  string `json:"result"`
	Cause   string `json:"cause"`
}

// RefusedReportRequest reports a try.
type RefusedReportRequest struct {
	Version int             `json:"version"`
	Claim   string          `json:"claim"`
	Results []RefusedResult `json:"results"`
}

// RefusedReportResponse acknowledges it.
type RefusedReportResponse struct {
	Version int `json:"version"`
}

// RefusedClaim decodes the name of a try.
func RefusedClaim(s string) (claim [16]byte, err error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(claim) || hex.EncodeToString(b) != s {
		return claim, ErrInvalid
	}
	return [16]byte(b), nil
}

// RefusedPieceNumber decodes the number of a piece.
func RefusedPieceNumber(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n >= MaxRefusedMail/RefusedPiece || strconv.Itoa(n) != s {
		return 0, ErrInvalid
	}
	return n, nil
}

// PlainAddress says whether s can stand between < and > in a command of SMTP or LMTP, and
// in a line of a header, without any quoting.
func PlainAddress(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || domain == "" || len(s) > maxRefusedSender {
		return false
	}
	for _, c := range []byte(s) {
		if c <= ' ' || c > '~' || strings.IndexByte(`<>()[]\,;:"`, c) >= 0 {
			return false
		}
	}
	return !strings.Contains(domain, "@")
}

// ValidateRefusedTry checks a try before the edge begins it.
func ValidateRefusedTry(t RefusedTry) error {
	if _, err := RefusedClaim(t.Claim); err != nil || t.Mail <= 0 || t.Size < 0 || t.Size > MaxRefusedMail || len(t.Mailboxes) == 0 || len(t.Mailboxes) > MaxRefusedMailboxes {
		return ErrInvalid
	}
	seen := map[int64]bool{}
	for _, m := range t.Mailboxes {
		if m.ID <= 0 || seen[m.ID] || !PlainAddress(m.Address) {
			return ErrInvalid
		}
		seen[m.ID] = true
	}
	return nil
}

// ValidateRefusedReport checks a report.
func ValidateRefusedReport(r RefusedReportRequest) error {
	if _, err := RefusedClaim(r.Claim); err != nil || r.Version != Version || len(r.Results) == 0 || len(r.Results) > MaxRefusedMailboxes {
		return ErrInvalid
	}
	seen := map[int64]bool{}
	for _, x := range r.Results {
		if x.Mailbox <= 0 || seen[x.Mailbox] {
			return ErrInvalid
		}
		seen[x.Mailbox] = true
		switch x.Result {
		case RefusedStored, RefusedUnknown:
			if x.Cause != "" {
				return ErrInvalid
			}
		case RefusedFailed:
			switch x.Cause {
			case "full", "store", "refused", "edge":
			default:
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
	}
	return nil
}
