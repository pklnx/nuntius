package edge

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"

	"github.com/pklnx/nuntius/internal/edgereplica"
)

// The login name that Postfix gets (edge-service.md, "SMTP logins") depends on
// the password: `a1b2c3d4/name@example.org`. Postfix keeps it for the whole
// session and asks for it again with each mail, so a session ends when its
// mailbox is locked or has a new password.

// sessionEnds is the answer to a name that is not current: Postfix sends it to
// the client and closes the connection. Not a 5xx: after a restart of this
// service a session with the right password gets it too.
const sessionEnds = "421 4.7.0 Please log in again"

// smtpName is the current name of the mailbox address while hash is its stored
// password hash. The key is new for each process and never leaves it, so nobody
// can test a password against the prefix. No address holds a slash.
func (s *service) smtpName(address, hash string) string {
	m := hmac.New(sha256.New, s.nameKey[:])
	_, _ = io.WriteString(m, address+"\x00"+hash)
	return hex.EncodeToString(m.Sum(nil)[:4]) + "/" + address
}

// currentName is the name that a login of the mailbox would get now. Absent:
// it cannot log in. Temporary: nobody can tell.
func (s *service) currentName(l *edgereplica.Loader, address string) (string, edgereplica.Status) {
	a, status := l.BeginAuth(address, "smtp")
	if status != edgereplica.Found {
		return "", status
	}
	return s.smtpName(address, a.StoredHash()), edgereplica.Found
}

// smtpSession is the map smtp_session: may the session with this login name go
// on? It has no answer Absent, which would let the session go on.
func (s *service) smtpSession(l *edgereplica.Loader, name string) (string, edgereplica.Status) {
	_, address, _ := strings.Cut(name, "/")
	current, status := s.currentName(l, address)
	switch {
	case status == edgereplica.Temporary:
		return "", status
	case status == edgereplica.Found && name == current:
		return "DUNNO", status // go on with the next restriction
	}
	return sessionEnds, edgereplica.Found
}

// senderLogins is the map sender_logins: the owners of a sender address under
// their current names. An owner without one is left out. Only if none is left
// and one is missing just for now, the answer is Temporary.
func (s *service) senderLogins(l *edgereplica.Loader, sender string) (string, edgereplica.Status) {
	owners := l.SenderLogins(sender)
	if owners.Status != edgereplica.Found {
		return "", owners.Status
	}
	none := edgereplica.Absent
	var names []string
	for _, address := range owners.Recipients {
		switch name, status := s.currentName(l, address); status {
		case edgereplica.Found:
			names = append(names, name)
		case edgereplica.Temporary:
			none = status
		}
	}
	if len(names) == 0 {
		return "", none
	}
	return strings.Join(names, ","), edgereplica.Found
}
