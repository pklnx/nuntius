package edge

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
)

// The policy service of edge Postfix (edge-service.md, "Sending limits"): before
// the text of each mail on the login ports Postfix asks whether the mailbox may
// send to so many recipients. A closed connection is 451 for the client.
const (
	policySocketName = "policy.sock"
	// maxPolicyConnections: one per smtpd of the ports 465 and 587 (master.cf).
	maxPolicyConnections = 64
	// maxPolicyLine and maxPolicyQuestion hold what the client chose, each at most
	// 2048 bytes in Postfix: the name in EHLO, the sender and one recipient.
	maxPolicyLine     = 4096
	maxPolicyQuestion = 16 << 10

	policyGoOn        = "DUNNO" // go on with the next restriction
	policyUnavailable = "451 4.3.0 Temporary failure. Try again later"
)

func (s *service) servePolicy(ctx context.Context, l net.Listener) error {
	return serveConnections(ctx, limitListener(l, maxPolicyConnections), s.policyConnection)
}

// policyConnection serves one smtpd. Between two questions it waits without a
// limit: Postfix keeps the connection for the whole SMTP session.
func (s *service) policyConnection(c net.Conn) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReaderSize(c, maxPolicyLine)
	for {
		if c.SetReadDeadline(time.Time{}) != nil {
			return
		}
		if _, err := r.Peek(1); err != nil {
			return
		}
		if c.SetReadDeadline(time.Now().Add(ioTimeout)) != nil {
			return
		}
		login, recipients, ok := readPolicyQuestion(r)
		if !ok {
			return
		}
		answer := s.policyAnswer(login, recipients)
		if c.SetWriteDeadline(time.Now().Add(ioTimeout)) != nil {
			return
		}
		if _, err := io.WriteString(c, "action="+answer+"\n\n"); err != nil {
			return
		}
	}
}

// readPolicyQuestion reads the lines "name=value" up to an empty one. Only a
// question at DATA is one that this service can answer.
func readPolicyQuestion(r *bufio.Reader) (login string, recipients int, ok bool) {
	question := map[string]string{}
	for size := 0; ; {
		line, err := r.ReadSlice('\n')
		if size += len(line); err != nil || size > maxPolicyQuestion {
			return "", 0, false
		}
		if len(line) == 1 {
			break
		}
		name, value, pair := strings.Cut(string(line[:len(line)-1]), "=")
		if !pair {
			return "", 0, false
		}
		switch name {
		case "request", "protocol_state", "sasl_username", "recipient_count":
			if _, twice := question[name]; twice {
				return "", 0, false
			}
			question[name] = value
		}
	}
	recipients, err := strconv.Atoi(question["recipient_count"])
	return question["sasl_username"], recipients, err == nil && recipients > 0 &&
		question["request"] == "smtpd_access_policy" && question["protocol_state"] == "DATA"
}

// policyAnswer is Postfix's action for a mail of the session with this login name.
// It counts the recipients of the mails that may go on.
func (s *service) policyAnswer(login string, recipients int) string {
	if login == "" {
		return policyGoOn // the last restriction refuses it (master.cf)
	}
	l := s.loader.Load()
	if l == nil || !storeReady(l) {
		return policyUnavailable
	}
	session, status := s.smtpSession(l, login)
	_, mailbox, _ := strings.Cut(login, "/")
	limits := l.SendingLimits(mailbox)
	// Checked again after the lookups, as for the maps.
	if status != edgereplica.Found || limits.Status == edgereplica.Temporary || !storeReady(l) {
		return policyUnavailable
	}
	if session == sessionEnds || limits.Status != edgereplica.Found {
		return sessionEnds
	}
	hour := min(limits.Hour, edgereplica.MailboxHourMax(limits.Edge))
	if most := min(hour, limits.Day); recipients > most {
		return fmt.Sprintf("550 5.5.3 This mail has more recipients than this mailbox may send to at once (%d)", most)
	}
	reached, warn := s.sending.take(s.clock.Now().Sub(s.started), mailbox, recipients, hour, limits.Day, limits.Edge)
	answer, limit := policyGoOn, 0
	switch reached {
	case limitHour:
		limit = hour
		answer = fmt.Sprintf("450 4.7.1 Too many recipients in the last hour (%d). Try again later", limit)
	case limitDay:
		limit = limits.Day
		answer = fmt.Sprintf("450 4.7.1 Too many recipients in the last day (%d). Try again later", limit)
	case limitEdge:
		limit = limits.Edge
		answer = "450 4.7.1 This server is sending too much. Try again later"
	}
	if warn {
		s.log.Warn("sending limit reached", "mailbox", mailbox, "limit", reached, "recipients", limit)
	}
	return answer
}
