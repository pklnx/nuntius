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

// The policy service of edge Postfix (edge-service.md, "Sending limits"): on the
// login ports Postfix asks at each recipient whether the mail may go there, and
// before the text of each mail whether the mailbox may send to so many recipients. On
// port 25 and in the second pass of forwarded mail it asks at each recipient (forward.go).
// A closed connection is 451 for the client.
const (
	policySocketName = "policy.sock"
	// maxPolicyConnections: one per smtpd of master.cf, and room for those that are
	// just ending.
	maxPolicyConnections = 96
	// maxPolicyLine and maxPolicyQuestion hold what the client chose, each at most
	// 2048 bytes in Postfix: the name in EHLO, the sender and one recipient.
	maxPolicyLine     = 4096
	maxPolicyQuestion = 16 << 10

	policyGoOn        = "DUNNO" // go on with the next restriction
	policyUnavailable = "451 4.3.0 Temporary failure. Try again later"
	// policyOff has the text of default_transport in main.cf.
	policyOff = "450 4.7.1 sending to other servers is off for this domain"
)

// policyQuestion is what counts of a question of Postfix.
type policyQuestion struct {
	state, login, sender, recipient string
	port                            string // of our side
	instance                        string // the same for all questions about one mail
	recipients                      int    // only at DATA
}

// policyMail is the mail that Postfix asks about on one connection. more is what its
// aliases add to the number of its recipients. mailName is for the header of a forwarded mail.
// named: how often it names an alias that leads outside (port 25), or a target of one
// (second pass). Only recipients that were taken are in it, and it ends with the mail: the
// next one has another instance, and port 25 has a new connection for each session.
// taken: how many recipients port 25 has taken. alone: one of them is a return address.
type policyMail struct {
	taken    int
	alone    bool
	instance string
	more     int
	mailName string
	named    map[string]int
}

// name notes that the mail names this alias or target.
func (m *policyMail) name(what string) {
	if m.named == nil {
		m.named = map[string]int{}
	}
	m.named[what]++
}

func (s *service) servePolicy(ctx context.Context, l net.Listener) error {
	return serveConnections(ctx, limitListener(l, maxPolicyConnections), s.policyConnection)
}

// policyConnection serves one smtpd. Between two questions it waits without a
// limit: Postfix keeps the connection for the whole SMTP session.
func (s *service) policyConnection(c net.Conn) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReaderSize(c, maxPolicyLine)
	var mail policyMail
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
		q, ok := readPolicyQuestion(r)
		if !ok {
			return
		}
		answer := s.answerPolicy(q, &mail)
		if c.SetWriteDeadline(time.Now().Add(ioTimeout)) != nil {
			return
		}
		if _, err := io.WriteString(c, "action="+answer+"\n\n"); err != nil {
			return
		}
	}
}

// readPolicyQuestion reads the lines "name=value" up to an empty one. Only a
// question at RCPT or DATA is one that this service can answer.
func readPolicyQuestion(r *bufio.Reader) (policyQuestion, bool) {
	question := map[string]string{}
	for size := 0; ; {
		line, err := r.ReadSlice('\n')
		if size += len(line); err != nil || size > maxPolicyQuestion {
			return policyQuestion{}, false
		}
		if len(line) == 1 {
			break
		}
		name, value, pair := strings.Cut(string(line[:len(line)-1]), "=")
		if !pair {
			return policyQuestion{}, false
		}
		switch name {
		case "request", "protocol_state", "sasl_username", "sender", "recipient", "instance", "recipient_count", "server_port":
			if _, twice := question[name]; twice {
				return policyQuestion{}, false
			}
			question[name] = value
		}
	}
	q := policyQuestion{
		state: question["protocol_state"], login: question["sasl_username"], sender: question["sender"],
		recipient: question["recipient"], instance: question["instance"], port: question["server_port"],
	}
	n, err := strconv.Atoi(question["recipient_count"])
	q.recipients = n
	good := q.state == "DATA" && err == nil && n > 0 || q.state == "RCPT" && q.recipient != ""
	return q, good && q.instance != "" && question["request"] == "smtpd_access_policy"
}

// answerPolicy is Postfix's action for a question. At RCPT it notes in mail what the
// aliases add, and at DATA that counts too. Without the note, because this connection
// is newer than the mail, the mail has to come again.
func (s *service) answerPolicy(q policyQuestion, mail *policyMail) string {
	if q.state == "DATA" {
		if q.port == secondPassPort {
			return s.secondPassData(q, mail)
		}
		if q.login == "" {
			return receivedData(q, mail)
		}
		if q.instance != mail.instance {
			return policyUnavailable
		}
		return s.policyAnswer(q.login, q.recipients+mail.more)
	}
	if q.instance != mail.instance {
		*mail = policyMail{instance: q.instance}
	}
	q.recipient = plainRecipient(q.recipient)
	if q.login == "" && q.port != secondPassPort {
		return s.receivedAnswer(q, mail)
	}
	if answer := s.forwardAnswer(q, mail); answer != "" {
		return answer
	}
	if q.login == "" {
		return policyGoOn
	}
	answer, more := s.recipientAnswer(q)
	mail.more += more
	return answer
}

// plainRecipient is the address that Postfix asks the maps about: it takes off a source
// route and one dot at the end.
func plainRecipient(to string) string {
	if strings.HasPrefix(to, "@") {
		if _, address, route := strings.Cut(to, ":"); route {
			to = address
		}
	}
	if short, dot := strings.CutSuffix(to, "."); dot && !strings.HasSuffix(short, ".") && !strings.HasSuffix(short, "@") {
		to = short
	}
	return to
}

// recipientAnswer is Postfix's action for one recipient, and the number that its alias
// adds: an alias counts as one for its mailboxes here, and each address outside as one
// more. A recipient outside, also behind an alias, needs a sender whose domain may send.
// A mail with an empty sender, such as a read receipt, has the domain of its login.
func (s *service) recipientAnswer(q policyQuestion) (answer string, more int) {
	l := s.loader.Load()
	if l == nil || !storeReady(l) {
		return policyUnavailable, 0
	}
	from := q.sender
	if from == "" {
		from = q.login
	}
	to := q.recipient
	alias, outside := l.UserAliases(to)
	domain := l.Domain(to[strings.LastIndexByte(to, '@')+1:])
	sending := l.Sending(from[strings.LastIndexByte(from, '@')+1:])
	// Checked again after the lookups, as for the maps.
	if alias.Status == edgereplica.Temporary || domain.Status == edgereplica.Temporary || sending == edgereplica.Temporary || !storeReady(l) {
		return policyUnavailable, 0
	}
	if (outside > 0 || domain.Status == edgereplica.Absent) && sending != edgereplica.Found {
		return policyOff, 0
	}
	if outside > 0 && outside == len(alias.Recipients) {
		return policyGoOn, outside - 1
	}
	return policyGoOn, outside
}

// policyAnswer is Postfix's action at DATA for a mail of the session with this login
// name. It counts the recipients of the mails that may go on.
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
	reached, warn := s.sending.take(s.elapsed(), mailbox, recipients, hour, limits.Day, limits.Edge)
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
