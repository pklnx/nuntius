package edge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/password"
)

// The SASL server of edge Postfix (edge-service.md, "SMTP logins"): the server
// side of Dovecot's auth protocol 1.2, for service=smtp only. Postfix answers
// 535 to every FAIL, also to one that Dovecot marks as temporary, and 454 only
// to a lost connection. So this server closes the connection when it cannot
// tell whether the password is right.
const (
	saslSocketName = "sasl.sock"
	// maxSASLConnections: one per smtpd of the ports 465 and 587 (master.cf).
	maxSASLConnections = 64
	// maxSASLLine holds the longest user name and password in base64.
	maxSASLLine = 4096
	// maxSASLVerify of the password admission's places are for SMTP at most, so
	// that guesses there never take IMAP's and POP3's.
	maxSASLVerify = 4
	// saslWait and saslFailureDelay together stay below the 10 s that Postfix
	// waits for an answer. The delay is the auth_failure_delay of edge Dovecot.
	saslWait         = 4 * time.Second
	saslFailureDelay = 2 * time.Second
)

type saslAnswer int

const (
	saslTemporary saslAnswer = iota
	saslRefused
	saslAccepted
)

func (s *service) serveSASL(ctx context.Context, l net.Listener) error {
	return serveConnections(ctx, limitListener(l, maxSASLConnections), func(c net.Conn) { s.saslConnection(ctx, c) })
}

// saslConnection serves one smtpd. It has no idle timeout: Postfix keeps the
// connection for the whole SMTP session.
func (s *service) saslConnection(ctx context.Context, c net.Conn) {
	defer func() { _ = c.Close() }()
	send := func(line string) bool {
		if c.SetWriteDeadline(time.Now().Add(ioTimeout)) != nil {
			return false
		}
		_, err := io.WriteString(c, line+"\n")
		return err == nil
	}
	if !send("VERSION\t1\t2\nMECH\tPLAIN\tplaintext\nMECH\tLOGIN\tplaintext\nSPID\t" + strconv.Itoa(os.Getpid()) + "\nCUID\t1\nCOOKIE\t" + strings.Repeat("0", 32) + "\nDONE") {
		return
	}
	r := bufio.NewReaderSize(c, maxSASLLine)
	var x saslExchange
	for {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return
		}
		fields := strings.Split(string(line[:len(line)-1]), "\t")
		clear(line)
		var response string
		var given bool
		switch fields[0] {
		case "VERSION":
			if len(fields) < 3 || fields[1] != "1" {
				return
			}
			continue
		case "CPID":
			continue
		case "AUTH":
			if len(fields) < 3 || !saslID(fields[1]) {
				return
			}
			x = saslExchange{id: fields[1], mechanism: fields[2]}
			smtp := false
			for _, f := range fields[3:] {
				if f == "service=smtp" {
					smtp = true
				}
				if v, ok := strings.CutPrefix(f, "resp="); ok {
					response, given = v, true
				}
				if v, ok := strings.CutPrefix(f, "rip="); ok {
					x.client = clientAddress(v)
				}
			}
			if !smtp {
				return
			}
		case "CONT":
			if len(fields) != 3 || x.id == "" || fields[1] != x.id {
				return
			}
			response, given = fields[2], true
		default:
			return
		}
		prompt, done, ok := x.step(response, given)
		if !done {
			if !send("CONT\t" + x.id + "\t" + base64.StdEncoding.EncodeToString([]byte(prompt))) {
				return
			}
			continue
		}
		answer, user := saslRefused, ""
		if ok {
			answer, user = s.saslLogin(ctx, x.client, x.user, x.password)
		}
		clear(x.password)
		id, name := x.id, loggedName(x.user)
		x = saslExchange{}
		switch answer {
		case saslAccepted:
			ok = send("OK\t" + id + "\tuser=" + user)
		case saslRefused:
			ok = s.pause(ctx, saslFailureDelay) && send("FAIL\t"+id+"\tuser="+name)
		default:
			ok = false
		}
		if !ok {
			return
		}
	}
}

// loggedName is the name of a refused login for Postfix's log. The client chose
// it, so only a plain mailbox address passes: at most 254 bytes of a-z, 0-9, ".",
// "_" and "-" around one "@", nothing that could start a new field or line. The rest
// is one fixed word, because somebody may have typed a password there.
func loggedName(user string) string {
	// Not strings.ToLower: it makes ASCII letters of a few others.
	name := strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		return r
	}, user)
	if edgereplica.ValidMailboxAddress(name) {
		return name
	}
	return "not-an-address"
}

func saslID(s string) bool {
	_, err := strconv.ParseUint(s, 10, 32)
	return err == nil
}

// saslExchange is one login, PLAIN or LOGIN.
type saslExchange struct {
	id, mechanism string
	client        netip.Addr // the mail program's address, from Postfix
	user          string
	named         bool
	password      []byte
}

// step takes the client's next response. Until done, prompt is the next
// challenge; then ok says whether there are a user and a password to verify.
func (x *saslExchange) step(response string, given bool) (prompt string, done, ok bool) {
	login := x.mechanism == "LOGIN"
	if !login && x.mechanism != "PLAIN" {
		return "", true, false
	}
	if !given {
		if login {
			return "Username:", false, false
		}
		return "", false, false
	}
	data, err := base64.StdEncoding.Strict().DecodeString(response)
	if err != nil {
		return "", true, false
	}
	switch {
	case !login:
		// authorization identity, user, password
		part := bytes.Split(data, []byte{0})
		if len(part) != 3 || len(part[0]) > 0 && !bytes.Equal(part[0], part[1]) {
			return "", true, false
		}
		x.user, x.password = string(part[1]), part[2]
	case !x.named:
		x.user, x.named = string(data), true
		return "Password:", false, false
	default:
		x.password = data
	}
	return "", true, len(x.user) > 0 && len(x.user) <= 254 && len(x.password) > 0 && len(x.password) <= password.MaxVerifyBytes && bytes.IndexByte(x.password, 0) < 0
}

// saslLogin verifies like the auth socket does, with the same counters.
func (s *service) saslLogin(ctx context.Context, client netip.Addr, user string, pw []byte) (saslAnswer, string) {
	s.lifecycle.Lock()
	if s.closing {
		s.lifecycle.Unlock()
		return saslTemporary, ""
	}
	s.handlers.Add(1)
	s.lifecycle.Unlock()
	defer s.handlers.Done()
	s.counters.add(&s.counters.authRequests)
	ctx, cancel := context.WithTimeout(ctx, saslWait)
	defer cancel()
	response := authResponse{Verdict: verdictTempfail}
	select {
	case s.sasl <- struct{}{}:
		response = s.authenticate(ctx, authRequest{Version: 1, User: user, Protocol: "smtp", client: client}, pw)
		<-s.sasl
	case <-ctx.Done():
	}
	s.counters.verdict(response.Verdict)
	switch response.Verdict {
	case verdictOK:
		return saslAccepted, response.session
	case verdictFailed:
		return saslRefused, ""
	}
	return saslTemporary, ""
}

// pause waits for d and reports false when the service stops first.
func (s *service) pause(ctx context.Context, d time.Duration) bool {
	over := make(chan struct{})
	timer := s.clock.AfterFunc(d, func() { close(over) })
	defer timer.Stop()
	select {
	case <-over:
		return true
	case <-ctx.Done():
		return false
	}
}
