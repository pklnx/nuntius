package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

// maxLine bounds one protocol line.
const maxLine = 64 << 10

// greetingRE reads the marker T and the per-start token S from a greeting
// (design 1 of the plan: "Nuntius ready <T> <S>").
var greetingRE = regexp.MustCompile(`Nuntius ready ([0-9a-f]{32}) ([0-9a-f]{32})`)

// waitingGreeting is Dovecot's greeting while its auth process is not yet
// answering; it counts as "not yet" (plan, design 1).
const waitingGreeting = "Waiting for authentication process"

type greeting struct {
	T, S    string
	Waiting bool
	Raw     string
}

func parseGreeting(line string) greeting {
	g := greeting{Raw: strings.TrimSpace(line)}
	if strings.Contains(line, waitingGreeting) {
		g.Waiting = true
		return g
	}
	if m := greetingRE.FindStringSubmatch(line); m != nil {
		g.T, g.S = m[1], m[2]
	}
	return g
}

// session is one held IMAP or POP3 connection. A reader goroutine moves
// every line into lines; a "* BYE", an unexpected line or the end of the
// connection is recorded with its time.
type session struct {
	id         int
	proto      string
	user       string
	gen        int
	storeGen   int
	group      string
	conn       net.Conn
	lines      chan string
	readerDone chan struct{}
	closed     chan struct{}
	closeOnce  sync.Once
	leaf       string
	greet      greeting

	mu      sync.Mutex
	bye     string
	endErr  string
	endAt   time.Time
	stalled bool
	idleTag string
	tag     int
	extra   []string
}

func newSession(c net.Conn, proto string) *session {
	s := &session{conn: c, proto: proto, lines: make(chan string, 256), readerDone: make(chan struct{}), closed: make(chan struct{})}
	go s.read()
	return s
}

func (s *session) read() {
	defer close(s.readerDone)
	defer close(s.lines)
	r := bufio.NewReaderSize(s.conn, 16<<10)
	for {
		line, err := readBounded(r, maxLine)
		if err != nil {
			s.mu.Lock()
			if s.endErr == "" {
				s.endErr = err.Error()
				s.endAt = time.Now()
			}
			s.mu.Unlock()
			return
		}
		text := strings.TrimRight(string(line), "\r\n")
		s.mu.Lock()
		if strings.HasPrefix(text, "* BYE") {
			if s.bye == "" {
				s.bye = text
				s.endAt = time.Now()
			}
		}
		stalled := s.stalled
		s.mu.Unlock()
		// A stalled reader stops reading once its literal starts, so the
		// proxy's buffers fill (the stalled readers of the plan's Q2).
		if stalled && strings.HasSuffix(text, "}") {
			<-s.closed
			return
		}
		select {
		case s.lines <- text:
		case <-s.closed:
			return
		}
	}
}

// ended tells whether the session saw a BYE or lost its connection.
func (s *session) ended() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bye != "" {
		return true, "bye: " + s.bye
	}
	if s.endErr != "" {
		return true, "closed: " + s.endErr
	}
	return false, ""
}

func (s *session) close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.conn.Close()
	})
}

// next returns the next line or an error at the deadline or the end.
func (s *session) next(deadline time.Time) (string, error) {
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case line, ok := <-s.lines:
		if !ok {
			_, why := s.ended()
			return "", fmt.Errorf("connection ended (%s)", why)
		}
		return line, nil
	case <-t.C:
		return "", errors.New("timeout")
	}
}

// drain takes the lines that arrived while idle and records any that are
// not an IDLE keep-alive.
func (s *session) drain() {
	for {
		select {
		case line, ok := <-s.lines:
			if !ok {
				return
			}
			if !strings.HasPrefix(line, "* OK Still here") {
				s.mu.Lock()
				if len(s.extra) < 8 {
					s.extra = append(s.extra, line)
				}
				s.mu.Unlock()
			}
		default:
			return
		}
	}
}

// imap sends one tagged command and waits for its tagged reply.
func (s *session) imap(cmd string, timeout time.Duration) (string, error) {
	s.tag++
	tag := fmt.Sprintf("p%d", s.tag)
	if _, err := fmt.Fprintf(s.conn, "%s %s\r\n", tag, cmd); err != nil {
		return "", err
	}
	deadline := time.Now().Add(timeout)
	for {
		line, err := s.next(deadline)
		if err != nil {
			return "", fmt.Errorf("%s: %w", strings.Fields(cmd)[0], err)
		}
		if strings.HasPrefix(line, tag+" ") {
			if !strings.HasPrefix(line, tag+" OK") {
				return line, fmt.Errorf("%s: %s", strings.Fields(cmd)[0], line)
			}
			return line, nil
		}
		if strings.HasPrefix(line, "* BYE") {
			return line, fmt.Errorf("%s: %s", strings.Fields(cmd)[0], line)
		}
	}
}

// idle starts IDLE and waits for its continuation.
func (s *session) idle(timeout time.Duration) error {
	s.tag++
	tag := fmt.Sprintf("p%d", s.tag)
	if _, err := fmt.Fprintf(s.conn, "%s IDLE\r\n", tag); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for {
		line, err := s.next(deadline)
		if err != nil {
			return fmt.Errorf("IDLE: %w", err)
		}
		if strings.HasPrefix(line, "+") {
			s.idleTag = tag
			return nil
		}
		if strings.HasPrefix(line, tag+" ") || strings.HasPrefix(line, "* BYE") {
			return fmt.Errorf("IDLE: %s", line)
		}
	}
}

// done ends IDLE and waits for its tagged OK.
func (s *session) done(timeout time.Duration) error {
	if s.idleTag == "" {
		return nil
	}
	tag := s.idleTag
	s.idleTag = ""
	if _, err := fmt.Fprint(s.conn, "DONE\r\n"); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for {
		line, err := s.next(deadline)
		if err != nil {
			return fmt.Errorf("DONE: %w", err)
		}
		if strings.HasPrefix(line, tag+" ") {
			if !strings.HasPrefix(line, tag+" OK") {
				return fmt.Errorf("DONE: %s", line)
			}
			return nil
		}
		if strings.HasPrefix(line, "* BYE") {
			return fmt.Errorf("DONE: %s", line)
		}
	}
}

// pop3 sends one command and waits for +OK.
func (s *session) pop3(cmd string, timeout time.Duration) error {
	if _, err := fmt.Fprintf(s.conn, "%s\r\n", cmd); err != nil {
		return err
	}
	line, err := s.next(time.Now().Add(timeout))
	if err != nil {
		return fmt.Errorf("%s: %w", strings.Fields(cmd)[0], err)
	}
	if !strings.HasPrefix(line, "+OK") {
		return fmt.Errorf("%s: %s", strings.Fields(cmd)[0], line)
	}
	return nil
}

// dialer opens TLS or plain connections with fixed timeouts.
type dialer struct {
	tlsConfig *tls.Config
}

func (d dialer) dial(ctx context.Context, addr string, useTLS bool) (net.Conn, string, error) {
	var nd net.Dialer
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if !useTLS {
		c, err := nd.DialContext(ctx, "tcp", addr)
		return c, "", err
	}
	td := tls.Dialer{NetDialer: &nd, Config: d.tlsConfig}
	c, err := td.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", err
	}
	tc := c.(*tls.Conn)
	leaf := ""
	if certs := tc.ConnectionState().PeerCertificates; len(certs) > 0 {
		h := sha256.Sum256(certs[0].Raw)
		leaf = hex.EncodeToString(h[:])
	}
	return c, leaf, nil
}

// openIMAP logs a user in, selects INBOX and starts IDLE.
func (d dialer) openIMAP(ctx context.Context, addr string, useTLS bool, user, pass string) (*session, error) {
	c, leaf, err := d.dial(ctx, addr, useTLS)
	if err != nil {
		return nil, err
	}
	s := newSession(c, "imap")
	s.leaf, s.user = leaf, user
	line, err := s.next(time.Now().Add(20 * time.Second))
	if err != nil || !strings.HasPrefix(line, "* OK") {
		s.close()
		return nil, fmt.Errorf("greeting %q: %w", line, err)
	}
	s.greet = parseGreeting(line)
	if _, err = s.imap(fmt.Sprintf("LOGIN %q %q", user, pass), 30*time.Second); err != nil {
		s.close()
		return nil, err
	}
	if _, err = s.imap("SELECT INBOX", 30*time.Second); err != nil {
		s.close()
		return nil, err
	}
	if err = s.idle(20 * time.Second); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// openPOP3 logs a user in and runs STAT.
func (d dialer) openPOP3(ctx context.Context, addr string, useTLS bool, user, pass string) (*session, error) {
	c, leaf, err := d.dial(ctx, addr, useTLS)
	if err != nil {
		return nil, err
	}
	s := newSession(c, "pop3")
	s.leaf, s.user = leaf, user
	line, err := s.next(time.Now().Add(20 * time.Second))
	if err != nil || !strings.HasPrefix(line, "+OK") {
		s.close()
		return nil, fmt.Errorf("greeting %q: %w", line, err)
	}
	s.greet = parseGreeting(line)
	for _, cmd := range []string{"USER " + user, "PASS " + pass, "STAT"} {
		if err = s.pop3(cmd, 30*time.Second); err != nil {
			s.close()
			return nil, err
		}
	}
	return s, nil
}

// check proves that a held session is still the same live connection:
// IMAP DONE, NOOP and FETCH with tagged OKs and IDLE again; POP3 NOOP and
// STAT. It returns the NOOP latency.
func (s *session) check(timeout time.Duration) (time.Duration, error) {
	s.drain()
	if ended, why := s.ended(); ended {
		return 0, errors.New(why)
	}
	if s.proto == "pop3" {
		start := time.Now()
		if err := s.pop3("NOOP", timeout); err != nil {
			return 0, err
		}
		lat := time.Since(start)
		if err := s.pop3("STAT", timeout); err != nil {
			return 0, err
		}
		return lat, nil
	}
	if err := s.done(timeout); err != nil {
		return 0, err
	}
	start := time.Now()
	if _, err := s.imap("NOOP", timeout); err != nil {
		return 0, err
	}
	lat := time.Since(start)
	if _, err := s.imap("FETCH 1 (FLAGS UID)", timeout); err != nil {
		return 0, err
	}
	return lat, s.idle(timeout)
}

// logout ends the session politely; errors do not matter.
func (s *session) logout() {
	if ended, _ := s.ended(); !ended {
		_ = s.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if s.proto == "imap" {
			if s.idleTag != "" {
				_, _ = fmt.Fprint(s.conn, "DONE\r\n")
			}
			_, _ = fmt.Fprint(s.conn, "z LOGOUT\r\n")
		} else {
			_, _ = fmt.Fprint(s.conn, "QUIT\r\n")
		}
	}
	s.close()
}

// greetingOf reads one greeting from a fresh plain connection.
func greetingOf(ctx context.Context, addr string) (greeting, error) {
	var nd net.Dialer
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := nd.DialContext(ctx, "tcp", addr)
	if err != nil {
		return greeting{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := readBounded(bufio.NewReader(c), maxLine)
	if err != nil {
		return greeting{}, err
	}
	return parseGreeting(string(line)), nil
}
