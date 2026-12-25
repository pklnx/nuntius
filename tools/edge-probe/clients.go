package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// mailClients is the mail programs of -count users with -sessions connections each
// (pklnx/nuntius#7, memory per session): they log in as <-user prefix><n>@<domain>
// over TLS on -addr, open the inbox and wait in IDLE. The first line of stdin is the
// password of all of them. Each further line takes one step: "fetch" makes every
// session leave IDLE, read the first mail and go back into IDLE, all at once; "end"
// logs out. After each step it prints one line. A session that is lost is an error.
func mailClients(s settings) error {
	in := bufio.NewScanner(os.Stdin)
	if !in.Scan() {
		return errors.New("mail-clients needs the password on stdin")
	}
	pw := in.Text()
	prefix, domain, ok := strings.Cut(s.user, "@")
	if !ok || s.count < 1 || s.sessions < 1 || s.count*s.sessions > 512 {
		return errors.New("mail-clients needs -user prefix@domain and at most 512 sessions")
	}
	pem, err := os.ReadFile(s.ca)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("no certificate in -ca")
	}
	conf := &tls.Config{RootCAs: roots, ServerName: s.serverName, MinVersion: tls.VersionTLS12}

	sessions := make([]*mailSession, s.count*s.sessions)
	var again atomic.Int64
	began := time.Now()
	// nuntius-edge checks two passwords at once and lets eight wait. Four at a time
	// stay inside that, as the mail programs of 50 people do.
	free := make(chan struct{}, 4)
	if err = each(sessions, func(i int) error {
		free <- struct{}{}
		defer func() { <-free }()
		user := fmt.Sprintf("%s%d@%s", prefix, i%s.count, domain)
		for ; ; again.Add(1) {
			c, err := openSession(s.addr, conf, user, pw)
			if err == nil {
				sessions[i] = c
				return nil
			}
			if !errors.Is(err, errForNow) || time.Since(began) > 2*time.Minute {
				return err
			}
			time.Sleep(time.Second)
		}
	}); err != nil {
		return err
	}
	fmt.Printf("idle sessions=%d users=%d logins_again=%d seconds=%.0f\n", len(sessions), s.count, again.Load(), time.Since(began).Seconds())
	for in.Scan() {
		switch in.Text() {
		case "fetch":
			var size atomic.Int64
			if err = each(sessions, func(i int) error {
				n, err := sessions[i].fetch()
				size.Add(n)
				return err
			}); err != nil {
				return err
			}
			fmt.Printf("fetched sessions=%d bytes=%d\n", len(sessions), size.Load())
		case "end":
			if err = each(sessions, func(i int) error { return sessions[i].end() }); err != nil {
				return err
			}
			fmt.Printf("ended sessions=%d\n", len(sessions))
			return nil
		default:
			return errors.New("unknown step")
		}
	}
	return errors.New("stdin closed before the end")
}

// each runs f for every session at once. It ends with the first error: the others may
// wait a long time for a server that is gone, and the program ends with it.
func each(sessions []*mailSession, f func(int) error) error {
	results := make(chan error, len(sessions))
	for i := range sessions {
		go func() {
			err := f(i)
			if err != nil {
				err = fmt.Errorf("session %d: %w", i, err)
			}
			results <- err
		}()
	}
	for range sessions {
		if err := <-results; err != nil {
			return err
		}
	}
	return nil
}

// errForNow is a login that failed for a temporary reason.
var errForNow = errors.New("temporary login failure")

type mailSession struct {
	c net.Conn
	r *bufio.Reader
}

func openSession(addr string, conf *tls.Config, user, pw string) (*mailSession, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 30 * time.Second}, "tcp", addr, conf)
	if err != nil {
		return nil, err
	}
	m := &mailSession{c, bufio.NewReader(c)}
	if err = m.login(user, pw); err != nil {
		_ = c.Close()
		return nil, err
	}
	return m, nil
}

func (m *mailSession) login(user, pw string) error {
	m.deadline()
	if _, err := tagged(m.r, "* OK"); err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	if _, err := fmt.Fprintf(m.c, "a LOGIN %q %q\r\n", user, pw); err != nil {
		return err
	}
	line, err := tagged(m.r, "a ")
	switch {
	case err != nil:
		return fmt.Errorf("login: %w", err)
	case strings.HasPrefix(line, "a NO [UNAVAILABLE]"):
		return errForNow
	case !strings.HasPrefix(line, "a OK"):
		return fmt.Errorf("login of %s: %q", user, line)
	}
	if err = m.command("b", "SELECT INBOX"); err != nil {
		return err
	}
	return m.idle()
}

func (m *mailSession) deadline() { _ = m.c.SetDeadline(time.Now().Add(time.Minute)) }

// command sends one command and wants OK.
func (m *mailSession) command(tag, command string) error {
	if _, err := fmt.Fprintf(m.c, "%s %s\r\n", tag, command); err != nil {
		return err
	}
	return m.done(tag, command)
}

func (m *mailSession) done(tag, command string) error {
	line, err := tagged(m.r, tag+" ")
	if err != nil {
		return fmt.Errorf("%s: %w", command, err)
	}
	if !strings.HasPrefix(line, tag+" OK") {
		return fmt.Errorf("%s: %q", command, line)
	}
	return nil
}

func (m *mailSession) idle() error {
	if _, err := io.WriteString(m.c, "i IDLE\r\n"); err != nil {
		return err
	}
	if _, err := tagged(m.r, "+ "); err != nil {
		return fmt.Errorf("IDLE: %w", err)
	}
	return nil
}

func (m *mailSession) leaveIdle() error {
	m.deadline()
	if _, err := io.WriteString(m.c, "DONE\r\n"); err != nil {
		return err
	}
	return m.done("i", "IDLE")
}

// fetch reads the first mail and returns its size.
func (m *mailSession) fetch() (int64, error) {
	if err := m.leaveIdle(); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(m.c, "f FETCH 1 BODY.PEEK[]\r\n"); err != nil {
		return 0, err
	}
	line, err := tagged(m.r, "* 1 FETCH ")
	if err != nil {
		return 0, fmt.Errorf("FETCH: %w", err)
	}
	size, err := strconv.ParseInt(strings.TrimSuffix(line[strings.LastIndexByte(line, '{')+1:], "}"), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("FETCH: %q", line)
	}
	if n, err := io.CopyN(io.Discard, m.r, size); err != nil {
		return n, fmt.Errorf("FETCH: %w", err)
	}
	if err = m.done("f", "FETCH"); err != nil {
		return size, err
	}
	return size, m.idle()
}

func (m *mailSession) end() error {
	defer func() { _ = m.c.Close() }()
	if err := m.leaveIdle(); err != nil {
		return err
	}
	return m.command("z", "LOGOUT")
}
