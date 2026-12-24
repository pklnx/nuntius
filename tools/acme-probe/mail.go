package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// pebbleRoot is where Pebble gives the root of the certificates it issues. It
// makes a new one at every start.
const pebbleRoot = "https://127.0.0.1:15000/roots/0"

// mailPort is one of the five ports that mail clients and servers reach.
type mailPort struct {
	number   string
	startTLS bool   // TLS starts with STARTTLS, else at once
	greeting string // the first line of the protocol
	login    bool   // the answer to EHLO over TLS offers AUTH; without TLS it never may
}

var mailPorts = []mailPort{
	{"25", true, "220 ", false},
	{"465", false, "220 ", true},
	{"587", true, "220 ", true},
	{"993", false, "* OK", false},
	{"995", false, "+OK", false},
}

// mailClient looks at the edge from outside.
type mailClient struct {
	addresses, names []string
	serial           string
	roots            *x509.CertPool
}

func newMailClient(ctx context.Context, dir string, addresses, names []string, serial string) (*mailClient, error) {
	c := &mailClient{addresses: addresses, names: names, serial: strings.TrimLeft(strings.ToLower(serial), "0"), roots: x509.NewCertPool()}
	if serial == "none" {
		return c, nil
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem")) //nolint:gosec // the caller's directory
	if err != nil {
		return nil, err
	}
	own := x509.NewCertPool()
	own.AppendCertsFromPEM(ca)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: own, ServerName: "pebble", MinVersion: tls.VersionTLS12}}}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, pebbleRoot, nil)
	if err != nil {
		return nil, err
	}
	answer, err := client.Do(r)
	if err != nil {
		return nil, err
	}
	defer func() { _ = answer.Body.Close() }()
	root, err := io.ReadAll(io.LimitReader(answer.Body, 1<<16))
	if err != nil {
		return nil, err
	}
	if !c.roots.AppendCertsFromPEM(root) {
		return nil, errors.New("pebble gives no root")
	}
	return c, nil
}

var errLoginInClear = errors.New("offers a login without TLS")

// session is one connection to a mail port.
type session struct {
	net.Conn
	r   *bufio.Reader
	key [sha256.Size]byte // of the certificate, as SHA-256 of the public key
}

func dial(ctx context.Context, address, port string) (*session, error) {
	c, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(address, port))
	if err != nil {
		return nil, err
	}
	return &session{Conn: c, r: bufio.NewReader(c)}, c.SetDeadline(time.Now().Add(30 * time.Second))
}

func (s *session) say(line string) error {
	_, err := io.WriteString(s, line+"\r\n")
	return err
}

// smtp sends a command, none if it is empty, and reads the whole reply.
func (s *session) smtp(command, want string) (string, error) {
	if command != "" {
		if err := s.say(command); err != nil {
			return "", err
		}
	}
	var reply strings.Builder
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			return "", err
		}
		reply.WriteString(line)
		if len(line) < 4 || line[3] != '-' {
			break
		}
	}
	// Only the verb: an AUTH command holds the password.
	if verb, _, _ := strings.Cut(command, " "); !strings.HasPrefix(reply.String(), want) {
		return "", fmt.Errorf("the answer to %q is %q, want %s", verb, reply.String(), want)
	}
	return reply.String(), nil
}

// open connects, starts TLS, checks chain, names and serial, and reads the
// protocol's first answer over TLS.
func (c *mailClient) open(ctx context.Context, address string, p mailPort) (*session, error) {
	s, err := dial(ctx, address, p.number)
	if err != nil {
		return nil, err
	}
	if err := c.start(ctx, s, p); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (c *mailClient) start(ctx context.Context, s *session, p mailPort) error {
	if p.startTLS {
		for _, step := range [][2]string{{"", "220"}, {"EHLO probe.example.test", "250"}, {"STARTTLS", "220"}} {
			reply, err := s.smtp(step[0], step[1])
			if err != nil {
				return err
			}
			if strings.Contains(reply, "AUTH") {
				return errLoginInClear
			}
		}
	}
	t := tls.Client(s.Conn, &tls.Config{RootCAs: c.roots, ServerName: c.names[0], MinVersion: tls.VersionTLS12})
	if err := t.HandshakeContext(ctx); err != nil {
		return err
	}
	leaf := t.ConnectionState().PeerCertificates[0]
	for _, name := range c.names {
		if err := leaf.VerifyHostname(name); err != nil {
			return err
		}
	}
	if got := leaf.SerialNumber.Text(16); got != c.serial {
		return fmt.Errorf("the certificate has the serial %s, want %s", got, c.serial)
	}
	s.Conn, s.r, s.key = t, bufio.NewReader(t), sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if !p.startTLS {
		line, err := s.r.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, p.greeting) {
			return fmt.Errorf("the greeting is %q, want %s", line, p.greeting)
		}
	}
	if p.greeting != "220 " {
		return nil
	}
	reply, err := s.smtp("EHLO probe.example.test", "250")
	if err != nil {
		return err
	}
	if got := strings.Contains(reply, "AUTH PLAIN"); got != p.login {
		return fmt.Errorf("offers a login over TLS: %t, want %t", got, p.login)
	}
	return nil
}

// refuses checks a port of an edge without a certificate: no TLS and no login.
// What has TLS from the start closes the connection without a word.
func refuses(ctx context.Context, address string, p mailPort) error {
	s, err := dial(ctx, address, p.number)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	if !p.startTLS {
		// A server that shows any certificate, also a bad one, gives another error than a closed connection.
		err := tls.Client(s.Conn, &tls.Config{ServerName: "probe.example.test", MinVersion: tls.VersionTLS12}).HandshakeContext(ctx)
		switch {
		case err == nil:
			return errors.New("TLS starts without a certificate")
		case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
			return nil
		}
		return fmt.Errorf("the port does not just close the connection: %w", err)
	}
	if _, err := s.smtp("", "220"); err != nil {
		return err
	}
	reply, err := s.smtp("EHLO probe.example.test", "250")
	if err != nil {
		return err
	}
	if strings.Contains(reply, "AUTH") {
		return errLoginInClear
	}
	_, err = s.smtp("STARTTLS", "454")
	return err
}

// ports checks every port on every address, and names each that is wrong.
func (c *mailClient) ports(ctx context.Context, w io.Writer) error {
	var all []error
	for _, address := range c.addresses {
		for _, p := range mailPorts {
			var err error
			key := "none"
			if c.serial == "none" {
				err = refuses(ctx, address, p)
			} else {
				var s *session
				if s, err = c.open(ctx, address, p); err == nil {
					key = hex.EncodeToString(s.key[:8])
					_ = s.Close()
				}
			}
			if err != nil {
				all = append(all, fmt.Errorf("%s port %s: %w", address, p.number, err))
				continue
			}
			_, _ = fmt.Fprintf(w, "ok %s port %s serial %s key %s\n", address, p.number, c.serial, key)
		}
	}
	return errors.Join(all...)
}

// hold logs in on 993 and 587, with the certificate checked, and says "held". When it
// is stopped, both sessions must still answer.
func (c *mailClient) hold(ctx context.Context, in io.Reader, w io.Writer, user string) error {
	password, err := bufio.NewReader(in).ReadString('\n')
	if err != nil {
		return err
	}
	password = strings.TrimSpace(password)
	imap, err := c.open(ctx, c.addresses[0], mailPorts[3])
	if err != nil {
		return fmt.Errorf("IMAP: %w", err)
	}
	defer func() { _ = imap.Close() }()
	command := func(text string) error {
		if err := imap.say("a " + text); err != nil {
			return err
		}
		for {
			line, err := imap.r.ReadString('\n')
			if err != nil {
				return err
			}
			if strings.HasPrefix(line, "a ") {
				if !strings.HasPrefix(line, "a OK") {
					return fmt.Errorf("the answer is %q", line)
				}
				return nil
			}
		}
	}
	if err := errors.Join(command("LOGIN "+user+" "+password), command("SELECT INBOX")); err != nil {
		return fmt.Errorf("IMAP login: %w", err)
	}
	smtp, err := c.open(ctx, c.addresses[0], mailPorts[2])
	if err != nil {
		return fmt.Errorf("SMTP: %w", err)
	}
	defer func() { _ = smtp.Close() }()
	if _, err := smtp.smtp("AUTH PLAIN "+plain(user, password), "235"); err != nil {
		return fmt.Errorf("SMTP login: %w", err)
	}
	if err := errors.Join(imap.SetDeadline(time.Time{}), smtp.SetDeadline(time.Time{})); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(w, "held")
	<-ctx.Done()
	end := time.Now().Add(20 * time.Second)
	if err := errors.Join(imap.SetDeadline(end), smtp.SetDeadline(end)); err != nil {
		return err
	}
	if err := command("NOOP"); err != nil {
		return fmt.Errorf("the IMAP session did not live on: %w", err)
	}
	if _, err := smtp.smtp("MAIL FROM:<"+user+">", "250"); err != nil {
		return fmt.Errorf("the SMTP session did not live on: %w", err)
	}
	_, _ = fmt.Fprintln(w, "both sessions still answer")
	return nil
}

func plain(user, password string) string {
	return base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + password))
}
