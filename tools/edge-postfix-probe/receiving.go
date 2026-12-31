package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"time"
)

// The modes of the tests with the production main.cf and master.cf
// (receiving_test.go, submission_test.go, sessions_test.go, sending_test.go). They use only the test's networks.

// trust accepts only the test's certificates in ca, for the name they carry.
func trust(ca string) *tls.Config {
	roots := x509.NewCertPool() // never nil: that would mean the system's roots
	roots.AppendCertsFromPEM([]byte(ca))
	return &tls.Config{RootCAs: roots, ServerName: "mail.example.test"}
}

// talk runs SMTP sessions one after another, or with parallel all at once:
// sessions is a JSON list of lists of commands. It prints a JSON list with the
// replies of each session.
func talk(ctx context.Context, address, ca, sessions string, parallel bool) error {
	var in [][]string
	if err := json.Unmarshal([]byte(sessions), &in); err != nil {
		return err
	}
	out, failed := make([][]string, len(in)), make([]error, len(in))
	var wg sync.WaitGroup
	for i, commands := range in {
		wg.Go(func() { out[i], failed[i] = talkSession(ctx, address, ca, commands) })
		if !parallel {
			wg.Wait()
		}
	}
	wg.Wait()
	if err := errors.Join(failed...); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

// talkSession runs one session and returns the replies, the greeting first; a
// reply is "code text", lines joined by "|". A command "=<n>" writes n bytes of
// text without reading a reply, "+<text>" that text as it is, "=." ends the text, but
// only if the last reply asked for one, "0x<hex>" is a command with any bytes, "!<file>" makes the file, "?<file>" waits until the file is
// there, and "<" only reads one more reply. A closed connection ends a session
// with the reply "closed". After STARTTLS, and before the greeting of port 465,
// there is one more reply, "tls <serial number>" of the server's certificate, or
// "untrusted" if ca does not hold it.
func talkSession(ctx context.Context, address, ca string, commands []string) (out []string, _ error) {
	c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, errors.New("SMTP unavailable")
	}
	defer func() { _ = c.Close() }()
	if d, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(d)
	}
	r := textproto.NewReader(bufio.NewReader(io.LimitReader(c, 64<<10)))
	secure := func() bool {
		t := tls.Client(c, trust(ca))
		if err := t.HandshakeContext(ctx); err != nil {
			reply := "closed"
			if _, wrong := errors.AsType[*tls.CertificateVerificationError](err); wrong {
				reply = "untrusted"
			}
			out = append(out, reply)
			return false
		}
		c, r = t, textproto.NewReader(bufio.NewReader(io.LimitReader(t, 64<<10)))
		out = append(out, "tls "+t.ConnectionState().PeerCertificates[0].SerialNumber.String())
		return true
	}
	read := func() bool {
		code, msg, err := r.ReadResponse(0)
		if err != nil && code == 0 {
			out = append(out, "closed")
			return false
		}
		out = append(out, fmt.Sprintf("%d %s", code, strings.ReplaceAll(msg, "\n", "|")))
		return true
	}
	ok := !strings.HasSuffix(address, ":465") || secure()
	ok = ok && read()
	for _, line := range commands {
		if !ok {
			break
		}
		var n int
		if _, err := fmt.Sscanf(line, "=%d", &n); err == nil {
			_, _ = io.WriteString(c, "Subject: test\r\n\r\n"+strings.Repeat(strings.Repeat("x", 70)+"\r\n", n/72+1))
			continue
		}
		if code, coded := strings.CutPrefix(line, "0x"); coded {
			b, err := hex.DecodeString(code)
			if err != nil {
				return nil, err
			}
			line = string(b)
		}
		if text, raw := strings.CutPrefix(line, "+"); raw {
			_, _ = io.WriteString(c, text)
			continue
		}
		if line == "=." {
			if !strings.HasPrefix(out[len(out)-1], "354 ") {
				continue
			}
			line = "."
		}
		if line == "<" {
			ok = read()
			continue
		}
		if file, make := strings.CutPrefix(line, "!"); make {
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				return nil, err
			}
			continue
		}
		if file, wait := strings.CutPrefix(line, "?"); wait {
			for ctx.Err() == nil {
				if _, err := os.Stat(file); err == nil {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			continue
		}
		if _, err := io.WriteString(c, line+"\r\n"); err != nil {
			out = append(out, "closed")
			break
		}
		ok = read()
		if line == "STARTTLS" && ok && strings.HasPrefix(out[len(out)-1], "220 ") {
			ok = secure()
		}
	}
	return out, nil
}

// hold opens n connections, prints one line per greeting ("-" without one after
// the wait) and keeps them open until its input ends. With secure each has TLS.
func hold(address, ca string, n int, wait time.Duration, secure bool) error {
	for range n {
		c, err := net.DialTimeout("tcp", address, 5*time.Second)
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		_ = c.SetReadDeadline(time.Now().Add(wait))
		peer := tls.Client(c, trust(ca))
		if strings.HasSuffix(address, ":465") {
			c = peer
		}
		r := bufio.NewReader(c)
		line, err := r.ReadString('\n')
		if err != nil {
			line = "-"
		} else if secure && c != peer {
			_, _ = io.WriteString(c, "EHLO client.example.test\r\n")
			for more := "250-"; strings.HasPrefix(more, "250-"); {
				if more, err = r.ReadString('\n'); err != nil {
					return err
				}
			}
			_, _ = io.WriteString(c, "STARTTLS\r\n")
			if _, err = r.ReadString('\n'); err != nil {
				return err
			}
			if err = peer.HandshakeContext(context.Background()); err != nil {
				return err
			}
		}
		fmt.Println(strings.TrimSpace(line))
	}
	fmt.Println("held")
	_, _ = io.Copy(io.Discard, os.Stdin)
	return nil
}

// lmtp stands in for edge Dovecot. It prints "peak <n>" for each new highest
// number of deliveries at once and "mail <recipient> <bytes>" for each mail taken.
// A delivery counts from just before the answer to DATA until just before the
// answer to the mail, so the number is never above that of Postfix. Connections
// would not do: Postfix does not wait until the other side sees them closed.
// /tmp/answer, when it is there, is the answer to every RCPT; while /tmp/hold is
// there, the answer to a mail waits; with /tmp/slow it takes 100 ms. /tmp/last has
// the first 64 KiB of the last mail, with "\n" as the line end, and /tmp/notices all mails
// with an empty sender, each after a line "=== <recipient>". As LMTP server it keeps the
// sender of each mail in /tmp/senders.
//
// With out it stands in for a mail server outside, with SMTP and STARTTLS. Then the
// first line about each mail is "from <sender> <address of the client> <tls or plain>",
// with "-" for the empty sender. /tmp/closed closes each connection before a greeting,
// and /tmp/end is the answer to the text of a mail. With /tmp/busy, also
// as LMTP server, the greeting is a refusal. With /tmp/silent a connection gets no
// greeting; "silent <n>" says how many there are at once.
func lmtp(ctx context.Context, address string, out bool) error {
	var identity *tls.Config
	if out {
		var err error
		if identity, err = selfSigned(); err != nil {
			return err
		}
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	running, peak, silent := 0, 0, 0
	begin := func() {
		mu.Lock()
		defer mu.Unlock()
		if running++; running > peak {
			peak = running
			fmt.Println("peak", peak)
		}
	}
	end := func() { mu.Lock(); running--; mu.Unlock() }
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer func() { _ = c.Close() }()
			if there("/tmp/closed") {
				return
			}
			if there("/tmp/busy") {
				_, _ = io.WriteString(c, "421 4.3.2 too many connections\r\n")
				return
			}
			if there("/tmp/silent") {
				mu.Lock()
				silent++
				fmt.Println("silent", silent)
				mu.Unlock()
				_, _ = io.Copy(io.Discard, c) // until the other side has enough
				mu.Lock()
				silent--
				mu.Unlock()
				return
			}
			lmtpSession(c, identity, begin, end)
		}()
	}
}

// keep adds text to a file, in one write.
func keep(name, text string) error {
	f, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- in a container of the test's own
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}

func selfSigned() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}, nil
}

func lmtpSession(c net.Conn, identity *tls.Config, begin, end func()) {
	r := textproto.NewReader(bufio.NewReader(c))
	say := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
	say("220 fixture LMTP")
	var to []string
	sender, secure := "", "plain"
	client, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	for {
		line, err := r.ReadLine()
		if err != nil {
			return
		}
		verb, _, _ := strings.Cut(strings.ToUpper(line), " ")
		switch verb {
		case "LHLO":
			say("250-fixture\r\n250-PIPELINING\r\n250 ENHANCEDSTATUSCODES")
		case "EHLO":
			if identity == nil {
				say("502 5.5.2 no")
				continue
			}
			say("250-fixture\r\n250-PIPELINING\r\n250-SIZE 200000000\r\n250-8BITMIME\r\n250-DSN\r\n250-STARTTLS\r\n250 ENHANCEDSTATUSCODES")
		case "STARTTLS":
			say("220 2.0.0 go on")
			t := tls.Server(c, identity)
			if t.Handshake() != nil {
				return
			}
			c, r, secure = t, textproto.NewReader(bufio.NewReader(t)), "tls"
		case "RCPT":
			if answer, err := os.ReadFile("/tmp/answer"); err == nil {
				say(strings.TrimSpace(string(answer)))
				continue
			}
			_, address, _ := strings.Cut(line, "<")
			address, _, _ = strings.Cut(address, ">")
			to = append(to, address)
			say("250 2.1.5 ok")
		case "DATA":
			if len(to) == 0 {
				say("503 5.5.1 no recipient")
				continue
			}
			begin()
			say("354 go on")
			var last bytes.Buffer
			body := r.DotReader()
			_, _ = io.CopyN(&last, body, 64<<10)
			n, err := io.Copy(io.Discard, body)
			if err != nil || os.WriteFile("/tmp/last", last.Bytes(), 0o600) != nil { // #nosec G303 -- read by the test, in a container of its own
				end()
				return
			}
			n += int64(last.Len())
			if identity == nil && keep("/tmp/senders", cmp.Or(sender, "-")+"\n") != nil {
				end()
				return
			}
			if sender == "" && keep("/tmp/notices", "=== "+to[0]+"\n"+last.String()) != nil {
				end()
				return
			}
			for {
				if _, err := os.Stat("/tmp/hold"); err != nil {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if _, err := os.Stat("/tmp/slow"); err == nil {
				time.Sleep(100 * time.Millisecond)
			}
			end()
			if answer, err := os.ReadFile("/tmp/end"); err == nil {
				say(strings.TrimSpace(string(answer)))
				to = nil
				continue
			}
			lines := ""
			if identity != nil {
				lines = fmt.Sprintln("from", cmp.Or(sender, "-"), client, secure)
			}
			for _, address := range to {
				lines += fmt.Sprintln("mail", address, n)
			}
			fmt.Print(lines) // at once, so that lines of two mails do not mix
			for i := range to {
				if i == 0 || identity == nil {
					say("250 2.0.0 taken")
				}
			}
			to = nil
		case "MAIL", "RSET":
			to = nil
			_, sender, _ = strings.Cut(line, "<")
			sender, _, _ = strings.Cut(sender, ">")
			say("250 2.0.0 ok")
		case "QUIT":
			say("221 2.0.0 bye")
			return
		default:
			say("502 5.5.2 no")
		}
	}
}
