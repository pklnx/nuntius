// Command acme-responder-probe tests the service edge-front in the Compose
// template (scripts/compose-acme-test.sh) with a synthetic challenge. It takes
// the agent's part (write, clear, status) and the CA's (check). It is never
// shipped.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/acmeresponder"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/privatefile"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/testfixtures/acmefixture"
)

const wait = 20 * time.Second

func main() {
	mode := flag.String("mode", "", "write, clear, status or check")
	dir := flag.String("dir", "", "the volume edge-acme")
	names := flag.String("names", "mail.example.org", "write: the DNS names")
	ttl := flag.Duration("ttl", 10*time.Minute, "write: time to the deadline")
	statusDir := flag.String("status-dir", "", "status: the volume edge-acme-status")
	listening := flag.Bool("listening", false, "status: the state to wait for")
	refusal := flag.String("refusal", "", "status: the refusal code to wait for")
	addresses := flag.String("addresses", "", "check: host:port, comma-separated")
	flag.Parse()
	var err error
	switch *mode {
	case "write":
		err = write(*dir, strings.Split(*names, ","), *ttl)
	case "clear":
		err = write(*dir, nil, 0)
	case "status":
		err = status(*statusDir, *listening, *refusal)
	case "check":
		err = check(*dir, strings.Split(*addresses, ","))
	default:
		err = errors.New("unknown -mode")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "acme-responder-probe:", err)
		os.Exit(1)
	}
}

// write publishes a challenge for names, or none: the file, then generation.
func write(dir string, names []string, ttl time.Duration) error {
	d, err := privatefile.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	generation, err := gatebundle.ReadCounter(d)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	generation++
	if len(names) == 0 {
		err = d.Remove(publictls.ChallengeFile, 0o400)
	} else {
		var c *publictls.Challenge
		if c, err = acmefixture.Challenge(names, int64(generation), time.Now().Add(ttl)); err != nil { //nolint:gosec // a small counter
			return err
		}
		var b []byte
		if b, err = publictls.EncodeChallenge(c); err != nil {
			return err
		}
		err = d.Write(publictls.ChallengeFile, b, 0o400)
	}
	if err != nil {
		return err
	}
	return d.Write(gatebundle.GenerationFile, []byte(strconv.FormatUint(generation, 10)+"\n"), 0o444)
}

// status waits for a state on the status socket and prints it.
func status(dir string, listening bool, refusal string) error {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", filepath.Join(dir, "status.sock"))
	}}}
	last := "no answer"
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		resp, err := client.Get("http://responder/status")
		if err != nil {
			last = err.Error()
			continue
		}
		var s acmeresponder.Status
		err = json.NewDecoder(resp.Body).Decode(&s)
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		if s.Listening == listening && s.RefusalCode == refusal {
			fmt.Printf("listening=%v refusal=%q epoch=%d answered=%d refused=%d\n", s.Listening, s.RefusalCode, s.Epoch, s.Counters.Answered, s.Counters.Refused)
			return nil
		}
		last = fmt.Sprintf("%+v", s)
	}
	return fmt.Errorf("not listening=%v refusal=%q within %s: %s", listening, refusal, wait, last)
}

// check validates every name on every address as a CA does, and then sends what
// must be refused without a certificate.
func check(dir string, addresses []string) error {
	d, err := privatefile.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	b, err := d.Read(publictls.ChallengeFile, publictls.MaxChallengeFile, 0o400)
	if err != nil {
		return err
	}
	c, _, err := publictls.DecodeChallenge(b)
	if err != nil {
		return err
	}
	name, acme := c.Certificates[0].Name, publictls.ACMEProtocol
	for _, a := range addresses {
		for _, v := range c.Certificates {
			if _, err := dialVerified(a, v, acme); err != nil {
				return fmt.Errorf("%s: %s: %w", a, v.Name, err)
			}
		}
		refused := []struct {
			what, name string
			protocols  []string
		}{
			{"no ALPN", name, nil},
			{"h2", name, []string{"h2"}},
			{"acme-tls/1 and h2", name, []string{acme, "h2"}},
			{"a wrong name", "other.example.org", []string{acme}},
			{"no name", "192.0.2.1", []string{acme}},
		}
		for _, r := range refused {
			if cert, err := dialVerified(a, publictls.ChallengeCertificate{Name: r.name}, r.protocols...); err == nil || cert {
				return fmt.Errorf("%s: %s was answered", a, r.what)
			}
		}
		fmt.Printf("%s: %d validated, %d other handshakes refused\n", a, len(c.Certificates), len(refused))
	}
	return nil
}

// dialVerified completes a handshake only if the server shows exactly the
// certificate want. System roots cannot check it: it is self-signed and has a
// critical extension that Go does not know. cert says whether any was shown.
func dialVerified(address string, want publictls.ChallengeCertificate, protocols ...string) (cert bool, err error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, &tls.Config{
		ServerName: want.Name, NextProtos: protocols, MinVersion: tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // VerifyConnection compares the certificate itself
		VerifyConnection: func(s tls.ConnectionState) error {
			cert = true
			if s.NegotiatedProtocol != publictls.ACMEProtocol || len(s.PeerCertificates) != 1 || acmefixture.Certificate(want.Name, s.PeerCertificates[0].Raw) != want {
				return errors.New("not the challenge's certificate over " + publictls.ACMEProtocol)
			}
			return nil
		},
	})
	if err != nil {
		return cert, err
	}
	return cert, c.Close()
}
