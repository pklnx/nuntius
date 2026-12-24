// Command acme-probe is the surroundings of nuntius in scripts/acme-test.sh and
// scripts/tls-acceptance-test.sh: everything between the unchanged images and Pebble. It is never copied into a
// production image.
//
//	certs   writes a fresh CA, and certificates for the issuer's name and Pebble
//	front   ends TLS for the issuer's name in front of Pebble
//	edge    stands in for one edge: it takes the challenge with the code that
//	        answers the agent, and serves it on 443
//	record  records what leaves the network namespace it runs in, or what the
//	        members of a bridge send
//	ask     asks a resolver for the addresses of a name
//	ports   checks the certificate on the five mail ports, from outside
//	hold    keeps an IMAP and an SMTP session open until it is stopped
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

const (
	issuerHost = "acme-v02.api.letsencrypt.org"
	// terms replaces Pebble's data: URL, which is no document an operator reads.
	terms        = "https://terms.example.test/v1"
	acmeProtocol = "acme-tls/1"
)

func main() {
	mode := flag.String("mode", "", "certs, front, edge, record, ask, ports or hold")
	dir := flag.String("dir", "/w", "certs, front, ports, hold: directory of the certificates")
	pebble := flag.String("pebble", "", "front: Pebble's address")
	redirect := flag.String("redirect", "", "front: answer every request with a redirect to this URL")
	server := flag.Int64("server", 0, "edge: server id")
	resolver := flag.String("resolver", "", "ask: address of the resolver")
	name := flag.String("name", "", "ask: the name")
	v6 := flag.Bool("6", false, "ask: for IPv6 addresses")
	asIs := flag.Bool("as-is", false, "record: add no interface; the namespace has default routes of its own")
	bridge := flag.String("bridge", "", "record: record the members of this bridge")
	addresses := flag.String("addresses", "", "ports, hold: the edge addresses, separated by commas")
	names := flag.String("names", "", "ports, hold: the certificate's names, separated by commas")
	serial := flag.String("serial", "", "ports, hold: the certificate's serial number in hex; ports: none if there must be no certificate")
	user := flag.String("user", "", "hold: the mailbox; the password comes in over stdin")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	var err error
	switch *mode {
	case "certs":
		err = certs(*dir)
	case "front":
		err = front(ctx, *dir, *pebble, *redirect)
	case "edge":
		err = edge(ctx, *server)
	case "record":
		if *bridge != "" {
			err = recordBridge(ctx, os.Stdout, *bridge)
		} else {
			err = record(ctx, os.Stdout, !*asIs)
		}
	case "ask":
		err = ask(ctx, os.Stdout, *resolver, *name, *v6)
	case "ports", "hold":
		var c *mailClient
		if c, err = newMailClient(ctx, *dir, strings.Split(*addresses, ","), strings.Split(*names, ","), *serial); err != nil {
			break
		}
		if *mode == "ports" {
			err = c.ports(ctx, os.Stdout)
		} else {
			err = c.hold(ctx, os.Stdin, os.Stdout, *user)
		}
	default:
		err = errors.New("unknown mode")
	}
	// A recorder and the held sessions are judged after the signal.
	if err != nil && (ctx.Err() == nil || *mode == "record" || *mode == "hold") {
		fmt.Fprintln(os.Stderr, "acme-probe:", err)
		os.Exit(1)
	}
}

func writePEM(file, kind string, der []byte) error {
	return os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o644) //nolint:gosec // throwaway keys of one test run, read by other users
}

func certs(dir string) error {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	from, to := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "nuntius test run CA"}, NotBefore: from, NotAfter: to, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, "ca.pem"), "CERTIFICATE", der); err != nil {
		return err
	}
	for i, name := range []string{"front", "pebble"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i) + 2), DNSNames: []string{"pebble"}, NotBefore: from, NotAfter: to, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if name == "front" {
			leaf.DNSNames = []string{issuerHost}
		}
		if der, err = x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey); err != nil {
			return err
		}
		private, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		if err := errors.Join(writePEM(filepath.Join(dir, name+".pem"), "CERTIFICATE", der), writePEM(filepath.Join(dir, name+".key"), "PRIVATE KEY", private)); err != nil {
			return err
		}
	}
	return nil
}

var dataTerms = regexp.MustCompile(`"data:[^"]*"`)

func front(ctx context.Context, dir, pebble, redirect string) error {
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem")) //nolint:gosec // the caller's directory
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	proxy := &httputil.ReverseProxy{
		// Pebble builds its URLs from the Host header, which stays the issuer's.
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host, r.Out.Host = "https", pebble, r.In.Host
			if r.In.URL.Path == "/directory" {
				r.Out.URL.Path = "/dir"
			}
		},
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "pebble", MinVersion: tls.VersionTLS12}},
		ModifyResponse: func(r *http.Response) error {
			if r.Request.URL.Path != "/dir" {
				return nil
			}
			b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				return err
			}
			b = dataTerms.ReplaceAll(b, []byte(`"`+terms+`"`))
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
			r.Header.Set("Content-Length", fmt.Sprint(len(b)))
			return nil
		},
	}
	srv := &http.Server{Addr: ":443", ReadHeaderTimeout: 10 * time.Second, Handler: proxy}
	if redirect != "" {
		if _, err := url.Parse(redirect); err != nil {
			return err
		}
		srv.Handler = http.RedirectHandler(redirect, http.StatusFound)
	}
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", srv.Addr)
	if err != nil {
		return err
	}
	fmt.Println("front ready")
	go func() { <-ctx.Done(); _ = srv.Close() }()
	return srv.ServeTLS(ln, filepath.Join(dir, "front.pem"), filepath.Join(dir, "front.key"))
}

// edge does what the agent and the responder will do together: it reads the
// answer for its server id, serves the challenge and reports it as ready.
func edge(ctx context.Context, server int64) error {
	st, err := store.Open(ctx, os.Getenv("NUNTIUS_DATABASE_URL"), store.WithMaxConnections(1))
	if err != nil {
		return err
	}
	defer st.Close()
	kr, err := secrets.Read(ctx, st, secrets.Config{KEKFile: os.Getenv("NUNTIUS_KEK_FILE")})
	if err != nil {
		return err
	}
	var mu sync.Mutex
	served := map[string]*tls.Certificate{}
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", ":443")
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				t := tls.Server(c, &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{acmeProtocol}, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
					mu.Lock()
					defer mu.Unlock()
					if cert := served[strings.ToLower(h.ServerName)]; cert != nil && len(h.SupportedProtos) == 1 && h.SupportedProtos[0] == acmeProtocol {
						return cert, nil
					}
					return nil, errors.New("no challenge")
				}})
				if t.HandshakeContext(ctx) == nil {
					fmt.Println("validation answered")
				}
			}()
		}
	}()
	fmt.Println("edge ready")
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for last := ""; ; {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		d, err := st.TLSDelivery(ctx, server)
		if err != nil {
			return err
		}
		answer, err := kr.TLSEnvelope(d, server)
		if err != nil {
			return err
		}
		e, err := publictls.Decode(answer)
		if err != nil {
			return err
		}
		c := e.Challenge
		if c == nil || c.ID() == last {
			continue
		}
		last = c.ID()
		mu.Lock()
		clear(served)
		for _, v := range c.Certificates {
			der, err := base64.StdEncoding.DecodeString(v.DER)
			if err != nil {
				return err
			}
			cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), []byte(c.Key))
			if err != nil {
				return err
			}
			served[v.Name] = &cert
		}
		mu.Unlock()
		err = st.AgentTransaction(ctx, func(ctx context.Context, tx *store.AgentTx) error {
			return tx.ObserveTLS(ctx, store.TLSObservation{ServerID: server, Sequence: e.Sequence, ContentID: &e.ContentID, State: e.State, Challenge: "ready", ChallengeEpoch: &c.Epoch, ChallengeID: &last, At: time.Now()})
		})
		if err != nil {
			return err
		}
		fmt.Println("challenge served")
	}
}
