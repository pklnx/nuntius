package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// mailServer is a port as an edge serves it: without a certificate it answers
// STARTTLS with 454, or closes the connection where TLS comes first.
func mailServer(t *testing.T, startTLS, plainAuth bool, cert *tls.Certificate) string {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	serve := func(c net.Conn) {
		defer func() { _ = c.Close() }()
		if !startTLS {
			if cert == nil {
				return
			}
			c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12})
		}
		_, _ = fmt.Fprint(c, "220 test\r\n")
		r := bufio.NewReader(c)
		for secure := !startTLS; ; {
			line, err := r.ReadString('\n')
			switch {
			case err != nil:
				return
			case strings.HasPrefix(line, "EHLO") && (secure || plainAuth):
				_, _ = fmt.Fprint(c, "250-test\r\n250 AUTH PLAIN\r\n")
			case strings.HasPrefix(line, "EHLO"):
				_, _ = fmt.Fprint(c, "250 test\r\n")
			case cert == nil:
				_, _ = fmt.Fprint(c, "454 no TLS\r\n")
			default:
				_, _ = fmt.Fprint(c, "220 go\r\n")
				c, secure = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}), true
				r = bufio.NewReader(c)
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

// clearServer greets in the clear and stays open.
func clearServer(t *testing.T, greeting string) string {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = fmt.Fprint(c, greeting)
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

func TestMailPorts(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(0xabc), DNSNames: []string{"a.test", "b.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	names := []string{"a.test", "b.test"}
	for _, startTLS := range []bool{false, true} {
		port := mailPort{mailServer(t, startTLS, false, cert), startTLS, "220 ", true}
		for _, c := range []struct {
			what, want string
			client     mailClient
			login      bool
		}{
			{"the right certificate", "", mailClient{names: names, serial: "abc", roots: roots}, true},
			{"another serial", "serial abc, want abd", mailClient{names: names, serial: "abd", roots: roots}, true},
			{"another first name", "not c.test", mailClient{names: []string{"c.test"}, serial: "abc", roots: roots}, true},
			{"another second name", "not c.test", mailClient{names: []string{"a.test", "c.test"}, serial: "abc", roots: roots}, true},
			{"another root", "unknown authority", mailClient{names: names, serial: "abc", roots: x509.NewCertPool()}, true},
			{"a login that must not be", "offers a login over TLS: true", mailClient{names: names, serial: "abc", roots: roots}, false},
		} {
			port.login = c.login
			s, err := c.client.open(t.Context(), "127.0.0.1", port)
			if err == nil {
				_ = s.Close()
			}
			if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
				t.Errorf("STARTTLS %t, %s: %v, want %q", startTLS, c.what, err, c.want)
			}
		}
		if err := refuses(t.Context(), "127.0.0.1", port); err == nil {
			t.Errorf("STARTTLS %t: a port with a certificate counts as one without", startTLS)
		}
		port.number = mailServer(t, startTLS, false, nil)
		if err := refuses(t.Context(), "127.0.0.1", port); err != nil {
			t.Errorf("STARTTLS %t, no certificate: %v", startTLS, err)
		}
	}
	for _, greeting := range []string{"220 test ESMTP\r\n", "* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] ready\r\n", "+OK ready\r\n"} {
		if err := refuses(t.Context(), "127.0.0.1", mailPort{number: clearServer(t, greeting)}); err == nil || !strings.Contains(err.Error(), "does not just close") {
			t.Errorf("a server that says %q in the clear: %v", greeting, err)
		}
	}
	early := mailPort{mailServer(t, true, true, cert), true, "220 ", true}
	client := mailClient{names: names, serial: "abc", roots: roots}
	if _, err := client.open(t.Context(), "127.0.0.1", early); !errors.Is(err, errLoginInClear) {
		t.Errorf("a login before STARTTLS, with a certificate: %v", err)
	}
	early = mailPort{mailServer(t, true, true, nil), true, "220 ", true}
	if err := refuses(t.Context(), "127.0.0.1", early); !errors.Is(err, errLoginInClear) {
		t.Errorf("a login without TLS: %v", err)
	}
}
