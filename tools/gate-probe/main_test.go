package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

func TestFixturePublications(t *testing.T) {
	s := settings{state: t.TempDir(), store: t.TempDir(), edge: t.TempDir(), address: "127.0.8.40"}
	if e := initialize(s); e != nil {
		t.Fatal(e)
	}
	for _, phase := range []string{"1", "2", "3", "4", "5"} {
		s.phase = phase
		if e := publish(s); e != nil {
			t.Fatal(e)
		}
		gen, e := gatebundle.ReadGeneration(s.store)
		if e != nil || gen != uint64(phase[0]-'0') {
			t.Fatalf("phase %s generation %d %v", phase, gen, e)
		}
		b, e := gatebundle.Read(s.store)
		if phase == "3" {
			if e == nil {
				t.Fatal("invalid fixture accepted")
			}
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		list, e := pki.VerifyCRL(b.Lists[pki.AnchorStoreClient], b.Anchors[pki.AnchorStoreClient], nil, time.Now())
		if phase == "4" {
			if !errors.Is(e, pki.ErrCRLExpired) {
				t.Fatalf("expired fixture: %v", e)
			}
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		raw, e := os.ReadFile(filepath.Join(s.state, "good.pem"))
		if e != nil {
			t.Fatal(e)
		}
		block, _ := pem.Decode(raw)
		c, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			t.Fatal(e)
		}
		if list.IsRevoked(c.SerialNumber) != (phase == "2") {
			t.Fatalf("phase %s revocation mismatch", phase)
		}
	}
	files, e := os.ReadDir(s.edge)
	if e != nil {
		t.Fatal(e)
	}
	if len(files) != 2 {
		t.Fatal("edge fixture is not routes+generation only")
	}
}
func TestMatrixParser(t *testing.T) {
	good := `[{"Network":"mesh","Protocol":"tcp","Address":"[::1]:7143"}]`
	if _, e := parseMatrix([]byte(good)); e != nil {
		t.Fatal(e)
	}
	for _, raw := range []string{`[]`, `{`, strings.Replace(good, "tcp", "http", 1), strings.Replace(good, "[::1]", "example.org", 1), strings.Replace(good, "mesh", "", 1)} {
		if _, e := parseMatrix([]byte(raw)); e == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}
func TestFetchLiteral(t *testing.T) {
	const good = "* 1 FETCH (BODY[] {5}\r\nhello)\r\nc OK fetched\r\n"
	n, e := fetchLiteral(bufio.NewReader(strings.NewReader(good)), "c")
	if e != nil || n != 5 {
		t.Fatalf("%d %v", n, e)
	}
	for _, raw := range []string{strings.Replace(good, "{5}", "{3000000}", 1), "c NO refused\r\n", strings.Replace(good, "hello)", "", 1)} {
		if _, e := fetchLiteral(bufio.NewReader(strings.NewReader(raw)), "c"); e == nil {
			t.Fatal("invalid literal accepted")
		}
	}
}

func TestRawEchoBackend(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// Own loopback listener: the production backend uses the same bounded
	// frame processor; the test controls readiness without polling/sleeps.
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		c, e := listener.Accept()
		if e != nil {
			done <- e
			return
		}
		defer c.Close()
		done <- echoFrames(ctx, c)
	}()
	c, e := net.DialTimeout("tcp", listener.Addr().String(), testwait.Limit(t))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(testwait.Limit(t)))
	for _, n := range []int{65537, 1 << 20} {
		if e = rawTransfer(c, bytes.Repeat([]byte("x"), n)); e != nil {
			t.Fatal(e)
		}
	}
	var oversized [4]byte
	binary.BigEndian.PutUint32(oversized[:], 2<<20)
	if _, e = c.Write(oversized[:]); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("oversized frame accepted")
		}
	case <-time.After(testwait.Limit(t)):
		t.Fatal("oversized frame blocked")
	}
}

func TestRawLoadCancellationClosesBlockedIO(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	readHeader := make(chan struct{})
	go func() {
		c, e := ln.Accept()
		if e != nil {
			return
		}
		accepted <- c
		var h [4]byte
		_, _ = io.ReadFull(c, h[:])
		close(readHeader)
	}()
	done := make(chan error, 1)
	go func() { done <- rawLoad(ctx, settings{address: ln.Addr().String(), count: 1}) }()
	var peer net.Conn
	select {
	case peer = <-accepted:
		defer peer.Close()
	case <-time.After(testwait.Limit(t)):
		t.Fatal("load did not connect")
	}
	select {
	case <-readHeader:
	case <-time.After(testwait.Limit(t)):
		t.Fatal("load did not start frame")
	}
	cancel()
	select {
	case e := <-done:
		if !errors.Is(e, net.ErrClosed) {
			t.Fatalf("cancellation must close blocked IO, got %v", e)
		}
	case <-time.After(testwait.Limit(t)):
		t.Fatal("load ignored cancellation")
	}
}
