package edge

import (
	"bufio"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

// One keep-alive lookup that the service answers without a replica (tempfail,
// HTTP 200, connection kept open).
const keepAliveLookup = "POST /v1/lookup HTTP/1.1\r\nHost: nuntius-edge.invalid\r\nContent-Type: application/json\r\nContent-Length: 57\r\n\r\n" +
	`{"version":1,"user":"one@example.test","protocol":"lmtp"}`

func closeOrderServer(t *testing.T, idle time.Duration) (*service, *testwait.Signal, string) {
	t.Helper()
	s := newService(nil, "172.30.1.2")
	sig := &testwait.Signal{}
	s.counters.changed = sig.Notify
	path := filepath.Join(shortDir(t), "auth.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := s.authServer()
	server.IdleTimeout = idle
	done := make(chan error, 1)
	go func() { done <- server.Serve(s.authListener(l)) }()
	t.Cleanup(func() {
		_ = server.Close()
		<-done
	})
	return s, sig, path
}

func lookupOnce(t *testing.T, path string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write([]byte(keepAliveLookup)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Close {
		t.Fatalf("lookup was not answered on a kept-alive connection: %d close=%t", resp.StatusCode, resp.Close)
	}
	return c
}

func TestAuthCloseOrderCounters(t *testing.T) {
	t.Run("client-first", func(t *testing.T) {
		s, sig, path := closeOrderServer(t, time.Hour)
		c := lookupOnce(t, path)
		_ = c.Close()
		testwait.Until(t, sig, "client close counted", func() bool { return s.counters.snapshot().ClosesClientFirst == 1 })
		got := s.counters.snapshot()
		if got.ClosesServerIdle != 0 || got.AuthRequests != 1 || got.AuthTempfail != 1 {
			t.Fatalf("counters %+v", got)
		}
	})
	t.Run("server-idle", func(t *testing.T) {
		s, sig, path := closeOrderServer(t, time.Millisecond)
		c := lookupOnce(t, path)
		defer func() { _ = c.Close() }()
		testwait.Until(t, sig, "idle close counted", func() bool { return s.counters.snapshot().ClosesServerIdle == 1 })
		if got := s.counters.snapshot(); got.ClosesClientFirst != 0 {
			t.Fatalf("counters %+v", got)
		}
	})
	t.Run("connection-close-counts-neither", func(t *testing.T) {
		s, sig, path := closeOrderServer(t, time.Hour)
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		// A refused request is answered with Connection: close by the server.
		if _, err = c.Write([]byte(strings.Replace(keepAliveLookup, "POST", "PUT", 1))); err != nil {
			t.Fatal(err)
		}
		testwait.Until(t, sig, "refusal counted", func() bool { return s.counters.snapshot().AuthTempfail == 1 })
		if _, err = bufio.NewReader(c).ReadString(0); err == nil {
			t.Fatal("server kept a refused connection open")
		}
		if got := s.counters.snapshot(); got.ClosesClientFirst != 0 || got.ClosesServerIdle != 0 {
			t.Fatalf("counters %+v", got)
		}
	})
}
