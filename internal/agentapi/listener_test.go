package agentapi

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

func TestPROXYAndHeaderDeadlinesReleaseConnections(t *testing.T) {
	f := newFixture(t)
	c := f.dial(t, true, nil)
	// Actual production absolute deadline, guarded by the test's larger hang
	// limit. A truncated header cannot occupy a listener slot indefinitely.
	_, err := c.c.Write([]byte("\r\n\r\n\x00\r\nQUIT\n"))
	must(t, err)
	var b [1]byte
	_, err = c.c.Read(b[:])
	if err == nil {
		t.Fatal("partial PROXY header survived")
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("only the client hang guard ended the request")
	}
	boot := f.dial(t, false, nil)
	_, err = boot.c.Write([]byte("GET /join/v1/lists HTTP/1.1\r\n"))
	must(t, err)
	_, err = boot.c.Read(b[:])
	if err == nil {
		t.Fatal("partial HTTP header survived")
	}
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("only client guard ended HTTP header")
	}
	r, body := f.dial(t, false, nil).request("GET", "/join/v1/lists", "", "")
	status(t, r, 200, body)
}
func TestServeCancellationReleasesPreheaderOwnership(t *testing.T) {
	f := newFixture(t)
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.s.Serve(ctx, raw, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, true) }()
	// A completed request proves this exact socket has been accepted and is
	// owned by Serve before cancellation. Then leave its next header incomplete.
	local := &fixture{agent: raw.Addr()}
	c := local.dial(t, true, f.leaf)
	response, body := c.request("GET", "/agent/v1/manifest", "", "")
	status(t, response, 200, body)
	_, err = c.c.Write([]byte("GET /agent/v1/manifest HTTP/1.1\r\n"))
	must(t, err)
	cancel()
	select {
	case err = <-done:
		must(t, err)
	case <-time.After(testwait.Limit(t)):
		t.Fatal("preheader shutdown stuck")
	}
	var b [1]byte
	if _, err = c.c.Read(b[:]); err == nil {
		t.Fatal("cancel did not close connection")
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("only client hang guard ended cancelled connection")
	}
}
