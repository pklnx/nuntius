package agentapi

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

func TestOversizedBodyRefusedBeforeHTTP(t *testing.T) {
	f := newFixture(t)
	c := f.dial(t, false, nil)
	_, err := fmt.Fprint(c.c, "POST /join/v1/redeem HTTP/1.1\r\nHost: control.nuntius.internal\r\nContent-Type: application/json\r\nContent-Length: 16385\r\n\r\n")
	must(t, err)
	var b [1]byte
	n, err := c.c.Read(b[:])
	var timeout net.Error
	if n != 0 || err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatalf("oversized body did not promptly close transport: n=%d err=%v", n, err)
	}
}

func TestStalledBodyReadDeadline(t *testing.T) {
	f := newFixture(t)
	c := f.dial(t, false, nil)
	_, err := fmt.Fprint(c.c, "POST /join/v1/redeem HTTP/1.1\r\nHost: control.nuntius.internal\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
	must(t, err)
	must(t, c.c.SetDeadline(time.Now().Add(min(10*time.Second, testwait.Limit(t)))))
	r, err := http.ReadResponse(c.r, nil)
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("only client hang guard ended stalled body")
	}
	// net/http may flush the fixed 400 or close while draining the timed-out
	// request body; both are a server-side refusal, never client timeout.
	if err == nil {
		defer r.Body.Close()
		if r.StatusCode != 400 {
			t.Fatalf("stalled body status=%d want400", r.StatusCode)
		}
	}
}
