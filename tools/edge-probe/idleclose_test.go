package main

import (
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

// TestDovecotIdleCloseOrder pins the cause of #4's intermittent temporary
// failure (step 0, H1): the Lua client must close an idle connection before
// the service's idle timeout does. If the service closed first, a request
// written in that moment is lost on the wire (http9005) and, with one
// attempt, fails as a temporary failure.
func TestDovecotIdleCloseOrder(t *testing.T) {
	e := startEdgeService(t)
	p := startDovecot(t, e.authVol)
	e.load("1")
	counters := e.counters()
	before := counters.read()
	p.auth("test", "smtp", "one@example.test", "short", 0)
	// The close is a remote event nobody signals here: read the counters,
	// bounded by testwait.Limit, until the one idle connection has closed.
	deadline := time.Now().Add(testwait.Limit(t))
	delta := counterDelta(before, counters.read())
	for delta.ClosesClientFirst+delta.ClosesServerIdle == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("auth connection still open after %s: %+v", testwait.Limit(t), delta)
		}
		delta = counterDelta(before, counters.read())
	}
	if delta.AuthRequests != 1 || delta.AuthOK != 1 {
		t.Fatalf("expected exactly one answered request: %+v", delta)
	}
	if delta.ClosesClientFirst != 1 || delta.ClosesServerIdle != 0 {
		t.Fatalf("the service closed the idle connection before the client did: %+v", delta)
	}
}
