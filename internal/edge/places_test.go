//go:build linux

package edge

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/sourcelimit"
)

// Logins of one user at the same moment: only as many as there are places get
// in, the others fail for now. The places come back without a word from anyone.
func TestLoginPlacesAtOnce(t *testing.T) {
	f := newFixture(t)
	// Not the password admission is under test: every login gets verified.
	f.s.passwords.admitted, f.s.passwords.sources, f.s.passwords.wait = make(chan struct{}, 60), sourcelimit.New(60), time.Minute
	burst := func(protocol, user string) map[string]int {
		t.Helper()
		start, got := make(chan struct{}), map[string]int{}
		var mu sync.Mutex
		var done sync.WaitGroup
		for range 60 {
			done.Add(1)
			go func() {
				defer done.Done()
				<-start
				r := f.s.authenticate(t.Context(), authRequest{Version: 1, User: user, Protocol: protocol}, []byte("päss"))
				if (r.Proxy != nil) != (r.Verdict == verdictOK && protocol != "smtp") {
					t.Errorf("%s with proxy fields %v", r.Verdict, r.Proxy != nil)
				}
				mu.Lock()
				got[r.Verdict]++
				mu.Unlock()
			}()
		}
		close(start)
		done.Wait()
		return got
	}
	want := func(when, protocol, user string, places int) {
		t.Helper()
		if got := burst(protocol, user); got[verdictOK] != places || got[verdictTempfail] != 60-places {
			t.Fatalf("%s, %s of %s: %v, want %d in", when, protocol, user, got, places)
		}
	}
	want("at first", "imap", "one@example.test", 20)
	want("the same user in capitals", "imap", "ONE@Example.TEST", 0)
	want("another protocol", "pop3", "one@example.test", 5)
	want("no limit here", "smtp", "one@example.test", 60)
	want("another user", "imap", "other@other.test", 20)
	f.clock.set(f.clock.Now().Add(placeTime - time.Second))
	want("before the time", "imap", "one@example.test", 0)
	f.clock.set(f.clock.Now().Add(time.Second))
	want("after the time", "imap", "one@example.test", 20)
	// A wrong password takes no place.
	for range 30 {
		if r := f.s.authenticate(t.Context(), authRequest{Version: 1, User: "one@example.test", Protocol: "pop3"}, []byte("wrong")); r.Verdict != verdictFailed {
			t.Fatalf("wrong password: %s", r.Verdict)
		}
	}
	want("after wrong passwords", "pop3", "one@example.test", 5)
}

func TestLoginPlacesForgetsUsers(t *testing.T) {
	var p loginPlaces
	now := time.Now()
	for i := range 1000 {
		p.take("imap", fmt.Sprintf("user%d@example.test", i), now)
	}
	p.take("imap", "one@example.test", now.Add(placeTime))
	if len(p.taken) != 1 {
		t.Fatalf("%d users remembered", len(p.taken))
	}
}

// Each place returns on its own time, not all of a user together.
func TestLoginPlacesReturnOneByOne(t *testing.T) {
	var p loginPlaces
	start := time.Now()
	for i := range pop3Places {
		if !p.take("pop3", "one@example.test", start.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("login %d refused", i)
		}
	}
	for i := range pop3Places {
		at := start.Add(placeTime + time.Duration(i)*time.Second)
		if p.take("pop3", "one@example.test", at.Add(-time.Millisecond)) {
			t.Fatalf("place %d is free too early", i)
		}
		if !p.take("pop3", "one@example.test", at) {
			t.Fatalf("place %d did not return", i)
		}
	}
}
