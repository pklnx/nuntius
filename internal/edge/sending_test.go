package edge

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
)

const (
	hourReached = "450 4.7.1 Too many recipients in the last hour (%d). Try again later"
	dayReached  = "450 4.7.1 Too many recipients in the last day (%d). Try again later"
	edgeReached = "450 4.7.1 This server is sending too much. Try again later"
	tooMany     = "550 5.5.3 This mail has more recipients than this mailbox may send to at once (%d)"
)

// limitFixture is a fixture with these limits for the edge and for mailbox 1,
// published in the agent's file, and with a log.
type limitFixture struct {
	*edgeFixture
	t     *testing.T
	log   bytes.Buffer
	start time.Time
	g     uint64
}

func newLimitFixture(t *testing.T, hour, day, edge int) *limitFixture {
	t.Helper()
	f := &limitFixture{edgeFixture: newFixture(t), t: t, g: 1}
	f.start = f.clock.Now()
	f.s.log = slog.New(slog.NewTextHandler(&f.log, nil))
	f.limits(hour, day, edge)
	return f
}

// limits publishes new limits.
func (f *limitFixture) limits(hour, day, edge int) {
	f.t.Helper()
	f.p.SendingLimits.EdgeHour = edge
	f.p.MailboxLimits = []edgereplica.MailboxLimit{{MailboxID: 1, Hour: &hour, Day: &day}}
	f.g++
	f.publish(f.t, f.g, f.clock.Now())
}

// at sets the time since the start.
func (f *limitFixture) at(d time.Duration) { f.clock.set(f.start.Add(d)) }

// sends hands in a mail of mailbox i and wants this answer.
func (f *limitFixture) sends(i, recipients int, want string) {
	f.t.Helper()
	if got := f.s.policyAnswer(f.name(i), recipients); got != want {
		f.t.Fatalf("%d recipients of mailbox %d after %v: %q, want %q", recipients, i+1, f.clock.Now().Sub(f.start), got, want)
	}
}

func (f *limitFixture) warnings() int {
	return strings.Count(f.log.String(), `level=WARN msg="sending limit reached"`)
}

func reached(text string, n int) string { return fmt.Sprintf(text, n) }

func TestSendingWindows(t *testing.T) {
	f := newLimitFixture(t, 10, 24, 2000)
	f.at(30 * time.Second)
	f.sends(0, 10, "DUNNO")
	f.sends(0, 1, reached(hourReached, 10))
	f.at(59*time.Minute + 59*time.Second)
	f.sends(0, 1, reached(hourReached, 10))
	f.at(60 * time.Minute)
	f.sends(0, 4, "DUNNO")
	f.at(61 * time.Minute)
	f.sends(0, 6, "DUNNO")
	f.sends(0, 1, reached(hourReached, 10))
	// The hour slides: only the 4 of minute 60 are gone.
	f.at(120 * time.Minute)
	f.sends(0, 4, "DUNNO")
	f.sends(0, 1, reached(dayReached, 24))
	f.at(24*time.Hour - time.Second)
	f.sends(0, 1, reached(dayReached, 24))
	f.at(24 * time.Hour)
	f.sends(0, 10, "DUNNO")
	f.sends(0, 1, reached(dayReached, 24))
}

// A mail that is refused uses up nothing.
func TestSendingRefusalCountsNothing(t *testing.T) {
	f := newLimitFixture(t, 10, 100, 2000)
	f.sends(0, 11, reached(tooMany, 10))
	f.sends(0, 6, "DUNNO")
	f.sends(0, 5, reached(hourReached, 10))
	f.sends(0, 4, "DUNNO")
	f.sends(0, 1, reached(hourReached, 10))
	f.sends(2, 1, "DUNNO") // another mailbox
}

// The smallest number that a mail can ever meet decides about 550, and a mail with
// exactly that many recipients goes out.
func TestSendingTooManyAtOnce(t *testing.T) {
	for what, tc := range map[string]struct{ hour, day, edge, most int }{
		"hour":                         {100, 500, 2000, 100},
		"day below the hour":           {300, 100, 2000, 100},
		"half of the edge":             {300, 500, 100, 50},
		"half of the edge, rounded up": {300, 500, 101, 51},
		"an edge limit of 1":           {200, 1000, 1, 1},
	} {
		t.Run(what, func(t *testing.T) {
			f := newLimitFixture(t, 1, 1, tc.edge)
			// A mailbox's own hour can be above the day that all have by default.
			f.p.MailboxLimits = []edgereplica.MailboxLimit{{MailboxID: 1, Hour: &tc.hour}}
			f.p.SendingLimits.MailboxHour, f.p.SendingLimits.MailboxDay = 1, tc.day
			f.publish(t, f.g+1, f.clock.Now())
			f.sends(0, tc.most+1, reached(tooMany, tc.most))
			f.sends(0, tc.most, "DUNNO")
			if f.warnings() != 0 {
				t.Errorf("a warning without a limit reached: %s", &f.log)
			}
		})
	}
}

// One mailbox with a high limit does not use up the edge's hour. Several can.
func TestSendingHalfOfTheEdge(t *testing.T) {
	f := newLimitFixture(t, 100000, 100000, 2000)
	f.p.SendingLimits.MailboxHour, f.p.SendingLimits.MailboxDay = 5000, 5000
	f.limits(100000, 100000, 2000)
	f.sends(0, 600, "DUNNO")
	f.sends(0, 400, "DUNNO")
	f.sends(0, 1, reached(hourReached, 1000))
	f.sends(2, 999, "DUNNO")
	f.at(time.Minute)
	f.sends(2, 1, "DUNNO")
	f.p.Mailboxes[1].State = "active"
	f.limits(100000, 100000, 2000)
	f.sends(1, 1, edgeReached)
	f.sends(0, 1, reached(hourReached, 1000)) // the mailbox before the edge
	f.at(60 * time.Minute)
	f.sends(1, 1000, "DUNNO")
	f.sends(0, 999, "DUNNO")
	f.sends(0, 1, edgeReached)
}

// Changed limits hold at once, and what was sent before still counts.
func TestSendingLimitsChange(t *testing.T) {
	f := newLimitFixture(t, 10, 100, 2000)
	f.sends(0, 10, "DUNNO")
	f.sends(0, 1, reached(hourReached, 10))
	f.limits(12, 100, 2000)
	f.sends(0, 2, "DUNNO")
	f.limits(5, 100, 2000)
	f.sends(0, 1, reached(hourReached, 5))
	f.limits(5, 5, 2000)
	f.at(2 * time.Hour)
	f.sends(0, 1, reached(dayReached, 5))
	f.p.MailboxLimits = []edgereplica.MailboxLimit{}
	f.p.SendingLimits.MailboxHour = 7
	f.publish(t, f.g+1, f.clock.Now())
	f.sends(0, 8, reached(tooMany, 7))
	f.sends(0, 7, "DUNNO")
	// A new process starts from zero.
	fresh := newService(f.clock, f.id.EdgeGateIP)
	fresh.loader.Store(f.l)
	f.s = fresh
	f.sends(0, 7, "DUNNO")
}

func TestSendingWarnings(t *testing.T) {
	f := newLimitFixture(t, 2, 1000, 4)
	f.sends(0, 2, "DUNNO")
	f.sends(0, 1, reached(hourReached, 2))
	f.sends(0, 1, reached(hourReached, 2))
	if got := f.log.String(); f.warnings() != 1 || !strings.Contains(got, " mailbox=one@example.test limit=hour recipients=2\n") {
		t.Fatalf("log after two refusals:\n%s", got)
	}
	f.sends(2, 2, "DUNNO")
	f.sends(2, 1, reached(hourReached, 2)) // another mailbox has its own
	if f.warnings() != 2 {
		t.Fatalf("log:\n%s", &f.log)
	}
	f.p.Mailboxes[1].State = "active"
	f.limits(2, 1000, 4)
	f.log.Reset()
	f.sends(1, 1, edgeReached)
	f.sends(1, 1, edgeReached)
	if got := f.log.String(); f.warnings() != 1 || !strings.Contains(got, " limit=edge recipients=4\n") {
		t.Fatalf("log at the edge's limit:\n%s", got)
	}
	// Minute 59 is still the same hour.
	f.at(58 * time.Minute)
	f.sends(0, 1, reached(hourReached, 2))
	f.at(60 * time.Minute)
	f.sends(0, 2, "DUNNO")
	f.log.Reset()
	f.sends(0, 1, reached(hourReached, 2))
	f.sends(0, 1, reached(hourReached, 2))
	if f.warnings() != 1 {
		t.Fatalf("log an hour later:\n%s", &f.log)
	}
}

// Many mails at the same moment never pass a limit together.
func TestSendingAtTheSameMoment(t *testing.T) {
	f := newLimitFixture(t, 50, 1000, 2000)
	name := f.name(0)
	var wg sync.WaitGroup
	var mu sync.Mutex
	passed := 0
	for range 200 {
		wg.Go(func() {
			if f.s.policyAnswer(name, 1) == policyGoOn {
				mu.Lock()
				passed++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if passed != 50 {
		t.Fatalf("%d of 200 mails passed a limit of 50", passed)
	}
}

// Numbers that no limit counts any more leave the memory.
func TestSendingForgets(t *testing.T) {
	f := newLimitFixture(t, 200, 1000, 2000)
	for minute := range 90 {
		f.at(time.Duration(minute) * time.Minute)
		f.sends(0, 1, "DUNNO")
		f.sends(0, 1, "DUNNO")
	}
	f.sends(2, 1, "DUNNO")
	if m := f.s.sending.mailboxes["one@example.test"]; len(m.sent) != 90 || len(f.s.sending.edge.sent) != 60 {
		t.Fatalf("%d minutes of the mailbox and %d of the edge, want 90 and 60", len(m.sent), len(f.s.sending.edge.sent))
	}
	f.at(24*time.Hour + 89*time.Minute)
	f.p.Mailboxes[1].State = "active"
	f.limits(200, 1000, 2000)
	f.sends(1, 1, "DUNNO")
	if n := len(f.s.sending.mailboxes); n != 1 {
		t.Fatalf("%d mailboxes in memory, want 1", n)
	}
}

// The windows follow the monotonic clock: setting the time of day moves nothing.
func TestSendingUsesElapsedTime(t *testing.T) {
	if s := newService(nil, "172.30.1.2"); !strings.Contains(s.started.String(), " m=") || !strings.Contains(s.clock.Now().String(), " m=") {
		t.Fatalf("the start %v has no reading of the monotonic clock", s.started)
	}
}

// Who may not send gets no answer about limits, and uses up nothing.
func TestSendingSessions(t *testing.T) {
	f := newLimitFixture(t, 10, 100, 2000)
	name := f.name(0)
	answer := func(login string, want string) {
		t.Helper()
		if got := f.s.policyAnswer(login, 10); got != want {
			t.Fatalf("%q: %q, want %q", login, got, want)
		}
	}
	answer("", "DUNNO")
	for _, other := range []string{"one@example.test", "/one@example.test", "00000000/one@example.test", "/", "x"} {
		answer(other, sessionEnds)
	}
	f.p.Mailboxes[0].State = "disabled"
	f.limits(10, 100, 2000)
	answer(name, sessionEnds)
	f.p.Mailboxes[0].State, f.p.Stores[0].State = "active", "joining"
	f.limits(10, 100, 2000)
	answer(name, policyUnavailable)
	f.p.Stores[0].State = "active"
	f.limits(10, 100, 2000)
	// The data can expire at any moment of the question. Only the last look at the
	// clock is for the count.
	now, deadline := f.clock.Now(), f.l.Receipt().StoreDeadline
	f.clock.jump(1000, deadline)
	f.sends(2, 1, "DUNNO")
	looks := 1000 - f.clock.looks
	f.clock.jump(0, now)
	for n := 1; n <= looks; n++ {
		want := policyUnavailable
		if n == looks {
			want = "DUNNO"
		}
		f.clock.jump(n, deadline)
		if got := f.s.policyAnswer(name, 10); got != want {
			t.Fatalf("expired at look %d of %d: %q, want %q", n, looks, got, want)
		}
		if n < looks {
			f.clock.set(now)
			f.g++
			f.publish(t, f.g, now)
		}
	}
	f.sends(0, 1, policyUnavailable)
	f.clock.set(now)
	f.g++
	f.publish(t, f.g, now)
	f.sends(0, 1, reached(hourReached, 10)) // counted once
	answer("", "DUNNO")
	f.s.loader.Store(nil)
	answer(name, policyUnavailable)
	answer("", "DUNNO")
}
