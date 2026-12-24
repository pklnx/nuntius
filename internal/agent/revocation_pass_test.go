package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/edgereplica"
)

// These tests run the kick pass in whole passes of the reportWorld: a real
// journal and real signed replicas, against the fake Dovecot and nuntius-edge.
// Time is the world's clock; no test waits.

func at(local string) string { return local + "@example.test" }

// kickWorld is an upWorld whose edge has one session of a and one of b.
func kickWorld(t *testing.T) *reportWorld {
	t.Helper()
	w := upWorld(t)
	w.dc[EdgeDovecot].Open(at("a"), "192.0.2.1")
	w.dc[EdgeDovecot].Open(at("b"), "192.0.2.2")
	return w
}

// serve is a new G that nuntius-edge has loaded; no pass has run since.
func (w *reportWorld) serve() {
	w.t.Helper()
	w.next()
	w.edge.load()
}

// wantOpen checks whose sessions are open.
func (w *reportWorld) wantOpen(what string, locals ...string) {
	w.t.Helper()
	got := []string{}
	for _, s := range w.dc[EdgeDovecot].Users() {
		local, _, _ := strings.Cut(s, "@")
		got = append(got, local)
	}
	if !slices.Equal(got, locals) {
		w.t.Fatalf("%s: open sessions of %v, want %v\n%s", what, got, locals, w.logs.b.String())
	}
}

// wantDone: both passes ran, the set is gone and the edge is healthy.
func (w *reportWorld) wantDone(what string) {
	w.t.Helper()
	if _, e := os.Stat(filepath.Join(w.cfg.JournalDir, kickSetFile)); w.record().KickSet != "" || !errors.Is(e, fs.ErrNotExist) {
		w.t.Fatalf("%s: the set is still there: %+v, file %v", what, w.record(), e)
	}
	w.now = w.now.Add(reportInterval)
	w.pass0(nil)
}

// noControl makes Reconcile fail at its first request to control.
func (w *reportWorld) noControl() {
	w.a.transport = &transport{cfg: w.cfg, id: w.id, now: w.a.now, dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errTransport
	}}
	must(w.t, w.a.openPublicTLS())
}

// The time the agent waits rests on Dovecot's own limit for a proxied login.
func TestLoginProxyTimeoutPinned(t *testing.T) {
	raw, e := os.ReadFile("../../deploy/edge/dovecot/dovecot.conf")
	must(t, e)
	m := regexp.MustCompile(`(?m)^login_proxy_timeout = (\d+) secs$`).FindAllSubmatch(raw, -1)
	if len(m) != 1 || string(m[0][1]) != strconv.Itoa(int(loginProxyTimeout/time.Second)) {
		t.Fatalf("dovecot.conf sets %q, the agent counts on %v", m, loginProxyTimeout)
	}
}

// TestRevokedUserKicked: only the revoked user's sessions end, not before
// nuntius-edge serves the change, and once more after the spacing for a login
// that was accepted before it.
func TestRevokedUserKicked(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	d.Open(at("a"), "2001:db8::1")
	d.OpenOld(at("a"), "192.0.2.9")
	w.revoke(0)
	w.next()
	w.wantOpen("nuntius-edge still accepts the old password", "a", "a", "a", "b")
	w.edge.load()
	w.pass0(nil)
	w.wantOpen("pass 1", "b")
	d.Open(at("a"), "192.0.2.1") // accepted before the change, connected late
	w.now = w.now.Add(kickSpacing - 6*time.Second)
	w.pass0(nil)
	w.wantOpen("before the spacing ended", "a", "b")
	w.pass0(nil)
	w.wantOpen("pass 2", "b")
	w.wantDone("both passes")
	want := kickCall{users: []string{at("a")}}
	for _, k := range d.kicks {
		if !slices.Equal(k.users, want.users) || k.ip != want.ip {
			t.Fatalf("kicks %v", d.kicks)
		}
	}
	if len(d.kicks) != 2 || d.stops != 0 || w.logs.count("level=ERROR") != 0 || strings.Contains(w.logs.b.String(), "example.test") {
		t.Fatalf("kicks %v, %d stops\n%s", d.kicks, d.stops, w.logs.b.String())
	}
}

// boxes gives the world n more mailboxes u000, u001, ...
func (w *reportWorld) boxes(n int) {
	w.rows.Mailboxes = slices.Clone(w.rows.Mailboxes)
	for i := range n {
		m := w.rows.Mailboxes[0]
		m.ID, m.LocalPart = int64(100+i), fmt.Sprintf("u%03d", i)
		w.rows.Mailboxes = append(w.rows.Mailboxes, m)
	}
}

// TestSteadyGenerations (B1): every 5 s a G that revokes another user, for four
// or ten times the spacing. Each user is kicked exactly twice, and in time: other
// users' changes neither add a kick nor move one. Every client logs in again
// at once.
func TestSteadyGenerations(t *testing.T) {
	for name, c := range map[string]struct {
		behind  bool
		restart int
		length  time.Duration
		limit   time.Duration
	}{
		"in step":          {length: 10 * kickSpacing, limit: 2*kickSpacing + 10*time.Second},
		"one G behind":     {behind: true, length: 4 * kickSpacing, limit: 2*kickSpacing + 10*time.Second},
		"agent restarting": {restart: 17, length: 4 * kickSpacing, limit: 4 * kickSpacing},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			gs := int(c.length / (5 * time.Second))
			w := upWorld(t)
			w.boxes(gs)
			w.serve()
			d := w.dc[EdgeDovecot]
			for i := range gs {
				d.Open(at(fmt.Sprintf("u%03d", i)), "192.0.2.1")
			}
			kicked := map[string][]time.Time{}
			pass := func() {
				before := len(d.kicks)
				_ = w.pass()
				for _, k := range d.kicks[before:] {
					for _, user := range k.users {
						kicked[user] = append(kicked[user], w.now)
						d.Open(user, "192.0.2.1")
					}
				}
				w.now = w.now.Add(5 * time.Second)
			}
			late, revoked := *w.edge, make([]time.Time, gs)
			for i := range gs {
				revoked[i] = w.now
				if c.behind && i > 0 && int64(w.edge.applied) != w.record().TargetGeneration-1 { //nolint:gosec // a small counter
					t.Fatalf("nuntius-edge serves G%d, the volume has G%d", w.edge.applied, w.record().TargetGeneration)
				}
				w.revoke(4 + i)
				w.newG()
				pass()
				if c.behind {
					*w.edge = late // the G of the pass before
					late.load()
				} else {
					w.edge.load()
				}
				if c.restart > 0 && i%c.restart == c.restart-1 {
					w.reopen()
				}
			}
			w.edge.load()
			for end := w.now.Add(5 * kickSpacing); w.now.Before(end); {
				pass()
			}
			w.wantDone("the generations stopped")
			for i := range gs {
				k := kicked[at(fmt.Sprintf("u%03d", i))]
				if len(k) != 2 || k[1].Sub(k[0]) < kickSpacing || k[1].Sub(k[0]) > c.limit {
					t.Fatalf("user %d was kicked at %v", i, k)
				}
				// The first kick comes with the pass after nuntius-edge serves the change.
				if first := k[0].Sub(revoked[i]); first > 10*time.Second {
					t.Fatalf("user %d was first kicked after %v", i, first)
				}
			}
			if d.stops != 0 || w.logs.count("level=ERROR") != 0 {
				t.Fatal(w.logs.b.String())
			}
		})
	}
}

// TestSameUserChangesSteadily: a new change of the same user with every G does
// not postpone the first kick or the second, and the set does not grow.
func TestSameUserChangesSteadily(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	begin := w.now
	for w.now.Before(begin.Add(2*kickSpacing + 10*time.Second)) {
		w.revoke(0)
		w.next()
		w.edge.load()
		if n := len(w.kicks()["a"]); n > 4 {
			t.Fatalf("%d entries of one user", n)
		}
	}
	if len(d.kicks) == 0 || w.record().DoneThrough < 2 {
		t.Fatalf("the first change is not done: %+v", w.record())
	}
	for range 3 {
		w.now = w.now.Add(kickSpacing)
		w.pass0(nil)
	}
	w.wantDone("the changes stopped")
	w.wantOpen("a neighbour", "b")
}

// TestUnansweredBatchRepeated: one of three calls gets no answer. The pass is
// not confirmed, and the next one sends only that call again. (C2) A user who
// was answered and then changes again is sent again once nuntius-edge serves
// the newer G, while the other call is still open.
func TestUnansweredBatchRepeated(t *testing.T) {
	w := upWorld(t)
	w.boxes(120)
	w.serve()
	d := w.dc[EdgeDovecot]
	for i := range 120 {
		w.revoke(4 + i)
		d.Open(at(fmt.Sprintf("u%03d", i)), "192.0.2.1")
	}
	w.next() // G3 changes all of them
	w.edge.load()
	var sent [][]string
	down := true
	d.kickFail = func(users []string) error {
		sent = append(sent, slices.Clone(users))
		if down && slices.Contains(users, at("u050")) {
			return dovecotapi.ErrUnavailable
		}
		return nil
	}
	e := w.pass() // the early pass sends all, the late one repeats the open one
	if len(sent) != 4 || sent[0][0] != at("u000") || sent[1][0] != at("u050") || sent[2][0] != at("u100") || !slices.Equal(sent[3], sent[1]) {
		t.Fatalf("%v; %d calls %v", e, len(sent), sent)
	}
	if r := w.record(); r.Pass1Through != 0 || r.WaitingSince == 0 {
		t.Fatalf("an unanswered call was confirmed: %+v", r)
	}
	// u000 logs in with the new password: not kicked again for the old change.
	d.Open(at("u000"), "192.0.2.1")
	sent = nil
	_ = w.pass()
	if slices.ContainsFunc(sent, func(u []string) bool { return slices.Contains(u, at("u000")) }) {
		t.Fatal("an answered kick was sent again")
	}
	w.revoke(4)
	w.next()
	w.edge.load()
	sent = nil
	_ = w.pass()
	if !slices.ContainsFunc(sent, func(u []string) bool { return slices.Equal(u, []string{at("u000")}) || slices.Contains(u, at("u000")) }) {
		t.Fatalf("the newer change of an answered user was not sent: %v", sent)
	}
	down = false
	_ = w.pass()
	if r := w.record(); r.Pass1Through != w.g || r.WaitingSince != 0 || d.stops != 0 {
		t.Fatalf("not confirmed: %+v, %d stops", r, d.stops)
	}
	if n := len(d.Users()); n != 0 {
		t.Fatalf("%d revoked sessions left", n)
	}
}

// TestKickUnknownName (N2): a session name outside the address grammar is never
// sent. The valid revoked user is kicked first, then edge Dovecot is closed. A
// name that the client refuses (empty, a space) hides the whole answer, so
// there is only the close.
func TestKickUnknownName(t *testing.T) {
	for _, name := range []string{"*", "?@example.test", "*@example.test", "A@example.test", "a", "", "a b@example.test"} {
		t.Run(name, func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			hidden := name == "" || strings.Contains(name, " ")
			if hidden {
				d.whoErr = dovecotapi.ErrProtocol
			} else {
				d.Open(name, "192.0.2.3")
			}
			w.revoke(0)
			w.serve()
			kicked := 0
			d.afterCall = func(call string) {
				if call == "stop" {
					kicked = len(d.kicks)
					d.whoErr = nil
				}
			}
			w.pass0(nil)
			if d.stops != 1 || len(d.Users()) != 0 {
				t.Fatalf("%d stops, sessions %v", d.stops, d.Users())
			}
			if want := map[bool]int{false: 1, true: 0}[hidden]; kicked != want || want == 1 && !slices.Equal(d.kicks[0].users, []string{at("a")}) {
				t.Fatalf("kicks before the close: %v", d.kicks)
			}
			w.wantDone("after the close")
		})
	}
}

// TestUnconfirmedKickCloses: every cause of a forced close, before and during
// the kicks. The close ends the revoked session also where a kick cannot reach
// it, and it is the proof: no second pass follows.
func TestUnconfirmedKickCloses(t *testing.T) {
	refused := &dovecotapi.CommandError{Type: "unAuthorized"}
	for name, c := range map[string]struct {
		prepare func(d *fakeDovecot)
		kicked  bool // a is kicked in the same pass, before the close
	}{
		"anvil restarted before":           {func(d *fakeDovecot) { d.RestartAnvil(); d.Open(at("a"), "192.0.2.7") }, true},
		"anvil restarted during the kicks": {func(d *fakeDovecot) { d.afterCall = once("proxyKick", d.RestartAnvil) }, true},
		"no anvil":                         {func(d *fakeDovecot) { d.noAnvil = true }, true},
		"who refused":                      {func(d *fakeDovecot) { d.whoErr = refused }, false},
		"who too large":                    {func(d *fakeDovecot) { d.whoErr = dovecotapi.ErrTooLarge }, false},
		"who malformed":                    {func(d *fakeDovecot) { d.whoErr = dovecotapi.ErrProtocol }, false},
		"process status refused":           {func(d *fakeDovecot) { d.procErr = refused }, true},
		"kick refused":                     {func(d *fakeDovecot) { d.kickErr = refused }, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.revoke(0)
			w.serve()
			c.prepare(d)
			d.outage = 3
			_ = w.pass()
			if d.stops != 1 || len(d.Users())+len(d.hidden) != 0 {
				t.Fatalf("%d stops, sessions %v, hidden %v\n%s", d.stops, d.Users(), d.hidden, w.logs.b.String())
			}
			if (len(d.kicks) == 1) != c.kicked {
				t.Fatalf("kicks %v", d.kicks)
			}
			if w.record().KickSet != "" {
				t.Fatalf("the close did not end the passes: %+v", w.record())
			}
			// The allowlist is fixed and edge Dovecot started again.
			d.whoErr, d.procErr, d.kickErr, d.noAnvil = nil, nil, nil, false
			d.Start()
			w.now = w.now.Add(2 * kickSpacing)
			_ = w.pass()
			w.wantDone(name)
			if d.stops != 1 {
				t.Fatalf("%d stops", d.stops)
			}
		})
	}
}

// TestCloseEndsOnlyServed: a forced close does not end the passes of a change
// that nuntius-edge does not serve yet. Its user can still log in with the old
// password after the close.
func TestCloseEndsOnlyServed(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	w.revoke(0)
	w.serve()
	d.whoErr = dovecotapi.ErrUnavailable
	w.revoke(1)
	w.next() // on the volume; nuntius-edge still serves a's change
	d.whoErr, d.outage = dovecotapi.ErrTooLarge, 3
	_ = w.pass()
	if r := w.record(); d.stops != 1 || len(d.Users()) != 0 || r.KickSet == "" {
		t.Fatalf("%d stops, sessions %v, record %+v", d.stops, d.Users(), r)
	}
	d.whoErr = nil
	d.Open(at("b"), "192.0.2.2")
	w.edge.load()
	_ = w.pass()
	w.wantOpen("b's change is served")
	w.now = w.now.Add(kickSpacing)
	_ = w.pass()
	w.wantDone("both passes")
}

// once runs f after the first call of that name.
func once(name string, f func()) func(string) {
	done := false
	return func(call string) {
		if call == name && !done {
			done = true
			f()
		}
	}
}

// TestUnavailableIsNoClose: no answer is no reason to end every session. The
// kick is repeated until it is answered; a key that is not loaded is reported
// at once.
func TestUnavailableIsNoClose(t *testing.T) {
	for name, c := range map[string]struct {
		set    func(d *fakeDovecot, e error)
		e      error
		atOnce bool
	}{
		"who":            {func(d *fakeDovecot, e error) { d.whoErr = e }, dovecotapi.ErrUnavailable, false},
		"process status": {func(d *fakeDovecot, e error) { d.procErr = e }, dovecotapi.ErrUnavailable, false},
		"kick":           {func(d *fakeDovecot, e error) { d.kickErr = e }, dovecotapi.ErrUnavailable, false},
		"kick malformed": {func(d *fakeDovecot, e error) { d.kickErr = e }, dovecotapi.ErrProtocol, false},
		"key":            {func(d *fakeDovecot, e error) { d.whoErr, d.procErr, d.kickErr = e, e, e }, dovecotapi.ErrUnauthorized, true},
	} {
		t.Run(name, func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.revoke(0)
			w.serve()
			c.set(d, c.e)
			_ = w.pass()
			if got := w.a.kickCause(w.a.journal.State().Revocation) != ""; got != c.atOnce || w.record().Pass1Through != 0 {
				t.Fatalf("reported at once: %v, record %+v", got, w.record())
			}
			c.set(d, nil)
			_ = w.pass()
			w.wantOpen("answered again", "b")
			if d.stops != 0 || w.record().Pass1Through != w.g || w.a.kickCause(w.a.journal.State().Revocation) != "" {
				t.Fatalf("%d stops, %+v", d.stops, w.record())
			}
		})
	}
}

// TestCloseSpacingKicksFirst: within 60 s of the last forced close the next one
// waits, but the valid name is kicked in that pass.
func TestCloseSpacingKicksFirst(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	d.Open("*", "192.0.2.3")
	w.revoke(0)
	w.serve()
	_ = w.pass()
	if d.stops != 1 {
		t.Fatalf("%d stops", d.stops)
	}
	d.Open("*", "192.0.2.3")
	d.Open(at("b"), "192.0.2.2")
	d.Open(at("c"), "192.0.2.4")
	w.revoke(1)
	w.serve()
	_ = w.pass()
	if d.stops != 1 || slices.Contains(d.Users(), at("b")+" 192.0.2.2") || len(d.Users()) != 2 {
		t.Fatalf("%d stops, sessions %v", d.stops, d.Users())
	}
	if w.control["edge"].Healthy {
		w.now = w.now.Add(reportInterval)
		_ = w.pass()
	}
	if r := w.control["edge"]; r.Healthy || r.ErrorCode != "apply_failed" {
		t.Fatalf("the open close is not reported: %+v", r)
	}
	w.now = w.now.Add(closeSpacing)
	_ = w.pass()
	if d.stops != 2 || len(d.Users()) != 0 {
		t.Fatalf("%d stops, sessions %v", d.stops, d.Users())
	}
	w.wantDone("the second close")
}

// TestStopRefused: with who and stop refused the kick stays pending and the
// edge is unhealthy at once. A new start of Dovecot with a fixed allowlist
// ends it.
func TestStopRefused(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	refused := &dovecotapi.CommandError{Type: "unAuthorized"}
	d.whoErr, d.stopErr = refused, refused
	w.revoke(0)
	w.serve()
	for range 5 {
		w.now = w.now.Add(reportInterval)
		_ = w.pass()
	}
	if r := w.control["edge"]; d.stops != 1 || r.Healthy || r.ErrorCode != "apply_failed" || w.record().Pass1Through != 0 {
		t.Fatalf("%d stops, report %+v, record %+v", d.stops, r, w.record())
	}
	w.wantOpen("nothing could end it", "a", "b")
	if got := w.a.journal.State().Dovecot[EdgeDovecot].Phase; got != PhaseObserved {
		t.Fatalf("phase %s", got)
	}
	d.whoErr, d.stopErr = nil, nil
	_ = w.pass()
	w.wantOpen("allowed again", "b")
	w.now = w.now.Add(kickSpacing)
	_ = w.pass()
	w.wantDone("allowed again")
}

// TestKicksWithoutControl: the early pass kicks, and finishes a forced close
// that a stopped agent began, while control cannot be reached.
func TestKicksWithoutControl(t *testing.T) {
	for _, crash := range []string{"", "edge-dovecot/close_sent", "edge-dovecot/close-pointer", "edge-dovecot/stop-sent"} {
		t.Run(crash, func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.revoke(0)
			w.serve()
			if crash != "" {
				d.RestartAnvil()
				w.crash(crash)
				w.crashed = "" // the next agent does not stop
			}
			reconcile := func() {
				w.noControl()
				if e := w.a.Reconcile(context.Background()); !errors.Is(e, errTransport) {
					t.Fatalf("Reconcile returned %v", e)
				}
			}
			reconcile()
			w.now = w.now.Add(closeSpacing)
			reconcile()
			for _, s := range append(d.Users(), usernames(d.hidden)...) {
				if strings.HasPrefix(s, at("a")) {
					t.Fatalf("a's session is open\n%s", w.logs.b.String())
				}
			}
			w.now = w.now.Add(kickSpacing)
			reconcile()
			if w.record().KickSet != "" || (d.stops > 0) != (crash != "") {
				t.Fatalf("%d stops, %+v\n%s", d.stops, w.record(), w.logs.b.String())
			}
		})
	}
}

func usernames(sessions []dovecotapi.Session) []string {
	var out []string
	for _, s := range sessions {
		out = append(out, s.Username)
	}
	return out
}

// TestKicksWhileGateStuck: with a stuck gate the Dovecot step does not run and
// the agent holds an older, healthy status. The kick pass asks Dovecot itself:
// anvil lost its table after that status, and the hidden session must end.
// What is expected comes from the fake Dovecot, not from the agent.
func TestKicksWhileGateStuck(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	w.revoke(0)
	w.serve()
	w.gate[EdgeGate] = false
	w.newG() // never completes
	d.RestartAnvil()
	_ = w.pass()
	if d.stops != 1 || len(d.hidden)+len(d.Users()) != 0 {
		t.Fatalf("%d stops, sessions %v, hidden %v", d.stops, d.Users(), d.hidden)
	}
	// The same with an anvil that is fine: a kick, no close.
	w.gate[EdgeGate] = true
	_ = w.pass()
	w.edge.load()
	_ = w.pass()
	d.Open(at("c"), "192.0.2.3")
	d.Open(at("b"), "192.0.2.2")
	w.revoke(2)
	w.serve()
	w.gate[EdgeGate] = false
	w.newG()
	_ = w.pass()
	w.wantOpen("a kick behind a stuck gate", "b")
	if d.stops != 1 {
		t.Fatalf("%d stops", d.stops)
	}
}

// TestKicksWhileSetChangeOpen: while a change of the Dovecot set is open the
// pass kicks, but it changes nothing in that record and sends no stop. With
// another anvil than the record's it is not confirmed.
func TestKicksWhileSetChangeOpen(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		t.Run(fmt.Sprint(restarted), func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			d.CloseAll()
			w.now = w.now.Add(reloadSpacing)
			w.newEdgeSet()
			w.revoke(0)
			d.hold = true // the reload is sent, not loaded
			w.newG()
			_ = w.pass()
			before := w.a.journal.State().Dovecot[EdgeDovecot]
			if before.Phase == PhaseObserved && before.FailedSet == 0 {
				t.Fatalf("no open change: %+v", before)
			}
			s := w.a.journal.State()
			before.Phase = PhaseReloadSent
			s.Dovecot[EdgeDovecot] = before
			must(t, w.a.journal.Update(s))
			d.Open(at("a"), "192.0.2.1")
			d.Open(at("b"), "192.0.2.2")
			if restarted {
				d.RestartAnvil()
				d.Open(at("a"), "192.0.2.1")
			}
			w.edge.load()
			must(t, w.a.kickPass(context.Background()))
			if len(d.kicks) != 1 || d.stops != 0 {
				t.Fatalf("kicks %v, %d stops", d.kicks, d.stops)
			}
			if after := w.a.journal.State().Dovecot[EdgeDovecot]; fmt.Sprint(after) != fmt.Sprint(before) {
				t.Fatalf("the Dovecot record changed: %+v, before %+v", after, before)
			}
			if confirmed := w.record().Pass1Through == w.g; confirmed == restarted {
				t.Fatalf("confirmed %v with anvil restarted %v", confirmed, restarted)
			}
		})
	}
}

// TestKickPassStops: a stop at every durable step of both passes. The result is
// the same as without one: the revoked user is out, the neighbour is not, and
// the set ends.
func TestKickPassStops(t *testing.T) {
	steps := []string{"edge-dovecot/revocation-kicked", "edge-replica/kicks-passed", "edge-replica/kicks-journaled", "edge-replica/kicks-written"}
	for _, step := range steps {
		for _, second := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s second=%v", step, second), func(t *testing.T) {
				w := kickWorld(t)
				d := w.dc[EdgeDovecot]
				w.revoke(0)
				w.serve()
				if second {
					w.pass0(nil)
					d.Open(at("a"), "192.0.2.1")
					w.now = w.now.Add(kickSpacing)
				} else if step == steps[2] || step == steps[3] {
					t.Skip("pass 1 does not write the set")
				}
				if second && step == steps[1] {
					// Pass 2 of one group with another in "next".
					w.revoke(2)
					w.serve()
				}
				w.crashAt = step
				_ = w.pass()
				if w.crashed == "" {
					t.Fatal("the step was not reached")
				}
				w.reopen()
				for range 4 {
					_ = w.pass()
					w.now = w.now.Add(kickSpacing)
				}
				w.wantOpen("after the stop", "b")
				w.wantDone("after the stop")
				if d.stops != 0 || w.logs.count("level=ERROR") != 0 {
					t.Fatalf("%d stops\n%s", d.stops, w.logs.b.String())
				}
			})
		}
	}
}

// TestKicksOverdue: a pass that stays unanswered makes the edge unhealthy after
// 5 minutes, whatever generations come and also across an agent restart. It is
// healthy again once the pass is confirmed.
func TestKicksOverdue(t *testing.T) {
	const step = 25 * time.Second
	for _, second := range []bool{false, true} {
		t.Run(fmt.Sprintf("second=%v", second), func(t *testing.T) {
			t.Parallel()
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.revoke(0)
			w.serve()
			limit := kickOverdue
			if second {
				w.pass0(nil)
				limit += kickSpacing
			}
			d.Open(at("a"), "192.0.2.1")
			d.kickErr = dovecotapi.ErrUnavailable
			begin, unhealthy := w.now, time.Duration(0)
			for i := 0; w.now.Before(begin.Add(limit + 2*reportInterval)); i++ {
				w.newG()
				_ = w.pass()
				w.edge.load()
				_ = w.pass()
				if r := w.control["edge"]; r.ErrorCode == "apply_failed" && unhealthy == 0 {
					unhealthy = w.now.Sub(begin)
				}
				w.now = w.now.Add(step)
				if i == 3 {
					w.reopen()
				}
			}
			if unhealthy < limit-step || unhealthy > limit+reportInterval {
				t.Fatalf("unhealthy after %v, want %v", unhealthy, limit)
			}
			if d.stops != 0 {
				t.Fatal("an unanswered kick closed the edge")
			}
			d.kickErr = nil
			for range 3 {
				w.now = w.now.Add(kickSpacing)
				_ = w.pass()
			}
			w.wantDone("answered")
			w.wantOpen("answered", "b")
		})
	}
}

// TestKickClockSetBack: a clock that goes back by an hour holds back neither
// pass 2 nor the overdue report by more than their own time.
func TestKickClockSetBack(t *testing.T) {
	for _, second := range []bool{true, false} {
		t.Run(fmt.Sprintf("second=%v", second), func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.revoke(0)
			w.serve()
			if !second {
				d.kickErr = dovecotapi.ErrUnavailable
			}
			_ = w.pass()
			w.now = w.now.Add(-time.Hour)
			_ = w.pass()
			r := w.record()
			if second {
				d.Open(at("a"), "192.0.2.1")
				w.now = w.now.Add(kickSpacing)
				_ = w.pass()
				if r.ClosingSince != w.now.Add(-kickSpacing).Unix() {
					t.Fatalf("the closing time stays in the future: %+v", r)
				}
				w.wantOpen("pass 2 after the clock went back", "b")
				return
			}
			w.now = w.now.Add(kickOverdue)
			_ = w.pass()
			if r := w.control["edge"]; r.ErrorCode != "apply_failed" {
				t.Fatalf("not overdue: %+v, record %+v", r, w.record())
			}
		})
	}
}

// TestLostKickSetWithoutNewG: the pass compares the file with the journal
// itself. A lost set ends every session without a new generation, also when the
// agent stops while it writes the new one.
func TestLostKickSetWithoutNewG(t *testing.T) {
	for _, crash := range []string{"", "edge-replica/kicks-journaled", "edge-replica/kicks-written"} {
		t.Run(crash, func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.revoke(0)
			w.serve()
			must(t, os.Remove(filepath.Join(w.cfg.JournalDir, kickSetFile)))
			if crash != "" {
				w.crash(crash)
			}
			w.pass0(nil)
			w.wantOpen("a lost set")
			w.now = w.now.Add(kickSpacing)
			w.pass0(nil)
			w.wantDone("a lost set")
			if d.stops != 0 || w.logs.count(kickSetLost) == 0 {
				t.Fatalf("%d stops\n%s", d.stops, w.logs.b.String())
			}
		})
	}
}

// TestLostBaselineKicksEveryUser: the entry for every user reaches sessions of
// users no set ever named, by kicks and without a close.
func TestLostBaselineKicksEveryUser(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	d.Open("other@example.net", "192.0.2.5")
	must(t, os.Remove(w.replicaPath()))
	w.serve()
	w.pass0(nil)
	w.wantOpen("every user")
	if d.stops != 0 {
		t.Fatal("a close for a kick that works")
	}
}

// TestKickPassRandom runs random sequences of changes, generations, stops at
// every step, lost files, API failures, anvil and Dovecot restarts, late logins
// and agent restarts with the real kick pass. The model knows with which
// password each session logged in. In the end no session is open whose password
// nuntius-edge no longer accepts, and the set is gone. The session of a user
// who never changed ends only with a cause. Sessions that anvil lost are not
// checked here: the agent cannot see an anvil restart before its first baseline
// of a Dovecot start. NUNTIUS_KICK_SEEDS raises the number of sequences.
func TestKickPassRandom(t *testing.T) {
	seeds := uint64(12)
	if s := os.Getenv("NUNTIUS_KICK_SEEDS"); s != "" {
		n, e := strconv.ParseUint(s, 10, 64)
		must(t, e)
		seeds = n
	}
	for seed := uint64(1); seed <= seeds; seed++ {
		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
			t.Parallel()
			randomKicks(t, seed)
		})
	}
}

func randomKicks(t *testing.T, seed uint64) {
	r := rand.New(rand.NewPCG(seed, 42)) // #nosec G404 -- a reproducible test.
	w := upWorld(t)
	d := w.dc[EdgeDovecot]
	locals := []string{"a", "b", "c", "d"}
	var (
		trace   []string
		changed = map[string]bool{} // users whose password ever changed
		all     bool                // something that may end every session
		nextIP  = 0
		login   = map[string]string{} // session's address: password it used
		hashes  = map[int64]map[string]string{}
		old     map[string]string // accepted before the served G, by this Dovecot
		stopped int
		oldEnd  time.Time // until when such a login may still connect
		closes  closeBound
	)
	d.newS = seed%2 == 0
	d.afterCall = func(call string) {
		if call == "stop" && d.stopErr == nil && !closes.add(w.now) {
			t.Errorf("too many forced closes: %v; trace %v", closes, trace)
		}
	}
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatalf("%s; trace %v\n%s", fmt.Sprintf(format, args...), trace, w.logs.b.String())
	}
	newG := func() {
		w.newG()
		m := map[string]string{}
		for _, b := range w.rows.Mailboxes {
			m[b.LocalPart] = b.PasswordHash
		}
		hashes[w.g] = m
	}
	change := func() {
		i := r.IntN(4)
		w.revoke(i)
		changed[locals[i]] = true
	}
	served := func() map[string]string { return hashes[int64(w.edge.applied)] } // #nosec G115 -- a test's small G.
	open := func(local string, accepted map[string]string) {
		if !d.up {
			return
		}
		nextIP++
		ip := fmt.Sprintf("198.51.%d.%d", nextIP/250, 1+nextIP%250)
		login[ip] = accepted[local]
		d.Open(at(local), ip)
	}
	load := func() {
		before, g := served(), w.edge.applied
		w.edge.load()
		if w.edge.applied != g {
			old, oldEnd = before, w.now.Add(2*loginProxyTimeout)
		}
	}
	reconnect := func() { // who has no session logs in as nuntius-edge allows
		for _, local := range locals {
			if !slices.ContainsFunc(d.Users(), func(s string) bool { return strings.HasPrefix(s, at(local)+" ") }) {
				open(local, served())
			}
		}
	}
	pass := func() {
		e := w.pass()
		if w.crashed != "" {
			trace = append(trace, "stopped at "+w.crashed)
			w.reopen()
		} else if e != nil && !errors.Is(e, ErrNotReady) {
			fail("the pass returned %v", e)
		}
		if w.crashed == "" {
			w.wantClosed(fmt.Sprint(trace))
			w.kicks()
		}
		for _, k := range d.kicks {
			for _, user := range k.users {
				if local, _, _ := strings.Cut(user, "@"); !changed[local] && !all {
					fail("%s is kicked and never changed", local)
				}
			}
		}
		if d.stops > 0 && !all {
			fail("a forced close without a cause")
		}
		if d.stops != stopped && !d.stopLost && d.stopErr == nil {
			old, stopped = nil, d.stops // no login in progress survives a stop
		}
		w.now = w.now.Add(5 * time.Second)
	}
	hashes[w.g] = map[string]string{}
	for _, b := range w.rows.Mailboxes {
		hashes[w.g][b.LocalPart] = b.PasswordHash
	}
	refused := &dovecotapi.CommandError{Type: "unknownMethod"}
	stops := append([]string{"edge-dovecot/revocation-kicked", "edge-replica/kicks-passed", "edge-dovecot/close_sent", "edge-dovecot/close-pointer", "edge-dovecot/stop-sent"}, replicaSteps...)
	events := []string{"change", "change", "change", "G", "stop", "stop", "agent restart", "edge", "edge", "edge", "late login", "late login", "time", "time", "wipe", "restore", "set lost", "unavailable", "refused", "answers", "answers", "anvil", "dovecot", "minutes", "no greeting", "no greeting", "greeting", "stop lost"}
	for range 70 {
		event := events[r.IntN(len(events))]
		trace = append(trace, event)
		switch event {
		case "change":
			change()
			newG()
		case "G":
			newG()
		case "stop":
			w.crashAt = stops[r.IntN(len(stops))]
			change()
			newG()
		case "agent restart":
			w.reopen()
		case "edge":
			load()
		case "late login":
			if old != nil && w.now.Before(oldEnd) {
				open(locals[r.IntN(4)], old)
			}
		case "time":
			w.now = w.now.Add(time.Duration(r.IntN(90)) * time.Second)
		case "wipe", "restore", "set lost":
			if r.IntN(4) > 0 {
				continue // rare, or every sequence ends every session
			}
			all = true
			switch event {
			case "wipe":
				removeAny(t, w.replicaPath())
			case "restore":
				replaceFile(t, w.cfg.Volumes[EdgeReplica], "replica.json", string(w.signed[1+r.Int64N(w.g)]), 0o400)
			case "set lost":
				removeAny(t, filepath.Join(w.cfg.JournalDir, kickSetFile))
			}
			newG()
		case "unavailable":
			for _, e := range []*error{&d.whoErr, &d.procErr, &d.kickErr} {
				if r.IntN(2) == 0 {
					*e = dovecotapi.ErrUnavailable
				}
			}
		case "refused":
			if r.IntN(3) > 0 {
				continue
			}
			all = true
			*[]*error{&d.whoErr, &d.procErr, &d.kickErr, &d.stopErr}[r.IntN(4)] = refused
		case "minutes":
			w.now = w.now.Add(time.Duration(5+r.IntN(30)) * time.Minute)
		case "no greeting":
			all = true
			d.greetErr = []error{dovecotapi.ErrUnavailable, dovecotapi.ErrProtocol}[r.IntN(2)]
		case "greeting":
			d.greetErr = nil
		case "stop lost":
			d.stopLost, d.outage = r.IntN(2) == 0, r.IntN(3)
		case "answers":
			d.whoErr, d.procErr, d.kickErr, d.stopErr = nil, nil, nil, nil
		case "anvil":
			if r.IntN(3) > 0 {
				continue
			}
			all = true
			d.RestartAnvil()
		case "dovecot":
			closes = nil
			d.Start()
			old = nil
		}
		pass()
		reconnect()
	}
	w.crashAt = ""
	d.whoErr, d.procErr, d.kickErr, d.stopErr, d.greetErr, d.stopLost = nil, nil, nil, nil, nil, false
	w.now = w.now.Add(closeRetry) // a refused stop is tried again after that
	reconnect()
	change()
	newG()
	pass()
	load()
	for _, local := range locals {
		open(local, old)
	}
	for range 5 {
		pass()
		w.now = w.now.Add(kickSpacing)
	}
	if w.record().KickSet != "" {
		fail("the set never ended: %v, %+v", w.kicks(), w.record())
	}
	for _, s := range d.sessions {
		local, _, _ := strings.Cut(s.Username, "@")
		if used := login[s.IP.String()]; used != served()[local] {
			fail("%s has a session with an old password", local)
		}
	}
}

func removeAny(t *testing.T, path string) {
	t.Helper()
	if e := os.Remove(path); e != nil && !errors.Is(e, fs.ErrNotExist) {
		must(t, e)
	}
}

// Every user of a full group is kicked by the one entry that stands for all.
func TestDueUsers(t *testing.T) {
	set := []kick{newKick(everyUser, 3), newKick(edgereplica.UserKeyOf(at("a")), 2), newKick(edgereplica.UserKeyOf(at("b")), 5)}
	slices.SortFunc(set, compareKicks)
	due := func(k kick) (dueKick, bool) { return dueKick{k, false}, k.generation() <= 3 }
	var sessions []dovecotapi.Session
	for _, name := range []string{at("a"), at("a"), at("b"), at("c"), "C@example.test"} {
		sessions = append(sessions, dovecotapi.Session{Username: name})
	}
	a := &Agent{}
	users, unknown := a.dueUsers(sessions, set, due)
	if got := slices.Sorted(maps.Keys(users)); !unknown || !slices.Equal(got, []string{at("a"), at("b"), at("c")}) || len(users[at("a")]) != 2 {
		t.Fatalf("%v, unknown %v", users, unknown)
	}
	// Only what was answered for that user, G and pass is left out.
	a.kicks.answered = map[dueKick]bool{{newKick(edgereplica.UserKeyOf(at("b")), 3), false}: true, {newKick(edgereplica.UserKeyOf(at("c")), 3), true}: true}
	users, _ = a.dueUsers(sessions, set, due)
	if got := slices.Sorted(maps.Keys(users)); !slices.Equal(got, []string{at("a"), at("c")}) {
		t.Fatalf("%v", got)
	}
}

// TestPassOneEndsOnlyServed: a confirmed pass 1 counts only for the G that
// nuntius-edge serves. b's change is on the volume but not served, so b can
// still log in with the old password: it waits for its own pass 1, however late
// nuntius-edge takes the new G.
func TestPassOneEndsOnlyServed(t *testing.T) {
	w := kickWorld(t)
	d := w.dc[EdgeDovecot]
	w.revoke(0)
	w.serve() // a's change is served
	d.kickErr = dovecotapi.ErrUnavailable
	w.revoke(1)
	w.next() // b's change is on the volume; the kick of a got no answer
	d.kickErr = nil
	w.pass0(ErrNotReady)
	w.wantOpen("a's change is served, b's is not", "b")
	if r := w.record(); r.Pass1Through != w.g-1 {
		t.Fatalf("pass 1 counts for G%d, nuntius-edge serves G%d", r.Pass1Through, w.g-1)
	}
	for range 3 {
		w.now = w.now.Add(kickSpacing)
		_ = w.pass()
	}
	d.Open(at("b"), "192.0.2.2") // nuntius-edge still accepts the old password
	w.edge.load()
	_ = w.pass()
	w.wantOpen("b's change is served")
	w.now = w.now.Add(kickSpacing)
	_ = w.pass()
	w.wantDone("both passes of b")
	if d.stops != 0 {
		t.Fatalf("%d stops", d.stops)
	}
}

// TestResumedCloseEndsOnlyServed: the agent stops during a forced close. The
// next one proves the close, but b's change is not served yet: b can still log
// in with the old password and waits for its own passes.
func TestResumedCloseEndsOnlyServed(t *testing.T) {
	for _, step := range []string{"edge-dovecot/close_sent", "edge-dovecot/close-pointer", "edge-dovecot/stop-sent"} {
		t.Run(step, func(t *testing.T) {
			w := kickWorld(t)
			d := w.dc[EdgeDovecot]
			w.revoke(0)
			w.serve()
			d.whoErr = dovecotapi.ErrUnavailable
			w.revoke(1)
			w.next() // on the volume; nuntius-edge still serves a's change
			d.whoErr = nil
			d.RestartAnvil()
			w.crash(step)
			w.crashed = ""
			for range 3 {
				w.now = w.now.Add(closeSpacing)
				_ = w.pass()
			}
			if d.stops == 0 || w.a.journal.State().Dovecot[EdgeDovecot].Phase != PhaseObserved || len(d.hidden) != 0 {
				t.Fatalf("the close is not done: %d stops, hidden %v", d.stops, d.hidden)
			}
			d.Open(at("b"), "192.0.2.2") // the old password is still accepted
			w.edge.load()
			_ = w.pass()
			w.wantOpen("b's change is served")
			w.now = w.now.Add(kickSpacing)
			_ = w.pass()
			w.now = w.now.Add(kickSpacing)
			_ = w.pass()
			w.wantDone("both passes of b")
		})
	}
}
