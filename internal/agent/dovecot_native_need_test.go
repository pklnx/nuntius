package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
	"github.com/pklnx/nuntius/internal/testwait"
)

// needPhase are the phases of part 4b (pklnx/nuntius#40): need reloads, the
// forced close and SIGKILLs of the agent.
//
// Signals: the agent kills only itself (killSelf). Anvil is killed by the
// script, on request, by the pid processStatus listed (killAnvil).
//
//	NUNTIUS_APPLY_POINT  the kill phases' point
func (n *native) needPhase(phase string) {
	t := n.t
	point := os.Getenv("NUNTIUS_APPLY_POINT")
	switch phase {
	case "hold":
		n.hold()
	case "edge-up": // after a Docker restart: another S than the journal's
		n.until("the edge's greeting", func() bool {
			g, err := n.a.greeting(context.Background(), EdgeDovecot)
			if err == nil && g.Start == n.rec(EdgeDovecot).Start {
				t.Fatal("a Docker restart kept S")
			}
			return err == nil
		})
	case "late-reload": // N5b
		before, pids := n.pointer(EdgeDovecot), n.loginPIDs()
		p := n.rec(EdgeDovecot)
		api := n.a.opt.DovecotAPI
		n.a.opt.DovecotAPI = func(v Volume, key string) (DovecotAPI, error) {
			c, err := api(v, key)
			return lostReload{c}, err
		}
		must(t, n.step(EdgeDovecot, "n5b"))
		r := n.rec(EdgeDovecot)
		if r.Phase != PhaseObserved || r.Set != p.Set || r.FailedSet == 0 || !bytes.Equal(n.pointer(EdgeDovecot), before) {
			t.Fatalf("a reload that did not arrive was not rolled back: %+v", r)
		}
		// Now it arrives: Dovecot loads the restored pointer, a new
		// generation under the previous marker and the same S.
		n.a.opt.DovecotAPI = api
		c, err := n.a.dovecotAPI(EdgeDovecot, n.pointerKey(EdgeDovecot))
		must(t, err)
		must(t, c.Reload(context.Background()))
		n.until("a new generation", func() bool {
			now := n.loginPIDs()
			return len(now) > 0 && !slices.ContainsFunc(now, func(p int) bool { return slices.Contains(pids, p) })
		})
		must(t, n.step(EdgeDovecot, "n5b"))
		g, err := n.a.greeting(context.Background(), EdgeDovecot)
		if err != nil || g.Marker != p.Marker || g.Start != p.Start || !bytes.Equal(n.pointer(EdgeDovecot), before) || n.a.DovecotStatus(EdgeDovecot).Code != DovecotApplyFailed {
			t.Fatalf("after the late reload: greeting %+v (%v), status %+v", g, err, n.a.DovecotStatus(EdgeDovecot))
		}
		// The refused set stays until the next set write: its reload could
		// still have arrived before the rollback (late acceptance).
		if _, err := os.Stat(filepath.Join(n.dir(EdgeDovecot), "sets", strconv.FormatUint(r.FailedSet, 10))); err != nil {
			t.Fatalf("the refused set is gone: %v", err)
		}
	case "anvil-before-reload": // N5c
		n.untilNoOld()
		before, p := n.pointer(EdgeDovecot), n.rec(EdgeDovecot)
		n.a.hook = func(v Volume, step string) error {
			if v == EdgeDovecot && step == PhasePointerWritten {
				n.killAnvil()
			}
			return nil
		}
		must(t, n.step(EdgeDovecot, "n5c"))
		if r := n.rec(EdgeDovecot); r.Phase != PhaseObserved || r.Set != p.Set || r.FailedSet != 0 || !bytes.Equal(n.pointer(EdgeDovecot), before) || n.a.DovecotStatus(EdgeDovecot).Cause != causeAnvilRestarted {
			t.Fatalf("anvil restarted after the pointer write: %+v %+v", r, n.a.DovecotStatus(EdgeDovecot))
		}
		n.reloads(0)
	case "refused-after-deferral": // N5c, the next G
		p, before := n.rec(EdgeDovecot), n.pointer(EdgeDovecot)
		n.a.hook = func(v Volume, step string) error {
			if step == PhasePointerWritten {
				return n.removeFromSet(v, n.rec(v).Set, "client.pem")
			}
			return nil
		}
		must(t, n.step(EdgeDovecot, "n5c-bad"))
		if r := n.rec(EdgeDovecot); r.Set != p.Set || r.FailedSet == 0 || !bytes.Equal(n.pointer(EdgeDovecot), before) {
			t.Fatalf("not rolled back to the last observed set: %+v, was %+v", r, p)
		}
		n.reloads(1)
	case "need": // N10
		n.need()
	case "close": // N12
		n.close()
	case "close-kick": // N12, anvil restarts between the kicks and the snapshot
		n.closeLate("kicked", 0)
	case "close-remnant": // N12, anvil restarts between the snapshot and the reload
		n.closeLate(PhaseReloadSent, 1)
	case "close-refused": // N12, the allowlist without stop
		s := n.edgeSession("a@example.test")
		must(t, n.step(EdgeDovecot, "n12r-a"))
		n.observed(EdgeDovecot, 0)
		n.killAnvil()
		before, p := n.pointer(EdgeDovecot), n.rec(EdgeDovecot)
		n.revoke("n12r-a")
		must(t, n.step(EdgeDovecot, "n12r-b"))
		st, r := n.a.DovecotStatus(EdgeDovecot), n.rec(EdgeDovecot)
		if st.Healthy || st.Code != DovecotApplyFailed || st.Cause != causeCloseRefused || r.Phase != PhaseObserved || r.Set != p.Set || !bytes.Equal(n.pointer(EdgeDovecot), before) {
			t.Fatalf("a refused stop: %+v %+v", r, st)
		}
		n.reloads(1)
		if r := s.cmd("NOOP"); !strings.HasPrefix(r, "a OK") {
			t.Fatalf("the old session after the refused stop: %s", r)
		}
		s.logout()
	case "kill-migration": // N6: SIGKILL after the first unlink of a flat file
		// No hook sits inside the migration, so the test makes that state:
		// migrateFlat removes nuntius.conf first and journals nothing.
		n.flat()
		must(t, os.WriteFile(filepath.Join(n.state, "flat"), nil, 0o600))
		must(t, os.Remove(filepath.Join(n.dir(EdgeDovecot), "nuntius.conf")))
		n.killSelf("the first flat file is gone")
	case "kill-prepare": // the holder's session becomes an old one
		must(t, n.step(EdgeDovecot, point+"-a"))
		n.observed(EdgeDovecot, 0)
		n.reloads(1)
	case "kill": // N6: SIGKILL of the agent at the point
		n.revoke(point + "-a")
		n.killAt(point)
		err := n.step(EdgeDovecot, point+"-b")
		t.Fatalf("not killed at %s: %v, calls %v", point, err, n.calls)
	case "kill-resume":
		n.revoke(point + "-a")
		must(t, n.step(EdgeDovecot, point+"-b"))
		n.observed(EdgeDovecot, 0)
		if n.done == 0 || n.reloadCount() > 1 || slices.Contains(n.calls, "stop") {
			t.Fatalf("resumed after %s: done %d, calls %v", point, n.done, n.calls)
		}
		n.holder("closed")
		n.untilNoOld()
	case "close-prepare":
		must(t, n.step(EdgeDovecot, point+"-a"))
		n.observed(EdgeDovecot, 0)
		n.killAnvil()
	case "close-resume":
		n.revoke(point + "-a")
		// A stop that was never sent is judged to have had no effect; the
		// next step is another minute later and closes again.
		n.until("the forced close is proven", func() bool {
			if _, err := n.a.greeting(context.Background(), EdgeDovecot); err != nil {
				return false // still down
			}
			must(t, n.step(EdgeDovecot, point+"-b"))
			return n.a.DovecotStatus(EdgeDovecot).Code == DovecotApplied
		})
		n.observed(EdgeDovecot, 0)
		stops := 0
		for _, c := range n.calls {
			if c == "stop" {
				stops++
			}
		}
		if stops > 1 || (point == "close-before" && stops != 1) || n.reloadCount() != 0 {
			t.Fatalf("resumed after %s: calls %v", point, n.calls)
		}
		n.holder("closed")
		s := n.edgeSession("b@example.test")
		n.selected(s, "a new session after the resumed close")
		s.logout()
		n.untilNoOld()
	default:
		t.Fatalf("unknown phase %q", phase)
	}
}

// lostReload takes a reload without sending it.
type lostReload struct{ DovecotAPI }

func (lostReload) Reload(context.Context) error { return dovecotapi.ErrUnavailable }

func (n *native) reloadCount() int64 { return n.n.Load() }

// need is N10: a renewal waits for an old-generation session; the loaded
// leaf's revocation makes it a need. The old pairs are kicked right before
// the reload; the same user's session from the holder's address and another
// user's current session survive.
func (n *native) need() {
	t := n.t
	old := []*imapConn{n.edgeSession("a@example.test"), n.edgeSession("b@example.test")}
	must(t, n.step(EdgeDovecot, "n10-a"))
	n.observed(EdgeDovecot, 0)
	current := n.edgeSession("c@example.test")
	n.ask("hold") // a@example.test from another address, the current generation
	must(t, n.step(EdgeDovecot, "n10-b"))
	if st := n.a.DovecotStatus(EdgeDovecot); st.Code != DovecotDeferred {
		t.Fatalf("the renewal did not wait: %+v", st)
	}
	n.reloads(1)
	replaced := n.loginPIDs()

	// The kicked clients reconnect at once. Where they land is recorded,
	// not asserted.
	var wg sync.WaitGroup
	again := make([]*imapConn, len(old))
	for i, s := range old {
		wg.Go(func() {
			if !closedByPeer(s) {
				return
			}
			again[i] = n.reconnect([]string{"a@example.test", "b@example.test"}[i])
		})
	}
	n.revoke("n10-a")
	from := len(n.calls)
	must(t, n.step(EdgeDovecot, "n10-b"))
	n.observed(EdgeDovecot, 0)
	n.reloads(2)
	wg.Wait()
	for i := range old {
		if again[i] == nil {
			t.Fatalf("old session %d was not kicked", i)
		}
	}
	calls := n.calls[from:]
	at := slices.Index(calls, "reload")
	if at < 2 || calls[at-1] != "processStatus" || calls[at-2] != "proxyKick" || slices.Contains(calls, "stop") {
		t.Fatalf("the kick is not right before the reload: %v", calls)
	}
	if r := current.cmd("NOOP"); !strings.HasPrefix(r, "a OK") {
		t.Fatalf("another user's current session: %s", r)
	}
	st := n.classify()
	self, err := netip.ParseAddrPort(current.c.LocalAddr().String())
	must(t, err)
	before := 0
	for _, s := range st.old {
		if !slices.Contains(replaced, s.PID) {
			t.Fatalf("a remnant of an older generation: %+v", s)
		}
		if s.Username != "c@example.test" && s.IP == self.Addr().Unmap() {
			before++
		}
	}
	fmt.Printf("RECORD N10 immediate reconnects: %d into the replaced generation, %d into the new one\n", before, len(old)-before)
	n.holder("alive")
	for _, s := range append(again, current) {
		s.logout()
	}
	n.untilNoOld()
}

// close is N12: sessions of two generations that an anvil restart hid from
// who, then a need: one container restart, no reload.
func (n *native) close() {
	t := n.t
	sessions := []*imapConn{n.edgeSession("a@example.test")}
	must(t, n.step(EdgeDovecot, "n12-a"))
	n.observed(EdgeDovecot, 0)
	sessions = append(sessions, n.edgeSession("b@example.test"))
	for _, s := range sessions {
		n.selected(s, "a session before the close")
	}
	n.killAnvil()
	restarts, err := strconv.Atoi(n.ask("restarts"))
	must(t, err)
	if got := n.ask("store-conns"); got != "2" {
		t.Fatalf("the store holds %s connections before the close, want 2", got)
	}
	n.revoke("n12-a")
	must(t, n.step(EdgeDovecot, "n12-b"))
	n.observed(EdgeDovecot, 0)
	if st := n.a.DovecotStatus(EdgeDovecot); !st.Healthy {
		t.Fatalf("not healthy after the close: %+v", st)
	}
	// The proof that needs no new S: the API socket refuses or is gone while
	// the container restarts.
	if r := n.rec(EdgeDovecot); r.CloseAt == 0 || n.a.dovecot[EdgeDovecot].closeDown != r.CloseAt {
		t.Fatalf("no outage of the API socket seen: %+v", r)
	}
	n.reloads(1)
	for i, s := range sessions {
		if !closedByPeer(s) {
			t.Fatalf("session %d survived the forced close", i)
		}
	}
	if slices.Contains(n.calls, "proxyKick") && !slices.Contains(n.calls, "stop") {
		t.Fatalf("calls %v", n.calls)
	}
	n.until("the store's connections from the edge to end", func() bool { return n.ask("store-conns") == "0" })
	if got := n.ask("restarts"); got != strconv.Itoa(restarts+1) {
		t.Fatalf("container restarts %d → %s, want one", restarts, got)
	}
	s := n.edgeSession("a@example.test")
	n.selected(s, "a new session after the close")
	s.logout()
	must(t, n.step(EdgeDovecot, "n12-c")) // a normal reload works again
	n.observed(EdgeDovecot, 0)
	n.reloads(2)
	n.untilNoOld()
}

// closeLate is a need reload whose anvil restarts at the step: the forced
// close replaces the reload, or follows it when it was already on its way.
func (n *native) closeLate(step string, reloads int64) {
	t := n.t
	name := "n12-" + step
	old := n.edgeSession("a@example.test")
	must(t, n.step(EdgeDovecot, name+"-a"))
	n.observed(EdgeDovecot, 0)
	n.reloads(1)
	current := n.edgeSession("b@example.test")
	n.selected(current, "a session of the loaded generation")
	restarts, err := strconv.Atoi(n.ask("restarts"))
	must(t, err)
	n.revoke(name + "-a")
	n.a.hook = func(v Volume, at string) error {
		if v == EdgeDovecot && at == step {
			n.killAnvil()
		}
		return nil
	}
	loaded, done := n.rec(EdgeDovecot).Set, n.done
	must(t, n.step(EdgeDovecot, name+"-b"))
	n.a.hook = nil
	n.observed(EdgeDovecot, loaded+1)
	n.reloads(1 + reloads)
	if st := n.a.DovecotStatus(EdgeDovecot); !st.Healthy || n.done != done+1 || !slices.Contains(n.calls, "stop") {
		t.Fatalf("after the close: %+v, done %d, calls %v", st, n.done-done, n.calls)
	}
	if !closedByPeer(old) || !closedByPeer(current) {
		t.Fatal("a session survived the forced close")
	}
	if got := n.ask("restarts"); got != strconv.Itoa(restarts+1) {
		t.Fatalf("container restarts %d → %s, want one", restarts, got)
	}
	must(t, n.step(EdgeDovecot, name+"-c")) // a normal reload works again
	n.observed(EdgeDovecot, 0)
	n.reloads(2 + reloads)
	n.untilNoOld()
}

// closedByPeer reads the session until the server ends it; false if it does not
// within testwait.Limit. The wait starts here: the deadline from the login may
// have passed during a slow restart of the container, and then a read fails
// without a look at the connection.
func closedByPeer(s *imapConn) bool {
	_ = s.c.SetDeadline(time.Now().Add(testwait.Limit(s.t)))
	for {
		if _, err := s.r.ReadString('\n'); err != nil {
			_ = s.c.Close()
			if errors.Is(err, io.EOF) || errors.Is(err, unix.ECONNRESET) {
				return true
			}
			s.t.Logf("the session did not end: %v", err)
			return false
		}
	}
}

// shortWait makes testwait.Limit short for a wait that must run out.
type shortWait struct{ testing.TB }

func (shortWait) Deadline() (time.Time, bool) { return time.Now().Add(time.Second), true }

// TestClosedByPeer: a session whose own deadline has passed is still looked at,
// and one that the server keeps open does not count as closed.
func TestClosedByPeer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer func() { _ = ln.Close() }()
	for ends, tb := range map[bool]testing.TB{true: t, false: shortWait{t}} {
		c, err := net.Dial("tcp", ln.Addr().String())
		must(t, err)
		server, err := ln.Accept()
		must(t, err)
		if ends {
			must(t, server.Close())
		}
		must(t, c.SetDeadline(time.Now().Add(-time.Second)))
		if got := closedByPeer(&imapConn{tb, c, bufio.NewReader(c)}); got != ends {
			t.Errorf("the server ended the session: %v, closedByPeer: %v", ends, got)
		}
		_ = server.Close()
	}
}

// reconnect logs in again; right after a reload a login may fail for some
// seconds (dovecot-reload.md).
func (n *native) reconnect(user string) *imapConn {
	deadline := time.Now().Add(testwait.Limit(n.t))
	for time.Now().Before(deadline) {
		c, err := n.tryDial(EdgeDovecot)
		if err != nil {
			continue
		}
		if _, err = fmt.Fprintf(c.c, "a LOGIN %q %q\r\n", user, n.pass); err != nil {
			continue
		}
		for {
			l, err := c.r.ReadString('\n')
			if err != nil || strings.HasPrefix(l, "a NO") || strings.HasPrefix(l, "a BAD") {
				_ = c.c.Close()
				break
			}
			if strings.HasPrefix(l, "a OK") {
				return c
			}
		}
	}
	return nil
}

func (n *native) classify() sessionState {
	n.t.Helper()
	api, err := n.a.dovecotAPI(EdgeDovecot, n.pointerKey(EdgeDovecot))
	must(n.t, err)
	var st sessionState
	// Right after a reload Dovecot may reset a connection to its API.
	n.until("the session state", func() bool {
		st, err = (&apply{a: n.a, v: EdgeDovecot, api: api}).classifySessions(context.Background(), "")
		must(n.t, err)
		return st.err == nil
	})
	return st
}

func (n *native) loginPIDs() []int { return n.processes().logins }

func (n *native) processes() procState {
	n.t.Helper()
	api, err := n.a.dovecotAPI(EdgeDovecot, n.pointerKey(EdgeDovecot))
	must(n.t, err)
	var st procState
	n.until("the processes", func() bool {
		st, err = (&apply{a: n.a, v: EdgeDovecot, api: api}).processes(context.Background(), "")
		must(n.t, err)
		return st.err == nil
	})
	return st
}

// revoke makes G's store-client list name the leaves of the given steps. The
// store gate keeps its own list, so only the need signal sees it.
func (n *native) revoke(names ...string) {
	n.t.Helper()
	var rev []pki.Revoked
	now := time.Now()
	for _, name := range names {
		c := n.leaf(name).cert
		rev = append(rev, pki.Revoked{Serial: c.SerialNumber, NotAfter: c.NotAfter, RevokedAt: now, Reason: pki.ReasonCessationOfOperation})
	}
	client := n.anchor(pki.AnchorStoreClient)
	raw, err := pki.CreateCRL(client, 2, rev, now)
	must(n.t, err)
	list, err := pki.VerifyCRL(raw, client.Cert, nil, now)
	must(n.t, err)
	n.needs = &needInput{service: n.anchor(pki.AnchorService).Cert, issuer: client.Cert, list: list}
}

// list is an empty store-client list for buildEdgeSet.
func (n *native) list() []byte {
	n.t.Helper()
	raw, err := pki.CreateCRL(n.anchor(pki.AnchorStoreClient), 1, nil, time.Now())
	must(n.t, err)
	return raw
}

// until polls a state nobody signals; each round is at least one request.
func (n *native) until(what string, ok func() bool) {
	n.t.Helper()
	deadline := time.Now().Add(testwait.Limit(n.t))
	for !ok() {
		if time.Now().After(deadline) {
			n.t.Fatalf("waited in vain: %s", what)
		}
	}
}

// ask sends one request to the script through the state directory and returns
// its answer.
func (n *native) ask(request string) string {
	n.t.Helper()
	ack := filepath.Join(n.state, "ack")
	must(n.t, os.WriteFile(filepath.Join(n.state, "req.tmp"), []byte(request+"\n"), 0o600))
	must(n.t, os.Rename(filepath.Join(n.state, "req.tmp"), filepath.Join(n.state, "req")))
	raw := n.waitFile(ack)
	must(n.t, os.Remove(ack))
	if answer, ok := strings.CutPrefix(raw, "ok "); ok {
		return answer
	}
	n.t.Fatalf("%s: %s", request, raw)
	return ""
}

func (n *native) waitFile(path string) string {
	n.t.Helper()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	deadline := time.Now().Add(testwait.Limit(n.t))
	for {
		raw, err := os.ReadFile(path)
		if err == nil {
			return strings.TrimSpace(string(raw))
		}
		if time.Now().After(deadline) {
			n.t.Fatalf("no %s", filepath.Base(path))
		}
		<-tick.C
	}
}

// killAnvil asks the script to SIGKILL anvil by the pid processStatus lists
// now, inside the fixture's edge container, and waits for its successor.
func (n *native) killAnvil() {
	n.t.Helper()
	pid := n.processes().anvil
	n.ask("anvil " + strconv.Itoa(pid))
	api, err := n.a.dovecotAPI(EdgeDovecot, n.pointerKey(EdgeDovecot))
	must(n.t, err)
	n.until("a new anvil", func() bool {
		procs, err := api.ProcessStatus(context.Background(), []string{anvilService})
		return err == nil && len(procs) == 1 && procs[0].PID != pid
	})
}

// hold is the holder container: one session from another address, held until
// a phase asks for its end.
func (n *native) hold() {
	s := n.edgeSession("a@example.test")
	n.selected(s, "the held session")
	must(n.t, s.c.SetDeadline(time.Now().Add(5*time.Minute)))
	must(n.t, os.WriteFile(filepath.Join(n.state, "hold.ready"), nil, 0o600))
	check := filepath.Join(n.state, "hold.check")
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for deadline := time.Now().Add(5 * time.Minute); time.Now().Before(deadline); <-tick.C {
		if _, err := os.Stat(check); err == nil {
			break
		}
	}
	result := "closed"
	if _, err := fmt.Fprint(s.c, "a NOOP\r\n"); err == nil {
		for {
			l, err := s.r.ReadString('\n')
			if err != nil {
				break
			}
			if strings.HasPrefix(l, "a OK") {
				result = "alive"
				break
			}
		}
	}
	_ = s.c.Close()
	must(n.t, os.WriteFile(filepath.Join(n.state, "hold.tmp"), []byte(result), 0o600))
	must(n.t, os.Rename(filepath.Join(n.state, "hold.tmp"), filepath.Join(n.state, "hold.result")))
}

// holder ends the holder and checks what became of its session.
func (n *native) holder(want string) {
	n.t.Helper()
	must(n.t, os.WriteFile(filepath.Join(n.state, "hold.check"), nil, 0o600))
	if got := n.waitFile(filepath.Join(n.state, "hold.result")); got != want {
		n.t.Fatalf("the held session is %s, want %s", got, want)
	}
	for _, name := range []string{"hold.ready", "hold.check", "hold.result"} {
		must(n.t, os.Remove(filepath.Join(n.state, name)))
	}
}

// killSelf ends this agent process with SIGKILL: nothing deferred runs. It
// signals no other process. As pid 1 it could not (the container has an init).
func (n *native) killSelf(point string) {
	pid := os.Getpid()
	if pid == 1 {
		panic("the agent is pid 1: SIGKILL would be ignored")
	}
	fmt.Printf("SIGKILL at %s\n", point)
	_ = unix.Kill(pid, unix.SIGKILL)
	select {}
}

// partialSet writes what a kill during the second file of the next edge set
// leaves: a complete client.pem and the empty temporary file of trust.pem.
func (n *native) partialSet(m dovecotset.Material) {
	n.t.Helper()
	vol, err := dovecotset.Open(n.dir(EdgeDovecot), dovecotset.Edge)
	must(n.t, err)
	defer func() { _ = vol.Close() }()
	have, err := vol.Sets()
	must(n.t, err)
	dir, err := privatefile.OpenDovecot(n.dir(EdgeDovecot))
	must(n.t, err)
	defer func() { _ = dir.Close() }()
	sets, err := dir.Sub("sets")
	must(n.t, err)
	defer func() { _ = sets.Close() }()
	name := strconv.FormatUint(slices.Max(have)+1, 10)
	must(n.t, sets.Mkdir(name))
	set, err := sets.Sub(name)
	must(n.t, err)
	defer func() { _ = set.Close() }()
	must(n.t, set.Write("client.pem", m.ClientPEM, 0o440))
	must(n.t, set.Write("trust.pem.tmp", nil, 0o440))
}

// killAt arms the kill of one point of the crash table.
func (n *native) killAt(point string) {
	n.t.Helper()
	hook := func(want string) {
		n.a.hook = func(v Volume, step string) error {
			if v == EdgeDovecot && step == want {
				n.killSelf(point)
			}
			return nil
		}
	}
	switch point {
	case "partial-set": // no hook sits inside the write, so the test makes its state
		m, _ := n.material(EdgeDovecot, point+"-b")
		n.a.hook = func(v Volume, step string) error {
			if v == EdgeDovecot && step == "pruned" {
				n.partialSet(m)
				n.killSelf(point)
			}
			return nil
		}
	case "set-written", "pointer-renamed", "kicked":
		hook(point)
	case "journal-set-written":
		hook(PhaseSetWritten)
	case "journal-pointer-written":
		hook(PhasePointerWritten)
	case "reload-unsent": // reload_sent journaled, the request not sent
		n.before = func(c string) {
			if c == "reload" {
				n.killSelf(point)
			}
		}
	case "reload-delivered":
		n.after = func(c string) {
			if c == "reload" {
				n.killSelf(point)
			}
		}
	case "remnant": // the who after the reload
		n.before = func(c string) {
			if c == "who" && slices.Contains(n.calls, "reload") {
				n.killSelf(point)
			}
		}
	case "before-promotion":
		hook(PhaseObserved)
	case "close-before":
		hook(PhaseCloseSent)
	case "close-after":
		hook("stop-sent")
	case "close-outage": // Dovecot was seen down
		n.a.opt.Greeting = func(ctx context.Context, v Volume) (dovecotapi.Greeting, error) {
			g, err := n.realGreeting(ctx, v)
			if errors.Is(err, dovecotapi.ErrUnavailable) && slices.Contains(n.calls, "stop") {
				n.killSelf(point)
			}
			return g, err
		}
	default:
		n.t.Fatalf("unknown point %q", point)
	}
}

func (n *native) realGreeting(ctx context.Context, v Volume) (dovecotapi.Greeting, error) {
	a := &Agent{cfg: n.a.cfg}
	return a.greeting(ctx, v)
}
