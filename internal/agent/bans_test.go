package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/banlist"
	"github.com/pklnx/nuntius/internal/edge"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testwait"
)

// bansEdge is one server with the role edge: its agent and the real
// nuntius-edge, which share the volume of the replica and the status socket.
type bansEdge struct {
	t    *testing.T
	a    *Agent
	auth string
	log  *logBuffer
	n    int
	// The agent's Run waits in virtual time (bansChain.step).
	waits chan time.Duration
	wake  chan struct{}
	due   time.Duration
	last  time.Duration
}

// bansChain is control with its database, the real gates and two edges.
type bansChain struct {
	*producerFixture
	one, two *bansEdge
	now      time.Duration
	base     int64
	down     atomic.Bool // control cannot be reached
}

func newBansChain(t *testing.T) *bansChain {
	t.Helper()
	f := newProducerFixture(t)
	c := &bansChain{producerFixture: f, base: f.clock.seconds.Load()}
	opt := f.a.opt
	away := func(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, network, address string) (net.Conn, error) {
			if c.down.Load() {
				return nil, errors.New("control is away")
			}
			return dial(ctx, network, address)
		}
	}
	f.a.transport.dial = away(opt.Dial)
	f.provision()
	c.one = c.edge(t, f.a)

	cfg := configFixture(t, []string{"edge"})
	cfg.Name, cfg.EdgeGateIP = "server-two", "10.2.0.21"
	token, e := join.AddServer(f.ctx, f.st, f.kr.Anchor(pki.AnchorService).Cert, cfg.Name, cfg.Roles, join.DefaultTTL, f.clock.Now())
	must(t, e)
	must(t, f.st.ConfigureServer(f.ctx, cfg.Name, store.DesiredConfig{Mesh: cfg.Mesh, EdgePrivate: cfg.Private, EdgeIPv4: netip.MustParseAddr(cfg.EdgeGateIP)}))
	cfg.TokenFile = filepath.Join(ownDir(t), "token")
	must(t, os.WriteFile(cfg.TokenFile, []byte(token.String()), 0600))
	dc := newFakeDovecot(cfg.Volumes[EdgeDovecot], dovecotRole(EdgeDovecot))
	opt.DovecotAPI = func(v Volume, key string) (DovecotAPI, error) { return dc.API(v, key) }
	opt.Greeting = dc.Greeting
	const gateTwo = Volume("edge-gate of server-two")
	local := loopback(t)
	f.startGate(gateTwo, gate.Config{Role: gate.RoleEdge, Private: []netip.Addr{local}, Control: f.control, MeshNet: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), cfg.Mesh[0]}, Dir: cfg.Volumes[EdgeGate], StatusDir: cfg.Status[EdgeGate], MaxConns: 32})
	f.waitGate(gateTwo, false)
	opt.Dial = away(func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, netip.AddrPortFrom(local, netip.MustParseAddrPort(address).Port()).String())
	})
	opt.Observe = func(ctx context.Context, path string) (gate.Status, error) {
		for end := time.Now().Add(testwait.Limit(t)); ; {
			n, e := gatebundle.ReadGeneration(cfg.Volumes[EdgeGate])
			st, se := readGateStatus(ctx, path)
			if e == nil && se == nil && st.Ready && st.AppliedGeneration != nil && *st.AppliedGeneration == n || time.Now().After(end) || ctx.Err() != nil {
				return st, se
			}
		}
	}
	b, e := Open(cfg, opt)
	must(t, e)
	t.Cleanup(func() { _ = b.Close() })
	must(t, b.transport.bootstrap(f.ctx))
	must(t, b.openJournal())
	must(t, b.ensureCertificates(f.ctx))
	f.publish()
	for _, a := range []*Agent{f.a, b} {
		if e := a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
			t.Fatalf("publish: %v", e)
		}
	}
	c.two = c.edge(t, b)
	return c
}

// edge starts nuntius-edge on the volumes of a.
func (c *bansChain) edge(t *testing.T, a *Agent) *bansEdge {
	t.Helper()
	sockets := func() string { p := ownDir(t); must(t, os.Chmod(p, 0750)); return p }
	e := &bansEdge{t: t, a: a, auth: filepath.Join(sockets(), "auth.sock"), log: &logBuffer{}, waits: make(chan time.Duration), wake: make(chan struct{})}
	log := slog.New(slog.NewTextHandler(e.log, nil))
	a.cfg.Status[EdgeReplica] = ownDir(t)
	a.opt.Log, a.opt.Jitter = log, func() time.Duration { return 500 * time.Millisecond }
	a.opt.Wait = func(ctx context.Context, d time.Duration) error {
		select {
		case e.waits <- d:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-e.wake:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	replica := a.cfg.Volumes[EdgeReplica]
	cfg := edge.Config{ReplicaDir: replica, IdentityFile: filepath.Join(replica, "identity.json"), EdgeGateIP: a.cfg.EdgeGateIP, AuthSocket: e.auth, MapSocket: filepath.Join(sockets(), "maps.sock"),
		StatusSocket: filepath.Join(a.cfg.Status[EdgeReplica], "status.sock"), HealthListen: "127.0.0.1:0"}
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- edge.Run(c.ctx, cfg, edge.Options{Log: log, Clock: replicaClock{c.clock}, AnyGroup: true, Ready: func(net.Addr) { close(ready) }})
	}()
	t.Cleanup(func() {
		c.cancel()
		select {
		case e := <-done:
			must(t, e)
		case <-time.After(testwait.Limit(t)):
			t.Error("nuntius-edge did not stop")
		}
	})
	select {
	case <-ready:
	case e := <-done:
		t.Fatalf("nuntius-edge: %v", e)
	}
	// Each question is a request of its own, so this is no busy loop.
	for end := time.Now().Add(testwait.Limit(t)); ; {
		st, err := readEdgeStatus(c.ctx, a.cfg.Status[EdgeReplica])
		if err == nil && st.Ready {
			return e
		}
		if time.Now().After(end) {
			files, _ := os.ReadDir(replica)
			t.Fatalf("nuntius-edge has no replica: %+v, %v, files %v", st, err, files)
		}
	}
}

// login asks as edge Dovecot does and returns the verdict.
func (e *bansEdge) login(from, user string) string {
	e.t.Helper()
	e.n++
	password := base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "%s-%d", bansPassword, e.n))
	body := fmt.Sprintf(`{"version":1,"user":%q,"protocol":%q,"password_b64":%q}`, user, []string{"imap", "pop3", "smtp"}[e.n%3], password)
	ctx, cancel := context.WithTimeout(e.t.Context(), testwait.Limit(e.t))
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://nuntius-edge.invalid/v1/auth", strings.NewReader(body))
	must(e.t, err)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Nuntius-Client", from)
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", e.auth)
	}}
	resp, err := tr.RoundTrip(r)
	must(e.t, err)
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	must(e.t, err)
	var answer struct {
		Verdict string `json:"verdict"`
	}
	must(e.t, json.Unmarshal(b, &answer))
	return answer.Verdict
}

const (
	bansUser     = "somebody@example.test"
	bansPassword = "tried" // the start of each password
)

func (e *bansEdge) wants(what, from string, banned bool) {
	e.t.Helper()
	want := "auth_failed"
	if banned {
		want = "tempfail"
	}
	if got := e.login(from, bansUser); got != want {
		e.t.Fatalf("%s: %s from %s, want %s", what, got, from, want)
	}
}

// guess tries ten different wrong logins.
func (e *bansEdge) guess(from string) {
	e.t.Helper()
	for range banlist.MinGuesses {
		if got := e.login(from, bansUser); got != "auth_failed" {
			e.t.Fatalf("a guess from %s: %s", from, got)
		}
	}
	e.wants("after ten guesses", from, true)
}

// pass is one pass of an agent, outside Run.
func (c *bansChain) pass(e *bansEdge) {
	c.t.Helper()
	if err := e.a.Reconcile(c.ctx); err != nil && !errors.Is(err, ErrNotReady) {
		c.t.Fatal(err)
	}
}

// set moves the clock of all to the virtual time.
func (c *bansChain) set(now time.Duration) {
	c.now = now
	c.clock.seconds.Store(c.base + int64(now/time.Second))
}

// slept takes the wait that the agent of e began.
func (c *bansChain) slept(e *bansEdge) {
	c.t.Helper()
	select {
	case e.last = <-e.waits:
		e.due = c.now + e.last
	case <-time.After(testwait.Limit(c.t)):
		c.t.Fatal("an agent does not end its pass")
	}
}

// step runs the next pass that is due and returns whose it was.
func (c *bansChain) step() *bansEdge {
	c.t.Helper()
	next := c.one
	if c.two.due < c.one.due {
		next = c.two
	}
	c.set(next.due)
	next.wake <- struct{}{}
	c.slept(next)
	return next
}

// An attack at the first edge: the second one refuses the address too, after the
// next pass of both. Through the real edges, agents, gates, control and database.
func TestBansReachTheOtherEdge(t *testing.T) {
	t.Parallel()
	const attacker, office = "198.51.100.7", "203.0.113.9"
	c := newBansChain(t)
	c.one.guess(attacker)
	c.two.wants("before the passes", attacker, false)
	c.pass(c.one)
	c.two.wants("before its own pass", attacker, false)
	c.pass(c.two)
	c.two.wants("after both passes", attacker, true)
	c.one.wants("after both passes", attacker, true)
	c.two.wants("another address", "198.51.100.8", false)

	list, err := c.st.ListBans(c.ctx, false, c.clock.Now())
	must(t, err)
	if len(list) != 1 || list[0].Edge != "server-one" || list[0].Network.String() != attacker+"/32" {
		t.Fatalf("bans in control: %+v", list)
	}
	// The operator removes it: over at both, also where it began.
	must(t, c.st.RemoveBan(c.ctx, netip.MustParsePrefix(attacker+"/32"), c.clock.Now()))
	c.pass(c.one)
	c.pass(c.two)
	c.one.wants("after the removal", attacker, false)
	c.two.wants("after the removal", attacker, false)

	// An office that is never banned, from the next publication on.
	c.two.guess(office)
	c.pass(c.two)
	c.pass(c.one)
	c.one.wants("the office", office, true)
	_, err = c.st.AllowNetwork(c.ctx, netip.MustParsePrefix("203.0.113.0/24"), c.clock.Now())
	must(t, err)
	c.publish()
	c.pass(c.one)
	c.pass(c.two)
	for _, e := range []*bansEdge{c.one, c.two} {
		e.wants("an allowed office", office, false)
	}

	// Nothing names a user or a password; the address is where it is needed.
	var rows string
	must(t, c.st.PublicationTransaction(c.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		return tx.Tx.QueryRow(ctx, `SELECT (SELECT string_agg(b::text, ' ') FROM bans b) || (SELECT string_agg(a::text, ' ') FROM audit_log a)`).Scan(&rows)
	}))
	for name, text := range map[string]string{"the database": rows, "the log of the first server": c.one.log.text()} {
		if strings.Contains(text, "somebody") || strings.Contains(text, bansPassword) || !strings.Contains(text, attacker) {
			t.Errorf("%s names a user or a password, or no address:\n%s", name, text)
		}
	}
}

// Without control each edge goes on alone. The worst case after it: both agents
// wait a full minute, the second one passes just before the first, and other
// parts of their passes still fail, so they go on waiting a minute.
func TestBansAfterAnOutage(t *testing.T) {
	t.Parallel()
	const early, late = "198.51.100.7", "198.51.100.8"
	c := newBansChain(t)
	c.one.guess(early)
	c.pass(c.one)
	c.pass(c.two)
	c.two.wants("before the outage", early, true)

	// Control has no publication for the new state, so passes fail to the end.
	_, err := c.st.CreateGroup(c.ctx, "waits")
	must(t, err)
	c.down.Store(true)
	ctx, cancel := context.WithCancel(c.ctx)
	var agents sync.WaitGroup
	defer agents.Wait()
	defer cancel()
	run := func(e *bansEdge) {
		agents.Go(func() {
			if err := e.a.Run(ctx); err != nil {
				t.Error(err)
			}
		})
		c.slept(e)
	}
	run(c.two)
	c.set(c.now + time.Second)
	run(c.one)
	for c.one.last < time.Minute || c.two.last < time.Minute {
		c.step()
	}
	c.one.guess(late)
	c.one.wants("the known list goes on without control", early, true)
	c.two.wants("the known list goes on without control", early, true)
	for range 4 {
		c.step()
	}
	c.two.wants("without control", late, false)

	// Control is back when the first agent has just begun to wait.
	for c.step() != c.one {
	}
	c.down.Store(false)
	back := c.now
	order := []*bansEdge{}
	for c.two.login(late, bansUser) == "auth_failed" {
		if c.now-back > 3*time.Minute {
			t.Fatal("not at the second edge after three minutes")
		}
		order = append(order, c.step())
	}
	if !slices.Equal(order, []*bansEdge{c.two, c.one, c.two}) {
		t.Errorf("%d passes, want second, first, second", len(order))
	}
	// The passes themselves take no time here, but up to some seconds each in
	// life: a little more than two minutes.
	if took := c.now - back; took <= time.Minute || took > 2*time.Minute {
		t.Errorf("at the second edge after %v, want more than one and at most two minutes", took)
	}
	list, err := c.st.ListBans(c.ctx, false, c.clock.Now())
	must(t, err)
	for _, b := range list {
		if b.Network.String() == late+"/32" && b.Ends.Sub(b.Started) != banlist.First {
			t.Errorf("a ban from the outage lasts %v", b.Ends.Sub(b.Started))
		}
	}
	// The ban counts from its start at the first edge, not from the report.
	c.set(c.now + time.Hour)
	c.two.wants("an hour later", late, false)
	c.one.wants("an hour later", late, false)
	if n := c.one.log.count(bansNoControl); n != 1 {
		t.Errorf("%d lines about the outage, want 1:\n%s", n, c.one.log.text())
	}
	if n := c.one.log.count("shares them with control again"); n != 1 {
		t.Errorf("%d lines about its end, want 1", n)
	}
}

// A nuntius-edge that does not know bans, gives wrong ones, does not take the
// list or does not run: the pass goes on, and each cause is logged once.
func TestBansWithAnotherEdge(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	logs := &logBuffer{}
	f.a.opt.Log = slog.New(slog.NewTextHandler(logs, nil))
	dir := ownDir(t)
	f.a.cfg.Status[EdgeReplica] = dir
	var get, put atomic.Pointer[string] // the answers; nil is 400
	var asked atomic.Int64
	mux := http.NewServeMux()
	answer := func(p *atomic.Pointer[string]) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			asked.Add(1)
			if s := p.Load(); s != nil {
				_, _ = io.WriteString(w, *s)
				return
			}
			http.Error(w, "request_refused", http.StatusBadRequest)
		}
	}
	mux.HandleFunc("GET /bans", answer(&get))
	mux.HandleFunc("PUT /bans", answer(&put))
	pass := func(what string, requests int64, line string) {
		t.Helper()
		asked.Store(0)
		before := logs.count("bans: ")
		for range 2 {
			f.a.bansPass(f.ctx)
		}
		if got := asked.Load(); got != 2*requests {
			t.Errorf("%s: %d requests to nuntius-edge, want %d", what, got, 2*requests)
		}
		if got, all := logs.count(line), logs.count("bans: ")-before; line != "" && (got != 1 || all != 1) || line == "" && all != 0 {
			t.Errorf("%s: %d lines with %q, %d in all:\n%s", what, got, line, all, logs.text())
		}
	}
	pass("not running", 0, "")

	ln, err := net.Listen("unix", filepath.Join(dir, "status.sock"))
	must(t, err)
	must(t, os.Chmod(filepath.Join(dir, "status.sock"), 0600))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	pass("an edge from before the bans", 1, bansOldEdge)
	if err := f.a.Reconcile(f.ctx); err != nil && !errors.Is(err, ErrNotReady) {
		t.Errorf("the pass beside it: %v", err)
	}
	wrong := `{"version":1,"bans":[{"id":"x","network":"192.0.2.1/32","protocol":"imap","guesses":10,"age_seconds":0}]}`
	get.Store(&wrong)
	pass("a wrong list", 1, bansBadEdge)
	none := `{"version":1,"bans":[]}`
	get.Store(&none)
	pass("the list is not taken", 2, bansNotTaken)
	ok := `{"version":1}`
	put.Store(&ok)
	pass("all is well", 2, "shares them with control again")
	f.a.transport.dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("away") }
	pass("without control", 1, bansNoControl)
	f.a.cfg.Roles = []string{"store"}
	pass("without the role edge", 0, "")
}
