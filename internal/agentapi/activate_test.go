package agentapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/proxyproto"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

const (
	noAttempt   = "no attempt"
	activated   = ""
	fixtureGate = "edge-one.store.nuntius.internal"
)

// activationFixture is a joining, configured and published store server
// edge-one, and an API whose pool is the production one, except that its lock
// timeout and the activation's limit are the test's hang guard.
type activationFixture struct {
	*fixture
	t       *testing.T
	causes  chan string
	log     *logLines
	counter uint64
}

type logLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// take returns the lines since the last call.
func (l *logLines) take(t *testing.T) []map[string]any {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for d := json.NewDecoder(&l.buf); ; {
		var line map[string]any
		if err := d.Decode(&line); errors.Is(err, io.EOF) {
			l.buf.Reset()
			return out
		} else if err != nil {
			t.Fatal(err)
		}
		delete(line, "time")
		out = append(out, line)
	}
}

func newActivation(t *testing.T) *activationFixture {
	t.Helper()
	a := &activationFixture{fixture: newFixture(t), t: t, causes: make(chan string, 1), log: &logLines{}}
	a.s.Store = a.pool(testwait.Limit(t))
	a.s.Log = slog.New(slog.NewJSONHandler(a.log, nil))
	a.s.activateLimit = testwait.Limit(t)
	a.s.activation.after = func(cause string) { a.causes <- cause }
	return a
}

// pool is serve's pool of the agent API with its own lock timeout.
func (a *activationFixture) pool(lockTimeout time.Duration) *store.Store {
	a.t.Helper()
	st, err := store.Open(context.Background(), a.sql.Config().ConnString(), store.WithMaxConnections(4), store.WithLockTimeout(lockTimeout), store.WithAuditActor("agent-api"))
	must(a.t, err)
	a.t.Cleanup(st.Close)
	return st
}

func (a *activationFixture) conn() *pgx.Conn {
	a.t.Helper()
	c, err := pgx.Connect(context.Background(), a.sql.Config().ConnString())
	must(a.t, err)
	a.t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func (a *activationFixture) exec(q string, args ...any) {
	a.t.Helper()
	_, err := a.sql.Exec(context.Background(), q, args...)
	must(a.t, err)
}

func (a *activationFixture) publish() {
	a.t.Helper()
	wrote, err := a.p.Publish(context.Background(), a.now())
	must(a.t, err)
	if !wrote {
		a.t.Fatal("nothing to publish")
	}
}

// newG changes the source and publishes it.
func (a *activationFixture) newG(name string) {
	a.t.Helper()
	_, err := a.st.CreateGroup(context.Background(), name)
	must(a.t, err)
	a.publish()
}

// report is the healthy report of a role at the current publication.
func (a *activationFixture) report(kind string, components ...string) agentprotocol.StatusRequest {
	a.t.Helper()
	g := a.counts(a.t)[1]
	r, b := a.dial(a.t, true, a.leaf).request("GET", fmt.Sprintf("/agent/v1/bundles/%s?generation=%d", kind, g), "", "")
	status(a.t, r, 200, b)
	sum := sha256.Sum256(b)
	digest := hex.EncodeToString(sum[:])
	a.counter++
	rep := agentprotocol.StatusRequest{Version: 1, Generation: g, RoleDigest: agentprotocol.RoleDigest{Kind: kind, SHA256: digest}, Healthy: true}
	for _, name := range components {
		applied := g
		rep.Components = append(rep.Components, agentprotocol.Component{Name: name, Written: g, Applied: &applied, Counter: a.counter, SHA256: digest, Healthy: true})
	}
	return rep
}

func (a *activationFixture) healthy() agentprotocol.StatusRequest {
	a.t.Helper()
	return a.report("store", "store-gate", "dovecot")
}

type outcome struct {
	cause string
	err   error
}

// post sends rep on a connection of its own and gives that connection to
// opened first. The report must be accepted, whatever the activation does.
func (a *activationFixture) post(rep agentprotocol.StatusRequest, opened func(net.Conn)) error {
	raw, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	c, err := net.DialTimeout("tcp", a.agent.String(), testwait.Limit(a.t))
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(testwait.Limit(a.t))); err != nil {
		return err
	}
	if opened != nil {
		opened(c)
	}
	h, err := proxyproto.Encode(proxyproto.Header{Source: netip.MustParseAddrPort("203.0.113.1:1234"), Destination: netip.MustParseAddrPort("192.0.2.1:7400"), LeafDER: a.leaf.Raw})
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(c, "%sPOST /agent/v1/status HTTP/1.1\r\nHost: control.nuntius.internal\r\nNuntius-Agent-Release: dev\r\nNuntius-Agent-Schema: 1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", h, len(raw), raw); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if want := fmt.Sprintf(`{"version":1,"accepted_generation":%d,"desired_generation":%d}`, rep.Generation, rep.Generation); resp.StatusCode != 200 || string(body) != want {
		return fmt.Errorf("status %d %s, want 200 %s", resp.StatusCode, body, want)
	}
	return nil
}

// start posts rep; the function it returns waits for the answer and gives the
// cause of the attempt.
func (a *activationFixture) start(rep agentprotocol.StatusRequest) func() string {
	done := make(chan outcome, 1)
	go func() {
		err := a.post(rep, nil)
		select {
		case cause := <-a.causes:
			done <- outcome{cause, err}
		default:
			done <- outcome{noAttempt, err}
		}
	}()
	return func() string {
		a.t.Helper()
		select {
		case o := <-done:
			must(a.t, o.err)
			return o.cause
		case <-time.After(testwait.Limit(a.t)):
			a.t.Fatal("the status request was not answered")
			return ""
		}
	}
}

// checkLog compares the one log line of an attempt, with all its attributes.
func (a *activationFixture) checkLog(cause string, g int64) {
	a.t.Helper()
	lines := a.log.take(a.t)
	if cause == noAttempt {
		if len(lines) != 0 {
			a.t.Errorf("log without an attempt: %v", lines)
		}
		return
	}
	want := map[string]any{"level": "INFO", "msg": "store activated", "server": "edge-one", "gate": fixtureGate, "generation": float64(g)}
	if cause != activated {
		want["msg"], want["cause"] = "store not activated", cause
		if slices.Contains([]string{"component_missing", "store_limit", "store_rows", "no_route", "forbidden", "failed"}, cause) {
			want["level"] = "WARN"
		}
	}
	if len(lines) != 1 || !maps.Equal(lines[0], want) {
		a.t.Errorf("log %v, want %v", lines, want)
	}
}

// expect sends rep and checks the outcome, its log line and the store's state.
func (a *activationFixture) expect(rep agentprotocol.StatusRequest, cause string) {
	a.t.Helper()
	a.finish(a.start(rep), rep, cause)
}

func (a *activationFixture) finish(wait func() string, rep agentprotocol.StatusRequest, cause string) {
	a.t.Helper()
	if got := wait(); got != cause {
		a.t.Errorf("cause %q, want %q", got, cause)
	}
	a.checkLog(cause, rep.Generation)
	if cause == activated {
		a.wantState(store.StoreActive)
	} else if cause != store.ActivationAlreadyActive && cause != noAttempt {
		a.wantState(store.StoreJoining)
	}
}

func (a *activationFixture) wantState(want string) {
	a.t.Helper()
	var got string
	must(a.t, a.sql.QueryRow(context.Background(), `SELECT state FROM stores WHERE gate_name=$1`, fixtureGate).Scan(&got))
	if got != want {
		a.t.Errorf("store is %s, want %s", got, want)
	}
}

// snapshot is the content of every table but the reports and goose's.
func (a *activationFixture) snapshot() map[string]string {
	a.t.Helper()
	ctx := context.Background()
	rows, err := a.sql.Query(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' AND table_name NOT IN ('goose_db_version','agent_status','agent_component_status')`)
	must(a.t, err)
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	must(a.t, err)
	out := map[string]string{}
	for _, name := range names {
		var s string
		must(a.t, a.sql.QueryRow(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]')::text FROM `+pgx.Identifier{name}.Sanitize()+` r`).Scan(&s))
		out[name] = s
	}
	if len(out) < 10 {
		a.t.Fatalf("only %d tables", len(out))
	}
	return out
}

func changedTables(before, after map[string]string) []string {
	var out []string
	for name := range after {
		if before[name] != after[name] {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func (a *activationFixture) wantUnchanged(before map[string]string) {
	a.t.Helper()
	if got := changedTables(before, a.snapshot()); len(got) != 0 {
		a.t.Errorf("changed tables %v", got)
	}
}

// routes are the remotes of the published egress routes.
func (a *activationFixture) routes() string {
	a.t.Helper()
	pub, err := a.p.Current(context.Background())
	must(a.t, err)
	raw, err := pub.Routes(a.p.Mesh)
	must(a.t, err)
	return string(raw)
}

func (a *activationFixture) begin(c *pgx.Conn) pgx.Tx {
	a.t.Helper()
	tx, err := c.Begin(context.Background())
	must(a.t, err)
	a.t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}

func txExec(t *testing.T, tx pgx.Tx, q string, args ...any) {
	t.Helper()
	_, err := tx.Exec(context.Background(), q, args...)
	must(t, err)
}

func (a *activationFixture) remove() error {
	_, err := pki.RevokeServer(context.Background(), a.st, a.keys, "edge-one", a.now())
	return err
}

// background runs fn and returns its result once.
func background(fn func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	return done
}

func result(t *testing.T, what string, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(testwait.Limit(t)):
		t.Fatalf("%s did not end", what)
		return nil
	}
}

func signalled(t *testing.T, what string, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(testwait.Limit(t)):
		t.Fatalf("%s did not happen", what)
	}
}

func waitAdvisory(t *testing.T, obs *pgx.Conn, what string, class int32) {
	t.Helper()
	storetest.WaitFor(t, obs, nil, what, storetest.AdvisoryWaitQuery, int64(class))
}

const lockAdvisory = `SELECT pg_advisory_xact_lock($1,0)`

// Test 1: the healthy report activates the store and writes exactly its state,
// one audit row and one revision, with one notification. The next publication
// has the route.
func TestActivationWritesStateAuditAndRevision(t *testing.T) {
	a := newActivation(t)
	ctx := context.Background()
	rep := a.healthy()
	if strings.Contains(a.routes(), fixtureGate) {
		t.Fatal("a joining store has a route")
	}
	listener := a.conn()
	_, err := listener.Exec(ctx, `LISTEN nuntius_desired_state`)
	must(t, err)
	before, counts := a.snapshot(), a.counts(t)
	a.expect(rep, activated)
	after := a.snapshot()
	if got, want := changedTables(before, after), []string{"audit_log", "desired_state_head", "stores"}; !slices.Equal(got, want) {
		t.Fatalf("changed tables %v, want %v", got, want)
	}
	if want := strings.Replace(before["stores"], `"state": "joining"`, `"state": "active"`, 1); after["stores"] != want {
		t.Errorf("stores %s, want %s", after["stores"], want)
	}
	if got := a.counts(t); got != [3]int64{counts[0] + 1, counts[1], counts[2] + 1} {
		t.Errorf("revision, G and audit rows %v -> %v", counts, got)
	}
	var actor, action, object, details string
	must(t, a.sql.QueryRow(ctx, `SELECT actor,action,object,details::text FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&actor, &action, &object, &details))
	if want := `{"server": "edge-one", "generation": 1}`; actor != "agent-api" || action != "store.activate" || object != fixtureGate || details != want {
		t.Errorf("audit %s %s %s %s", actor, action, object, details)
	}
	a.exec(`NOTIFY nuntius_desired_state, 'end'`)
	notifications := 0
	for wait, cancel := context.WithTimeout(ctx, testwait.Limit(t)); ; {
		defer cancel()
		n, err := listener.WaitForNotification(wait)
		must(t, err)
		if n.Payload == "end" {
			break
		}
		notifications++
	}
	if notifications != 1 {
		t.Errorf("%d notifications, want 1", notifications)
	}
	a.publish()
	if routes := a.routes(); !strings.Contains(routes, `"remote":"10.8.0.30:7143","store":"`+fixtureGate+`"`) {
		t.Errorf("published routes %s", routes)
	}
}

// Test 2: the reports of an active store write nothing but the observation.
func TestActiveStoreReportsWriteNothing(t *testing.T) {
	a := newActivation(t)
	a.expect(a.healthy(), activated)
	a.publish()
	before := a.snapshot()
	rep := a.healthy()
	for range 2 {
		a.expect(rep, noAttempt)
	}
	a.expect(a.healthy(), noAttempt)
	a.wantUnchanged(before)
	a.wantState(store.StoreActive)
}

// Test 3: a report that is not healthy, or of another role, is no attempt. A
// healthy report needs both components, at the published G.
func TestActivationNeedsBothComponents(t *testing.T) {
	t.Run("no attempt", func(t *testing.T) {
		a := newActivation(t)
		before := a.snapshot()
		a.expect(a.report("edge", "edge", "edge-gate"), noAttempt)
		rep := a.healthy()
		rep.Healthy, rep.ErrorCode, rep.Components[1].Healthy = false, "not_ready", false
		a.expect(rep, noAttempt)
		a.wantState(store.StoreJoining)
		a.wantUnchanged(before)
	})
	for _, only := range []string{"store-gate", "dovecot"} {
		t.Run("only "+only, func(t *testing.T) {
			a := newActivation(t)
			before := a.snapshot()
			a.expect(a.report("store", only), store.ActivationComponentMissing)
			a.wantUnchanged(before)
			a.expect(a.healthy(), activated)
		})
	}
	a := newActivation(t)
	a.newG("second-g")
	before := a.snapshot()
	for name, change := range map[string]string{
		"written behind": "written_generation=1,applied_generation=1",
		"applied behind": "applied_generation=1",
		"applied absent": "applied_generation=NULL",
		"not healthy":    "healthy=false",
	} {
		for _, component := range []string{"store-gate", "dovecot"} {
			t.Run(name+" "+component, func(t *testing.T) {
				a.t = t
				a.s.activation.before = func() {
					a.exec(`UPDATE agent_component_status SET `+change+` WHERE server_id=$1 AND component=$2`, a.sid, component)
				}
				a.expect(a.healthy(), store.ActivationComponentMissing)
				a.wantUnchanged(before)
			})
		}
	}
}

// Test 3b: the certificate and the role are checked again under the locks.
func TestActivationAuthorizesAgain(t *testing.T) {
	for name, change := range map[string]func(*activationFixture){
		"removed":               func(a *activationFixture) { must(a.t, a.remove()) },
		"removed and published": func(a *activationFixture) { must(a.t, a.remove()); a.publish() },
		// The database refuses this change while the server has a store; the
		// session setting turns its triggers off.
		"role lost": func(a *activationFixture) {
			a.exec(`SET session_replication_role=replica`)
			a.exec(`UPDATE servers SET roles='{edge}' WHERE id=$1`, a.sid)
			a.exec(`RESET session_replication_role`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := newActivation(t)
			var before map[string]string
			a.s.activation.before = func() { change(a); before = a.snapshot() }
			a.expect(a.healthy(), causeForbidden)
			a.wantUnchanged(before)
		})
	}
}

// Test 3c: a store without a route, and a server without exactly one store.
func TestActivationNeedsOneRoutableStore(t *testing.T) {
	for _, tc := range []struct{ name, change, cause string }{
		{"no address", `UPDATE stores SET gate_ipv4=NULL,gate_ipv6=NULL WHERE server_id=$1`, store.ActivationNoRoute},
		{"no port", `UPDATE stores SET egress_port=NULL WHERE server_id=$1`, store.ActivationNoRoute},
		{"two stores", `INSERT INTO stores(server_id,gate_name) VALUES($1,'second.store.nuntius.internal')`, store.ActivationStoreRows},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newActivation(t)
			a.s.activation.before = func() { a.exec(tc.change, a.sid) }
			a.expect(a.healthy(), tc.cause)
		})
	}
}

// Test 3d: a joined store server without a configured store cannot report, so
// there is nothing to activate.
func TestUnconfiguredStoreServerCannotReport(t *testing.T) {
	a := newActivation(t)
	_, leaf := a.joined(t, "store-two", []string{"store"})
	a.publish()
	rep := a.healthy()
	raw, err := json.Marshal(rep)
	must(t, err)
	r, b := a.dial(t, true, leaf).request("POST", "/agent/v1/status", string(raw), "")
	status(t, r, 503, b)
	var rows int
	must(t, a.sql.QueryRow(context.Background(), `SELECT count(*) FROM agent_status`).Scan(&rows))
	if string(b) != `{"error":"configuration_incomplete"}`+"\n" || rows != 0 || len(a.causes) != 0 {
		t.Errorf("answer %s, %d status rows, %d attempts", b, rows, len(a.causes))
	}
}

// Test 4 (N3a): the publication moved on after the report.
func TestActivationAfterNewerPublication(t *testing.T) {
	a := newActivation(t)
	a.s.activation.before = func() { a.newG("second-g") }
	a.expect(a.healthy(), store.ActivationNotHealthy)
	a.s.activation.before = nil
	a.expect(a.healthy(), activated)
}

// Test 5 (N3b): the generation is read after the desired-state lock.
func TestActivationReadsGenerationUnderLock(t *testing.T) {
	a := newActivation(t)
	rep := a.healthy()
	tx := a.begin(a.conn())
	txExec(t, tx, lockAdvisory, store.LockClassDesiredState)
	wait := a.start(rep)
	waitAdvisory(t, a.sql, "activation waiting for 9801", store.LockClassDesiredState)
	txExec(t, tx, `UPDATE desired_state_head SET generation=generation+1`)
	must(t, tx.Commit(context.Background()))
	a.finish(wait, rep, store.ActivationNotHealthy)
}

// Test 6 (N3c): the activation does not render the publication under the lock.
func TestActivationDoesNotRender(t *testing.T) {
	a := newActivation(t)
	a.s.activation.before = func() {
		a.exec(`UPDATE desired_state_publication SET source='garbage',public_material='garbage'`)
	}
	a.expect(a.healthy(), activated)
}

// Test 7: the source changed, so the healthy report is about another address.
func TestActivationAfterAddressChange(t *testing.T) {
	a := newActivation(t)
	a.s.activation.before = func() {
		must(t, a.st.ConfigureServer(context.Background(), "edge-one", store.DesiredConfig{StoreIPv4: netip.MustParseAddr("10.8.0.31"), Mesh: a.p.Mesh}))
	}
	a.expect(a.healthy(), store.ActivationNotCurrent)
	a.s.activation.before = nil
	a.publish()
	a.expect(a.healthy(), activated)
	a.publish()
	if routes := a.routes(); !strings.Contains(routes, "10.8.0.31:7143") || strings.Contains(routes, "10.8.0.30") {
		t.Errorf("published routes %s", routes)
	}
}

// Test 8: a later unhealthy report that holds the servers row counts.
func TestActivationReadsReportAfterServerLock(t *testing.T) {
	a := newActivation(t)
	rep := a.healthy()
	var tx pgx.Tx
	held := make(chan struct{})
	a.s.activation.before = func() {
		tx = a.begin(a.conn())
		txExec(t, tx, `SELECT id FROM servers WHERE id=$1 FOR UPDATE`, a.sid)
		txExec(t, tx, `UPDATE agent_status SET healthy=false,error_code='not_ready' WHERE server_id=$1`, a.sid)
		close(held)
	}
	wait := a.start(rep)
	signalled(t, "the report's commit", held)
	storetest.WaitFor(t, a.sql, nil, "activation waiting for the servers row", storetest.LockWaitQuery)
	must(t, tx.Commit(context.Background()))
	a.finish(wait, rep, store.ActivationNotHealthy)
}

// Test 9: a store that became active while the activation waited for its row.
func TestActivationOfStoreActivatedMeanwhile(t *testing.T) {
	a := newActivation(t)
	rep := a.healthy()
	var tx pgx.Tx
	held := make(chan struct{})
	a.s.activation.before = func() {
		tx = a.begin(a.conn())
		txExec(t, tx, `UPDATE stores SET state='active' WHERE server_id=$1`, a.sid)
		close(held)
	}
	counts := a.counts(t)
	wait := a.start(rep)
	signalled(t, "the report's commit", held)
	storetest.WaitFor(t, a.sql, nil, "activation waiting for the stores row", storetest.LockWaitQuery)
	must(t, tx.Commit(context.Background()))
	a.finish(wait, rep, store.ActivationAlreadyActive)
	if got := a.counts(t); got != counts {
		t.Errorf("revision, G and audit rows %v -> %v", counts, got)
	}
}

// Test 10: `server remove` against the report and the activation, in three
// orders. Neither side meets a deadlock or a lock timeout.
func TestActivationAndServerRemove(t *testing.T) {
	t.Run("removal waits for the report", func(t *testing.T) {
		a := newActivation(t)
		obs := a.conn()
		var removed <-chan error
		a.s.activation.afterObserve = func() {
			removed = background(a.remove)
			storetest.WaitFor(t, obs, removed, "removal waiting for the servers row", storetest.LockWaitQuery)
		}
		a.expect(a.healthy(), causeForbidden)
		must(t, result(t, "server remove", removed))
	})
	t.Run("removal waits for the activation", func(t *testing.T) {
		a := newActivation(t)
		obs := a.conn()
		var removed <-chan error
		a.s.activation.inside = func(context.Context) {
			removed = background(a.remove)
			storetest.WaitFor(t, obs, removed, "removal waiting for 9801", storetest.AdvisoryWaitQuery, int64(store.LockClassDesiredState))
		}
		a.expect(a.healthy(), activated)
		must(t, result(t, "server remove", removed))
		a.publish()
		if strings.Contains(a.routes(), fixtureGate) {
			t.Error("a removed store has a route")
		}
	})
	t.Run("activation waits for the removal", func(t *testing.T) {
		a := newActivation(t)
		obs := a.conn()
		rep := a.healthy()
		var tx pgx.Tx
		var removed <-chan error
		held := make(chan struct{})
		a.s.activation.before = func() {
			tx = a.begin(a.conn())
			txExec(t, tx, lockAdvisory, store.LockClassCRL)
			removed = background(a.remove)
			waitAdvisory(t, obs, "removal waiting for the CRL lock", store.LockClassCRL)
			close(held)
		}
		wait := a.start(rep)
		signalled(t, "the removal", held)
		waitAdvisory(t, a.sql, "activation waiting for 9801", store.LockClassDesiredState)
		must(t, tx.Commit(context.Background()))
		a.finish(wait, rep, causeForbidden)
		must(t, result(t, "server remove", removed))
	})
}

// addMailbox adds a mailbox of the group and domain made by withDomain.
func (a *activationFixture) addMailbox(name string) error {
	_, err := a.st.AddMailbox(context.Background(), store.AddMailboxRequest{Address: store.Address{LocalPart: name, Domain: "example.org"}, PasswordHash: "{SSHA256}" + strings.Repeat("A", 48)})
	return err
}

func (a *activationFixture) withDomain() {
	a.t.Helper()
	_, err := a.st.CreateGroup(context.Background(), "customer")
	must(a.t, err)
	_, err = a.st.CreateDomain(context.Background(), "example.org", "customer")
	must(a.t, err)
	a.publish()
}

// Test 11: a publication and `mailbox add`, each before and after.
func TestActivationAgainstPublicationAndMailbox(t *testing.T) {
	// due publishes the clean source again, as the daily renewal does.
	due := func(a *activationFixture) func() error {
		a.clock.Add(int64(pki.ReissueAge / time.Second))
		return func() error {
			wrote, err := a.p.Publish(context.Background(), a.now())
			if err == nil && !wrote {
				err = errors.New("nothing published")
			}
			return err
		}
	}
	t.Run("publication first", func(t *testing.T) {
		a := newActivation(t)
		obs := a.conn()
		rep := a.healthy()
		var tx pgx.Tx
		var published <-chan error
		held := make(chan struct{})
		a.s.activation.before = func() {
			tx = a.begin(a.conn())
			txExec(t, tx, lockAdvisory, store.LockClassCRL)
			published = background(due(a))
			waitAdvisory(t, obs, "publication waiting for the CRL lock", store.LockClassCRL)
			close(held)
		}
		wait := a.start(rep)
		signalled(t, "the publication", held)
		waitAdvisory(t, a.sql, "activation waiting for 9801", store.LockClassDesiredState)
		must(t, tx.Commit(context.Background()))
		a.finish(wait, rep, store.ActivationNotHealthy)
		must(t, result(t, "publication", published))
	})
	t.Run("publication second", func(t *testing.T) {
		a := newActivation(t)
		obs := a.conn()
		var published <-chan error
		a.s.activation.inside = func(context.Context) {
			published = background(due(a))
			storetest.WaitFor(t, obs, published, "publication waiting for 9801", storetest.AdvisoryWaitQuery, int64(store.LockClassDesiredState))
		}
		a.expect(a.healthy(), activated)
		must(t, result(t, "publication", published))
		if !strings.Contains(a.routes(), fixtureGate) {
			t.Error("the publication after the activation has no route")
		}
	})
	t.Run("mailbox", func(t *testing.T) {
		a := newActivation(t)
		a.withDomain()
		refused := func(when string) {
			if err := a.addMailbox("early"); !errors.Is(err, store.ErrRefused) {
				t.Errorf("mailbox add %s: %v, want a refusal", when, err)
			}
		}
		a.s.activation.before = func() { refused("before the activation") }
		a.s.activation.inside = func(context.Context) { refused("before the activation's commit") }
		a.expect(a.healthy(), activated)
		must(t, a.addMailbox("late"))
	})
}

// Test 12: a publication carries 64 active stores, so the 65th stays joining
// until one of them is removed.
func TestActivationStoreLimit(t *testing.T) {
	a := newActivation(t)
	ctx := context.Background()
	a.exec(`INSERT INTO servers(name,roles,joined_at) SELECT 'full-'||i,'{store}',now() FROM generate_series(1,64) i`)
	a.exec(`INSERT INTO stores(server_id,gate_name,gate_ipv4,egress_port,state)
 SELECT id,name||'.store.nuntius.internal',('10.8.0.'||100+substr(name,6)::int)::inet,21000+4*substr(name,6)::int,'active' FROM servers WHERE name LIKE 'full-%'`)
	a.newG("second-g")
	a.expect(a.healthy(), store.ActivationStoreLimit)
	a.newG("third-g")
	_, err := pki.RevokeServer(ctx, a.st, a.keys, "full-7", a.now())
	must(t, err)
	a.publish()
	a.expect(a.healthy(), activated)
	a.publish()
	if !strings.Contains(a.routes(), fixtureGate) {
		t.Error("the store has no route")
	}
}

// Test 13: a lost database connection or agent connection leaves nothing
// behind, and the next report activates.
func TestActivationInterrupted(t *testing.T) {
	t.Run("database connection", func(t *testing.T) {
		a := newActivation(t)
		obs := a.conn()
		before := a.snapshot()
		a.s.activation.inside = func(ctx context.Context) {
			var killed bool
			must(t, obs.QueryRow(ctx, `SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype='advisory' AND classid=$1 AND objid=0 AND objsubid=2 AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`, int64(store.LockClassDesiredState)).Scan(&killed))
			if !killed {
				t.Error("no backend ended")
			}
		}
		a.expect(a.healthy(), causeFailed)
		a.wantUnchanged(before)
		a.s.activation.inside = nil
		a.expect(a.healthy(), activated)
	})
	t.Run("agent connection", func(t *testing.T) {
		a := newActivation(t)
		before := a.snapshot()
		rep := a.healthy()
		var c net.Conn
		a.s.activation.inside = func(ctx context.Context) {
			must(t, c.Close())
			signalled(t, "the end of the request", ctx.Done())
		}
		if err := a.post(rep, func(opened net.Conn) { c = opened }); err == nil {
			t.Error("an answer on a closed connection")
		}
		select {
		case cause := <-a.causes:
			if cause != causeCanceled {
				t.Errorf("cause %q", cause)
			}
		case <-time.After(testwait.Limit(t)):
			t.Fatal("the activation did not end")
		}
		a.checkLog(causeCanceled, rep.Generation)
		a.wantState(store.StoreJoining)
		a.wantUnchanged(before)
		a.s.activation.inside = nil
		a.expect(a.healthy(), activated)
	})
}

// Test 14: an activation that cannot start or waits too long never changes the
// answer to the agent. The next report activates.
func TestActivationBounds(t *testing.T) {
	const short = 10 * time.Millisecond
	for _, tc := range []struct {
		name, cause string
		bound       func(*activationFixture)
	}{
		{"lock timeout", causeLockTimeout, func(a *activationFixture) { a.s.Store = a.pool(short) }},
		{"activation limit", causeTimeout, func(a *activationFixture) { a.s.activateLimit = short }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newActivation(t)
			rep := a.healthy()
			before := a.snapshot()
			st := a.s.Store
			tc.bound(a)
			tx := a.begin(a.conn())
			txExec(t, tx, lockAdvisory, store.LockClassDesiredState)
			a.expect(rep, tc.cause)
			must(t, tx.Rollback(context.Background()))
			a.wantUnchanged(before)
			a.s.Store, a.s.activateLimit = st, testwait.Limit(t)
			a.expect(rep, activated)
		})
	}
	t.Run("no database slot", func(t *testing.T) {
		a := newActivation(t)
		rep := a.healthy()
		a.s.activation.before = func() {
			for range cap(a.s.db) {
				if !take(a.s.db) {
					t.Error("the report still holds a database slot")
				}
			}
		}
		a.expect(rep, causeBusy)
		for range cap(a.s.db) {
			drop(a.s.db)
		}
		a.s.activation.before = nil
		a.expect(rep, activated)
	})
	t.Run("one connection", func(t *testing.T) {
		a := newActivation(t)
		st, err := store.Open(context.Background(), a.sql.Config().ConnString(), store.WithMaxConnections(1), store.WithAuditActor("agent-api"))
		must(t, err)
		t.Cleanup(st.Close)
		a.s.Store = st
		a.expect(a.healthy(), activated)
	})
	t.Run("production", func(t *testing.T) {
		s, err := New(newFixture(t).st, nil, "dev")
		must(t, err)
		if s.activateLimit != 3*time.Second {
			t.Errorf("limit %v", s.activateLimit)
		}
	})
}

// as lets another server send the reports of fn.
func (a *activationFixture) as(sid int64, leaf *x509.Certificate, fn func()) {
	osid, oleaf := a.sid, a.leaf
	a.sid, a.leaf = sid, leaf
	fn()
	a.sid, a.leaf = osid, oleaf
}

// Two joining stores: the evidence of one never counts for the other, and a
// report changes only the store of the server that sent it.
func TestActivationTwoStores(t *testing.T) {
	a := newActivation(t)
	ctx := context.Background()
	sid2, leaf2 := a.joined(t, "store-two", []string{"store"})
	must(t, a.st.ConfigureServer(ctx, "store-two", store.DesiredConfig{StoreIPv4: netip.MustParseAddr("10.8.0.40"), Mesh: a.p.Mesh}))
	a.publish()
	states := func(one, two string) {
		t.Helper()
		var x, y string
		must(t, a.sql.QueryRow(ctx, `SELECT (SELECT state FROM stores WHERE server_id=$1),(SELECT state FROM stores WHERE server_id=$2)`, a.sid, sid2).Scan(&x, &y))
		if x != one || y != two {
			t.Errorf("states %s %s, want %s %s", x, y, one, two)
		}
	}
	// store-two proves only Dovecot; edge-one proves only its gate.
	a.as(sid2, leaf2, func() {
		if got := a.start(a.report("store", "dovecot"))(); got != store.ActivationComponentMissing {
			t.Errorf("store-two: %q", got)
		}
	})
	a.log.take(t)
	a.expect(a.report("store", "store-gate"), store.ActivationComponentMissing)
	states("joining", "joining")
	// A complete report of edge-one activates edge-one only.
	a.expect(a.healthy(), activated)
	states("active", "joining")
	a.publish()
	// Reports of the active store do not try the other, joining one.
	a.expect(a.healthy(), noAttempt)
	states("active", "joining")
}

// The status row of another server does not count either.
func TestActivationStatusOfAnotherServer(t *testing.T) {
	a := newActivation(t)
	ctx := context.Background()
	sid2, leaf2 := a.joined(t, "store-two", []string{"store"})
	must(t, a.st.ConfigureServer(ctx, "store-two", store.DesiredConfig{StoreIPv4: netip.MustParseAddr("10.8.0.40"), Mesh: a.p.Mesh}))
	a.publish()
	a.as(sid2, leaf2, func() {
		if got := a.start(a.report("store", "dovecot"))(); got != store.ActivationComponentMissing {
			t.Errorf("store-two: %q", got)
		}
	})
	a.log.take(t)
	a.s.activation.before = func() {
		a.exec(`UPDATE agent_status SET healthy=false,error_code='not_ready' WHERE server_id=$1`, a.sid)
	}
	a.expect(a.healthy(), store.ActivationNotHealthy)
}
