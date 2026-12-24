package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/agentapi"
	"github.com/pklnx/nuntius/internal/controlgate"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testfixtures/publicationfixture"
	"github.com/pklnx/nuntius/internal/testwait"
)

// Native proof processes use the real API and role gates in distinct containers.
// The actual command, its test-only observer and the read-only resource probe
// share the 96MiB cgroup; all observation overhead is included.
// The fixture stalls only a successful authenticated edge response after 64 KiB
// of its body (about 190 KB at the target size, publicationfixture.Mailboxes). Connection EOF is the signal of real client timeout
// or SIGTERM cancellation; no sleep or production agent hook is involved.
type nativeStreams struct {
	ctx                 context.Context
	dueBootstrap        bool
	tb                  testing.TB
	changed             chan struct{}
	arm, started, ended atomic.Int32
	failure             chan error
}

func (s *nativeStreams) notify() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

type responseSignal struct {
	net.Conn
	stream        *nativeStreams
	slow          bool
	prefix        []byte
	edge, success atomic.Bool
	gone          chan struct{}
	once          sync.Once
	sent          int
}

func (c *responseSignal) finish()      { c.once.Do(func() { close(c.gone) }) }
func (c *responseSignal) Close() error { c.finish(); return c.Conn.Close() }
func (c *responseSignal) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	if c.slow && !c.edge.Load() && len(c.prefix) < 8192 {
		c.prefix = append(c.prefix, p[:min(n, 8192-len(c.prefix))]...)
		if bytes.Contains(c.prefix, []byte("GET /agent/v1/bundles/edge?")) {
			c.edge.Store(true)
			c.prefix = nil
		}
	}
	if e != nil {
		c.finish()
	}
	return n, e
}
func (c *responseSignal) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("HTTP/1.1 200 ")) {
		c.success.Store(true)
	}
	n, e := c.Conn.Write(p)
	c.sent += n
	if e != nil {
		return n, e
	}
	mode := c.stream.arm.Load()
	// API CopyN writes bounded chunks. Count actual completed writes, including
	// at most4KiB headers, before holding at least 64 KiB of the body.
	if c.slow && c.edge.Load() && c.success.Load() && c.sent >= 68<<10 && mode > 0 && c.stream.arm.CompareAndSwap(mode, 0) {
		c.stream.started.Store(mode)
		c.stream.notify()
		timer := time.NewTimer(testwait.Limit(c.stream.tb))
		defer timer.Stop()
		select {
		case <-c.gone:
			c.stream.ended.Store(mode)
			c.stream.notify()
		case <-c.stream.ctx.Done():
		case <-timer.C:
			select {
			case c.stream.failure <- fmt.Errorf("held authenticated role response did not cancel"):
			default:
			}
			c.stream.notify()
			_ = c.Close()
		}
		return n, io.ErrClosedPipe
	}
	c.stream.notify()
	return n, e
}

type signalListener struct {
	net.Listener
	stream *nativeStreams
	slow   bool
}

func (l signalListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return &responseSignal{Conn: c, stream: l.stream, slow: l.slow, gone: make(chan struct{})}, nil
}

type nativeProof struct {
	Deployment string `json:"deployment_id"`
	Server     int64  `json:"edge_server_id"`
	EdgeIP     string `json:"edge_gate_ipv4"`
	Generation uint64 `json:"generation"`
	SHA256     string `json:"sha256"`
	ListSHA256 string `json:"list_sha256"`
	Bytes      int    `json:"bytes"`
	StoreBytes int    `json:"store_bytes"`
	Mailboxes  int    `json:"mailboxes"`
	Aliases    int    `json:"aliases"`
}

func nativeAddr(b *testing.B, name string) netip.Addr {
	b.Helper()
	a, e := netip.ParseAddr(os.Getenv(name))
	if e != nil {
		b.Fatalf("missing native address %s", name)
	}
	return a
}
func BenchmarkAgentNativeController(b *testing.B) {
	if b.N != 1 || os.Getenv("NUNTIUS_AGENT_NATIVE") != "1" {
		b.Fatal("native controller requires bounded dedicated invocation")
	}
	b.StopTimer()
	mailboxes, aliases := publicationfixture.Mailboxes(b)
	f := publicationfixture.MaximumLongInDatabase(b, 0, nativeDatabase(b, false), time.Now().Add(-20*24*time.Hour))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	private, mesh, edge, storeMesh := nativeAddr(b, "AGENT_CONTROL_PRIVATE"), nativeAddr(b, "AGENT_CONTROL_MESH"), nativeAddr(b, "AGENT_EDGE_PRIVATE"), nativeAddr(b, "AGENT_STORE_MESH")
	meshPrefix, e := netip.ParsePrefix(os.Getenv("AGENT_MESH_PREFIX"))
	must(b, e)
	edgePrefix, e := netip.ParsePrefix(os.Getenv("AGENT_EDGE_PREFIX"))
	must(b, e)
	db, e := pgx.Connect(ctx, f.URL)
	must(b, e)
	defer func() { _ = db.Close(context.Background()) }()
	// Before first G, adapt the existing bounded source's sole store to this
	// fixture's real addresses and actual one-use all-role join. No real data.
	_, e = db.Exec(ctx, `UPDATE servers SET roles=ARRAY['control','edge','store'],joined_at=NULL WHERE name='store-one'`)
	must(b, e)
	_, e = db.Exec(ctx, `UPDATE stores SET gate_ipv4=$1::inet WHERE gate_name='store-one.store.nuntius.internal'`, storeMesh.String())
	must(b, e)
	_, e = db.Exec(ctx, `INSERT INTO server_desired_config(server_id,edge_gate_ipv4) SELECT id,$1::inet FROM servers WHERE name='store-one' ON CONFLICT(server_id) DO UPDATE SET edge_gate_ipv4=EXCLUDED.edge_gate_ipv4`, edge.String())
	must(b, e)
	now := time.Now
	oldJoin := time.Now().Add(-11 * 24 * time.Hour)
	token, e := join.NewToken(ctx, f.Store, f.Keyring.Anchor(pki.AnchorService).Cert, "store-one", join.DefaultTTL, oldJoin)
	must(b, e)
	tokenDir, e := privatefile.Open("/var/lib/nuntius/agent-token")
	must(b, e)
	defer func() { _ = tokenDir.Close() }()
	must(b, tokenDir.Write("token", []byte(token.String()), 0600))
	publisher := &desiredstate.Publisher{Store: f.Store, Keyring: f.Keyring, Now: now, Mesh: []netip.Prefix{meshPrefix}, EdgePrivate: []netip.Prefix{edgePrefix}}
	controlDir := ownDir(b)
	writer := &controlgate.Writer{Store: f.Store, Anchors: f.Keyring, Dir: controlDir, Now: now, PublicationManaged: true, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	must(b, writer.Start(ctx))
	service, e := agentapi.New(f.Store, f.Keyring, "dev")
	must(b, e)
	bootstrapService, e := agentapi.New(f.Store, f.Keyring, "dev")
	must(b, e)
	bootstrapService.Now = func() time.Time { return oldJoin }
	events := make(chan struct{}, 1)
	streams := &nativeStreams{ctx: ctx, tb: b, changed: events, failure: make(chan error, 1)}
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	for _, authenticated := range []bool{true, false} {
		port := uint16(8082)
		if authenticated {
			port = 8081
		}
		ln, e := net.Listen("tcp", netip.AddrPortFrom(private, port).String())
		must(b, e)
		workers.Add(1)
		go func() {
			defer workers.Done()
			selected := service
			if !authenticated {
				selected = bootstrapService
			}
			_ = selected.Serve(ctx, signalListener{ln, streams, authenticated}, []netip.Addr{private}, authenticated)
		}()
	}
	gateLog := signalLog{events}
	g, e := gate.New(gate.Config{Role: gate.RoleControl, Private: []netip.Addr{private}, Mesh: []netip.Addr{mesh}, Target: private, Dir: controlDir, StatusDir: ownDir(b), MaxConns: 32}, gate.Options{Log: slog.New(slog.NewTextHandler(gateLog, nil)), HealthAddr: "127.0.0.1:0", ReadGeneration: gatebundle.ReadGeneration, LoadBundle: func(dir string) (*gate.Bundle, error) {
		bundle, e := gatebundle.Read(dir)
		if e != nil {
			return nil, e
		}
		return &gate.Bundle{Chain: bundle.Chain, Key: bundle.Key, Anchors: bundle.Anchors, Lists: bundle.Lists}, nil
	}})
	must(b, e)
	workers.Add(1)
	go func() { defer workers.Done(); _ = g.Run(ctx) }()
	deadline := time.NewTimer(testwait.Limit(b))
	defer deadline.Stop()
	phase := 0
	var firstG, secondG, thirdG int64
	var seenStarted, seenEnded int32
	// No bound on the number of events: it follows the timing of the writes. The
	// script's waits (120 s per phase) and -test.timeout end a run that hangs.
	for {
		select {
		case <-events:
			deadline.Reset(testwait.Limit(b))
		case <-deadline.C:
			b.Fatal("native agent did not finish its complete publications")
		}
		select {
		case err := <-streams.failure:
			b.Fatal(err)
		default:
		}
		if n := streams.started.Load(); n > seenStarted {
			seenStarted = n
			fmt.Printf("native-agent-stream-start mode=%d partial_bytes=65536 authenticated_edge=true\n", n)
			switch n {
			case 2:
				fmt.Println("native-agent-cancel-ready")
			case 3:
				fmt.Println("native-agent-upgrade-ready")
			}
		}
		if n := streams.ended.Load(); n > seenEnded {
			seenEnded = n
			fmt.Printf("native-agent-stream-end mode=%d client_closed=true\n", n)
		}
		_, e = publisher.Publish(ctx, now())
		if e != nil {
			b.Fatal(e)
		}
		_, _, e = writer.Reconcile(ctx)
		must(b, e)
		var count int
		var low, high int64
		// The agent's own role is healthy once G is complete; edge and store are
		// not_ready, because their services do not run here (pklnx/nuntius#41).
		var truthful bool
		e = db.QueryRow(ctx, `SELECT count(*),coalesce(min(generation),0),coalesce(max(generation),0),coalesce(bool_and(healthy=(role='agent') AND error_code=CASE WHEN role='agent' THEN '' ELSE 'not_ready' END),false) FROM agent_status WHERE server_id=(SELECT id FROM servers WHERE name='store-one') AND role IN ('agent','edge','store')`).Scan(&count, &low, &high, &truthful)
		must(b, e)
		if count != 3 || low != high || !truthful {
			continue
		}
		if phase == 0 {
			firstG = high
			phase = 1
			streams.arm.Store(1)
			fmt.Println("native-agent-first-publication")
			deadline.Reset(testwait.Limit(b))
			must(b, f.Store.SetDomainActive(ctx, f.Domain, false))
			nativeRevokeAll(ctx, b, f.Store, 1)
			_, e = publisher.Publish(ctx, now())
			must(b, e)
			_, _, e = writer.Reconcile(ctx)
			must(b, e)
			continue
		}
		if high <= firstG {
			continue
		}
		if phase == 1 && (streams.started.Load() < 1 || streams.ended.Load() < 1) {
			b.Fatal("second publication bypassed slow timeout/retry phase")
		}
		if phase == 2 && (high <= secondG || streams.started.Load() != 2 || streams.ended.Load() != 2) {
			continue
		}
		if phase == 3 && (high <= thirdG || streams.started.Load() != 3 || streams.ended.Load() != 3) {
			continue
		}

		pub, e := publisher.Current(ctx)
		must(b, e)
		var sid int64
		must(b, db.QueryRow(ctx, `SELECT id FROM servers WHERE name='store-one'`).Scan(&sid))
		raw, e := pub.Bundle("edge", sid, f.Keyring, now())
		must(b, e)
		var envelope edgereplica.Envelope
		var payload edgereplica.Payload
		must(b, json.Unmarshal(raw, &envelope))
		must(b, json.Unmarshal(envelope.Payload, &payload))
		list, e := base64.StdEncoding.DecodeString(payload.Role.StoreClientMaterial.CRLDER)
		must(b, e)
		if len(payload.Mailboxes) != mailboxes || len(payload.Aliases) != aliases || len(raw) < mailboxes*360 || pub.Generation != high {
			b.Fatal("real producer shape or G missing")
		}
		storeWire, e := pub.Bundle("store", sid, f.Keyring, now())
		must(b, e)
		storeBytes := len(storeWire)
		if storeBytes < mailboxes*310 {
			b.Fatal("store byte dimension missing")
		}
		proof := nativeProof{pub.DeploymentID, sid, edge.String(), uint64(high), sum(raw), sum(list), len(raw), storeBytes, len(payload.Mailboxes), len(payload.Aliases)}
		encoded, e := json.Marshal(proof)
		must(b, e)
		dir, e := privatefile.Open("/var/lib/nuntius/agent-proof")
		must(b, e)
		must(b, dir.Write("proof.json", encoded, 0400))
		must(b, dir.Close())
		if phase == 1 {
			secondG = high
			phase = 2
			streams.arm.Store(2)
			must(b, f.Store.SetDomainActive(ctx, f.Domain, true))
			nativeRevokeAll(ctx, b, f.Store, 2)
			_, e = publisher.Publish(ctx, now())
			must(b, e)
			fmt.Println("native-agent-second-publication")
			continue
		}
		if phase == 2 {
			// The third publication replaced a replica under a journal without
			// a revocation record; the fourth meets a full kick set.
			thirdG = high
			phase = 3
			streams.arm.Store(3)
			nativeRevokeAll(ctx, b, f.Store, 3)
			_, e = publisher.Publish(ctx, now())
			must(b, e)
			fmt.Println("native-agent-third-publication")
			continue
		}
		var oldKeys, newKeys int
		must(b, db.QueryRow(ctx, `SELECT count(*) FILTER(WHERE not_before BETWEEN $2::timestamptz-interval '12 days' AND $2::timestamptz-interval '10 days'),count(*) FILTER(WHERE not_before>$2::timestamptz-interval '1 day') FROM certificates WHERE server_id=$1 AND purpose='agent'`, sid, now()).Scan(&oldKeys, &newKeys))
		if oldKeys != 1 || newKeys != 1 {
			b.Fatal("native agent did not renew exactly one due bootstrap key")
		}
		fmt.Printf("native-agent-complete first=%d second=%d third=%d restored=%d renewal_due_keys=%d renewal_new_keys=%d timeout=true cancellation=true\n", firstG, secondG, thirdG, high, oldKeys, newKeys)
		b.Logf("native agent producer: generations=%d,%d,%d,%d mailboxes=%d aliases=%d edge_bytes=%d store_bytes=%d db_bytes=%d roles=3 healthy=false", firstG, secondG, thirdG, high, mailboxes, aliases, len(raw), storeBytes, f.DBBytes)
		return
	}
}

// nativeRevokeAll changes every password hash, and replaces every second
// mailbox by one with a new address (an address is immutable, so a rename is a
// delete and a create; the three alias targets stay). All users of the replica on the
// volume lose their sessions.
func nativeRevokeAll(ctx context.Context, b *testing.B, st *store.Store, round int) {
	b.Helper()
	hash := "{SSHA256}" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(round)}, 36)) // #nosec G115 -- a test's small number.
	mailboxes, _ := publicationfixture.Mailboxes(b)
	for first := 1; first <= mailboxes; first += 250 {
		must(b, st.PublicationTransaction(ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			if _, e := tx.Tx.Exec(ctx, `UPDATE mailboxes SET password_hash=$1 WHERE right(local_part,5)::integer BETWEEN $2 AND $3`, hash, first, first+249); e != nil {
				return e
			}
			if _, e := tx.Tx.Exec(ctx, `WITH gone AS (DELETE FROM mailboxes WHERE right(local_part,5)::integer BETWEEN $2 AND $3 AND right(local_part,5)::integer%2=0 AND id>3 RETURNING *)
				INSERT INTO mailboxes(domain_id,local_part,password_hash,quota_bytes,store_id) SELECT domain_id,'r'||$1::text||right(local_part,59),password_hash,quota_bytes,store_id FROM gone`, strconv.Itoa(round), first, first+249); e != nil {
				return e
			}
			// The store's own methods do this for every change.
			_, e := tx.Tx.Exec(ctx, `UPDATE desired_state_head SET data_revision=data_revision+1 WHERE id`)
			return e
		}))
	}
}

// BenchmarkAgentNativeRevocation checks the kick set an agent phase left and
// prepares the journal for the next one, with no agent running
// (pklnx/nuntius#42). "strip": the record goes, as in the journal of an
// earlier build. "bound": the set file is full at every size, 20,000 users each in
// the closing and the next group and two entries for each of 20,000 waiting ones.
func BenchmarkAgentNativeRevocation(b *testing.B) {
	if b.N != 1 || os.Getenv("NUNTIUS_AGENT_NATIVE") != "1" {
		b.Fatal("native revocation step requires bounded dedicated invocation")
	}
	dir, e := privatefile.Open("/var/lib/nuntius/agent-journal")
	must(b, e)
	defer func() { _ = dir.Close() }()
	raw, e := dir.Read("journal.json", MaxJournal, 0o600)
	must(b, e)
	s, _, e := decodeJournal(raw)
	must(b, e)
	r := s.Revocation
	file, e := dir.Read(kickSetFile, maxKickSet, 0o600)
	must(b, e)
	set, ok := decodeKicks(file)
	if !ok || r == nil || r.open() || sum(file) != r.KickSet || r.TargetGeneration != s.HighestGeneration {
		b.Fatalf("the journal and the kick set do not fit: %+v", r)
	}
	groups, newest := map[string]int{}, 0
	for _, k := range set {
		groups[r.group(k.generation()).String()]++
		if k.generation() == r.TargetGeneration && k.user() != everyUser {
			newest++
		}
	}
	mode := os.Getenv("AGENT_NATIVE_REVOCATION")
	fmt.Printf("agent native kicks: mode=%s entries=%d bytes=%d newest=%d groups=%v journal_bytes=%d\n", mode, len(set), len(file), newest, groups, len(raw))
	// The last G adds users the full waiting group does not have (half of the
	// mailboxes), so that group becomes "every user" at its oldest and newest G.
	mailboxes, _ := publicationfixture.Mailboxes(b)
	wantSet, wantNewest := mailboxes, mailboxes
	if mode == "check" {
		wantSet, wantNewest = 2*maxKickUsers+2, 0
	}
	if len(set) != wantSet || newest != wantNewest {
		b.Fatalf("%d entries, %d of the newest G; want %d and %d", len(set), newest, wantSet, wantNewest)
	}
	switch mode {
	case "strip":
		s.Revocation = nil
		must(b, dir.Remove(kickSetFile, 0o600))
	case "bound":
		if r.TargetGeneration < 4 {
			b.Fatal("the fixture needs four generations for its groups")
		}
		all := make([]kick, 0, maxKicks)
		for _, k := range set {
			all = append(all, newKick(k.user(), 3), newKick(k.user(), 4))
		}
		for i := len(set); i < maxKickUsers; i++ {
			user := edgereplica.UserKeyOf(fmt.Sprintf("waiting-%d", i))
			all = append(all, newKick(user, 3), newKick(user, 4))
		}
		for i := range maxKickUsers {
			all = append(all, newKick(edgereplica.UserKeyOf(fmt.Sprintf("closing-%d", i)), 1), newKick(edgereplica.UserKeyOf(fmt.Sprintf("next-%d", i)), 2))
		}
		slices.SortFunc(all, compareKicks)
		file = encodeKicks(all)
		must(b, dir.Write(kickSetFile, file, 0o600))
		r.KickSet, r.ClosingThrough, r.ClosingSince, r.Pass1Through = sum(file), 1, time.Now().Unix(), 2
	case "check":
		return
	}
	must(b, validate(s))
	raw, e = json.Marshal(s)
	must(b, e)
	must(b, dir.Write("journal.json", raw, 0o600))
}
func BenchmarkAgentNativeConsumer(b *testing.B) {
	if b.N != 1 || os.Getenv("NUNTIUS_AGENT_NATIVE") != "1" {
		b.Fatal("native consumer requires bounded dedicated invocation")
	}
	proofDir, e := privatefile.Open("/var/lib/nuntius/agent-proof")
	must(b, e)
	defer func() { _ = proofDir.Close() }()
	raw, e := proofDir.Read("proof.json", 4096, 0400)
	must(b, e)
	var proof nativeProof
	must(b, json.Unmarshal(raw, &proof))
	dir, e := privatefile.Open("/var/lib/nuntius/edge-replica")
	must(b, e)
	defer func() { _ = dir.Close() }()
	replica, e := dir.Read("replica.json", edgereplica.MaxBytes, 0400)
	must(b, e)
	if len(replica) != proof.Bytes || sum(replica) != proof.SHA256 {
		b.Fatal("real producer to agent bytes changed")
	}
	var env edgereplica.Envelope
	var payload edgereplica.Payload
	must(b, json.Unmarshal(replica, &env))
	must(b, json.Unmarshal(env.Payload, &payload))
	der, e := base64.StdEncoding.DecodeString(payload.Role.StoreClientMaterial.CRLDER)
	must(b, e)
	if env.Generation != proof.Generation || sum(der) != proof.ListSHA256 || len(payload.Mailboxes) != proof.Mailboxes || len(payload.Aliases) != proof.Aliases {
		b.Fatal("real producer G/signed bytes/counts changed")
	}
	loader, e := edgereplica.NewLoader(edgereplica.Identity{DeploymentID: proof.Deployment, EdgeServerID: proof.Server, EdgeGateIP: proof.EdgeIP}, edgereplica.SystemClock{})
	must(b, e)
	defer loader.Close()
	must(b, loader.Reload("/var/lib/nuntius/edge-replica"))
	if h := loader.Health(); !h.Loaded || !h.StoreReady || h.Generation != proof.Generation {
		b.Fatal("native shared loader refused agent output")
	}
	if dir.Write("replica.json", replica, 0400) == nil {
		b.Fatal("consumer volume is writable")
	}
	b.Logf("native consumer: exact G=%d bytes=%d mailboxes=%d signed_list=true read_only=true", proof.Generation, proof.Bytes, proof.Mailboxes)
}

// The shell fixture supplies an unpredictable per-run name and always invokes
// the cleanup mode after stopping the controller, including timeout/OOM paths.
func nativeDatabase(b *testing.B, cleanup bool) string {
	b.Helper()
	name := os.Getenv("AGENT_TEST_DATABASE")
	if os.Getenv("NUNTIUS_AGENT_NATIVE") != "1" || !regexp.MustCompile(`^nuntius_agent136_[0-9a-f]{32}$`).MatchString(name) {
		b.Fatal("invalid owned native database name")
	}
	ctx, cancel := context.WithTimeout(context.Background(), min(15*time.Second, testwait.Limit(b)))
	defer cancel()
	base := os.Getenv("TEST_DATABASE_URL")
	admin, e := pgx.Connect(ctx, base)
	must(b, e)
	defer func() { _ = admin.Close(context.Background()) }()
	operation := "CREATE DATABASE " + pgx.Identifier{name}.Sanitize()
	if cleanup {
		operation = "DROP DATABASE IF EXISTS " + pgx.Identifier{name}.Sanitize() + " WITH (FORCE)"
	}
	_, e = admin.Exec(ctx, operation)
	must(b, e)
	if cleanup {
		var exists bool
		must(b, admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)`, name).Scan(&exists))
		if exists {
			b.Fatal("owned native database survived cleanup")
		}
	}
	parsed, e := url.Parse(base)
	must(b, e)
	parsed.Path = "/" + name
	return parsed.String()
}

func BenchmarkAgentNativeCleanup(b *testing.B) {
	if b.N != 1 {
		b.Fatal("native cleanup requires bounded invocation")
	}
	_ = nativeDatabase(b, true)
	b.Log("native owned database cleanup complete")
}
