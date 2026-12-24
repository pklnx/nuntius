package agent

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
)

// TestPostfixNative is one pass of the Postfix writer as a new agent process
// on the volume a real nuntius-postfix watches (scripts/agent-postfix-test.sh,
// which checks the reloads). NUNTIUS_POSTFIX_TLS is the content of the fixture
// file tls.pem; without it the compiled list is used. NUNTIUS_POSTFIX_EXIT
// ends the process at that step, by its own exit, never by a signal.
func TestPostfixNative(t *testing.T) {
	g, e := strconv.ParseInt(os.Getenv("NUNTIUS_POSTFIX_G"), 10, 64)
	if e != nil {
		t.Skip("run by scripts/agent-postfix-test.sh")
	}
	f := &postfixFixture{t: t, jdir: "/state/journal", dir: "/var/lib/nuntius/postfix", g: g, files: map[string]string{}, logs: &logBuffer{}}
	if e := os.Mkdir(f.jdir, 0o700); e != nil && !errors.Is(e, os.ErrExist) {
		t.Fatal(e)
	}
	tls := os.Getenv("NUNTIUS_POSTFIX_TLS")
	if tls != "" {
		f.names, f.files["tls.pem"] = []string{"tls.pem"}, tls
	}
	f.reopen()
	if tls == "" {
		f.a.postfixFiles = postfixFiles
	}
	exit := os.Getenv("NUNTIUS_POSTFIX_EXIT")
	f.onStep = func(step string) error {
		if step == exit {
			fmt.Println("EXIT at", step)
			os.Exit(7)
		}
		return nil
	}
	must(t, f.pass())
	if os.Getenv("NUNTIUS_POSTFIX_FAILS") == "" {
		f.requireComplete("native pass")
	}
	fmt.Print(f.logs.b.String())
	s := f.a.journal.State()
	raw, e := json.Marshal(s.Volumes[Postfix])
	must(t, e)
	value, e := os.ReadFile(filepath.Join(f.dir, "generation"))
	must(t, e)
	fmt.Printf("RECORD value=%s progress=%s\n", value[:len(value)-1], raw)
}

// TestReportNative is the edge's part of one pass as a new agent process: the
// real replica and Postfix volumes, the status socket of a real nuntius-edge
// and the SMTP greeting of a real nuntius-postfix (scripts/agent-postfix-test.sh).
// The edge gate is assumed observed; no Dovecot runs. Control is fakeControl,
// kept in a file, so the reports of every process are one history: what the
// real Observe refuses fails here too. NUNTIUS_REPORT_EXIT ends the process at
// that hook ("volume/step"), by its own exit, never by a signal.
func TestReportNative(t *testing.T) {
	g, e := strconv.ParseInt(os.Getenv("NUNTIUS_REPORT_G"), 10, 64)
	if e != nil {
		t.Skip("run by scripts/agent-postfix-test.sh")
	}
	const deployment = "abababababababababababababababab"
	now := time.Now()
	tls := os.Getenv("NUNTIUS_POSTFIX_TLS")
	cfg := Config{EdgeGateIP: "172.30.1.2", Volumes: map[Volume]string{Postfix: "/var/lib/nuntius/postfix", EdgeReplica: "/var/lib/nuntius/edge-replica"},
		Status: map[Volume]string{EdgeReplica: "/run/nuntius-edge-status"}, PostfixSMTP: netip.MustParseAddr(os.Getenv("NUNTIUS_REPORT_SMTP"))}
	for _, dir := range []string{"/state/staging", "/state/replicas"} {
		if e := os.Mkdir(dir, 0o700); e != nil && !errors.Is(e, os.ErrExist) {
			t.Fatal(e)
		}
	}
	replica := nativeReplica(t, deployment, g, now)
	j, e := OpenJournal("/state/journal", deployment, 1)
	must(t, e)
	defer func() { _ = j.Close() }()
	staging, e := privatefile.Open("/state/staging")
	must(t, e)
	defer func() { _ = staging.Close() }()
	a := &Agent{cfg: cfg, journal: j, staging: staging, now: time.Now, id: &identity{state: identityState{DeploymentID: deployment, ServerID: 1}},
		postfixFiles: []postfixFile{{"tls.pem", func(*candidate) ([]byte, error) { return []byte(tls), nil }}},
		opt:          Options{Log: slog.New(slog.NewTextHandler(os.Stdout, nil))}}
	exit := os.Getenv("NUNTIUS_REPORT_EXIT")
	a.hook = func(v Volume, step string) error {
		if string(v)+"/"+step == exit {
			fmt.Println("EXIT at", exit)
			os.Exit(7)
		}
		return nil
	}
	control := fakeControl{}
	if raw, e := os.ReadFile("/state/control.json"); e == nil {
		must(t, json.Unmarshal(raw, &control))
	} else if !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
	a.send = func(_ context.Context, r agentprotocol.StatusRequest) error {
		if e := control.observe(r); e != nil {
			t.Fatalf("control refuses %+v: %v", r, e)
		}
		raw, e := json.Marshal(control)
		must(t, e)
		must(t, os.WriteFile("/state/control.json", raw, 0o600))
		raw, e = json.Marshal(r)
		must(t, e)
		fmt.Printf("REPORT %s\n", raw)
		return nil
	}
	c := &candidate{routes: []byte("{}"), routeDigest: sum([]byte("{}")), observed: map[Volume]bool{EdgeGate: true},
		manifest: agentprotocol.Manifest{Generation: g, Bundles: []agentprotocol.Bundle{{Kind: "edge", SHA256: sum(replica)}}}}
	must(t, a.buildPostfixSet(c))
	s := j.State()
	if s.HighestGeneration != g {
		s.HighestGeneration = g
		for v, p := range s.Volumes {
			p.Staged, p.Applied = false, false
			s.Volumes[v] = p
		}
		s.Volumes[EdgeGate] = Progress{Reserved: uint64(g), Staged: true, Applied: true, Published: true} // #nosec G115 -- a test's small G.
		must(t, j.Update(s))
	}
	must(t, a.clearStaging())
	must(t, a.staging.Write("edge.json", replica, 0o600))
	must(t, a.publishReplica(c))
	must(t, a.postfixStep(c))
	e = a.report(context.Background(), c)
	if e != nil && !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	fmt.Printf("RESULT healthy=%v\n", e == nil)
}

// nativeReplica is G's replica, the same bytes in every process: an empty but
// signed publication under one anchor, kept in /state/replicas.
func nativeReplica(t *testing.T, deployment string, g int64, now time.Time) []byte {
	t.Helper()
	const count = 9
	path := func(g int64) string { return fmt.Sprintf("/state/replicas/%d.json", g) }
	if raw, e := os.ReadFile(path(g)); e == nil {
		return raw
	}
	id, e := hex.DecodeString(deployment)
	must(t, e)
	anchor, e := pki.NewAnchor(pki.AnchorStoreClient, id, now)
	must(t, e)
	for n := g; n < g+count; n++ {
		der, e := pki.CreateCRL(anchor, n, nil, now)
		must(t, e)
		p := edgereplica.Payload{Groups: []edgereplica.Group{}, Domains: []edgereplica.Domain{}, AliasDomains: []edgereplica.AliasDomain{}, Stores: []edgereplica.Store{},
			Mailboxes: []edgereplica.Mailbox{}, Aliases: []edgereplica.Alias{}, SendAs: []edgereplica.SendAs{},
			Role: edgereplica.Role{EdgeGateIPv4: "172.30.1.2", MasterUser: "nuntius-master", MasterPassword: base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
				StoreClientMaterial: edgereplica.Material{Generation: uint64(n), AnchorDER: base64.StdEncoding.EncodeToString(anchor.Cert.Raw), CRLDER: base64.StdEncoding.EncodeToString(der)}}} // #nosec G115 -- a test's small G.
		raw, e := edgereplica.Encode(edgereplica.Identity{DeploymentID: deployment, EdgeServerID: 1, EdgeGateIP: "172.30.1.2"}, uint64(n), p, now) // #nosec G115 -- a test's small G.
		must(t, e)
		must(t, os.WriteFile(path(n), raw, 0o600))
	}
	raw, e := os.ReadFile(path(g))
	must(t, e)
	return raw
}
