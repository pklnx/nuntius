package main

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/config"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// executeIn is execute with stdin.
func executeIn(ctx context.Context, stdin io.Reader, args ...string) (stdout, stderr string, err error) {
	root := newRootCmd(options{})
	root.SetArgs(args)
	var out, errOut syncBuffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetIn(stdin)
	err = root.ExecuteContext(ctx)
	return out.String(), errOut.String(), err
}

// deployment runs serve's first start against a new database, with the
// KEK file and the control gate directory in new directories, and
// returns the gate directory.
func deployment(t *testing.T) string {
	t.Helper()
	t.Setenv(config.EnvDatabaseURL, storetest.NewUnmigrated(t))
	t.Setenv(config.EnvKEKFile, filepath.Join(t.TempDir(), "kek"))
	gate := t.TempDir()
	t.Setenv(config.EnvControlGateDir, gate)
	_, stop, _ := startServeLog(t)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	return gate
}

const warningLine = "warning: control secrets never exported: "

// server list tells on stderr that the servers do not get the current data, and
// why if a limit is the reason; stdout stays the table.
func TestServerListWarnsWhenPublicationIsStuck(t *testing.T) {
	deployment(t)
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, os.Getenv(config.EnvDatabaseURL))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	const head = "UPDATE desired_state_head SET "
	for _, c := range []struct {
		name, sql string
		want      []string
	}{
		{"never published", head + "data_revision=1,published_revision=0,generation=0,published_at=NULL", []string{"last publication: never", "normal for some seconds"}},
		{"published", head + "published_revision=1,generation=1,published_at=now()", nil},
		{"change waits", head + "data_revision=2", []string{"last publication: 20", "normal for some seconds", "desired state not ready"}},
		{"renewal overdue", head + "published_revision=2,published_at=now()-interval '25 hours'", []string{"last publication: 20"}},
		{"another cause above what control accepts", "INSERT INTO customer_groups(name) SELECT 'fill-'||n FROM generate_series(1,96000) n", []string{"normal for some seconds", "desired state not ready"}},
		{"limit", "INSERT INTO customer_groups(name) SELECT 'more-'||n FROM generate_series(1,4001) n", []string{"a limit is exceeded: 100001 records, the limit is 100000"}},
		{"above the limit but published", head + "published_at=now()", nil},
	} {
		if _, err := conn.Exec(ctx, c.sql); err != nil {
			t.Fatal(err)
		}
		out, errOut, err := execute(ctx, options{}, "server", "list")
		if err != nil || !strings.HasPrefix(out, "NAME") || strings.Contains(out, "warning") {
			t.Fatalf("%s: %v\n%s", c.name, err, out)
		}
		if got := strings.Contains(errOut, "the servers do not have the latest changes"); got != (c.want != nil) {
			t.Errorf("%s: stderr %q", c.name, errOut)
		}
		for _, w := range c.want {
			if !strings.Contains(errOut, w) {
				t.Errorf("%s: stderr %q, want %q", c.name, errOut, w)
			}
		}
	}
}

// J1, L3: server add prints one token on stdout and only the warning on
// stderr; server list shows the server and no secret.
func TestServerAddPrintsOneToken(t *testing.T) {
	deployment(t)
	ctx := t.Context()
	out, errOut, err := execute(ctx, options{}, "server", "add", "s1", "--roles", "store,edge")
	if err != nil {
		t.Fatalf("server add: %v\n%s", err, errOut)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("stdout has %d lines", len(lines))
	}
	tok, err := join.ParseToken(lines[0])
	if err != nil {
		t.Fatalf("stdout is not a token: %v", err)
	}
	errLines := strings.Split(strings.TrimSuffix(errOut, "\n"), "\n")
	if len(errLines) != 1 || !strings.HasPrefix(errLines[0], warningLine) || !strings.Contains(errLines[0], "./nuntius secrets export") {
		t.Errorf("stderr: %q", errOut)
	}
	if strings.Contains(errOut, lines[0][len(join.TokenPrefix):]) {
		t.Error("stderr holds the token")
	}
	out, _, err = execute(ctx, options{}, "server", "list")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "s1") || !strings.Contains(out, "store,edge") || strings.Contains(out, lines[0][len(join.TokenPrefix):]) ||
		strings.Contains(out, string(tok.Secret[:])) {
		t.Errorf("server list:\n%s", out)
	}
	tokOut, _, err := execute(ctx, options{}, "server", "token", "s1", "--ttl", "5m")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := join.ParseToken(strings.TrimSpace(tokOut)); err != nil || strings.TrimSpace(tokOut) == lines[0] {
		t.Errorf("server token: %q, %v", tokOut, err)
	}
}

// server token --rejoin: only the token on stdout, the warning with the server's
// name on stderr. Without the flag a joined server is refused, with it one that
// has not joined.
func TestServerTokenRejoin(t *testing.T) {
	deployment(t)
	ctx := t.Context()
	if _, _, err := execute(ctx, options{}, "server", "add", "s1", "--roles", "store"); err != nil {
		t.Fatal(err)
	}
	if out, errOut, err := execute(ctx, options{}, "server", "token", "s1", "--rejoin"); !errors.Is(err, join.ErrNotJoined) || out != "" || strings.Contains(errOut, "locked out") {
		t.Errorf("--rejoin before the join: %v, stdout %q, stderr %q", err, out, errOut)
	}
	st, err := store.Open(ctx, os.Getenv(config.EnvDatabaseURL))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.PKIWrite(ctx, "server.join", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		sv, err := tx.LockServer(ctx, "s1", true)
		if err != nil {
			return "", nil, err
		}
		return "s1", nil, tx.SetServerJoined(ctx, sv.ID, time.Now())
	}); err != nil {
		t.Fatal(err)
	}
	if out, _, err := execute(ctx, options{}, "server", "token", "s1"); !errors.Is(err, join.ErrAlreadyJoined) || out != "" {
		t.Errorf("a joined server without --rejoin: %v, stdout %q", err, out)
	}
	out, errOut, err := execute(ctx, options{}, "server", "token", "s1", "--rejoin", "--ttl", "5m")
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSuffix(out, "\n")
	if _, err := join.ParseToken(token); err != nil {
		t.Errorf("stdout is not one token: %v", err)
	}
	if !strings.Contains(errOut, "the present agent of s1 is locked out") || strings.Contains(errOut, token[len(join.TokenPrefix):]) {
		t.Errorf("stderr: %q", errOut)
	}
	conn, err := pgx.Connect(ctx, os.Getenv(config.EnvDatabaseURL))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	var rows, secret int
	if err := conn.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action = 'server.token' AND details->'rejoin' = 'true'),
		count(*) FILTER (WHERE strpos(details::text, $1) > 0) FROM audit_log`, token[len(join.TokenPrefix):]).Scan(&rows, &secret); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || secret != 0 {
		t.Errorf("%d audit rows about the rejoin token, want 1; %d hold the token", rows, secret)
	}
}

// The column STORE shows the state of a server's store: "-" without a store and
// for a removed server.
func TestServerListShowsStoreState(t *testing.T) {
	deployment(t)
	ctx := t.Context()
	st, err := store.Open(ctx, os.Getenv(config.EnvDatabaseURL))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mesh := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}
	for i, name := range []string{"bare", "edge", "joins", "runs", "gone"} {
		role := "store"
		if name == "edge" {
			role = "edge"
		}
		if _, err := st.CreateServer(ctx, name, []string{role}); err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			continue
		}
		if err := st.ConfigureServer(ctx, name, store.DesiredConfig{StoreIPv4: netip.AddrFrom4([4]byte{10, 20, 0, byte(i)}), Mesh: mesh}); err != nil {
			t.Fatal(err)
		}
		if name == "joins" {
			continue
		}
		if err := st.SetStoreState(ctx, name+".store.nuntius.internal", store.StoreActive); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := execute(ctx, options{}, "server", "remove", "gone"); err != nil {
		t.Fatal(err)
	}
	out, _, err := execute(ctx, options{}, "server", "list")
	if err != nil {
		t.Fatal(err)
	}
	got, ids := map[string]string{}, map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fields := strings.Fields(line)
		got[fields[0]] = fields[2]
		ids[fields[0]] = fields[len(fields)-1]
	}
	if want := map[string]string{"NAME": "STORE", "bare": "-", "edge": "-", "joins": "joining", "runs": "active", "gone": "-"}; !maps.Equal(got, want) {
		t.Errorf("store states %v, want %v in\n%s", got, want, out)
	}
	// The last column is the id that tls configure --edge takes.
	servers, err := st.ListServers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"NAME": "ID"}
	for _, s := range servers {
		want[s.Name] = strconv.FormatInt(s.ID, 10)
	}
	if !maps.Equal(ids, want) {
		t.Errorf("ids %v, want %v in\n%s", ids, want, out)
	}
}

// L1, L2: server add refuses bad names, roles, duplicates and lifetimes;
// server remove refuses the control server.
func TestServerCommandsRefuse(t *testing.T) {
	deployment(t)
	ctx := t.Context()
	for _, args := range [][]string{
		{"server", "add", "S1", "--roles", "store"},
		{"server", "add", "s1.example", "--roles", "store"},
		{"server", "add", "s1"},
		{"server", "add", "s1", "--roles", "store,mail"},
		{"server", "add", "s1", "--roles", "store,store"},
		{"server", "add", "s1", "--roles", "store,"},
		{"server", "add", "s1", "--roles", "store", "--ttl", "4m59s"},
		{"server", "add", "s1", "--roles", "store", "--ttl", "24h1s"},
	} {
		if out, _, err := execute(ctx, options{}, args...); err == nil || out != "" {
			t.Errorf("%v: %v, stdout %q", args, err, out)
		}
	}
	if _, _, err := execute(ctx, options{}, "server", "add", "c1", "--roles", "control", "--ttl", "24h"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := execute(ctx, options{}, "server", "add", "c1", "--roles", "edge"); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("duplicate: %v", err)
	}
	if _, _, err := execute(ctx, options{}, "server", "remove", "c1"); err == nil || !strings.Contains(err.Error(), "control server cannot be removed") {
		t.Errorf("remove control: %v", err)
	}
	if _, _, err := execute(ctx, options{}, "server", "add", "s2", "--roles", "store"); err != nil {
		t.Fatal(err)
	}
	out, _, err := execute(ctx, options{}, "server", "remove", "s2")
	if err != nil || !strings.Contains(out, "removed s2") {
		t.Errorf("remove s2: %q, %v", out, err)
	}
}

// Lists that only the control gate cannot take do not hold a publication up.
// server list warns of them all the same.
func TestServerListWarnsOfTheControlGatesLists(t *testing.T) {
	deployment(t)
	ctx := t.Context()
	e, err := openCLI(ctx, options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.st.Close()
	kr, err := e.keyring(ctx, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, os.Getenv(config.EnvDatabaseURL))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	list := func(name pki.AnchorName, n int) {
		t.Helper()
		if _, err := conn.Exec(ctx, "UPDATE anchor_crls SET der=$2 WHERE anchor=$1", string(name), pkitest.List(t, kr, name, n, time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	list(pki.AnchorService, 500)
	list(pki.AnchorAgent, 500)
	if _, err := conn.Exec(ctx, "UPDATE desired_state_head SET data_revision=1,published_revision=1,generation=1,published_at=now()"); err != nil {
		t.Fatal(err)
	}
	const warning = "the control gate keeps its old lists"
	_, errOut, err := execute(ctx, options{}, "server", "list")
	if err != nil || !strings.Contains(errOut, warning) || strings.Contains(errOut, "do not have the latest changes") {
		t.Errorf("%v, stderr %q", err, errOut)
	}
	list(pki.AnchorAgent, 10)
	if _, errOut, err = execute(ctx, options{}, "server", "list"); err != nil || strings.Contains(errOut, "too large") {
		t.Errorf("lists that fit: %v, stderr %q", err, errOut)
	}
}

// Nothing reports success when no server can get the new lists: the removal and
// the token for a rejoin fail before they change anything, a forced removal
// revokes and fails, and serve still starts afterwards.
func TestListsTooLargeAreReported(t *testing.T) {
	gate := deployment(t)
	ctx := t.Context()
	if _, _, err := execute(ctx, options{}, "server", "add", "full", "--roles", "edge"); err != nil {
		t.Fatal(err)
	}
	e, err := openCLI(ctx, options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.st.Close()
	kr, err := e.keyring(ctx, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.PKIWrite(ctx, "server.join", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		sv, err := tx.LockServer(ctx, "full", true)
		if err != nil {
			return "", nil, err
		}
		return "full", nil, tx.SetServerJoined(ctx, sv.ID, time.Now())
	}); err != nil {
		t.Fatal(err)
	}
	// More than the control gate's file holds.
	pkitest.Fill(t, e.st, kr, "full", 1400, time.Now())
	fails := func(want string, args ...string) {
		t.Helper()
		out, _, err := execute(ctx, options{}, args...)
		if err == nil || out != "" || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "Revocation lists too large") {
			t.Errorf("%v: %v, stdout %q", args, err, out)
		}
	}
	removed := func() bool {
		t.Helper()
		servers, err := e.st.ListServers(ctx)
		if err != nil || len(servers) != 1 {
			t.Fatalf("%d servers, %v", len(servers), err)
		}
		return servers[0].RemovedAt != nil
	}
	fails("no token", "server", "token", "full", "--rejoin")
	fails("was not removed", "server", "remove", "full")
	if removed() {
		t.Fatal("a refused removal removed the server")
	}
	fails("was removed and 1400 certificates revoked, but the new lists do not reach every gate", "server", "remove", "full", "--force")
	if !removed() {
		t.Fatal("the forced removal did not remove the server")
	}
	if _, errOut, err := execute(ctx, options{}, "server", "list"); err != nil || !strings.Contains(errOut, "the servers do not have the latest changes") || !strings.Contains(errOut, "no server gets a change") {
		t.Errorf("server list names no cause: %v, %q", err, errOut)
	}
	before, err := gatebundle.ReadGeneration(gate)
	if err != nil {
		t.Fatal(err)
	}
	_, stop, log := startServeLog(t)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "control gate bundle not written") {
		t.Errorf("serve does not say that the gate has old lists:\n%s", log)
	}
	if after, err := gatebundle.ReadGeneration(gate); err != nil || after != before {
		t.Errorf("the gate's generation: %d, %v, want %d", after, err, before)
	}
	if _, err := gatebundle.Read(gate); err != nil {
		t.Errorf("the gate's old bundle: %v", err)
	}
}

// E5, E6, ST1, E7: the passphrase comes only from stdin, never from a
// device; an export stops the warning at the next start; status shows
// the ids; restore brings back a lost KEK.
func TestSecretsCommands(t *testing.T) {
	gate := deployment(t)
	ctx := t.Context()
	pass := "correct horse battery staple\n"

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = devNull.Close() }()
	if _, _, err := executeIn(ctx, devNull, "secrets", "export"); err == nil || !strings.Contains(err.Error(), "terminal or another device") {
		t.Errorf("stdin /dev/null: %v", err)
	}
	if _, _, err := executeIn(ctx, strings.NewReader("too short\n"), "secrets", "export"); err == nil || !strings.Contains(err.Error(), "shorter than 16") {
		t.Errorf("short passphrase: %v", err)
	}
	if _, _, err := executeIn(ctx, strings.NewReader(pass), "secrets", "export", "--passphrase", "x"); err == nil {
		t.Error("export took a passphrase flag")
	}
	for _, name := range []string{"export", "restore"} {
		cmd, _, err := newRootCmd(options{}).Find([]string{"secrets", name})
		if err != nil || cmd.Flags().HasFlags() {
			t.Errorf("secrets %s has flags (none may take a passphrase): %v", name, err)
		}
	}

	status, errOut, err := execute(ctx, options{}, "secrets", "status")
	if err != nil || !strings.Contains(status, "kek_id") || !strings.Contains(status, "last_export    never") || !strings.HasPrefix(errOut, warningLine) {
		t.Fatalf("status before the export: %v\n%s%s", err, status, errOut)
	}

	export, errOut, err := executeIn(ctx, strings.NewReader(pass), "secrets", "export")
	if err != nil || !strings.HasPrefix(export, "-----BEGIN NUNTIUS SECRETS EXPORT-----\n") {
		t.Fatalf("export: %v\n%s", err, errOut)
	}
	if strings.Contains(errOut, warningLine) {
		t.Errorf("export warned: %q", errOut)
	}
	if _, errOut, err := execute(ctx, options{}, "server", "list"); err != nil || strings.Contains(errOut, warningLine) {
		t.Errorf("after the export, server list's stderr: %q, %v", errOut, err)
	}
	_, stop, log := startServeLog(t)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if len(logLines(log.String(), "never exported")) != 0 || len(logLines(log.String(), "control secrets loaded")) != 1 {
		t.Errorf("serve after the export:\n%s", log)
	}

	kek := os.Getenv(config.EnvKEKFile)
	if err := os.Remove(kek); err != nil {
		t.Fatal(err)
	}
	if _, _, err := executeIn(ctx, strings.NewReader(pass+export), "secrets", "restore"); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if fi, err := os.Stat(kek); err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("restored KEK: %v, %v", fi, err)
	}
	if _, _, err := executeIn(ctx, strings.NewReader(pass+export), "secrets", "restore"); err == nil {
		t.Error("a second restore over the KEK succeeded")
	}
	addr, stop, log := startServeLog(t)
	if code, _ := getHealthz(t, addr); code != http.StatusOK {
		t.Errorf("healthz after the restore: %d\n%s", code, log)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := gatebundle.Read(gate); err != nil {
		t.Errorf("the gate bundle: %v", err)
	}
}

// K1, K6 (serve): the first start writes the control gate's bundle before
// serve listens, and a later start rewrites a deleted one before it
// listens again.
func TestServeWritesTheGateBundleBeforeReady(t *testing.T) {
	gate := deployment(t)
	// The writer may write once more after ready, when the publisher issued new
	// lists. So the numbers are compared, not fixed.
	first, err := gatebundle.ReadGeneration(gate)
	if err != nil || first == 0 {
		t.Fatalf("after the first start: generation %d, %v", first, err)
	}
	if _, err := gatebundle.Read(gate); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(gate, gatebundle.BundleFile)); err != nil {
		t.Fatal(err)
	}
	// startServeLog returns at serve's ready hook, once it listens.
	_, stop, _ := startServeLog(t)
	_, seen := gatebundle.Read(gate)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if seen != nil {
		t.Errorf("the bundle when serve was ready: %v", seen)
	}
	if g, err := gatebundle.ReadGeneration(gate); err != nil || g <= first {
		t.Errorf("generation %d, %v, want above %d", g, err, first)
	}
}
