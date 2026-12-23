package main

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testwait"
)

const (
	configureMesh = "10.99.0.0/24,fd00:20::/64,10.20.0.0/24"
	configureEdge = "172.30.0.0/24,172.20.0.0/24"
)

// Exercise the actual root registration, flag bindings, config.Load and store
// path, with a bounded command context and the existing CLI output checks.
func configureCLI(t *testing.T, c *cliDB, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	out, stderr, err := execute(ctx, options{terminal: noTTY(), stdin: strings.NewReader(""), storeOptions: c.opts}, args...)
	code, msg := exitStatus(err)
	c.mu.Lock()
	c.outputs = append(c.outputs, out+"\n"+stderr+"\n"+msg)
	c.mu.Unlock()
	if stderr != "" {
		t.Fatalf("unexpected configure stderr: %s", stderr)
	}
	return code, out, msg
}

func configureSnapshot(t *testing.T, c *cliDB) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	var result string
	if err := c.conn.QueryRow(ctx, `SELECT jsonb_build_object(
  'head',(SELECT to_jsonb(h) FROM desired_state_head h),
  'servers',(SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM servers s),
  'stores',(SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM stores s),
  'config',(SELECT jsonb_agg(to_jsonb(c) ORDER BY server_id) FROM server_desired_config c),
  'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM audit_log a))::text`).Scan(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestServerConfigureCommandMapsFlags(t *testing.T) {
	c := newCLIDB(t)
	t.Setenv("NUNTIUS_MESH_PREFIXES", configureMesh)
	t.Setenv("NUNTIUS_EDGE_PRIVATE_PREFIXES", configureEdge)
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	combined, err := c.st.CreateServer(ctx, "combined", []string{"store", "edge"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := c.st.CreateServer(ctx, "second", []string{"store"})
	if err != nil {
		t.Fatal(err)
	}
	var revision, audits int64
	if err := c.conn.QueryRow(ctx, `SELECT data_revision,(SELECT count(*) FROM audit_log) FROM desired_state_head WHERE id`).Scan(&revision, &audits); err != nil {
		t.Fatal(err)
	}
	args := []string{"server", "configure", "combined", "--store-gate-ipv4", "10.20.0.2", "--store-gate-ipv6", "fd00:20::2", "--edge-gate-ipv4", "172.20.0.2"}
	if code, out, msg := configureCLI(t, c, args...); code != exitOK || out != "configured combined\n" || msg != "" {
		t.Fatalf("combined configure: exit=%d out=%q error=%q", code, out, msg)
	}
	var name, state, v4, v6, edge string
	var port int
	var published, joined bool
	if err := c.conn.QueryRow(ctx, `SELECT s.gate_name,s.state,coalesce(host(s.gate_ipv4),''),coalesce(host(s.gate_ipv6),''),s.egress_port,
  coalesce(host(c.edge_gate_ipv4),''),c.edge_identity_published,sv.joined_at IS NOT NULL
  FROM stores s JOIN server_desired_config c USING(server_id) JOIN servers sv ON sv.id=s.server_id WHERE s.server_id=$1`, combined.ID).Scan(&name, &state, &v4, &v6, &port, &edge, &published, &joined); err != nil {
		t.Fatal(err)
	}
	if name != "combined.store.nuntius.internal" || state != "joining" || v4 != "10.20.0.2" || v6 != "fd00:20::2" || port != 20000 || edge != "172.20.0.2" || published || joined {
		t.Fatalf("flags did not create the exact joining route: name=%s state=%s v4=%s v6=%s port=%d edge=%s published=%v joined=%v", name, state, v4, v6, port, edge, published, joined)
	}
	var gotRevision, gotAudits int64
	var action, object string
	if err := c.conn.QueryRow(ctx, `SELECT data_revision,(SELECT count(*) FROM audit_log),
  (SELECT action FROM audit_log ORDER BY id DESC LIMIT 1),(SELECT object FROM audit_log ORDER BY id DESC LIMIT 1)
  FROM desired_state_head WHERE id`).Scan(&gotRevision, &gotAudits, &action, &object); err != nil {
		t.Fatal(err)
	}
	if gotRevision != revision+1 || gotAudits != audits+1 || action != "server.configure" || object != "combined" {
		t.Fatalf("configure revision/audit: %d %d %s %s", gotRevision, gotAudits, action, object)
	}
	before := configureSnapshot(t, c)
	if code, out, msg := configureCLI(t, c, args...); code != exitOK || out != "configured combined\n" || msg != "" {
		t.Fatalf("same-value retry: %d %q %q", code, out, msg)
	}
	if configureSnapshot(t, c) != before {
		t.Fatal("same-value CLI retry changed rows, revision or audit")
	}
	if code, out, msg := configureCLI(t, c, "server", "configure", "second", "--store-gate-ipv6", "fd00:20::3"); code != exitOK || out != "configured second\n" || msg != "" {
		t.Fatalf("IPv6-only configure: %d %q %q", code, out, msg)
	}
	var noV4 bool
	if err := c.conn.QueryRow(ctx, `SELECT gate_name,state,gate_ipv4 IS NULL,host(gate_ipv6),egress_port FROM stores WHERE server_id=$1`, second.ID).Scan(&name, &state, &noV4, &v6, &port); err != nil {
		t.Fatal(err)
	}
	if name != "second.store.nuntius.internal" || state != "joining" || !noV4 || v6 != "fd00:20::3" || port != 20004 {
		t.Fatalf("IPv6-only/lowest-free route: %s %s %v %s %d", name, state, noV4, v6, port)
	}
}

func TestServerConfigureCommandRefusals(t *testing.T) {
	c := newCLIDB(t)
	t.Setenv("NUNTIUS_MESH_PREFIXES", configureMesh)
	t.Setenv("NUNTIUS_EDGE_PRIVATE_PREFIXES", configureEdge)
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	if _, err := c.st.CreateServer(ctx, "combined", []string{"store", "edge"}); err != nil {
		t.Fatal(err)
	}
	if code, out, msg := configureCLI(t, c, "server", "configure", "combined", "--store-gate-ipv4", "10.20.0.2", "--store-gate-ipv6", "fd00:20::2", "--edge-gate-ipv4", "172.20.0.2"); code != exitOK || out != "configured combined\n" || msg != "" {
		t.Fatalf("initial configure: %d %q %q", code, out, msg)
	}
	before := configureSnapshot(t, c)
	for _, tc := range []struct {
		name, v4, v6, edge, mesh, edgeAllocation, part string
	}{
		{"malformed store IPv4", "store.internal", "fd00:20::9", "172.20.0.9", configureMesh, configureEdge, "canonical IP literal"},
		{"malformed store IPv6", "10.20.0.9", "not-an-ip", "172.20.0.9", configureMesh, configureEdge, "canonical IP literal"},
		{"malformed edge IPv4", "10.20.0.9", "fd00:20::9", "edge.internal", configureMesh, configureEdge, "canonical IP literal"},
		{"noncanonical address", "10.20.0.9", "fd00:20:0:0:0:0:0:9", "172.20.0.9", configureMesh, configureEdge, "canonical IP literal"},
		{"store IPv4 wrong family", "fd00:20::9", "fd00:20::9", "172.20.0.9", configureMesh, configureEdge, "refused"},
		{"store IPv6 wrong family", "10.20.0.9", "10.20.0.9", "172.20.0.9", configureMesh, configureEdge, "refused"},
		{"edge IPv4 wrong family", "10.20.0.9", "fd00:20::9", "fd00:20::9", configureMesh, configureEdge, "refused"},
		{"store IPv4 outside allocation", "10.21.0.9", "fd00:20::9", "172.20.0.9", configureMesh, configureEdge, "refused"},
		{"store IPv6 outside allocation", "10.20.0.9", "fd00:21::9", "172.20.0.9", configureMesh, configureEdge, "refused"},
		{"edge IPv4 outside allocation", "10.20.0.9", "fd00:20::9", "172.21.0.9", configureMesh, configureEdge, "refused"},
		{"missing mesh allocation", "10.20.0.9", "fd00:20::9", "172.20.0.9", "", configureEdge, "refused"},
		{"missing edge allocation", "10.20.0.9", "fd00:20::9", "172.20.0.9", configureMesh, "", "refused"},
		{"mesh host bits", "10.20.0.9", "fd00:20::9", "172.20.0.9", "10.20.0.1/24,fd00:20::/64", configureEdge, "canonical CIDR"},
		{"edge noncanonical CIDR", "10.20.0.9", "fd00:20::9", "172.20.0.9", configureMesh, "172.20.0.0/024", "canonical CIDR"},
		{"partial valid allocation", "10.20.0.9", "fd00:20::9", "172.20.0.9", configureMesh + ",bad", configureEdge, "canonical CIDR"},
		{"no addresses", "", "", "", configureMesh, configureEdge, "refused"},
	} {
		t.Setenv("NUNTIUS_MESH_PREFIXES", tc.mesh)
		t.Setenv("NUNTIUS_EDGE_PRIVATE_PREFIXES", tc.edgeAllocation)
		args := []string{"server", "configure", "combined"}
		for _, flag := range []struct{ name, value string }{{"--store-gate-ipv4", tc.v4}, {"--store-gate-ipv6", tc.v6}, {"--edge-gate-ipv4", tc.edge}} {
			if flag.value != "" {
				args = append(args, flag.name, flag.value)
			}
		}
		if code, out, msg := configureCLI(t, c, args...); code != exitFailed || out != "" || !strings.Contains(msg, tc.part) {
			t.Fatalf("%s: exit=%d out=%q error=%q", tc.name, code, out, msg)
		}
		if configureSnapshot(t, c) != before {
			t.Fatalf("%s changed rows, revision or audit", tc.name)
		}
	}
	t.Setenv("NUNTIUS_MESH_PREFIXES", configureMesh)
	t.Setenv("NUNTIUS_EDGE_PRIVATE_PREFIXES", configureEdge)
	for _, args := range [][]string{{"server", "configure"}, {"server", "configure", "combined", "extra"}, {"server", "configure", "combined", "--store-gate-ipv4"}} {
		if code, out, msg := configureCLI(t, c, args...); code != exitUsage || out != "" || msg == "" {
			t.Fatalf("missing/extra CLI argument: exit=%d out=%q error=%q", code, out, msg)
		}
		if configureSnapshot(t, c) != before {
			t.Fatal("CLI usage refusal changed durable state")
		}
	}
}

// The operator corrects the address of an active store: a call that leaves out
// an address names the option for each way on, and those options work.
func TestServerConfigureActiveStore(t *testing.T) {
	c := newCLIDB(t)
	t.Setenv("NUNTIUS_MESH_PREFIXES", configureMesh)
	t.Setenv("NUNTIUS_EDGE_PRIVATE_PREFIXES", configureEdge)
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	if _, err := c.st.CreateServer(ctx, "mail", []string{"store"}); err != nil {
		t.Fatal(err)
	}
	configure := func(args ...string) (int, string) {
		t.Helper()
		code, out, msg := configureCLI(t, c, append([]string{"server", "configure", "mail"}, args...)...)
		if (code == exitOK) != (out == "configured mail\n") {
			t.Fatalf("exit=%d out=%q", code, out)
		}
		return code, msg
	}
	want := func(v4, v6 string) {
		t.Helper()
		var got4, got6, state string
		if err := c.conn.QueryRow(ctx, `SELECT coalesce(host(gate_ipv4),''),coalesce(host(gate_ipv6),''),state FROM stores`).Scan(&got4, &got6, &state); err != nil {
			t.Fatal(err)
		}
		if got4 != v4 || got6 != v6 || state != "active" {
			t.Fatalf("store is %q %q %s, want %q %q active", got4, got6, state, v4, v6)
		}
	}
	refuse := func(exit int, part string, args ...string) {
		t.Helper()
		before := configureSnapshot(t, c)
		if code, msg := configure(args...); code != exit || !strings.Contains(msg, part) {
			t.Fatalf("%v: exit=%d error=%q, want %d with %q", args, code, msg, exit, part)
		}
		if configureSnapshot(t, c) != before {
			t.Fatalf("%v: refused call changed durable state", args)
		}
	}
	accept := func(args ...string) {
		t.Helper()
		if code, msg := configure(args...); code != exitOK {
			t.Fatalf("%v: exit=%d error=%q", args, code, msg)
		}
	}
	accept("--store-gate-ipv4", "10.20.0.2", "--store-gate-ipv6", "fd00:20::2")
	if err := c.st.SetStoreState(ctx, "mail.store.nuntius.internal", store.StoreActive); err != nil {
		t.Fatal(err)
	}
	refuse(exitFailed, "--remove-store-gate-ipv4", "--store-gate-ipv6", "fd00:20::3")
	refuse(exitFailed, "--remove-store-gate-ipv6", "--store-gate-ipv4", "10.20.0.3")
	refuse(exitUsage, "set and removed", "--store-gate-ipv4", "10.20.0.3", "--store-gate-ipv6", "fd00:20::2", "--remove-store-gate-ipv4")
	refuse(exitUsage, "set and removed", "--store-gate-ipv4", "10.20.0.2", "--store-gate-ipv6", "fd00:20::3", "--remove-store-gate-ipv6")
	refuse(exitFailed, "the last one cannot be removed", "--remove-store-gate-ipv4", "--remove-store-gate-ipv6")
	want("10.20.0.2", "fd00:20::2")
	accept("--store-gate-ipv4", "10.20.0.2", "--store-gate-ipv6", "fd00:20::3")
	want("10.20.0.2", "fd00:20::3")
	accept("--store-gate-ipv4", "10.20.0.2", "--remove-store-gate-ipv6")
	want("10.20.0.2", "")
	accept("--store-gate-ipv6", "fd00:20::4", "--remove-store-gate-ipv4")
	want("", "fd00:20::4")
}

func TestConfigureAllocationPrefixes(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want []netip.Prefix
	}{
		{"", nil},
		{"10.20.0.0/24", []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}},
		{"10.20.0.0/24,fd00:20::/64", []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("fd00:20::/64")}},
		{"10.20.0.2/32,fd00:20::2/128", []netip.Prefix{netip.MustParsePrefix("10.20.0.2/32"), netip.MustParsePrefix("fd00:20::2/128")}},
	} {
		got, err := parsePrefixes(tc.raw)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Fatalf("canonical allocation %q: %v %v", tc.raw, got, err)
		}
	}
	for _, raw := range []string{
		"bad", "10.20.0.2", "10.20.0.1/24", "fd00:20::1/64", "10.20.0.0/33", "fd00:20::/129",
		"10.20.0.0/-1", "10.20.0.0/024", "010.20.0.0/24", "FD00:20::/64", "fd00:0020::/64",
		" 10.20.0.0/24", "10.20.0.0/24 ", ",10.20.0.0/24", "10.20.0.0/24,",
		"10.20.0.0/24,,fd00:20::/64", "10.20.0.0/24, fd00:20::/64", "10.20.0.0/24,bad",
	} {
		got, err := parsePrefixes(raw)
		if err == nil || len(got) != 0 || !strings.Contains(err.Error(), "canonical CIDR") {
			t.Fatalf("noncanonical allocation %q: %v %v", raw, got, err)
		}
	}
}
