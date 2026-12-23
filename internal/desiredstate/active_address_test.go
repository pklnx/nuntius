package desiredstate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

var activeAddressMesh = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("fd00:20::/64")}

// newActiveStores is a publisher with a published edge, edge-one, and the
// active stores store-1 to store-n at 10.20.0.1 to 10.20.0.n, one mailbox on
// store-1. The last store runs on a server that is also an edge.
func newActiveStores(t *testing.T, n int) (*Publisher, *pgx.Conn, func()) {
	t.Helper()
	ctx := context.Background()
	p, _, now := newEdgePublisher(t)
	p.Mesh = activeAddressMesh
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= n; i++ {
		name := fmt.Sprintf("store-%d", i)
		c := store.DesiredConfig{StoreIPv4: netip.AddrFrom4([4]byte{10, 20, 0, byte(i)}), Mesh: p.Mesh}
		roles := []string{"store"}
		if i == n {
			roles = append(roles, "edge")
			c.EdgeIPv4, c.EdgePrivate = netip.MustParseAddr("172.20.0.9"), p.EdgePrivate
		}
		_, err := p.Store.CreateServer(ctx, name, roles)
		must(err)
		must(p.Store.ConfigureServer(ctx, name, c))
		must(p.Store.SetStoreState(ctx, name+".store.nuntius.internal", store.StoreActive))
	}
	_, err := p.Store.CreateGroup(ctx, "customer")
	must(err)
	_, err = p.Store.CreateDomain(ctx, "example.org", "customer")
	must(err)
	_, err = p.Store.AddMailbox(ctx, store.AddMailboxRequest{Address: store.Address{LocalPart: "alice", Domain: "example.org"}, PasswordHash: "{SSHA256}" + base64.StdEncoding.EncodeToString(make([]byte, 36)), Store: "store-1.store.nuntius.internal"})
	must(err)
	publish := func() {
		t.Helper()
		if wrote, err := p.Publish(ctx, now); err != nil || !wrote {
			t.Fatalf("publish: wrote=%v err=%v", wrote, err)
		}
	}
	publish()
	return p, desiredRaceObserver(t, p), publish
}

func setStoreIPv4(p *Publisher, server, v4 string) error {
	return p.Store.ConfigureServer(context.Background(), server, store.DesiredConfig{StoreIPv4: netip.MustParseAddr(v4), Mesh: p.Mesh})
}

// publishedRoutes are the remotes of the current publication by port.
func publishedRoutes(t *testing.T, p *Publisher) map[int]string {
	t.Helper()
	pub, err := p.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pub.Routes(p.Mesh)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Listeners []struct {
			Port          int
			Remote, Store string
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	got := map[int]string{}
	for _, l := range f.Listeners {
		got[l.Port] = l.Store + " " + l.Remote
	}
	return got
}

// routesOf are the routes of store-1, store-2, … at the addresses given.
func routesOf(addresses ...string) map[int]string {
	want := map[int]string{}
	for i, a := range addresses {
		for offset, port := range []int{7143, 7110, 7024} {
			want[20000+4*i+offset] = fmt.Sprintf("store-%d.store.nuntius.internal %s:%d", i+1, a, port)
		}
	}
	return want
}

func wantRoutes(t *testing.T, p *Publisher, addresses ...string) {
	t.Helper()
	if got, want := publishedRoutes(t, p), routesOf(addresses...); !maps.Equal(got, want) {
		t.Fatalf("published routes %v, want %v", got, want)
	}
}

// activeAddressState is everything a call may write, and what it must keep:
// the stores without their addresses, and the mailboxes.
func activeAddressState(t *testing.T, obs *pgx.Conn) (all, kept string) {
	t.Helper()
	if err := obs.QueryRow(context.Background(), `SELECT
  jsonb_build_object('head',(SELECT to_jsonb(h) FROM desired_state_head h),'stores',(SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM stores s),
    'config',(SELECT jsonb_agg(to_jsonb(c) ORDER BY server_id) FROM server_desired_config c),'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM audit_log a))::text,
  jsonb_build_object('stores',(SELECT jsonb_agg(to_jsonb(s)-'gate_ipv4'-'gate_ipv6' ORDER BY id) FROM stores s),
    'mailboxes',(SELECT jsonb_agg(to_jsonb(m) ORDER BY id) FROM mailboxes m))::text`).Scan(&all, &kept); err != nil {
		t.Fatal(err)
	}
	return all, kept
}

// A1: the address of an active store with a mailbox changes. The next
// publication carries it on all three ports; the rest stays.
func TestActiveStoreAddressReachesNextPublication(t *testing.T) {
	ctx := context.Background()
	p, obs, publish := newActiveStores(t, 2)
	wantRoutes(t, p, "10.20.0.1", "10.20.0.2")
	_, kept := activeAddressState(t, obs)
	before, err := p.Store.ListAudit(ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var revision, after int64
	if err := obs.QueryRow(ctx, `SELECT data_revision FROM desired_state_head WHERE id`).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	if err := setStoreIPv4(p, "store-1", "10.20.0.11"); err != nil {
		t.Fatal(err)
	}
	if err := obs.QueryRow(ctx, `SELECT data_revision FROM desired_state_head WHERE id`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if _, now := activeAddressState(t, obs); now != kept || after != revision+1 {
		t.Fatalf("revision %d -> %d; port, name, state or mailbox changed: %s -> %s", revision, after, kept, now)
	}
	rows, err := p.Store.ListAudit(ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"state": "active", "old_gate_ipv4": "10.20.0.1", "old_gate_ipv6": "", "gate_ipv4": "10.20.0.11", "gate_ipv6": ""}
	if len(rows) != len(before)+1 || rows[0].Action != "server.configure" || rows[0].Object != "store-1" || !maps.Equal(rows[0].Details, want) {
		t.Fatalf("%d audit rows after %d, newest %+v", len(rows), len(before), rows[0])
	}
	publish()
	wantRoutes(t, p, "10.20.0.11", "10.20.0.2")
}

// A3: one call for an active store and a published edge changes both. The
// published edge address is refused, so the store's address stays too. A call
// with the edge address alone does not touch the store.
func TestActiveStoreAddressWithPublishedEdge(t *testing.T) {
	p, obs, _ := newActiveStores(t, 2)
	before, _ := activeAddressState(t, obs)
	c := store.DesiredConfig{StoreIPv4: netip.MustParseAddr("10.20.0.12"), Mesh: p.Mesh, EdgeIPv4: netip.MustParseAddr("172.20.0.8"), EdgePrivate: p.EdgePrivate}
	if err := p.Store.ConfigureServer(context.Background(), "store-2", c); !errors.Is(err, store.ErrRefused) {
		t.Fatalf("published edge address changed: %v", err)
	}
	c.StoreIPv4, c.EdgeIPv4 = netip.Addr{}, netip.MustParseAddr("172.20.0.9")
	if err := p.Store.ConfigureServer(context.Background(), "store-2", c); err != nil {
		t.Fatalf("edge address alone: %v", err)
	}
	if after, _ := activeAddressState(t, obs); after != before {
		t.Fatalf("state changed: %s -> %s", before, after)
	}
}

// A4: two active stores get the same new address at once. Both calls wait for
// the desired-state lock; exactly one succeeds, and publication still works.
func TestActiveStoresRaceForOneAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	p, obs, publish := newActiveStores(t, 2)
	tx, err := desiredRaceObserver(t, p).Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1,0)`, store.LockClassDesiredState); err != nil {
		t.Fatal(err)
	}
	one, two := make(chan error, 1), make(chan error, 1)
	go func() { one <- setStoreIPv4(p, "store-1", "10.20.0.11") }()
	go func() { two <- setStoreIPv4(p, "store-2", "10.20.0.11") }()
	storetest.WaitFor(t, obs, nil, "both calls waiting for 9801", storetest.AdvisoryWaitersQuery, int64(store.LockClassDesiredState), 2)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	errOne, errTwo := desiredRaceResult(t, one), desiredRaceResult(t, two)
	want := []string{"10.20.0.11", "10.20.0.2"}
	if errOne != nil {
		errOne, errTwo, want = errTwo, errOne, []string{"10.20.0.1", "10.20.0.11"}
	}
	if errOne != nil || !errors.Is(errTwo, store.ErrExists) {
		t.Fatalf("want one success and one %q: %v, %v", store.ErrExists, errOne, errTwo)
	}
	publish()
	wantRoutes(t, p, want...)
}

// A6: two active stores swap their addresses in three calls through a free
// third address; each step can be published. A direct swap is refused.
func TestActiveStoresSwapAddresses(t *testing.T) {
	p, _, publish := newActiveStores(t, 2)
	if err := setStoreIPv4(p, "store-1", "10.20.0.2"); !errors.Is(err, store.ErrExists) {
		t.Fatalf("direct swap: %v", err)
	}
	for _, step := range []struct {
		server, v4 string
		want       []string
	}{
		{"store-1", "10.20.0.3", []string{"10.20.0.3", "10.20.0.2"}},
		{"store-2", "10.20.0.1", []string{"10.20.0.3", "10.20.0.1"}},
		{"store-1", "10.20.0.2", []string{"10.20.0.2", "10.20.0.1"}},
	} {
		if err := setStoreIPv4(p, step.server, step.v4); err != nil {
			t.Fatalf("%s to %s: %v", step.server, step.v4, err)
		}
		publish()
		wantRoutes(t, p, step.want...)
	}
}
