package store_test

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

func configurationState(t *testing.T, d *testDB) [4]int64 {
	t.Helper()
	var state [4]int64
	err := d.conn.QueryRow(context.Background(), `SELECT data_revision,
		(SELECT count(*) FROM audit_log), (SELECT count(*) FROM stores),
		(SELECT count(*) FROM server_desired_config) FROM desired_state_head WHERE id`).Scan(&state[0], &state[1], &state[2], &state[3])
	must(t, err)
	return state
}

func TestConfigureEdgeAddressAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, address, prefix string
		accepted              bool
	}{
		{"private-10", "10.20.0.2", "10.20.0.0/24", true},
		{"private-172", "172.20.0.2", "172.20.0.0/24", true},
		{"private-192", "192.168.20.2", "192.168.20.0/24", true},
		{"public-documentation", "203.0.113.2", "203.0.113.0/24", false},
		{"shared-address-space", "100.64.0.2", "100.64.0.0/24", false},
		{"loopback", "127.0.0.2", "127.0.0.0/8", false},
		{"wrong-family", "fd00:20::2", "fd00:20::/64", false},
		{"mapped-ipv4", "::ffff:10.20.0.2", "::ffff:10.20.0.0/120", false},
		{"outside-allocation", "10.21.0.2", "10.20.0.0/24", false},
		{"noncanonical-prefix", "10.20.0.2", "10.20.0.1/24", false},
		{"missing-allocation", "10.20.0.2", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newTestDB(t)
			ctx := context.Background()
			_, err := d.st.CreateServer(ctx, "edge-one", []string{"edge"})
			must(t, err)
			before := configurationState(t, d)
			config := store.DesiredConfig{EdgeIPv4: netip.MustParseAddr(tc.address)}
			if tc.prefix != "" {
				config.EdgePrivate = []netip.Prefix{netip.MustParsePrefix(tc.prefix)}
			}
			err = d.st.ConfigureServer(ctx, "edge-one", config)
			if !tc.accepted {
				if !errors.Is(err, store.ErrRefused) {
					t.Fatalf("invalid edge address accepted: %v", err)
				}
				if after := configurationState(t, d); after != before {
					t.Fatalf("refusal changed durable state: %v -> %v", before, after)
				}
				return
			}
			must(t, err)
			after := configurationState(t, d)
			if after != [4]int64{before[0] + 1, before[1] + 1, before[2], before[3] + 1} {
				t.Fatalf("configuration did not atomically invalidate/audit: %v -> %v", before, after)
			}
			must(t, d.st.ConfigureServer(ctx, "edge-one", config))
			if retry := configurationState(t, d); retry != after {
				t.Fatalf("same-value retry changed state: %v -> %v", after, retry)
			}
		})
	}
}

func TestConfigureStoreAllocationAndRefusals(t *testing.T) {
	d := newTestDB(t)
	ctx := context.Background()
	for _, name := range []string{"store-one", "store-two", "both-roles"} {
		roles := []string{"store"}
		if name == "both-roles" {
			roles = append(roles, "edge")
		}
		_, err := d.st.CreateServer(ctx, name, roles)
		must(t, err)
	}
	_, err := d.st.CreateServer(ctx, "edge-only", []string{"edge"})
	must(t, err)
	config := store.DesiredConfig{StoreIPv4: netip.MustParseAddr("10.20.0.2"), StoreIPv6: netip.MustParseAddr("fd00:20::2"), Mesh: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("fd00:20::/64")}}
	must(t, d.st.ConfigureServer(ctx, "store-one", config))
	first := configurationState(t, d)
	must(t, d.st.ConfigureServer(ctx, "store-one", config))
	if configurationState(t, d) != first {
		t.Fatal("store retry changed revision, audit or rows")
	}
	refuse := func(name string, c store.DesiredConfig, want error) {
		t.Helper()
		before := configurationState(t, d)
		if err := d.st.ConfigureServer(ctx, name, c); !errors.Is(err, want) {
			t.Fatalf("configure %s: %v, want %v", name, err, want)
		}
		if configurationState(t, d) != before {
			t.Fatal("refused configuration changed durable state")
		}
	}
	refuse("store-two", config, store.ErrExists)
	refuse("edge-only", config, store.ErrRefused)
	second := config
	second.StoreIPv4, second.StoreIPv6 = netip.MustParseAddr("10.20.0.3"), netip.MustParseAddr("fd00:20::3")
	must(t, d.st.ConfigureServer(ctx, "store-two", second))
	rows, err := d.st.ListStores(ctx)
	must(t, err)
	if len(rows) != 2 {
		t.Fatalf("got %d stores", len(rows))
	}
	for i, row := range rows {
		if row.State != store.StoreJoining || row.EgressPort != int32(20000+i*4) {
			t.Fatalf("allocation must precede activation: %+v", row)
		}
	}
	must(t, d.st.SetStoreState(ctx, "store-one.store.nuntius.internal", store.StoreActive))
	// An active store keeps its port, name and state when its address changes.
	changed := config
	changed.StoreIPv4 = netip.MustParseAddr("10.20.0.4")
	must(t, d.st.ConfigureServer(ctx, "store-one", changed))
	rows, err = d.st.ListStores(ctx)
	must(t, err)
	if one := rows[0]; one.GateName != "store-one.store.nuntius.internal" || one.State != store.StoreActive || one.EgressPort != 20000 || one.GateIPv4 != changed.StoreIPv4 || one.GateIPv6 != changed.StoreIPv6 {
		t.Fatalf("active store after its address changed: %+v", one)
	}
	changed.StoreIPv4 = netip.MustParseAddr("10.20.0.5")
	changed.StoreIPv6 = netip.MustParseAddr("fd00:20::5")
	changed.EdgeIPv4 = netip.MustParseAddr("203.0.113.2")
	changed.EdgePrivate = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	refuse("both-roles", changed, store.ErrRefused)
}

const activeGate = "store-one.store.nuntius.internal"

// newActiveStore is a database with the active store of store-one at v4 and
// v6 ("" is none), and the mesh allocation of its addresses.
func newActiveStore(t *testing.T, v4, v6 string) (*testDB, store.DesiredConfig) {
	t.Helper()
	d := newTestDB(t)
	ctx := context.Background()
	mesh := store.DesiredConfig{Mesh: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("fd00:20::/64")}}
	_, err := d.st.CreateServer(ctx, "store-one", []string{"store"})
	must(t, err)
	must(t, d.st.ConfigureServer(ctx, "store-one", withStore(mesh, v4, v6)))
	must(t, d.st.SetStoreState(ctx, activeGate, store.StoreActive))
	return d, mesh
}

// withStore is c with the store addresses v4 and v6 ("" is none).
func withStore(c store.DesiredConfig, v4, v6 string) store.DesiredConfig {
	c.StoreIPv4, c.StoreIPv6 = netip.Addr{}, netip.Addr{}
	if v4 != "" {
		c.StoreIPv4 = netip.MustParseAddr(v4)
	}
	if v6 != "" {
		c.StoreIPv6 = netip.MustParseAddr(v6)
	}
	return c
}

// storeAddresses is the store's stored IPv4 and IPv6, "" for none.
func storeAddresses(t *testing.T, d *testDB, gate string) [2]string {
	t.Helper()
	var got [2]string
	must(t, d.conn.QueryRow(context.Background(), `SELECT coalesce(host(gate_ipv4),''),coalesce(host(gate_ipv6),'') FROM stores WHERE gate_name=$1`, gate).Scan(&got[0], &got[1]))
	return got
}

// A call for an active store never drops an address without being told to: the
// refusal names the address it leaves out, and the option removes exactly the
// named one.
func TestConfigureActiveStoreKeepsOrRemovesAddresses(t *testing.T) {
	const v4, v6, new4, new6 = "10.20.0.2", "fd00:20::2", "10.20.0.9", "fd00:20::9"
	const leftOut4 = "has the IPv4 gate address " + v4 + ", which this call leaves out: repeat it with --store-gate-ipv4, or remove it with --remove-store-gate-ipv4"
	const gives4 = "this call gives no gate address for the store of store-one: repeat the IPv4 address " + v4 + " that stays with --store-gate-ipv4: "
	const gives6 = "this call gives no gate address for the store of store-one: repeat the IPv6 address " + v6 + " that stays with --store-gate-ipv6: "
	const leftOut6 = "has the IPv6 gate address " + v6 + ", which this call leaves out: repeat it with --store-gate-ipv6, or remove it with --remove-store-gate-ipv6"
	const last = "the last one cannot be removed"
	for _, tc := range []struct {
		name             string
		have             [2]string
		give             [2]string
		remove4, remove6 bool
		want             [2]string
		refusal          string // "" is accepted
	}{
		{"only a new IPv6 leaves out IPv4", [2]string{v4, v6}, [2]string{"", new6}, false, false, [2]string{}, leftOut4},
		{"only a new IPv4 leaves out IPv6", [2]string{v4, v6}, [2]string{new4, ""}, false, false, [2]string{}, leftOut6},
		{"the same IPv4 leaves out IPv6", [2]string{v4, v6}, [2]string{v4, ""}, false, false, [2]string{}, leftOut6},
		{"another family leaves out the only address", [2]string{v4, ""}, [2]string{"", new6}, false, false, [2]string{}, leftOut4},
		{"removing IPv6 without the IPv4 that stays", [2]string{v4, v6}, [2]string{}, false, true, [2]string{}, gives4},
		{"removing IPv4 without the IPv6 that stays", [2]string{v4, v6}, [2]string{}, true, false, [2]string{}, gives6},
		{"both removed", [2]string{v4, v6}, [2]string{}, true, true, [2]string{}, last},
		{"the only IPv4 removed", [2]string{v4, ""}, [2]string{}, true, false, [2]string{}, last},
		{"the only IPv6 removed", [2]string{"", v6}, [2]string{}, false, true, [2]string{}, last},
		{"set and removed", [2]string{v4, v6}, [2]string{new4, v6}, true, false, [2]string{}, "cannot be set and removed in one call"},
		{"new IPv6 with IPv4 repeated", [2]string{v4, v6}, [2]string{v4, new6}, false, false, [2]string{v4, new6}, ""},
		{"a second address added", [2]string{v4, ""}, [2]string{v4, new6}, false, false, [2]string{v4, new6}, ""},
		{"IPv6 removed", [2]string{v4, v6}, [2]string{v4, ""}, false, true, [2]string{v4, ""}, ""},
		{"IPv4 removed", [2]string{v4, v6}, [2]string{"", v6}, true, false, [2]string{"", v6}, ""},
		{"wrong IPv4 replaced by IPv6", [2]string{v4, ""}, [2]string{"", new6}, true, false, [2]string{"", new6}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, mesh := newActiveStore(t, tc.have[0], tc.have[1])
			before, counts := desiredWriterSnapshot(t, d), desiredWriterCounts(t, d)
			c := withStore(mesh, tc.give[0], tc.give[1])
			c.RemoveStoreIPv4, c.RemoveStoreIPv6 = tc.remove4, tc.remove6
			err := d.st.ConfigureServer(context.Background(), "store-one", c)
			if tc.refusal != "" {
				if !errors.Is(err, store.ErrRefused) || !strings.Contains(err.Error(), tc.refusal) {
					t.Fatalf("got %v, want a refusal with %q", err, tc.refusal)
				}
				if desiredWriterSnapshot(t, d) != before || storeAddresses(t, d, activeGate) != tc.have {
					t.Fatal("refused call changed durable state")
				}
				return
			}
			must(t, err)
			if got := storeAddresses(t, d, activeGate); got != tc.want {
				t.Fatalf("addresses %v, want %v", got, tc.want)
			}
			if got := desiredWriterCounts(t, d); got != [2]int64{counts[0] + 1, counts[1] + 1} {
				t.Fatalf("revision/audit: %v -> %v", counts, got)
			}
			// A7: the same call again, removal included, writes nothing.
			after := desiredWriterSnapshot(t, d)
			must(t, d.st.ConfigureServer(context.Background(), "store-one", c))
			if desiredWriterSnapshot(t, d) != after {
				t.Fatal("same-value retry on an active store wrote")
			}
		})
	}
}

// A store that is not there yet, and a joining store, never lose the last
// address either. If a joining store still has an address that the call does
// not mention, the refusal names it instead of calling it the last one. A joining store has no route, so a call for it may still
// leave out an address.
func TestConfigureRemovalOnOtherStores(t *testing.T) {
	d := newTestDB(t)
	ctx := context.Background()
	mesh := store.DesiredConfig{Mesh: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("fd00:20::/64")}}
	_, err := d.st.CreateServer(ctx, "store-one", []string{"store"})
	must(t, err)
	const last = "the store of store-one needs at least one gate address, the last one cannot be removed: refused"
	refuse := func(what string, remove4, remove6 bool, want string) {
		t.Helper()
		remove := mesh
		remove.RemoveStoreIPv4, remove.RemoveStoreIPv6 = remove4, remove6
		before := desiredWriterSnapshot(t, d)
		if err := d.st.ConfigureServer(ctx, "store-one", remove); !errors.Is(err, store.ErrRefused) || err.Error() != want {
			t.Fatalf("%s: %v, want %q", what, err, want)
		}
		if desiredWriterSnapshot(t, d) != before {
			t.Fatalf("%s: refused call changed durable state", what)
		}
	}
	refuse("no store yet", true, false, last)
	must(t, d.st.ConfigureServer(ctx, "store-one", withStore(mesh, "10.20.0.2", "fd00:20::2")))
	refuse("joining store, only IPv6 removed", false, true, "this call gives no gate address for the store of store-one: repeat the IPv4 address 10.20.0.2 that stays with --store-gate-ipv4: refused")
	refuse("joining store, only IPv4 removed", true, false, "this call gives no gate address for the store of store-one: repeat the IPv6 address fd00:20::2 that stays with --store-gate-ipv6: refused")
	refuse("joining store, both removed", true, true, last)
	must(t, d.st.ConfigureServer(ctx, "store-one", withStore(mesh, "", "fd00:20::3")))
	if got := storeAddresses(t, d, activeGate); got != [2]string{"", "fd00:20::3"} {
		t.Fatalf("joining store: %v", got)
	}
}

// A2: what an active store may not get, with the exact error.
func TestConfigureActiveStoreRefusals(t *testing.T) {
	d, mesh := newActiveStore(t, "10.20.0.2", "fd00:20::2")
	ctx := context.Background()
	for i, name := range []string{"store-two", "store-gone"} {
		_, err := d.st.CreateServer(ctx, name, []string{"store"})
		must(t, err)
		n := strconv.Itoa(i + 3)
		must(t, d.st.ConfigureServer(ctx, name, withStore(mesh, "10.20.0."+n, "fd00:20::"+n)))
	}
	exec(t, d.conn, "UPDATE servers SET removed_at=now() WHERE name='store-gone'")
	before := desiredWriterSnapshot(t, d)
	for _, tc := range []struct{ name, v4, v6, want string }{
		{"IPv4 of another store", "10.20.0.3", "fd00:20::2", "already exists"},
		{"IPv6 of another store", "10.20.0.2", "fd00:20::3", "already exists"},
		{"address of a removed server", "10.20.0.4", "fd00:20::2", "already exists"},
		{"IPv4 outside the mesh", "10.21.0.2", "fd00:20::2", "refused"},
		{"IPv6 outside the mesh", "10.20.0.2", "fd00:21::2", "refused"},
		{"IPv6 as IPv4", "fd00:20::9", "fd00:20::2", "refused"},
		{"IPv4 as IPv6", "10.20.0.2", "10.20.0.9", "refused"},
		{"no address", "", "", "refused"},
	} {
		err := d.st.ConfigureServer(ctx, "store-one", withStore(mesh, tc.v4, tc.v6))
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
		if desiredWriterSnapshot(t, d) != before {
			t.Fatalf("%s: refused call changed durable state", tc.name)
		}
	}
}

// A5: two calls for one store queue at the desired-state lock. Both succeed,
// and the audit rows tell the whole story: the second starts where the first
// ended, and the last one names the stored address.
func TestConfigureActiveStoreConcurrently(t *testing.T) {
	d, mesh := newActiveStore(t, "10.20.0.2", "")
	ctx := context.Background()
	st := open(t, d.url, store.WithLockTimeout(testwait.Limit(t)))
	before := desiredWriterCounts(t, d)
	release := holdLock(t, d, store.LockClassDesiredState, "0")
	done := make(chan error, 2)
	for _, v4 := range []string{"10.20.0.8", "10.20.0.9"} {
		go func() { done <- st.ConfigureServer(ctx, "store-one", withStore(mesh, v4, "")) }()
	}
	storetest.WaitFor(t, d.conn, done, "both calls waiting for 9801", storetest.AdvisoryWaitersQuery, int64(store.LockClassDesiredState), 2)
	release()
	must(t, result(t, "one call", done))
	must(t, result(t, "the other call", done))
	if got := desiredWriterCounts(t, d); got != [2]int64{before[0] + 2, before[1] + 2} {
		t.Fatalf("revision/audit: %v -> %v", before, got)
	}
	rows, err := d.st.ListAudit(ctx, 2)
	must(t, err)
	stored, first, second := storeAddresses(t, d, activeGate)[0], rows[1].Details, rows[0].Details
	if first["old_gate_ipv4"] != "10.20.0.2" || first["gate_ipv4"] == second["gate_ipv4"] || second["old_gate_ipv4"] != first["gate_ipv4"] || second["gate_ipv4"] != stored {
		t.Fatalf("stored %s, audit %v then %v", stored, first, second)
	}
}
