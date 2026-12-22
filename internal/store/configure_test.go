package store_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/pklnx/nuntius/internal/store"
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
	changed := config
	changed.StoreIPv4 = netip.MustParseAddr("10.20.0.4")
	refuse("store-one", changed, store.ErrRefused)
	changed.StoreIPv6 = netip.MustParseAddr("fd00:20::4")
	changed.EdgeIPv4 = netip.MustParseAddr("203.0.113.2")
	changed.EdgePrivate = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	refuse("both-roles", changed, store.ErrRefused)
}
