package store

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store/db"
)

// DesiredConfig is operator-owned addressing. Prefixes must be the actual mesh
// and edge-private allocations, never learned from agent reports.
type DesiredConfig struct {
	StoreIPv4, StoreIPv6, EdgeIPv4 netip.Addr
	// FilterIPv4 and FilterIPv6 are where the edges reach the filter gate. One
	// that is not given stays; RemoveFilterRole removes both with the role.
	FilterIPv4, FilterIPv6 netip.Addr
	Mesh, EdgePrivate      []netip.Prefix
	// RemoveStoreIPv4 and RemoveStoreIPv6 take that address away from the
	// store. A call that changes an active store must give or remove every
	// address the store has.
	RemoveStoreIPv4, RemoveStoreIPv6 bool
}

func inAllocation(a netip.Addr, family4 bool, ps []netip.Prefix) bool {
	if !a.IsValid() {
		return true
	}
	if a.Is4() != family4 || a.Is4In6() || a.Zone() != "" || !a.IsGlobalUnicast() || a.IsLoopback() {
		return false
	}
	for _, p := range ps {
		if p.IsValid() && p == p.Masked() && p.Contains(a) {
			return true
		}
	}
	return false
}

// ConfigureServer allocates a joining store's route before any health report.
// It may also correct the gate addresses of an active store, with or without
// mailboxes; the gate name, the port and the state stay. For an active store
// it refuses a call that leaves out an address the store has, unless the call
// removes that address explicitly: an address must never disappear by
// accident. A store always keeps at least one address. An already published
// edge identity is immutable here.
func (s *Store) ConfigureServer(ctx context.Context, name string, c DesiredConfig) error {
	if c.EdgeIPv4.IsValid() && !c.EdgeIPv4.IsPrivate() {
		return ErrRefused
	}
	if !inAllocation(c.StoreIPv4, true, c.Mesh) || !inAllocation(c.StoreIPv6, false, c.Mesh) || !inAllocation(c.EdgeIPv4, true, c.EdgePrivate) {
		return ErrRefused
	}
	if !inAllocation(c.FilterIPv4, true, c.Mesh) || !inAllocation(c.FilterIPv6, false, c.Mesh) {
		return refusef("the address of a filter gate must be inside the mesh (NUNTIUS_MESH_PREFIXES)")
	}
	hasFilter := c.FilterIPv4.IsValid() || c.FilterIPv6.IsValid()
	removes := c.RemoveStoreIPv4 || c.RemoveStoreIPv6
	if !c.StoreIPv4.IsValid() && !c.StoreIPv6.IsValid() && !c.EdgeIPv4.IsValid() && !removes && !hasFilter {
		return ErrRefused
	}
	if c.RemoveStoreIPv4 && c.StoreIPv4.IsValid() || c.RemoveStoreIPv6 && c.StoreIPv6.IsValid() {
		return fmt.Errorf("a store gate address cannot be set and removed in one call: %w", ErrRefused)
	}
	return s.write(ctx, "server.configure", func(ctx context.Context, q *db.Queries) (audit, error) {
		a := audit{object: name}
		sv, err := q.LockServerForUpdate(ctx, name)
		if errors.Is(err, pgx.ErrNoRows) {
			return a, notFound("server", name)
		}
		if err != nil {
			return a, err
		}
		if sv.RemovedAt.Valid {
			return a, ErrRefused
		}
		hasStore := c.StoreIPv4.IsValid() || c.StoreIPv6.IsValid() || removes
		if hasStore && !slices.Contains(sv.Roles, "store") || c.EdgeIPv4.IsValid() && !slices.Contains(sv.Roles, "edge") {
			return a, ErrRefused
		}
		if hasFilter && !slices.Contains(sv.Roles, roleFilter) {
			return a, refusef("%s does not have the role filter: run nuntius server roles %s --add filter first", name, name)
		}
		changed := false
		if hasFilter {
			if changed, err = setFilterGate(ctx, q, sv.ID, c); err != nil {
				return a, err
			}
			if changed {
				a.details = map[string]any{"filter_gate_ipv4": addrText(c.FilterIPv4), "filter_gate_ipv6": addrText(c.FilterIPv6)}
			}
		}
		if c.EdgeIPv4.IsValid() {
			old, err := q.DesiredServerConfig(ctx, sv.ID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return a, err
			}
			if old.EdgeGateIpv4 == nil || *old.EdgeGateIpv4 != c.EdgeIPv4 {
				if old.EdgeIdentityPublished {
					return a, ErrRefused
				}
				if err := q.SetDesiredServerConfig(ctx, db.SetDesiredServerConfigParams{ServerID: sv.ID, EdgeGateIpv4: optionalAddr(c.EdgeIPv4)}); err != nil {
					return a, err
				}
				changed = true
			}
		}
		if hasStore {
			conflict, err := q.ConflictingStoreAddress(ctx, db.ConflictingStoreAddressParams{ServerID: sv.ID, V4: optionalAddr(c.StoreIPv4), V6: optionalAddr(c.StoreIPv6)})
			if err != nil {
				return a, err
			}
			if conflict {
				return a, ErrExists
			}
			rows, err := q.LockServerStores(ctx, sv.ID)
			if err != nil {
				return a, err
			}
			if len(rows) > 1 {
				return a, ErrRefused
			}
			noAddress := !c.StoreIPv4.IsValid() && !c.StoreIPv6.IsValid()
			if len(rows) == 1 {
				family, option, addr := leftOutAddress(rows[0], c)
				if addr != nil && rows[0].State == StoreActive && !noAddress {
					return a, fmt.Errorf("the active store of %s has the %s gate address %s, which this call leaves out: repeat it with --store-gate-%s, or remove it with --remove-store-gate-%s: %w",
						name, family, addr, option, option, ErrRefused)
				}
				if addr != nil && noAddress {
					return a, fmt.Errorf("this call gives no gate address for the store of %s: repeat the %s address %s that stays with --store-gate-%s: %w",
						name, family, addr, option, ErrRefused)
				}
			}
			if noAddress {
				return a, fmt.Errorf("the store of %s needs at least one gate address, the last one cannot be removed: %w", name, ErrRefused)
			}
			gateName := name + ".store.nuntius.internal"
			if len(rows) == 0 {
				port, err := q.AllocateEgressPort(ctx)
				if err != nil {
					return a, err
				}
				if port < 20000 || port > 29996 {
					return a, ErrRefused
				}
				_, err = q.InsertStore(ctx, db.InsertStoreParams{ServerName: name, GateName: gateName, GateIpv4: optionalAddr(c.StoreIPv4), GateIpv6: optionalAddr(c.StoreIPv6), EgressPort: &port})
				if err != nil {
					return a, err
				}
				if err := checkLimits(ctx, q, growsRows); err != nil {
					return a, err
				}
				changed = true
			} else {
				r := rows[0]
				if r.GateName != gateName {
					return a, ErrRefused
				}
				if addrEqual(r.GateIpv4, c.StoreIPv4) && addrEqual(r.GateIpv6, c.StoreIPv6) && r.EgressPort != nil {
					return a, nilIfChanged(changed)
				}
				port := r.EgressPort
				if port == nil {
					v, e := q.AllocateEgressPort(ctx)
					if e != nil {
						return a, e
					}
					port = &v
				}
				if *port < 20000 || *port > 29996 || *port%4 != 0 {
					return a, ErrRefused
				}
				_, err = q.SetStoreRouting(ctx, db.SetStoreRoutingParams{GateName: gateName, GateIpv4: optionalAddr(c.StoreIPv4), GateIpv6: optionalAddr(c.StoreIPv6), EgressPort: port})
				if err != nil {
					return a, err
				}
				old := mailStore(r.ID, name, r.GateName, r.GateIpv4, r.GateIpv6, r.EgressPort, r.State, r.CreatedAt)
				if a.details == nil {
					a.details = map[string]any{}
				}
				maps.Copy(a.details, map[string]any{
					"state":         r.State,
					"old_gate_ipv4": addrText(old.GateIPv4), "old_gate_ipv6": addrText(old.GateIPv6),
					"gate_ipv4": addrText(c.StoreIPv4), "gate_ipv6": addrText(c.StoreIPv6),
				})
				changed = true
			}
		}
		return a, nilIfChanged(changed)
	})
}

// setFilterGate stores the given addresses of the server's filter gate, which
// no other gate may have, and tells whether that changed anything.
func setFilterGate(ctx context.Context, q *db.Queries, serverID int64, c DesiredConfig) (bool, error) {
	for _, addr := range []netip.Addr{c.FilterIPv4, c.FilterIPv6} {
		if !addr.IsValid() {
			continue
		}
		taken, err := q.ConflictingFilterAddress(ctx, db.ConflictingFilterAddressParams{Address: addr, ServerID: serverID})
		if err != nil {
			return false, err
		}
		if taken {
			return false, existsf("another gate has the address %s: every gate needs an address of its own", addr)
		}
	}
	old, err := q.FilterGate(ctx, serverID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	if (!c.FilterIPv4.IsValid() || addrEqual(old.FilterGateIpv4, c.FilterIPv4)) && (!c.FilterIPv6.IsValid() || addrEqual(old.FilterGateIpv6, c.FilterIPv6)) {
		return false, nil
	}
	return true, q.SetFilterGate(ctx, db.SetFilterGateParams{ServerID: serverID, V4: optionalAddr(c.FilterIPv4), V6: optionalAddr(c.FilterIPv6)})
}

// leftOutAddress is the first address of the store r that c neither gives nor
// removes, with its family and the suffix of its options; "" and nil for none.
func leftOutAddress(r db.Store, c DesiredConfig) (family, option string, addr *netip.Addr) {
	if r.GateIpv4 != nil && !c.StoreIPv4.IsValid() && !c.RemoveStoreIPv4 {
		return "IPv4", "ipv4", r.GateIpv4
	}
	if r.GateIpv6 != nil && !c.StoreIPv6.IsValid() && !c.RemoveStoreIPv6 {
		return "IPv6", "ipv6", r.GateIpv6
	}
	return "", "", nil
}

func addrEqual(a *netip.Addr, b netip.Addr) bool {
	return a == nil && !b.IsValid() || a != nil && *a == b
}

var errNoChange = errors.New("no source change")

func nilIfChanged(changed bool) error {
	if changed {
		return nil
	}
	return errNoChange
}
