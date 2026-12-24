package agent

import (
	"net/netip"
	"slices"

	"github.com/pklnx/nuntius/internal/edgereplica"
)

// warnRoutes logs the active store whose gate address is outside --mesh-net.
// Such an address makes this edge refuse the whole publication, which the
// closed error of a pass does not explain. It logs once per cause, not once
// per pass; the gate name and the address are not secret.
func (a *Agent) warnRoutes(stores []edgereplica.Store) {
	for _, s := range stores {
		if s.Removed || s.State != "active" {
			continue
		}
		// The address renderRoutes uses: IPv4 first.
		address := s.GateIPv4
		if address == nil {
			address = s.GateIPv6
		}
		if address == nil {
			continue
		}
		ip, e := netip.ParseAddr(*address)
		if e != nil || slices.ContainsFunc(a.cfg.Mesh, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			continue
		}
		if cause := s.GateName + " " + ip.String(); cause != a.routeWarned {
			a.routeWarned = cause
			a.log().Warn("store gate address outside --mesh-net: this edge takes no update", "store", s.GateName, "address", ip.String())
		}
		return
	}
	a.routeWarned = ""
}
