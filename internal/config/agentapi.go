package config

import (
	"errors"
	"net/netip"
	"strings"
)

const (
	// EnvControlPrivateIPs lists Nuntius's fixed control-private bind addresses.
	EnvControlPrivateIPs = "NUNTIUS_CONTROL_PRIVATE_IPS"
	// EnvControlGateIPs lists only the control gate's exact private peer addresses.
	EnvControlGateIPs = "NUNTIUS_CONTROL_GATE_IPS"
)

// AgentAddresses is optional for standalone health/CLI use. Configuring either
// side requires both. Each side is at most one private IPv4 and one private IPv6;
// hostnames, wildcard/subnet trust and noncanonical spellings are refused.
func (c Config) AgentAddresses() (bind, peers []netip.Addr, err error) {
	if c.ControlPrivateIPs == "" && c.ControlGateIPs == "" {
		return nil, nil, nil
	}
	bind, err = privateIPs(c.ControlPrivateIPs)
	if err != nil {
		return nil, nil, err
	}
	peers, err = privateIPs(c.ControlGateIPs)
	if err != nil {
		return nil, nil, err
	}
	for _, b := range bind {
		for _, p := range peers {
			if b == p {
				return nil, nil, errors.New("control and gate addresses must differ")
			}
		}
	}
	return bind, peers, nil
}
func privateIPs(s string) ([]netip.Addr, error) {
	values := strings.Split(s, ",")
	if len(values) > 2 {
		return nil, errors.New("control addresses require one per family")
	}
	out := make([]netip.Addr, 0, len(values))
	families := map[bool]bool{}
	for _, v := range values {
		a, err := netip.ParseAddr(v)
		if err != nil || a.String() != v || a.Zone() != "" || a.Is4In6() || !a.IsPrivate() || families[a.Is4()] {
			return nil, errors.New("control addresses must be distinct canonical private IP literals")
		}
		families[a.Is4()] = true
		out = append(out, a)
	}
	return out, nil
}
