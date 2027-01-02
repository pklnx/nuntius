package acmeresponder

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
)

// Port is the only port of TLS-ALPN-01 (RFC 8737, section 3).
const Port = 443

// Config is the responder's start configuration, from flags only.
type Config struct {
	// Listen are the container's own fixed addresses: at most one IPv4 and one
	// IPv6 address.
	Listen []netip.Addr
	// Published are the host's addresses that Port is published to. The
	// responder does not bind them. It only refuses to run with a wildcard,
	// because Docker would then publish the port on every interface.
	Published []netip.Addr
	// Front keeps the port open without a challenge and passes connections on:
	// the Compose profile front.
	Front bool
	// Dir is the volume with the challenge, which the agent writes.
	Dir string
	// StatusDir is the private directory of the status socket.
	StatusDir string
}

// ParseAddrs parses and checks the values of an address flag.
func ParseAddrs(flag string, in []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(in))
	for _, s := range in {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("--%s: %q is not an IP address", flag, s)
		}
		out = append(out, a)
	}
	return out, checkAddrs(flag, out)
}

// checkAddrs allows one specific address per family. 0.0.0.0/8 and ::/80 hold
// the wildcards in all their spellings, IPv4-mapped ones included, as in
// deploy/edge/check-edge-addresses.sh.
func checkAddrs(flag string, in []netip.Addr) error {
	if len(in) == 0 {
		return fmt.Errorf("--%s is required", flag)
	}
	var v4, v6 bool
	for _, a := range in {
		switch {
		case !a.IsValid():
			return fmt.Errorf("--%s: not an IP address", flag)
		case a.Zone() != "" || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
			return fmt.Errorf("--%s: %s is not the address of one interface", flag, a)
		case a.Is4() && a.As4()[0] == 0 || a.Is6() && netip.PrefixFrom(netip.IPv6Unspecified(), 80).Contains(a):
			return fmt.Errorf("--%s: %s means every interface or is no address of an edge", flag, a)
		case a.Is4() && v4 || a.Is6() && v6:
			return fmt.Errorf("--%s takes at most one IPv4 and one IPv6 address", flag)
		}
		v4, v6 = v4 || a.Is4(), v6 || a.Is6()
	}
	return nil
}

// Check validates the whole configuration.
func (c Config) Check() error {
	if err := checkAddrs("listen", c.Listen); err != nil {
		return err
	}
	if err := checkAddrs("published", c.Published); err != nil {
		return err
	}
	for _, d := range []string{c.Dir, c.StatusDir} {
		if !filepath.IsAbs(d) || filepath.Clean(d) != d {
			return errors.New("--dir and --status-dir must be absolute paths")
		}
	}
	if c.Dir == c.StatusDir {
		return errors.New("--dir and --status-dir must differ")
	}
	return nil
}
