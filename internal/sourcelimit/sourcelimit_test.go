package sourcelimit

import (
	"net/netip"
	"testing"
)

func TestOneSourceOneShare(t *testing.T) {
	for name, c := range map[string]struct {
		a, b string // "" is an address that is not known
		same bool
	}{
		"one IPv4 address":        {"192.0.2.1", "192.0.2.1", true},
		"two IPv4 addresses":      {"192.0.2.1", "192.0.2.2", false},
		"IPv4 written as IPv6":    {"192.0.2.1", "::ffff:192.0.2.1", true},
		"mapped, two addresses":   {"::ffff:192.0.2.1", "::ffff:192.0.2.2", false},
		"one IPv6 /64":            {"2001:db8:0:1::1", "2001:db8:0:1:ffff::2", true},
		"two IPv6 /64":            {"2001:db8:0:1::1", "2001:db8:0:2::1", false},
		"a zone changes nothing":  {"fe80::1%a", "fe80::1%b", true},
		"both not known":          {"", "", true},
		"not known is its own":    {"", "192.0.2.1", false},
		"not known and any IPv4":  {"", "0.0.0.0", false},
		"not known and IPv6 zero": {"", "::", false},
	} {
		t.Run(name, func(t *testing.T) {
			address := func(s string) netip.Addr {
				if s == "" {
					return netip.Addr{}
				}
				return netip.MustParseAddr(s)
			}
			l := New(1)
			release, ok := l.Take(address(c.a))
			if !ok {
				t.Fatal("the first place was refused")
			}
			second, ok := l.Take(address(c.b))
			if ok == c.same {
				t.Fatalf("%q and %q: second place given=%v", c.a, c.b, ok)
			}
			if ok {
				second()
			}
			release()
			if len(l.held) != 0 {
				t.Fatalf("remembers %v without a place in use", l.held)
			}
			if release, ok = l.Take(address(c.b)); !ok {
				t.Fatal("the place did not come back")
			}
			release()
		})
	}
}
