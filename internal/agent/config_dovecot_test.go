package agent

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// TestDovecotFlags: the doveadm socket and IMAP flags of pklnx/nuntius#40.
func TestDovecotFlags(t *testing.T) {
	base := []string{"--name", "mail-one", "--roles", "edge,store", "--gates", "edge=172.29.2.20,store=172.29.2.20",
		"--private-net", "172.29.1.0/24,172.29.2.0/24", "--mesh-net", "172.29.8.0/24", "--edge-gate-ipv4", "172.29.2.20"}
	c, err := ParseFlags(base, "dev")
	must(t, err)
	if c.DovecotAPI[EdgeDovecot] != "/run/nuntius/edge-dovecot-api/doveadm.sock" || c.DovecotAPI[StoreDovecot] != "/run/nuntius/store-dovecot-api/doveadm.sock" || len(c.DovecotIMAP) != 0 {
		t.Fatalf("defaults: %v %v", c.DovecotAPI, c.DovecotIMAP)
	}
	c, err = ParseFlags(append(base, "--edge-dovecot-imap", "172.29.1.10", "--store-dovecot-imap", "172.29.1.11", "--store-dovecot-api", "/run/x/doveadm.sock"), "dev")
	must(t, err)
	if c.DovecotIMAP[EdgeDovecot] != netip.MustParseAddr("172.29.1.10") || c.DovecotIMAP[StoreDovecot] != netip.MustParseAddr("172.29.1.11") || c.DovecotAPI[StoreDovecot] != "/run/x/doveadm.sock" {
		t.Fatalf("set: %v %v", c.DovecotAPI, c.DovecotIMAP)
	}
	for name, extra := range map[string][]string{
		"public":       {"--edge-dovecot-imap", "192.0.2.1"},
		"mesh":         {"--edge-dovecot-imap", "172.29.8.5"},
		"outside":      {"--edge-dovecot-imap", "10.9.9.9"},
		"not-literal":  {"--edge-dovecot-imap", "edge.internal"},
		"4in6":         {"--edge-dovecot-imap", "::ffff:172.29.1.10"},
		"relative-api": {"--edge-dovecot-api", "run/doveadm.sock"},
		"long-api":     {"--edge-dovecot-api", "/" + strings.Repeat("a", 107)},
	} {
		if _, err := ParseFlags(append(append([]string{}, base...), extra...), "dev"); !errors.Is(err, ErrConfig) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}
