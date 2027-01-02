package config

import (
	"log/slog"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadDefaults(t *testing.T) {
	c := Load(env(nil))
	if c.Listen != DefaultListen || c.LogLevel != DefaultLogLevel || c.DatabaseURL != "" || c.KEKFile != "/var/lib/nuntius/kek/kek" ||
		c.ControlGateDir != "/var/lib/nuntius/control-gate" || c.WebSocketDir != "" {
		t.Errorf("defaults: %+v", c)
	}
	c = Load(env(map[string]string{
		EnvDatabaseURL:    "postgres://db/nuntius",
		EnvListen:         "0.0.0.0:9000",
		EnvLogLevel:       "debug",
		EnvKEKFile:        "/k/kek",
		EnvControlGateDir: "/k/gate",
		EnvWebSocketDir:   "/k/web",
	}))
	if c.Listen != "0.0.0.0:9000" || c.LogLevel != "debug" || c.DatabaseURL != "postgres://db/nuntius" || c.KEKFile != "/k/kek" ||
		c.ControlGateDir != "/k/gate" || c.WebSocketDir != "/k/web" {
		t.Errorf("from the environment: %+v", c)
	}
}

func TestRequireDatabaseURL(t *testing.T) {
	_, err := Load(env(nil)).RequireDatabaseURL()
	if err == nil || !strings.Contains(err.Error(), EnvDatabaseURL) {
		t.Errorf("missing URL: %v, want an error naming %s", err, EnvDatabaseURL)
	}
	u, err := Load(env(map[string]string{EnvDatabaseURL: "postgres://db/nuntius"})).RequireDatabaseURL()
	if err != nil || u != "postgres://db/nuntius" {
		t.Errorf("set URL: %q, %v", u, err)
	}
}

func TestACMEResolverAddress(t *testing.T) {
	if a, err := Load(env(nil)).ACMEResolverAddress(); err != nil || a.IsValid() {
		t.Errorf("unset: %v, %v, want no address", a, err)
	}
	for _, ip := range []string{"172.29.1.53", "fd7c:3b9e:5a21:1::53"} {
		if a, err := Load(env(map[string]string{EnvACMEResolver: ip})).ACMEResolverAddress(); err != nil || a.String() != ip {
			t.Errorf("%s: %v, %v", ip, a, err)
		}
	}
	for _, bad := range []string{"dns.example.test", "172.29.1.53:53", " 172.29.1.53"} {
		if a, err := Load(env(map[string]string{EnvACMEResolver: bad})).ACMEResolverAddress(); err == nil || !strings.Contains(err.Error(), EnvACMEResolver) {
			t.Errorf("%q: %v, %v, want an error naming the variable", bad, a, err)
		}
	}
}

func TestCheckListen(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:8080", ":8080", "[::1]:0", "localhost:65535"} {
		if err := CheckListen(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "nope", "127.0.0.1", "127.0.0.1:http", "127.0.0.1:65536", "127.0.0.1:-1", "127.0.0.1:+80", "127.0.0.1:080"} {
		if err := CheckListen(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseLogLevel(t *testing.T) {
	if l, err := ParseLogLevel("warn"); err != nil || l != slog.LevelWarn {
		t.Errorf("warn: %v, %v", l, err)
	}
	if _, err := ParseLogLevel("loud"); err == nil || !strings.Contains(err.Error(), EnvLogLevel) {
		t.Errorf("loud: %v", err)
	}
}

// Load owns environment-name wiring, while the CLI validates CIDR syntax.
// Keep the two allocations distinct and preserve raw values for that validator.
func TestLoadGateAllocations(t *testing.T) {
	for _, tc := range []struct{ mesh, edge string }{
		{"", ""},
		{"10.20.0.0/24,fd00:20::/64", "172.20.0.0/24,192.168.20.0/24"},
		{"10.20.0.0/24", ""},
		{"", "172.20.0.0/24"},
		{"10.20.0.1/24,bad", " 172.20.0.0/24"},
	} {
		cfg := Load(env(map[string]string{"NUNTIUS_MESH_PREFIXES": tc.mesh, "NUNTIUS_EDGE_PRIVATE_PREFIXES": tc.edge}))
		if cfg.MeshPrefixes != tc.mesh || cfg.EdgePrivatePrefixes != tc.edge {
			t.Fatalf("allocation environment mapping: mesh=%q edge=%q, want %q / %q", cfg.MeshPrefixes, cfg.EdgePrivatePrefixes, tc.mesh, tc.edge)
		}
	}
}
