package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/join"
)

// The agent service of the template (pklnx/nuntius#44, part C): the operator's
// name, profiles and addresses against the stored identity.

// openLogged opens the fixture's agent with cfg and returns what it logs.
func (f *joinFixture) openLogged(t *testing.T, cfg Config) (*logBuffer, error) {
	t.Helper()
	_ = f.a.Close()
	logs := &logBuffer{}
	opt := f.opt
	opt.Log = slog.New(slog.NewTextHandler(logs, nil))
	a, e := Open(cfg, opt)
	if e == nil {
		f.a = a
	}
	return logs, e
}

func (f *joinFixture) all(t *testing.T) Config {
	c := configFixture(t, []string{"control", "edge", "store"})
	c.TokenFile = f.cfg.TokenFile
	return c
}

func TestRoleList(t *testing.T) {
	for list, want := range map[string]struct{ roles, unknown []string }{
		"":                                    {[]string{}, nil},
		"store,control,edge":                  {[]string{"control", "edge", "store"}, nil},
		"filter,control,edge,store,acme":      {[]string{"control", "edge", "store", "filter"}, nil},
		"edge,acme,front":                     {[]string{"edge"}, nil},
		"edge, store,edge":                    {[]string{"edge", "store"}, nil},
		"groupware":                           {[]string{}, nil},
		"*":                                   {[]string{}, []string{"*"}},
		"control,edgee,acme,filter,groupware": {[]string{"control", "filter"}, []string{"edgee"}},
	} {
		if roles, unknown := parseRoles(list); !slices.Equal(roles, want.roles) || !slices.Equal(unknown, want.unknown) {
			t.Errorf("%q: %q, unknown %q", list, roles, unknown)
		}
	}
	base := []string{"--name", "", "--roles", "", "--private-net", "172.29.1.0/24,172.29.2.0/24", "--gates"}
	c, e := ParseFlags(append(base, "control=172.29.1.20,edge=172.29.2.20,filter=172.29.2.21"), "dev")
	if e != nil || c.Gates["edge"] != netip.MustParseAddr("172.29.2.20") || c.Gates["filter"] != netip.MustParseAddr("172.29.2.21") || len(c.Gates) != 3 {
		t.Fatal("an empty name and role list are not refused by the flags", c.Gates, e)
	}
	for _, bad := range []string{"", "172.29.1.20", "control=", "groupware=172.29.1.20", "edge=172.29.1.20,edge=172.29.2.20", "edge=192.0.2.1"} {
		if _, e := ParseFlags(append(slices.Clone(base), bad), "dev"); !errors.Is(e, ErrConfig) {
			t.Errorf("gates %q accepted: %v", bad, e)
		}
	}
}

// TestGatePerRole: only the gates of the roles that apply are dialed.
func TestGatePerRole(t *testing.T) {
	f := newJoinFixture(t, "valid")
	cfg := configFixture(t, []string{"control", "edge", "store", "filter"})
	cfg.TokenFile = f.cfg.TokenFile
	cfg.Gates = map[string]netip.Addr{"control": netip.MustParseAddr("10.2.0.1"), "edge": netip.MustParseAddr("10.2.0.2"), "store": netip.MustParseAddr("10.2.0.3"), "filter": netip.MustParseAddr("10.2.0.4")}
	for _, tc := range []struct{ roles, want []string }{
		{[]string{"store", "control"}, []string{"10.2.0.1:7401", "10.2.0.3:7401"}},
		{[]string{"edge"}, []string{"10.2.0.2:7401"}},
		{[]string{"filter"}, []string{"10.2.0.4:7401"}},
	} {
		cfg.Roles = tc.roles
		_, e := f.openLogged(t, cfg)
		must(t, e)
		var dialed []string
		f.a.transport.dial = refuseDial(&dialed)
		if e = f.a.Reconcile(context.Background()); !errors.Is(e, errTransport) || !slices.Equal(dialed, tc.want) {
			t.Fatalf("%v: dialed %v, %v", tc.roles, dialed, e)
		}
	}
}

// TestNotConfigured: without a name or a role the agent waits, says once what
// is missing, asks nobody and keeps the token for later.
func TestNotConfigured(t *testing.T) {
	f := newJoinFixture(t, "valid")
	for _, tc := range []struct {
		cause  string
		change func(*Config)
	}{
		{"set NUNTIUS_SERVER_NAME", func(c *Config) { c.Name = "" }},
		{`NUNTIUS_SERVER_NAME \"Mail One\"`, func(c *Config) { c.Name = "Mail One" }},
		{"set COMPOSE_PROFILES", func(c *Config) { c.Roles = nil }},
	} {
		cfg := f.cfg
		tc.change(&cfg)
		logs, e := f.openLogged(t, cfg)
		must(t, e)
		for range 3 {
			if e := f.a.Reconcile(context.Background()); !errors.Is(e, ErrNotReady) {
				t.Fatal(tc.cause, e)
			}
		}
		if logs.count("level=WARN") != 1 || logs.count(tc.cause) != 1 || f.requests.Load() != 0 {
			t.Fatalf("%s: %d requests\n%s", tc.cause, f.requests.Load(), logs.b.String())
		}
	}
	// Corrected: the same volumes join.
	_, e := f.openLogged(t, f.cfg)
	must(t, e)
	must(t, f.a.transport.bootstrap(context.Background()))
}

func TestWaitsForToken(t *testing.T) {
	f := newJoinFixture(t, "valid")
	token := f.cfg.TokenFile
	must(t, os.Remove(token))
	logs, e := f.openLogged(t, f.cfg)
	must(t, e)
	for range 3 {
		if e := f.a.Reconcile(context.Background()); !errors.Is(e, ErrNotReady) {
			t.Fatal(e)
		}
	}
	if logs.count("nuntius agent token") != 1 || f.requests.Load() != 0 {
		t.Fatal(logs.b.String())
	}
	must(t, StoreToken(strings.NewReader(f.token.String()+"\n"), f.cfg.IdentityDir, token))
	must(t, f.a.transport.bootstrap(context.Background()))
}

// TestSettleBeforeJoin: until a join was sent, the operator's values replace
// the stored ones, each with an INFO line.
func TestSettleBeforeJoin(t *testing.T) {
	f := newJoinFixture(t, "valid")
	cfg := f.all(t)
	open := func(what string, change func(*Config), lines int) {
		t.Helper()
		change(&cfg)
		logs, e := f.openLogged(t, cfg)
		must(t, e)
		s := f.a.id.state
		if s.Name != cfg.Name || s.EdgeIP != cfg.EdgeGateIP || !slices.Equal(s.Roles, sortRoles(cfg.Roles)) || !slices.Equal(f.a.cfg.Roles, s.Roles) {
			t.Fatalf("%s: stored %q %v %q", what, s.Name, s.Roles, s.EdgeIP)
		}
		if logs.count("this server's name and roles") != lines || logs.count("level=ERROR") != 0 {
			t.Fatalf("%s:\n%s", what, logs.b.String())
		}
	}
	open("first", func(*Config) {}, 1)
	open("unchanged", func(*Config) {}, 0)
	open("another order", func(c *Config) { c.Roles = []string{"store", "edge", "control"} }, 0)
	open("another name", func(c *Config) { c.Name = "server-two" }, 1)
	open("one role less", func(c *Config) { c.Roles = []string{"control", "store"} }, 1)
	open("another edge address", func(c *Config) { c.EdgeGateIP = "10.2.0.21" }, 1)
	// A token of another control replaces the stored pin as well.
	f.a.id.state.Pin = strings.Repeat("0", 64)
	must(t, f.a.id.save())
	must(t, f.a.transport.bootstrap(context.Background()))
	token, e := readToken(f.a.cfg.TokenFile)
	must(t, e)
	if want := hex.EncodeToString(token.Pin[:]); f.a.id.state.Pin != want {
		t.Fatalf("stored pin %s, want the token's %s", f.a.id.state.Pin, want)
	}
}

// TestSettleAfterJoin: once a join was sent the stored identity decides, also
// when its answer was lost.
func TestSettleAfterJoin(t *testing.T) {
	for _, mode := range []string{"valid", "ambiguous"} {
		t.Run(mode, func(t *testing.T) {
			f := newJoinFixture(t, mode)
			base := f.all(t)
			_, e := f.openLogged(t, base)
			must(t, e)
			if e = f.a.transport.bootstrap(context.Background()); (e == nil) != (mode == "valid") {
				t.Fatal(e)
			}
			for _, tc := range []struct {
				what   string
				change func(*Config)
				errors []string
			}{
				{"another order", func(c *Config) { c.Roles = []string{"store", "edge", "control"} }, nil},
				{"fewer roles", func(c *Config) { c.Roles = []string{"edge"} }, []string{"COMPOSE_PROFILES gives the roles edge, this server is enrolled with control,edge,store: the change is ignored"}},
				{"no roles", func(c *Config) { c.Roles = nil }, []string{"COMPOSE_PROFILES gives the roles none, this server is enrolled with control,edge,store: the change is ignored"}},
				{"another name", func(c *Config) { c.Name = "server-two" }, []string{`NUNTIUS_SERVER_NAME is \"server-two\", this server is enrolled as server-one: the change is ignored`}},
				{"no name", func(c *Config) { c.Name = "" }, []string{`NUNTIUS_SERVER_NAME is \"\", this server is enrolled as server-one: the change is ignored`}},
			} {
				cfg := base
				tc.change(&cfg)
				logs, e := f.openLogged(t, cfg)
				must(t, e)
				if s := f.a.id.state; s.Name != "server-one" || f.a.cfg.Name != "server-one" || !slices.Equal(s.Roles, base.Roles) || !slices.Equal(f.a.cfg.Roles, base.Roles) || f.a.unconfigured != "" {
					t.Fatalf("%s: %q %v, stored %q %v", tc.what, f.a.cfg.Name, f.a.cfg.Roles, s.Name, s.Roles)
				}
				if logs.count("level=ERROR") != len(tc.errors) || len(tc.errors) == 1 && logs.count(tc.errors[0]) != 1 {
					t.Fatalf("%s:\n%s", tc.what, logs.b.String())
				}
			}
			cfg := base
			cfg.EdgeGateIP = "10.2.0.21"
			_, e = f.openLogged(t, cfg)
			if errors.Is(e, ErrRecovery) || !errors.Is(e, ErrConfig) || !strings.Contains(e.Error(), "NUNTIUS_SUBNET4") || !strings.Contains(e.Error(), "10.2.0.21") || !strings.Contains(e.Error(), "10.2.0.20") {
				t.Fatal("another edge address: ", e)
			}
		})
	}
	// Without the role edge its address does not matter.
	f := newJoinFixture(t, "valid")
	must(t, f.a.transport.bootstrap(context.Background()))
	f.cfg.EdgeGateIP = "10.2.0.21"
	_, e := f.openLogged(t, f.cfg)
	must(t, e)
}

// TestSettleFilterAfterJoin: COMPOSE_PROFILES decides about the role filter at every
// start, and about no other role. A server that has only this role keeps it.
func TestSettleFilterAfterJoin(t *testing.T) {
	const came = "the role filter came or went"
	f := newJoinFixture(t, "valid")
	withFilter := configFixture(t, []string{"control", "edge", "store", "filter"})
	withFilter.TokenFile = f.cfg.TokenFile
	base := withFilter
	base.Roles = []string{"control", "edge", "store"}
	_, e := f.openLogged(t, base)
	must(t, e)
	must(t, f.a.transport.bootstrap(context.Background()))
	for _, tc := range []struct {
		what          string
		config, roles string
		infos, errors int
	}{
		{"it comes", "control,edge,store,filter", "control,edge,store,filter", 1, 0},
		{"it stays", "filter,store,control,edge", "control,edge,store,filter", 0, 0},
		{"no list", "", "control,edge,store,filter", 0, 1},
		{"another role goes", "edge,store,filter", "control,edge,store,filter", 0, 1},
		{"it goes", "control,edge,store", "control,edge,store", 1, 0},
		{"no list without it", "", "control,edge,store", 0, 1},
		{"it comes and another role goes", "filter", "control,edge,store,filter", 1, 1},
	} {
		cfg := withFilter
		cfg.Roles, _ = parseRoles(tc.config)
		logs, e := f.openLogged(t, cfg)
		must(t, e)
		if roleList(f.a.cfg.Roles) != tc.roles || roleList(f.a.id.state.Roles) != tc.roles || logs.count(came) != tc.infos || logs.count("level=ERROR") != tc.errors {
			t.Errorf("%s: %v, stored %v\n%s", tc.what, f.a.cfg.Roles, f.a.id.state.Roles, logs.text())
		}
	}

	only := newJoinFixture(t, "valid")
	cfg := withFilter
	cfg.Roles, cfg.TokenFile = []string{"filter"}, only.cfg.TokenFile
	for _, dir := range []*string{&cfg.IdentityDir, &cfg.JournalDir, &cfg.StagingDir} {
		*dir = ownDir(t)
	}
	_, e = only.openLogged(t, cfg)
	must(t, e)
	must(t, only.a.transport.bootstrap(context.Background()))
	cfg.Roles = []string{"edge"}
	logs, e := only.openLogged(t, cfg)
	must(t, e)
	if roleList(only.a.cfg.Roles) != "filter" || logs.count("level=ERROR") != 1 {
		t.Errorf("a server with only the filter: %v\n%s", only.a.cfg.Roles, logs.text())
	}
}

func TestStoreToken(t *testing.T) {
	f := newJoinFixture(t, "ambiguous")
	file := f.cfg.TokenFile
	stored := func() string {
		raw, e := os.ReadFile(file)
		must(t, e)
		info, e := os.Stat(file)
		must(t, e)
		if info.Mode().Perm() != 0600 {
			t.Fatal(info.Mode())
		}
		return strings.TrimSpace(string(raw))
	}
	store := func(input string) error {
		return StoreToken(strings.NewReader(input), f.cfg.IdentityDir, file)
	}
	good := f.token.String()
	for name, bad := range map[string]string{"empty": "", "short": good[:len(good)-1], "two": good + "\n" + good, "prefix": "x" + good, "long": good + strings.Repeat(" ", maxTokenFile)} {
		if e := store(bad); !errors.Is(e, ErrToken) || bad != "" && strings.Contains(e.Error(), good[8:20]) {
			t.Errorf("%s: %v", name, e)
		}
	}
	if stored() != good {
		t.Fatal("a refused token changed the file")
	}
	second := join.Token{Pin: f.token.Pin}
	must(t, store(second.String()+"\n"))
	if stored() != second.String() {
		t.Fatal("the second token does not replace the first")
	}
	must(t, store(good))
	// The answer to the join is lost: another token cannot help any more.
	if e := f.a.transport.bootstrap(context.Background()); !errors.Is(e, ErrJoinUnknown) {
		t.Fatal(e)
	}
	if e := store(second.String()); !errors.Is(e, ErrToken) || !errors.Is(e, ErrJoinUnknown) || stored() != good {
		t.Fatal(e)
	}
	g := newJoinFixture(t, "valid")
	must(t, g.a.transport.bootstrap(context.Background()))
	if e := StoreToken(strings.NewReader(good), g.cfg.IdentityDir, g.cfg.TokenFile); !errors.Is(e, ErrToken) || !strings.Contains(e.Error(), "already enrolled as server-one") || !strings.Contains(e.Error(), "Rejoin a server") {
		t.Fatal(e)
	}
	must(t, os.Chmod(filepath.Dir(file), 0750)) // #nosec G302 -- the refused mode.
	if e := StoreToken(strings.NewReader(good), ownDir(t), file); !errors.Is(e, ErrToken) {
		t.Fatal("a readable directory was accepted", e)
	}
}

// TestHealth: passes that end keep the agent alive, whatever they return.
func TestHealth(t *testing.T) {
	f := newJoinFixture(t, "pin")
	ask := func() int {
		ln, e := ListenHealth("127.0.0.1:0")
		must(t, e)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); f.a.ServeHealth(ctx, ln) }()
		defer func() { cancel(); <-done }()
		resp, e := http.Get("http://" + ln.Addr().String() + "/healthz")
		must(t, e)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	old := time.Now().Add(-PassLimit)
	f.a.passed.Store(&old)
	if code := ask(); code != http.StatusServiceUnavailable {
		t.Fatal("alive without a pass: ", code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.a.opt.Wait = func(context.Context, time.Duration) error { cancel(); return context.Canceled }
	must(t, f.a.Run(ctx))
	if code := ask(); code != http.StatusOK {
		t.Fatal("not alive after a failed pass: ", code)
	}
	for _, bad := range []string{"0.0.0.0:8084", "172.29.1.30:8084", "8084", "localhost:8084"} {
		if _, e := ListenHealth(bad); !errors.Is(e, ErrConfig) {
			t.Errorf("%s accepted: %v", bad, e)
		}
	}
}

// refuseDial records what is dialed and answers nothing.
func refuseDial(dialed *[]string) func(context.Context, string, string) (net.Conn, error) {
	return func(_ context.Context, _, address string) (net.Conn, error) {
		*dialed = append(*dialed, address)
		return nil, errors.New("synthetic refusal")
	}
}

// TestRolesDifferFromControl: whole passes through the gates while control has
// other roles for this server than its profiles give. With fewer roles on
// control the certificate request is refused before the manifest is read; with
// more, the manifest carries too much. Both name both sides, once.
func TestRolesDifferFromControl(t *testing.T) {
	t.Parallel()
	all := []string{"control", "edge", "store"}
	for _, tc := range []struct {
		name            string
		control, server []string
		cause           string
	}{
		{"control has no store", []string{"control", "edge"}, all, "control sends bundles for the roles edge, but this server has edge,store"},
		{"control has no edge", []string{"control", "store"}, all, "control sends bundles for the roles store, but this server has edge,store"},
		{"control has neither", []string{"control"}, all, "control sends bundles for the roles none, but this server has edge,store"},
		{"control has more", all, []string{"control", "edge"}, "control sends bundles for the roles edge,store, but this server has edge"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRoleFixture(t, tc.control)
			logs := &logBuffer{}
			opt := f.a.opt
			opt.Log = slog.New(slog.NewTextHandler(logs, nil))
			f.cfg.Roles = tc.server
			must(t, f.a.Close())
			var e error
			f.a, e = Open(f.cfg, opt)
			must(t, e)
			// Before the first publication there is no manifest to compare.
			if e := f.a.Reconcile(f.ctx); !errors.Is(e, errTransport) {
				t.Fatal(e)
			}
			if want := map[bool]int{true: 1, false: 0}[len(tc.control) < len(tc.server)]; logs.count("control refuses the certificate for the role") != want {
				t.Fatalf("unpublished:\n%s", logs.b.String())
			}
			f.publish()
			for range 3 {
				if e := f.a.Reconcile(f.ctx); !errors.Is(e, errRoles) {
					t.Fatal(e)
				}
			}
			if logs.count(tc.cause) != 1 || logs.count(rolesMustMatchLogged) == 0 {
				t.Fatalf("want once: %s\n%s", tc.cause, logs.b.String())
			}
		})
	}
}

// rolesMustMatchLogged is the end of both causes as the text handler quotes it.
const rolesMustMatchLogged = `COMPOSE_PROFILES must be the same`

// TestNameDiffersFromControl: the name is part of the store gate's name.
func TestNameDiffersFromControl(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	logs := &logBuffer{}
	opt := f.a.opt
	opt.Log = slog.New(slog.NewTextHandler(logs, nil))
	f.cfg.Name = "server-two"
	must(t, f.a.Close())
	var e error
	f.a, e = Open(f.cfg, opt)
	must(t, e)
	_ = f.a.Reconcile(f.ctx)
	f.publish()
	for range 2 {
		if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrPublication) {
			t.Fatal(e)
		}
	}
	if logs.count("control knows this server by another name than server-two") != 1 {
		t.Fatal(logs.b.String())
	}
}

// TestKickWithIgnoredProfiles: an enrolled server whose profiles shrank goes
// on kicking revoked sessions.
func TestKickWithIgnoredProfiles(t *testing.T) {
	for _, roles := range [][]string{{"store"}, nil} {
		w := kickWorld(t)
		w.revoke(0)
		w.serve()
		w.id.state.Name, w.id.state.Roles, w.id.state.EdgeIP = w.cfg.Name, w.cfg.Roles, w.cfg.EdgeGateIP
		cfg := w.cfg
		cfg.Roles = roles
		var e error
		w.cfg, _, e = w.id.settle(cfg, w.a.log())
		must(t, e)
		w.reopen()
		must(t, w.a.kickPass(context.Background()))
		w.wantOpen("the other session", "b")
		if w.logs.count("the change is ignored") != 1 {
			t.Fatal(w.logs.b.String())
		}
	}
}
