package store_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

// fakeSeal and fakeSRS are sealed rows of the right shape without a key in them.
func fakeSeal(name string) store.SecretRow {
	return store.SecretRow{Name: name, Version: 1, Public: []byte{1}, KEKID: make([]byte, 16), Sealed: make([]byte, 29)}
}

func fakeSRS(version int) store.SecretRow {
	return store.SecretRow{Name: "srs", Version: version, KEKID: make([]byte, 16), Sealed: make([]byte, 60)}
}

// prepareSending gives the fixture what the sending cases of
// TestDesiredWriterCategoryAtomicity change: example.org has an active key and a
// trusted sender, example.net sends and has a new key too, srv4 the role filter.
func prepareSending(t *testing.T, d *testDB) {
	t.Helper()
	ctx := context.Background()
	for _, domain := range []string{"example.org", "example.net"} {
		_, err := d.st.AddDKIMKey(ctx, domain, "used", fakeSeal)
		must(t, err)
		_, err = d.st.ActivateDKIMKey(ctx, domain, "used", time.Now())
		must(t, err)
	}
	_, err := d.st.SetSending(ctx, "example.net", true)
	must(t, err)
	_, err = d.st.AddDKIMKey(ctx, "example.net", "made", fakeSeal)
	must(t, err)
	must(t, d.st.AddTrustedSender(ctx, store.TrustedSender{Domain: "example.org", Network: netip.MustParsePrefix("192.0.2.0/24")}))
	_, _, err = d.st.AddFilterRole(ctx, "srv4")
	must(t, err)
	exec(t, d.conn, sqlSecret("srs", 1, -1, 60))
}

// refused wants a refusal with exactly text and no trace of the change.
func refused(t *testing.T, d *testDB, what, text string, change func() error) {
	t.Helper()
	before := desiredWriterSnapshot(t, d)
	if err := change(); !errors.Is(err, store.ErrRefused) || err.Error() != text {
		t.Errorf("%s: %v\nwant the refusal: %s", what, err, text)
	}
	if desiredWriterSnapshot(t, d) != before {
		t.Errorf("%s: the refused change left a trace", what)
	}
}

func keyStates(t *testing.T, d *testDB, domain string) []string {
	t.Helper()
	dom, err := d.st.SendingDomain(context.Background(), domain)
	must(t, err)
	return names(dom.Keys, func(k store.DKIMKey) string { return k.Selector + ":" + k.State })
}

func secretCount(t *testing.T, d *testDB, where string) (n int) {
	t.Helper()
	must(t, d.conn.QueryRow(context.Background(), "SELECT count(*) FROM control_secrets WHERE "+where).Scan(&n))
	return n
}

// The life of the keys of a domain and of an alias domain: made, active,
// replaced, active again, gone.
func TestDKIMKeyLifecycle(t *testing.T) {
	for _, domain := range []string{"example.org", "example.info"} {
		t.Run(domain, func(t *testing.T) {
			ctx := context.Background()
			d := newTestDB(t)
			seed(t, d)
			now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
			add := func(selector string) {
				t.Helper()
				k, err := d.st.AddDKIMKey(ctx, domain, selector, fakeSeal)
				must(t, err)
				if n := secretCount(t, d, "name = '"+store.DKIMSecretName(k.ID)+"'"); n != 1 || k.State != store.DKIMNew {
					t.Fatalf("key %+v has %d sealed rows", k, n)
				}
			}
			activate := func(selector string, at time.Time) store.SendingDomain {
				t.Helper()
				before, err := d.st.ActivateDKIMKey(ctx, domain, selector, at)
				must(t, err)
				return before
			}
			retire := func(selector string, force bool, at time.Time) error {
				_, err := d.st.RetireDKIMKey(ctx, domain, selector, force, at)
				return err
			}
			on := func(on bool) error { _, err := d.st.SetSending(ctx, domain, on); return err }

			refused(t, d, "sending without a key", domain+" has no active DKIM key: run nuntius dkim add, publish the record and run nuntius dkim activate first", func() error { return on(true) })
			add("one")
			refused(t, d, "sending with a new key", domain+" has no active DKIM key: run nuntius dkim add, publish the record and run nuntius dkim activate first", func() error { return on(true) })
			refused(t, d, "second new key", domain+" already has the new key one: activate it, or delete it with nuntius dkim retire "+domain+" --selector one", func() error {
				_, err := d.st.AddDKIMKey(ctx, domain, "two", fakeSeal)
				return err
			})
			_, err := d.st.AddDKIMKey(ctx, domain, "one", fakeSeal)
			if !errors.Is(err, store.ErrExists) {
				t.Errorf("selector in use: %v, want ErrExists", err)
			}
			if before := activate("one", now); before.Active() != nil {
				t.Errorf("before the first activation: %+v", before)
			}
			must(t, on(true))
			quiet := desiredWriterSnapshot(t, d)
			must(t, on(true))
			activate("one", now.Add(time.Hour))
			if desiredWriterSnapshot(t, d) != quiet {
				t.Error("the same switch and the same key again changed something")
			}
			for _, force := range []bool{false, true} {
				refused(t, d, "retire the key in use", "one is the key in use: activate another one or switch sending off first", func() error { return retire("one", force, now) })
			}

			add("two")
			if before := activate("two", now); before.Active() == nil || before.Active().Selector != "one" {
				t.Errorf("before the second activation: %+v", before)
			}
			wantNames(t, "after the change", keyStates(t, d, domain), []string{"two:active", "one:old"})
			early := "one was in use until 2026-12-20: mail signed with it can still be on its way. Retire it from 2027-01-04, or use --now if the key was stolen"
			refused(t, d, "retire at once", early, func() error { return retire("one", false, now) })
			refused(t, d, "retire just before 14 days", early, func() error { return retire("one", false, now.Add(store.DKIMKeep-time.Second)) })

			// A mistake is undone: the old key is active again, its time as an old
			// one is forgotten, and the other one's 14 days start.
			back := now.Add(24 * time.Hour)
			activate("one", back)
			wantNames(t, "after going back", keyStates(t, d, domain), []string{"one:active", "two:old"})
			dom, err := d.st.SendingDomain(ctx, domain)
			must(t, err)
			if k := dom.Key("one"); k.ReplacedAt != nil || !k.ActivatedAt.Equal(back) {
				t.Errorf("the key that is active again: %+v", k)
			}
			if k := dom.Key("two"); k.ReplacedAt == nil || !k.ReplacedAt.Equal(back) {
				t.Errorf("the key that was replaced: %+v", k)
			}
			must(t, retire("two", false, back.Add(store.DKIMKeep)))
			add("three")
			must(t, retire("three", false, back))
			add("four")
			activate("four", back)
			must(t, retire("one", true, back))
			wantNames(t, "at the end", keyStates(t, d, domain), []string{"four:active"})
			if n := secretCount(t, d, "name LIKE 'dkim/%'"); n != 1 {
				t.Errorf("%d sealed keys are left, want 1", n)
			}
			must(t, on(false))
			must(t, retire("four", false, back))
			if n := secretCount(t, d, "name LIKE 'dkim/%'"); n != 0 {
				t.Errorf("%d sealed keys are left, want none", n)
			}
			for what, err := range map[string]error{
				"retire an unknown key":   retire("four", false, back),
				"activate an unknown key": func() error { _, err := d.st.ActivateDKIMKey(ctx, domain, "four", now); return err }(),
				"unknown domain":          func() error { _, err := d.st.AddDKIMKey(ctx, "nowhere.example", "a", fakeSeal); return err }(),
				"switch unknown domain":   func() error { _, err := d.st.SetSending(ctx, "nowhere.example", true); return err }(),
			} {
				if !errors.Is(err, store.ErrNotFound) {
					t.Errorf("%s: %v, want ErrNotFound", what, err)
				}
			}
		})
	}
}

func TestDKIMKeyLimit(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	f := seed(t, d)
	exec(t, d.conn, `INSERT INTO control_secrets (name, version, public, kek_id, sealed)
		SELECT 'dkim/'||n, 1, '\x01', decode(repeat('00',16),'hex'), decode(repeat('00',29),'hex') FROM generate_series(1001, 1000+$1::integer) n`, store.MaxDKIMKeys-1)
	exec(t, d.conn, `INSERT INTO dkim_keys (id, domain_id, selector, state, activated_at, replaced_at) OVERRIDING SYSTEM VALUE
		SELECT n, $1, 'k'||n, 'old', now(), now() FROM generate_series(1001, 1000+$2::integer) n`, f.org, store.MaxDKIMKeys-1)
	_, err := d.st.AddDKIMKey(ctx, "example.org", "last", fakeSeal)
	must(t, err)
	refused(t, d, "one key more", "the installation has the maximum of 128 DKIM keys: retire old ones first", func() error {
		_, err := d.st.AddDKIMKey(ctx, "example.net", "more", fakeSeal)
		return err
	})
}

// atOnce runs change for each name while the desired-state lock is taken, lets
// them go together and returns how many were refused.
func atOnce(t *testing.T, d *testDB, changes ...func() error) (refused int) {
	t.Helper()
	exec(t, d.conn, "SELECT pg_advisory_lock($1,0)", store.LockClassDesiredState)
	done := make(chan error, len(changes))
	for _, change := range changes {
		go func() { done <- change() }()
	}
	storetest.WaitFor(t, d.conn, done, "the changes", storetest.AdvisoryWaitersQuery, store.LockClassDesiredState, len(changes))
	exec(t, d.conn, "SELECT pg_advisory_unlock($1,0)", store.LockClassDesiredState)
	for range changes {
		select {
		case err := <-done:
			if errors.Is(err, store.ErrRefused) {
				refused++
			} else if err != nil {
				t.Error(err)
			}
		case <-time.After(testwait.Limit(t)):
			t.Fatal("a change did not end")
		}
	}
	return refused
}

// At most eight servers have the role filter, in every way to add one, also when
// two come at once. A removed server does not count.
func TestFilterServerLimit(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	seed(t, d)
	create := func(name string) error {
		_, err := d.st.CreateServer(ctx, name, []string{"filter"})
		return err
	}
	role := func(name string) error { _, _, err := d.st.AddFilterRole(ctx, name); return err }
	join := func(name string) error {
		return d.st.PKIWrite(ctx, "server.add", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
			_, err := tx.InsertServer(ctx, name, []string{"filter"})
			return name, nil, err
		})
	}
	must(t, create("gone"))
	exec(t, d.conn, "UPDATE servers SET removed_at = now() WHERE name = 'gone'")
	for n := range store.MaxFilterServers - 1 {
		must(t, create(fmt.Sprintf("filter%d", n)))
	}
	if n := atOnce(t, d, func() error { return create("last") }, func() error { return role("srv2") }); n != 1 {
		t.Errorf("%d of two changes refused for the last place, want 1", n)
	}
	const full = "there are already 8 servers with the role filter"
	refused(t, d, "server add", full, func() error { return create("more") })
	refused(t, d, "server add with a token", full, func() error { return join("more") })
	refused(t, d, "server roles", full, func() error { return role("srv4") })
	_, err := d.st.CreateServer(ctx, "other", []string{"edge"})
	must(t, err)
}

// revokeNothing stands for pki.RemoveFilterRole, which has its own test.
func revokeNothing(context.Context, *store.PKITx, store.Server) (int, error) { return 0, nil }

func TestSetFilterRole(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	seed(t, d)
	mesh := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("fd00:20::/64")}
	set := func(name string, has bool, wantRoles string, wantConfigured bool) {
		t.Helper()
		var roles []string
		var configured bool
		var err error
		if has {
			roles, configured, err = d.st.AddFilterRole(ctx, name)
		} else {
			roles, err = d.st.RemoveFilterRole(ctx, name, revokeNothing)
		}
		must(t, err)
		if strings.Join(roles, ",") != wantRoles || configured != wantConfigured {
			t.Errorf("%s: roles %v, configured %v, want %s, %v", name, roles, configured, wantRoles, wantConfigured)
		}
		servers, err := d.st.ListServers(ctx)
		must(t, err)
		i := slices.IndexFunc(servers, func(s store.Server) bool { return s.Name == name })
		if strings.Join(servers[i].Roles, ",") != wantRoles {
			t.Errorf("%s has the stored roles %v, want %s", name, servers[i].Roles, wantRoles)
		}
	}
	addresses := func(name string) (v4, v6 string) {
		t.Helper()
		must(t, d.conn.QueryRow(ctx, `SELECT coalesce(host(filter_gate_ipv4),''), coalesce(host(filter_gate_ipv6),'')
			FROM server_desired_config c JOIN servers s ON s.id = c.server_id WHERE s.name = $1`, name).Scan(&v4, &v6))
		return v4, v6
	}
	configure := func(name, v4, v6 string) error {
		c := store.DesiredConfig{Mesh: mesh}
		if v4 != "" {
			c.FilterIPv4 = netip.MustParseAddr(v4)
		}
		if v6 != "" {
			c.FilterIPv6 = netip.MustParseAddr(v6)
		}
		return d.st.ConfigureServer(ctx, name, c)
	}

	refused(t, d, "address without the role", "srv4 does not have the role filter: run nuntius server roles srv4 --add filter first", func() error { return configure("srv4", "10.20.0.4", "") })
	set("srv4", true, "store,edge,filter", false)
	quiet := desiredWriterSnapshot(t, d)
	set("srv4", true, "store,edge,filter", false)
	if desiredWriterSnapshot(t, d) != quiet {
		t.Error("the same role again changed something")
	}
	must(t, configure("srv4", "10.20.0.4", ""))
	must(t, configure("srv4", "", "fd00:20::4"))
	if v4, v6 := addresses("srv4"); v4 != "10.20.0.4" || v6 != "fd00:20::4" {
		t.Errorf("srv4 has the filter addresses %q and %q", v4, v6)
	}
	quiet = desiredWriterSnapshot(t, d)
	must(t, configure("srv4", "10.20.0.4", ""))
	if desiredWriterSnapshot(t, d) != quiet {
		t.Error("the same address again changed something")
	}
	set("srv4", true, "store,edge,filter", true)

	// An address belongs to one gate only.
	refused(t, d, "outside the mesh", "the address of a filter gate must be inside the mesh (NUNTIUS_MESH_PREFIXES)", func() error { return configure("srv4", "10.21.0.4", "") })
	set("srv2", true, "edge,filter", false)
	taken := func(what, name, v4, v6 string) {
		t.Helper()
		if err := configure(name, v4, v6); !errors.Is(err, store.ErrExists) {
			t.Errorf("%s: %v, want ErrExists", what, err)
		}
	}
	taken("another filter gate's IPv4", "srv2", "10.20.0.4", "")
	taken("another filter gate's IPv6", "srv2", "", "fd00:20::4")
	exec(t, d.conn, "UPDATE stores SET gate_ipv4 = '10.20.0.5', gate_ipv6 = 'fd00:20::5' WHERE gate_name = 'srv1.store.nuntius.internal'")
	taken("a store gate's IPv4", "srv2", "10.20.0.5", "")
	taken("a store gate's IPv6", "srv2", "", "fd00:20::5")
	exec(t, d.conn, "UPDATE server_desired_config SET edge_gate_ipv4 = '10.20.0.6' WHERE server_id = (SELECT id FROM servers WHERE name = 'srv4')")
	taken("an edge gate's address", "srv2", "10.20.0.6", "")
	taken("the edge gate's address of the same server", "srv4", "10.20.0.6", "")
	for _, c := range []store.DesiredConfig{{StoreIPv4: netip.MustParseAddr("10.20.0.4"), Mesh: mesh}, {StoreIPv6: netip.MustParseAddr("fd00:20::4"), Mesh: mesh}} {
		if err := d.st.ConfigureServer(ctx, "srv4", c); err == nil {
			t.Error("a store gate got the address of a filter gate")
		}
	}

	// Without the role the addresses are free again.
	boom := errors.New("not revoked")
	if _, err := d.st.RemoveFilterRole(ctx, "srv4", func(context.Context, *store.PKITx, store.Server) (int, error) { return 0, boom }); !errors.Is(err, boom) {
		t.Fatalf("a revocation that fails: %v", err)
	}
	set("srv4", true, "store,edge,filter", true)
	set("srv4", false, "store,edge", false)
	quiet = desiredWriterSnapshot(t, d)
	set("srv4", false, "store,edge", false)
	if desiredWriterSnapshot(t, d) != quiet {
		t.Error("the role taken away again changed something")
	}
	if v4, v6 := addresses("srv4"); v4 != "" || v6 != "" {
		t.Errorf("srv4 without the role keeps the addresses %q and %q", v4, v6)
	}
	must(t, configure("srv2", "10.20.0.4", "fd00:20::4"))
	// The same holds for a removed server.
	must(t, d.st.PKIWrite(ctx, "server.remove", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		sv, err := tx.LockServer(ctx, "srv2", true)
		if err != nil {
			return "", nil, err
		}
		return "srv2", nil, tx.SetServerRemoved(ctx, sv.ID, time.Now())
	}))
	refused(t, d, "removed server", "the server srv2 was removed", func() error { _, err := d.st.RemoveFilterRole(ctx, "srv2", revokeNothing); return err })
	set("srv4", true, "store,edge,filter", false)
	must(t, configure("srv4", "10.20.0.4", "fd00:20::4"))

	_, err := d.st.CreateServer(ctx, "only", []string{"filter"})
	must(t, err)
	refused(t, d, "the only role", "only has only the role filter: use nuntius server remove only", func() error { _, err := d.st.RemoveFilterRole(ctx, "only", revokeNothing); return err })
	if _, _, err := d.st.AddFilterRole(ctx, "nobody"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown server: %v, want ErrNotFound", err)
	}
}

func TestSendingLimits(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	seed(t, d)
	l, err := d.st.SetSendingLimits(ctx, store.SendingLimits{MailboxHour: 300})
	must(t, err)
	if want := (store.SendingLimits{MailboxHour: 300, MailboxDay: 1000, EdgeHour: 2000}); l != want {
		t.Errorf("limits %+v, want %+v", l, want)
	}
	refused(t, d, "hour above day", "the hour limit of a mailbox would be 300 and its day limit 299: the hour limit cannot be higher; give --mailbox-hour and --mailbox-day together",
		func() error { _, err := d.st.SetSendingLimits(ctx, store.SendingLimits{MailboxDay: 299}); return err })
	quiet := desiredWriterSnapshot(t, d)
	_, err = d.st.SetSendingLimits(ctx, store.SendingLimits{EdgeHour: 2000})
	must(t, err)
	if desiredWriterSnapshot(t, d) != quiet {
		t.Error("the same limit again changed something")
	}
	for edge, want := range map[int32]int32{1: 1, 2: 1, 3: 2, 1999: 1000, 2000: 1000, 100000: 50000} {
		if got := (store.SendingLimits{EdgeHour: edge}).MailboxHourMax(); got != want {
			t.Errorf("half of %d is %d, want %d", edge, got, want)
		}
	}

	set := func(hour, day *int32) error {
		return d.st.UpdateMailbox(ctx, org("alice"), store.MailboxChange{LimitHour: hour, LimitDay: day})
	}
	own := func(want string) {
		t.Helper()
		list, err := d.st.ListMailboxLimits(ctx)
		must(t, err)
		if got := fmt.Sprint(list); got != want {
			t.Errorf("own limits %s, want %s", got, want)
		}
	}
	own("[]")
	must(t, set(ptr(int32(10)), ptr(int32(20))))
	own("[{alice@example.org 10 20}]")
	must(t, d.st.UpdateMailbox(ctx, org("alice"), store.MailboxChange{QuotaBytes: ptr(int64(5))}))
	own("[{alice@example.org 10 20}]")
	refused(t, d, "own hour above day", "the hour limit of alice@example.org would be higher than its day limit: give --limit-hour and --limit-day together", func() error { return set(ptr(int32(21)), nil) })
	must(t, set(ptr(int32(0)), nil))
	own("[{alice@example.org 0 20}]")
	must(t, set(nil, ptr(int32(0))))
	own("[]")
}

func TestTrustedSenders(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	f := seed(t, d)
	sender := func(domain, network string) store.TrustedSender {
		return store.TrustedSender{Domain: domain, Network: netip.MustParsePrefix(network)}
	}
	a, b := sender("example.org", "192.0.2.0/24"), sender("example.net", "2001:db8::/48")
	must(t, d.st.AddTrustedSender(ctx, a))
	must(t, d.st.AddTrustedSender(ctx, b))
	if err := d.st.AddTrustedSender(ctx, a); !errors.Is(err, store.ErrExists) || err.Error() != "192.0.2.0/24 is already a trusted sender for example.org" {
		t.Errorf("twice: %v", err)
	}
	for domain, want := range map[string][]store.TrustedSender{"": {b, a}, "example.org": {a}, "example.com": {}} {
		got, err := d.st.ListTrustedSenders(ctx, domain)
		must(t, err)
		if !slices.Equal(got, want) {
			t.Errorf("trusted senders of %q: %v, want %v", domain, got, want)
		}
	}
	refused(t, d, "alias domain", "example.info is an alias domain: give the domain that it stands for", func() error { return d.st.AddTrustedSender(ctx, sender("example.info", "192.0.2.0/24")) })
	for what, err := range map[string]error{
		"unknown domain":  d.st.AddTrustedSender(ctx, sender("nowhere.example", "192.0.2.0/24")),
		"unknown network": d.st.RemoveTrustedSender(ctx, sender("example.org", "198.51.100.0/24")),
	} {
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", what, err)
		}
	}
	must(t, d.st.RemoveTrustedSender(ctx, a))
	exec(t, d.conn, "INSERT INTO trusted_senders (domain_id, network) SELECT $1, set_masklen('10.0.0.0'::inet + n, 32)::cidr FROM generate_series(1, $2::integer) n", f.com, store.MaxTrustedSenders-2)
	must(t, d.st.AddTrustedSender(ctx, a))
	refused(t, d, "one more", "the installation has the maximum of 1000 trusted senders: remove some first", func() error { return d.st.AddTrustedSender(ctx, sender("example.org", "198.51.100.0/24")) })
}

func TestRotateSRSKey(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	refused(t, d, "no key yet", "there is no SRS key yet: nuntius makes it with the first alias that leads outside", func() error { return d.st.RotateSRSKey(ctx, true, time.Now(), fakeSRS) })
	exec(t, d.conn, sqlSecret("srs", 1, -1, 60))
	exec(t, d.conn, "UPDATE control_secrets SET created_at = '2026-12-01 10:00Z' WHERE name = 'srs'")
	versions := func(want string) {
		t.Helper()
		var got string
		must(t, d.conn.QueryRow(ctx, "SELECT string_agg(version::text, ',' ORDER BY version) FROM control_secrets WHERE name = 'srs'").Scan(&got))
		if got != want {
			t.Errorf("SRS versions %s, want %s", got, want)
		}
	}
	made := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	refused(t, d, "too early", "the SRS key was changed on 2026-12-01, and addresses count for 21 days. Change it again from 2026-12-24, or use --now if the key was stolen",
		func() error { return d.st.RotateSRSKey(ctx, false, made.Add(store.SRSKeep-time.Second), fakeSRS) })
	must(t, d.st.RotateSRSKey(ctx, false, made.Add(store.SRSKeep), fakeSRS))
	versions("1,2")
	must(t, d.st.RotateSRSKey(ctx, false, time.Now().Add(store.SRSKeep+time.Hour), fakeSRS))
	versions("2,3")
	must(t, d.st.RotateSRSKey(ctx, true, time.Now(), fakeSRS))
	versions("4")
}

// A name that aliases lead to as an outside address cannot become a name of this
// installation, and a removed outside target frees it.
func TestOutsideNamesStayOutside(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	f := seed(t, d)
	exec(t, d.conn, "INSERT INTO alias_external_targets (alias_id, address) VALUES ($1, 'a@b.example')", f.sales)
	add := func() error { _, err := d.st.CreateDomain(ctx, "b.example", "acme"); return err }
	addAlias := func() error { _, err := d.st.CreateAliasDomain(ctx, "b.example", "example.org"); return err }
	name := func() error { _, err := d.st.SetMailName(ctx, "b.example"); return err }
	const text = "aliases lead to outside addresses at b.example: remove these targets first"
	refused(t, d, "domain", text+", then add the name and use its mailboxes as targets", add)
	refused(t, d, "alias domain", text+", then add the name and use its mailboxes as targets", addAlias)
	refused(t, d, "mail name", text, name)
	_, err := d.st.SetSending(ctx, "example.org", false)
	must(t, err)
	exec(t, d.conn, "DELETE FROM alias_external_targets")
	must(t, name())
	must(t, add())
}

func TestWaitingAliasesAreCounted(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	f := seed(t, d)
	prepareSending(t, d)
	_, err := d.st.SetSending(ctx, "example.org", true)
	must(t, err)
	exec(t, d.conn, "INSERT INTO alias_external_targets (alias_id, address) VALUES ($1,'a@b.example'), ($1,'c@b.example'), ($2,'a@b.example')", f.sales, f.solo)
	for domain, want := range map[string]int64{"example.org": 2, "example.net": 0, "example.info": 0} {
		if n, err := d.st.SetSending(ctx, domain, false); err != nil || n != want {
			t.Errorf("%s: %d aliases wait (%v), want %d", domain, n, err, want)
		}
	}
}

// Outside targets count as targets of an alias and as records.
func TestOutsideTargetsCount(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	f := seed(t, d)
	exec(t, d.conn, "INSERT INTO alias_external_targets (alias_id, address) SELECT $1, 'a'||n||'@b.example' FROM generate_series(1, $2::integer) n", f.solo, store.MaxTargets-2)
	add := func(local string) error {
		return d.st.UpdateAlias(ctx, org("solo"), store.AliasChange{Add: []store.Address{org(local)}})
	}
	must(t, add("dave"))
	wantLimit(t, d, "one target more", "would have 101 targets, the limit is 100", func() error { return add("carol") })
	// fillRows does not count the outside targets.
	fillRows(t, d, store.MaxRows-(store.MaxTargets-2))
	wantLimit(t, d, "one record more", fmt.Sprintf("would have %d records", store.MaxRows+1), func() error { _, err := d.st.CreateGroup(ctx, "more"); return err })
	exec(t, d.conn, "INSERT INTO alias_external_targets (alias_id, address) VALUES ($1, 'more@b.example')", f.solo)
	p, err := d.st.PublicationState(ctx)
	must(t, err)
	if want := []string{"alias solo@example.org has 101 targets, the limit is 100"}; !slices.Equal(p.Exceeded, want) {
		t.Errorf("exceeded limits %v, want %v", p.Exceeded, want)
	}
}

// The first outside target makes the SRS key in its own transaction, and no later
// one makes another. The limit is one for all aliases.
func TestOutsideTargets(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	f := seed(t, d)
	sealed := 0
	seal := func() store.SecretRow { sealed++; return fakeSRS(1) }
	add := func(alias string, addresses ...string) error {
		return d.st.UpdateAlias(ctx, org(alias), store.AliasChange{AddExternal: addresses, SealSRS: seal})
	}
	const off = "sending is off for example.org: an alias can lead outside only when it is on"
	refused(t, d, "sending off", off, func() error { return add("sales", "a@b.example") })
	refused(t, d, "sending off, new alias", off, func() error {
		_, err := d.st.AddAlias(ctx, store.NewAlias{Address: org("more"), External: []string{"a@b.example"}, SealSRS: seal})
		return err
	})
	_, err := d.st.AddDKIMKey(ctx, "example.org", "one", fakeSeal)
	must(t, err)
	_, err = d.st.ActivateDKIMKey(ctx, "example.org", "one", time.Now())
	must(t, err)
	_, err = d.st.SetSending(ctx, "example.org", true)
	must(t, err)
	before := desiredWriterSnapshot(t, d)
	if err := d.st.UpdateAlias(ctx, org("sales"), store.AliasChange{AddExternal: []string{"a@b.example"}}); err == nil || desiredWriterSnapshot(t, d) != before {
		t.Errorf("the first outside target without an SRS key: %v", err)
	}
	must(t, add("sales", "z@b.example", "a@b.example"))
	if n := secretCount(t, d, "name = 'srs' AND version = 1"); n != 1 || sealed != 1 {
		t.Errorf("%d SRS keys, sealed %d times, want one", n, sealed)
	}
	_, err = d.st.AddAlias(ctx, store.NewAlias{Address: org("more"), External: []string{"a@b.example"}, SealSRS: seal})
	must(t, err)
	if n := secretCount(t, d, "name = 'srs'"); n != 1 || sealed != 1 {
		t.Errorf("%d SRS keys after the second alias, sealed %d times, want one", n, sealed)
	}
	list, err := d.st.ListAliases(ctx, store.AliasFilter{})
	must(t, err)
	for _, l := range list {
		want := map[string]string{"sales@example.org": "a@b.example,z@b.example", "more@example.org": "a@b.example"}[l.Address.String()]
		if got := strings.Join(l.External, ","); got != want {
			t.Errorf("%s leads to %q outside, want %q", l.Address, got, want)
		}
	}

	exec(t, d.conn, "INSERT INTO alias_external_targets (alias_id, address) SELECT $1, 'a'||n||'@b.example' FROM generate_series(1, $2::integer) n", f.solo, store.MaxTargets-1)
	wantLimit(t, d, "one target more", "would have 101 targets, the limit is 100", func() error { return add("solo", "more@b.example") })
	must(t, d.st.UpdateAlias(ctx, org("solo"), store.AliasChange{AddExternal: []string{"more@b.example"}, RemoveExternal: []string{"a1@b.example"}, SealSRS: seal}))

	// 1,000 of all aliases: the two and the one from above, 99, and the rest here.
	rest := store.MaxExternalTargets - 2 - 1 - (store.MaxTargets - 1)
	exec(t, d.conn, "ALTER TABLE alias_external_targets DISABLE TRIGGER USER")
	exec(t, d.conn, "INSERT INTO alias_external_targets (alias_id, address) SELECT $1, 'b'||n||'@b.example' FROM generate_series(1, $2::integer) n", f.sales, rest)
	exec(t, d.conn, "ALTER TABLE alias_external_targets ENABLE TRIGGER USER")
	wantLimit(t, d, "one outside target more", "the installation would have 1001 outside targets, the limit is 1000", func() error { return add("more", "b@b.example") })
	must(t, d.st.UpdateAlias(ctx, org("more"), store.AliasChange{AddExternal: []string{"b@b.example"}, RemoveExternal: []string{"a@b.example"}, SealSRS: seal}))
}

// The release of a server is an observation: nothing is published for it.
func TestAgentReleases(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	seed(t, d)
	servers, err := d.st.ListServers(ctx)
	must(t, err)
	ids := map[string]int64{}
	for _, s := range servers {
		ids[s.Name] = s.ID
	}
	now := time.Now().UTC().Truncate(time.Second)
	record := func(name, release string, compatible bool) {
		t.Helper()
		must(t, d.st.AgentTransaction(ctx, func(ctx context.Context, tx *store.AgentTx) error {
			return tx.RecordRelease(ctx, ids[name], store.AgentRelease{Release: release, Compatible: compatible, SeenAt: now})
		}))
	}
	outdated := func(want ...string) {
		t.Helper()
		got, err := d.st.OutdatedServers(ctx)
		must(t, err)
		if n := names(got, func(s store.OutdatedServer) string { return s.Name + " " + s.Release }); !slices.Equal(n, want) {
			t.Errorf("servers that need the update: %q, want %q", n, want)
		}
	}
	exec(t, d.conn, "UPDATE servers SET joined_at = now() WHERE name IN ('srv1','srv2')")
	before := desiredWriterSnapshot(t, d)
	record("srv2", "0.2.0", false)
	record("srv1", "0.2.0", false)
	record("srv4", "0.2.0", false) // never joined
	outdated("srv1 0.2.0", "srv2 0.2.0")
	record("srv1", "0.3.0", true)
	outdated("srv2 0.2.0")
	exec(t, d.conn, "UPDATE servers SET removed_at = now() WHERE name = 'srv2'")
	outdated()
	exec(t, d.conn, "UPDATE servers SET removed_at = NULL WHERE name = 'srv2'")
	if desiredWriterSnapshot(t, d) != before {
		t.Error("a release changed the source or wrote an audit row")
	}
	all, err := d.st.AgentReleases(ctx)
	must(t, err)
	if r := all[ids["srv1"]]; len(all) != 3 || r.Release != "0.3.0" || !r.Compatible || !r.SeenAt.Equal(now) {
		t.Errorf("releases %+v", all)
	}
}
