package store_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

// publishedRows counts the rows of every published table on its own, not with
// the query under test.
func publishedRows(t *testing.T, d *testDB) (total int) {
	t.Helper()
	for _, table := range []string{"customer_groups", "domains", "alias_domains", "mailboxes", "aliases", "alias_targets", "send_as", "servers", "stores"} {
		var n int
		must(t, d.conn.QueryRow(context.Background(), "SELECT count(*) FROM "+table).Scan(&n))
		total += n
	}
	return total
}

// fillRows adds groups until the installation has rows published rows.
func fillRows(t *testing.T, d *testDB, rows int) {
	t.Helper()
	exec(t, d.conn, "INSERT INTO customer_groups(name) SELECT 'fill-'||n FROM generate_series(1,$1::integer) n", rows-publishedRows(t, d))
}

// withoutTriggers runs one bulk insert without the triggers, which take a lock
// for each address.
func withoutTriggers(t *testing.T, d *testDB, sql string, args ...any) {
	t.Helper()
	exec(t, d.conn, "SET session_replication_role = replica")
	exec(t, d.conn, sql, args...)
	exec(t, d.conn, "SET session_replication_role = DEFAULT")
}

func fillMailboxes(t *testing.T, d *testDB, f fixture, total int) {
	t.Helper()
	withoutTriggers(t, d, `INSERT INTO mailboxes(domain_id,local_part,password_hash,quota_bytes,store_id)
		SELECT $1,'fill-'||n,$2,0,$3 FROM generate_series(1,$4-(SELECT count(*) FROM mailboxes)) n`, f.net, testHash, f.active, total)
}

// trace is what a refused change must leave as it was.
func trace(t *testing.T, d *testDB) [3]int64 {
	t.Helper()
	var v [3]int64
	must(t, d.conn.QueryRow(context.Background(), "SELECT data_revision,(SELECT count(*) FROM audit_log) FROM desired_state_head").Scan(&v[0], &v[1]))
	v[2] = int64(publishedRows(t, d))
	return v
}

func wantLimit(t *testing.T, d *testDB, what, text string, change func() error) {
	t.Helper()
	before := trace(t, d)
	if err := change(); !errors.Is(err, store.ErrRefused) || !strings.Contains(err.Error(), text) {
		t.Errorf("%s: %v, want a refusal with %q", what, err, text)
	}
	if after := trace(t, d); after != before {
		t.Errorf("%s: revision, audit rows and rows are %v after the refusal, were %v", what, after, before)
	}
}

func org(local string) store.Address { return store.Address{LocalPart: local, Domain: "example.org"} }

func newMailbox(f fixture, local string) store.NewMailbox {
	return store.NewMailbox{Address: org(local), PasswordHash: testHash, StoreID: f.active}
}

// Every way to add a published row is refused at the limit and works below it.
func TestRecordLimitCoversEveryInsert(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	f := seed(t, d)
	mesh := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}
	ways := []struct {
		query string // the query that inserts the row
		add   func() error
	}{
		{"InsertGroup", func() error { _, err := d.st.CreateGroup(ctx, "new"); return err }},
		{"InsertDomain", func() error { _, err := d.st.CreateDomain(ctx, "new.example.org", "acme"); return err }},
		{"InsertAliasDomain", func() error { _, err := d.st.CreateAliasDomain(ctx, "alias.example.org", "example.org"); return err }},
		{"InsertMailbox", func() error { _, err := d.st.CreateMailbox(ctx, newMailbox(f, "new")); return err }},
		{"InsertMailbox", func() error {
			_, err := d.st.AddMailbox(ctx, store.AddMailboxRequest{Address: org("placed"), PasswordHash: testHash})
			return err
		}},
		{"InsertAlias", func() error { _, err := d.st.CreateAlias(ctx, org("info"), []store.Address{org("alice")}); return err }},
		{"InsertAliasTarget", func() error {
			return d.st.UpdateAlias(ctx, org("solo"), store.AliasChange{Add: []store.Address{org("dave")}})
		}},
		{"InsertSendAs", func() error { _, err := d.st.CreateSendAs(ctx, org("dave"), org("sales")); return err }},
		{"InsertServer", func() error { _, err := d.st.CreateServer(ctx, "new", []string{"store"}); return err }},
		{"InsertServer", func() error {
			return d.st.PKIWrite(ctx, "server.add", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
				_, err := tx.InsertServer(ctx, "joined", []string{"edge"})
				return "joined", nil, err
			})
		}},
		{"InsertStore", func() error {
			_, err := d.st.CreateStore(ctx, store.NewStore{Server: "srv1", GateName: "new.store"})
			return err
		}},
		{"InsertStore", func() error {
			return d.st.ConfigureServer(ctx, "srv4", store.DesiredConfig{StoreIPv4: netip.MustParseAddr("10.20.0.4"), Mesh: mesh})
		}},
	}

	// A new insert query needs a way in this table, and so a check.
	covered := map[string]bool{}
	for _, w := range ways {
		covered[w.query] = true
	}
	files, err := filepath.Glob("queries/*.sql")
	must(t, err)
	insert := regexp.MustCompile(`(?s)-- name: (\w+) [^;]*?INSERT INTO (?:customer_groups|domains|alias_domains|mailboxes|aliases|alias_targets|send_as|servers|stores)\b`)
	found := map[string]bool{}
	for _, name := range files {
		raw, err := os.ReadFile(name)
		must(t, err)
		for _, m := range insert.FindAllStringSubmatch(string(raw), -1) {
			found[m[1]] = true
			if !covered[m[1]] {
				t.Errorf("%s: %s inserts published rows and is not in this test", name, m[1])
			}
		}
	}
	if len(found) != len(covered) {
		t.Errorf("found the insert queries %v, want those of %v", found, covered)
	}

	fillRows(t, d, store.MaxRows)
	for i, w := range ways {
		wantLimit(t, d, fmt.Sprintf("way %d, %s", i, w.query), fmt.Sprintf("the limit is %d", store.MaxRows), w.add)
	}

	// Above the limit, what does not add rows still works.
	exec(t, d.conn, "INSERT INTO customer_groups(name) SELECT 'more-'||n FROM generate_series(1,10) n")
	for what, change := range map[string]func() error{
		"rename a group": func() error { return d.st.RenameGroup(ctx, "other", "others") },
		"disable a mailbox": func() error {
			return d.st.UpdateMailbox(ctx, org("erin"), store.MailboxChange{State: ptr(store.MailboxDisabled)})
		},
		"swap a target": func() error {
			return d.st.UpdateAlias(ctx, org("solo"), store.AliasChange{Add: []store.Address{org("carol")}, Remove: []store.Address{org("alice")}})
		},
		"remove a target": func() error {
			return d.st.UpdateAlias(ctx, org("sales"), store.AliasChange{Remove: []store.Address{org("erin")}})
		},
		"revoke a grant": func() error {
			return d.st.SetSendAsActive(ctx, org("alice"), store.Address{Domain: "example.net"}, false)
		},
		"change server role": func() error { return d.st.SetServerRoles(ctx, "srv2", []string{"edge", "filter"}) },
	} {
		if err := change(); err != nil {
			t.Errorf("%s above the limit: %v", what, err)
		}
	}

	// Each way works once there is room: the refusals came from the limit.
	exec(t, d.conn, "DELETE FROM customer_groups WHERE name LIKE 'more-%' OR name LIKE 'fill-1__'")
	for i, w := range ways {
		if err := w.add(); err != nil {
			t.Errorf("way %d, %s below the limit: %v", i, w.query, err)
		}
	}
}

func TestMailboxAndAliasLimits(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	f := seed(t, d)
	fillMailboxes(t, d, f, store.MaxMailboxes-1)
	// Disabled mailboxes and aliases are published too, so they count.
	must(t, d.st.UpdateMailbox(ctx, org("erin"), store.MailboxChange{State: ptr(store.MailboxDisabled)}))
	must(t, d.st.UpdateAlias(ctx, org("sales"), store.AliasChange{Active: ptr(false)}))
	start := time.Now()
	_, err := d.st.CreateMailbox(ctx, newMailbox(f, "last"))
	must(t, err)
	t.Logf("mailbox %d added in %v", store.MaxMailboxes, time.Since(start))
	wantLimit(t, d, "one mailbox too many", "maximum of 20000 mailboxes", func() error { _, err := d.st.CreateMailbox(ctx, newMailbox(f, "over")); return err })
	wantLimit(t, d, "placed mailbox", "maximum of 20000 mailboxes", func() error {
		_, err := d.st.AddMailbox(ctx, store.AddMailboxRequest{Address: org("over"), PasswordHash: testHash})
		return err
	})

	withoutTriggers(t, d, `INSERT INTO aliases(domain_id,local_part) SELECT $1,'afill-'||n FROM generate_series(1,$2-(SELECT count(*) FROM aliases)) n`, f.net, store.MaxAliases-1)
	// An alias is no mailbox: the full mailbox limit does not refuse it.
	start = time.Now()
	_, err = d.st.CreateAlias(ctx, org("last-alias"), []store.Address{org("alice")})
	must(t, err)
	t.Logf("alias %d added in %v", store.MaxAliases, time.Since(start))
	wantLimit(t, d, "one alias too many", "maximum of 20000 aliases", func() error {
		_, err := d.st.CreateAlias(ctx, org("over"), []store.Address{org("alice")})
		return err
	})
	must(t, d.st.UpdateAlias(ctx, org("solo"), store.AliasChange{Add: []store.Address{org("dave")}}))
	must(t, d.st.UpdateMailbox(ctx, org("alice"), store.MailboxChange{PasswordHash: ptr(testHash)}))
}

func TestAliasTargetLimit(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	f := seed(t, d)
	fillMailboxes(t, d, f, 200)
	var targets []store.Address
	for n := range store.MaxTargets + 3 {
		targets = append(targets, store.Address{LocalPart: fmt.Sprintf("fill-%d", n+1), Domain: "example.net"})
	}
	const text = "alias all@example.org would have 101 targets, the limit is 100"
	all := org("all")
	wantLimit(t, d, "a new alias", text, func() error { _, err := d.st.CreateAlias(ctx, all, targets[:101]); return err })
	_, err := d.st.CreateAlias(ctx, all, targets[:99])
	must(t, err)
	must(t, d.st.UpdateAlias(ctx, all, store.AliasChange{Add: targets[99:100]}))
	wantLimit(t, d, "target 101", text, func() error { return d.st.UpdateAlias(ctx, all, store.AliasChange{Add: targets[100:101]}) })
	wantLimit(t, d, "two more and one less", text, func() error {
		return d.st.UpdateAlias(ctx, all, store.AliasChange{Add: targets[100:102], Remove: targets[:1]})
	})

	state := func() []string {
		t.Helper()
		p, err := d.st.PublicationState(ctx)
		must(t, err)
		return p.Exceeded
	}
	if got := state(); len(got) != 0 {
		t.Errorf("exceeded at the limit: %v", got)
	}
	// An alias from before the check: smaller and equal always work.
	exec(t, d.conn, `INSERT INTO alias_targets(alias_id,mailbox_id) SELECT a.id,m.id FROM aliases a, mailboxes m WHERE a.local_part='all' AND m.local_part IN ('fill-101','fill-102')`)
	if got, want := state(), []string{"alias all@example.org has 102 targets, the limit is 100"}; !slices.Equal(got, want) {
		t.Errorf("exceeded: %v, want %v", got, want)
	}
	must(t, d.st.UpdateAlias(ctx, all, store.AliasChange{Active: ptr(false)}))
	must(t, d.st.UpdateAlias(ctx, all, store.AliasChange{Add: targets[102:103], Remove: targets[:1]}))
	wantLimit(t, d, "above the limit, one more", "would have 103 targets", func() error { return d.st.UpdateAlias(ctx, all, store.AliasChange{Add: targets[:1]}) })
	must(t, d.st.UpdateAlias(ctx, all, store.AliasChange{Remove: targets[1:2]}))
	must(t, d.st.UpdateAlias(ctx, all, store.AliasChange{Remove: targets[2:3]}))
	if got := state(); len(got) != 0 {
		t.Errorf("exceeded after the repair: %v", got)
	}
}

// Two changes at the same time cannot both take the last place: both wait for
// the desired-state lock before they count.
func TestLimitsHoldForConcurrentChanges(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	f := seed(t, d)
	fillMailboxes(t, d, f, store.MaxMailboxes-1)
	var first []store.Address
	for n := range store.MaxTargets - 1 {
		first = append(first, store.Address{LocalPart: fmt.Sprintf("fill-%d", n+1), Domain: "example.net"})
	}
	_, err := d.st.CreateAlias(ctx, org("all"), first)
	must(t, err)
	for what, change := range map[string]func(string) error{
		"mailboxes": func(name string) error { _, err := d.st.CreateMailbox(ctx, newMailbox(f, "new-"+name)); return err },
		"targets": func(name string) error {
			return d.st.UpdateAlias(ctx, org("all"), store.AliasChange{Add: []store.Address{org(name)}})
		},
	} {
		exec(t, d.conn, "SELECT pg_advisory_lock($1,0)", store.LockClassDesiredState)
		done := make(chan error, 2)
		for _, name := range []string{"dave", "erin"} {
			go func() { done <- change(name) }()
		}
		storetest.WaitFor(t, d.conn, done, "both changes of "+what, storetest.AdvisoryWaitersQuery, store.LockClassDesiredState, 2)
		exec(t, d.conn, "SELECT pg_advisory_unlock($1,0)", store.LockClassDesiredState)
		refused := 0
		for range 2 {
			select {
			case err := <-done:
				if errors.Is(err, store.ErrRefused) {
					refused++
				} else if err != nil {
					t.Errorf("%s: %v", what, err)
				}
			case <-time.After(testwait.Limit(t)):
				t.Fatalf("%s: a change did not end", what)
			}
		}
		if refused != 1 {
			t.Errorf("%s: %d of two changes refused for the last place, want 1", what, refused)
		}
	}
}
