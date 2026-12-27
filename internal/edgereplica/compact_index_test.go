package edgereplica

import (
	"reflect"
	"testing"
)

// Sparse IDs deliberately differ from positions, including the first row.
func compactFixture(t testing.TB) fixture {
	f := newFixture(t)
	f.p.Groups = []Group{{1, "one"}, {2, "two"}}
	f.p.Domains = []Domain{{7, 1, "example.test", true, false}, {30, 1, "other.test", true, false}, {101, 2, "foreign.test", true, false}}
	f.p.AliasDomains = []AliasDomain{{8, "alias.test", 7, true, false}}
	m := f.p.Mailboxes[0]
	f.p.Mailboxes = nil
	for _, row := range []struct {
		id, domain int64
		local      string
	}{{9, 7, "first"}, {1000000007, 7, "last"}, {9000000000000, 30, "first"}, {9000000000001, 101, "foreign"}} {
		next := m
		next.ID, next.DomainID, next.LocalPart = row.id, row.domain, row.local
		f.p.Mailboxes = append(f.p.Mailboxes, next)
	}
	f.p.Aliases = []Alias{{5, 7, ptr("list"), true, []int64{9, 1000000007}}, {40, 30, ptr("list"), true, []int64{9000000000000}}, {45, 7, nil, true, []int64{1000000007}}, {75, 7, ptr("inactive"), false, []int64{9}}}
	f.p.SendAs = []SendAs{{1, 9, 7, ptr("grant"), true}, {2, 1000000007, 7, ptr("grant"), true}, {3, 9, 30, ptr("grant"), true}, {4, 9, 7, ptr("alternate"), true}, {5, 9, 7, nil, true}}
	return f
}

func TestCompactIndexLookupIdentity(t *testing.T) {
	f := compactFixture(t)
	l := loadFixture(t, f, newClock(fixtureTime))
	for _, tc := range []struct {
		input string
		want  []string
	}{
		{"first@example.test", []string{"first@example.test"}},
		{"last@example.test", []string{"last@example.test"}},
		{"first@other.test", []string{"first@other.test"}},
		{"first@alias.test", []string{"first@example.test"}},
		{"list@alias.test", []string{"first@example.test", "last@example.test"}},
		{"list@other.test", []string{"first@other.test"}},
		{"missing@example.test", []string{"last@example.test"}},
		{"inactive@example.test", []string{"last@example.test"}},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got := l.Resolve(tc.input)
			if got.Status != Found || !reflect.DeepEqual(got.Recipients, tc.want) {
				t.Fatalf("resolve %s: %+v", tc.input, got)
			}
		})
	}
	for _, name := range []string{"first@missing.test", "missing@other.test"} {
		if l.Resolve(name).Status != Absent {
			t.Fatalf("absent recipient %s selected a row", name)
		}
	}
	for _, name := range []string{"first@example.test", "last@example.test", "first@other.test", "foreign@foreign.test"} {
		a, status := l.BeginAuth(name, "imap")
		if status != Found || l.FinishAuth(a, true).User != name || l.LookupLMTP(name).User != name {
			t.Fatalf("canonical sparse identity %s", name)
		}
	}
	for _, name := range []string{"first@alias.test", "first@missing.test", "list@example.test", "missing@example.test"} {
		if _, status := l.BeginAuth(name, "imap"); status != Absent {
			t.Fatalf("noncanonical auth %s", name)
		}
		if l.LookupLMTP(name).Status != Temporary {
			t.Fatalf("noncanonical LMTP %s", name)
		}
	}
	for _, tc := range []struct {
		input string
		want  []string
	}{
		{"grant@example.test", []string{"first@example.test", "last@example.test"}},
		{"grant@alias.test", []string{"first@example.test", "last@example.test"}},
		{"grant@other.test", []string{"first@example.test"}},
		{"anything@alias.test", []string{"first@example.test"}},
		{"first@other.test", []string{"first@other.test"}},
	} {
		got := l.SenderLogins(tc.input)
		if got.Status != Found || !reflect.DeepEqual(got.Recipients, tc.want) {
			t.Fatalf("sender %s: %+v", tc.input, got)
		}
	}
	for _, name := range []string{"grant@foreign.test", "grant@missing.test", "anything@other.test"} {
		if l.SenderLogins(name).Status != Absent {
			t.Fatalf("sender key crossed domain %s", name)
		}
	}
	// Directly cover the two absence sentinels independently of domain routing.
	if l.current.mailbox(0).ID != 0 || l.current.mailbox(10).ID != 0 || l.current.alias(addressKey{0, "list"}).ID != 0 || l.current.alias(addressKey{30, "missing"}).ID != 0 {
		t.Fatal("missing key selected a first row")
	}
}

func TestCompactIndexValidationIdentity(t *testing.T) {
	cases := map[string]func(*Payload){
		"duplicate-grant":           func(p *Payload) { g := p.SendAs[0]; g.ID = 6; p.SendAs = append(p.SendAs, g) },
		"duplicate-wildcard":        func(p *Payload) { g := p.SendAs[4]; g.ID = 6; p.SendAs = append(p.SendAs, g) },
		"empty-grant-local":         func(p *Payload) { p.SendAs[4].LocalPart = ptr("") },
		"missing-grant-mailbox":     func(p *Payload) { p.SendAs[0].MailboxID = 10 },
		"missing-grant-domain":      func(p *Payload) { p.SendAs[0].DomainID = 0 },
		"cross-group-grant":         func(p *Payload) { p.SendAs[0].MailboxID = 9000000000001 },
		"duplicate-mailbox-address": func(p *Payload) { p.Mailboxes[1].LocalPart = "first" },
		"missing-mailbox-domain":    func(p *Payload) { p.Mailboxes[0].DomainID = 0 },
		"duplicate-alias":           func(p *Payload) { a := p.Aliases[0]; a.ID = 76; p.Aliases = append(p.Aliases, a) },
		"duplicate-catchall":        func(p *Payload) { a := p.Aliases[2]; a.ID = 76; p.Aliases = append(p.Aliases, a) },
		"empty-alias-local":         func(p *Payload) { p.Aliases[2].LocalPart = ptr("") },
		"alias-mailbox-collision":   func(p *Payload) { p.Aliases[0].LocalPart = ptr("first") },
		"missing-alias-target":      func(p *Payload) { p.Aliases[0].Targets = []int64{10} },
		"cross-group-alias":         func(p *Payload) { p.Aliases[0].Targets = []int64{9000000000001} },
	}
	// Alternate mailbox, domain, local and nil wildcard in this fixture are all
	// distinct grants, including when two mailboxes share a local across domains.
	f := compactFixture(t)
	if ValidateRows(f.p) != nil {
		t.Fatal("distinct structural identities rejected")
	}
	if _, err := decode(f.wire(t), f.id, fixtureTime); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := compactFixture(t)
			mutate(&f.p)
			if ValidateRows(f.p) == nil {
				t.Fatal("invalid producer rows accepted")
			}
			if got, err := decode(f.wire(t), f.id, fixtureTime); err == nil || got != nil {
				t.Fatal("invalid decoded rows exposed")
			}
		})
	}
}

func TestCompactIndexGenerationOwnership(t *testing.T) {
	f := compactFixture(t)
	raw := f.wire(t)
	old, err := decode(raw, f.id, fixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(raw, f.id, fixtureTime)
	if err != nil || info.Generation != 1 || info.Mailboxes != 4 || len(info.Stores) != 1 {
		t.Fatal("agent inspection lost validated publication", err)
	}
	l, err := NewLoader(f.id, newClock(fixtureTime))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	if l.Load(raw) != nil {
		t.Fatal("first load")
	}
	copied := l.LookupLMTP("first@example.test")
	grant, status := l.BeginAuth("first@example.test", "imap")
	if status != Found {
		t.Fatal(status)
	}
	f.renew(t, 2, 2, fixtureTime)
	f.p.Mailboxes[0].LocalPart = "changed"
	f.p.Stores[0].GateName = "changed-store"
	f.p.Aliases[0].LocalPart = ptr("changed-list")
	f.p.Aliases[0].Targets = []int64{1000000007}
	next := f.wire(t)
	current, err := decode(next, f.id, fixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	if l.Load(next) != nil {
		t.Fatal("second load")
	}
	clear(raw)
	clear(next)
	if old.mailbox(9).LocalPart != "first" || current.mailbox(9).LocalPart != "changed" || old.alias(addressKey{7, "list"}).ID != 5 || current.alias(addressKey{7, "list"}).ID != 0 || current.alias(addressKey{7, "changed-list"}).Targets[0] != 1000000007 {
		t.Fatal("retained index changed across generations")
	}
	if copied.User != "first@example.test" || copied.Generation != 1 || copied.Route == nil || copied.Route.Host != "store-one" || info.Stores[0].GateName != "store-one" || grant.StoredHash() != old.mailbox(9).PasswordHash {
		t.Fatal("copied result lost owned values")
	}
	if l.FinishAuth(grant, true).Status != Temporary {
		t.Fatal("stale auth candidate accepted")
	}
	if got := l.Resolve("changed-list@alias.test"); got.Status != Found || !reflect.DeepEqual(got.Recipients, []string{"last@example.test"}) {
		t.Fatalf("new alias index: %+v", got)
	}
}
