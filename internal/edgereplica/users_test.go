package edgereplica

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func usersOf(t *testing.T, f fixture) *UserIndex {
	t.Helper()
	info, err := Inspect(f.wire(t), f.id, fixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	return info.Users
}

// TestUserIndexRevoked: one case per field whose change ends a user's
// sessions; and what must not end them. Each field left out of the state fails
// its own case.
func TestUserIndexRevoked(t *testing.T) {
	one, disabled := UserKeyOf("one@example.test"), UserKeyOf("disabled@example.test")
	both := []UserKey{one, disabled}
	otherHash := "{SSHA256}" + strings.Repeat("A", 48)
	for _, c := range []struct {
		name   string
		change func(*Payload)
		want   []UserKey
	}{
		{"nothing", func(*Payload) {}, nil},
		{"password hash", func(p *Payload) { p.Mailboxes[0].PasswordHash = otherHash }, []UserKey{one}},
		{"mailbox state", func(p *Payload) { p.Mailboxes[0].State = "disabled" }, []UserKey{one}},
		{"imap", func(p *Payload) { p.Mailboxes[0].IMAP = false }, []UserKey{one}},
		{"pop3", func(p *Payload) { p.Mailboxes[0].POP3 = false }, []UserKey{one}},
		{"smtp", func(p *Payload) { p.Mailboxes[0].SMTP = false }, []UserKey{one}},
		{"another flag set", func(p *Payload) { p.Mailboxes[1].IMAP, p.Mailboxes[1].POP3 = false, true }, []UserKey{disabled}},
		{"domain active", func(p *Payload) { p.Domains[0].Active = false }, both},
		{"store", func(p *Payload) {
			second := p.Stores[0]
			second.ID, second.GateName, second.EgressPort = 2, "store-two", ptr(20004)
			p.Stores = append(p.Stores, second)
			p.Mailboxes[0].StoreID = 2
		}, []UserKey{one}},
		{"route gate name", func(p *Payload) { p.Stores[0].GateName = "store-new" }, both},
		{"route IPv4", func(p *Payload) { p.Stores[0].GateIPv4 = ptr("10.1.0.2") }, both},
		{"route IPv6", func(p *Payload) { p.Stores[0].GateIPv6 = ptr("fd00::2") }, both},
		{"route without IPv6", func(p *Payload) { p.Stores[0].GateIPv6 = nil }, both},
		{"route egress port", func(p *Payload) { p.Stores[0].EgressPort = ptr(20004) }, both},
		{"route state", func(p *Payload) { p.Stores[0].State = "joining" }, both},
		{"route removed", func(p *Payload) { p.Stores[0].Removed = true }, both},
		{"renamed", func(p *Payload) { p.Mailboxes[0].LocalPart = "renamed" }, []UserKey{one}},
		{"deleted", func(p *Payload) { p.Mailboxes = p.Mailboxes[:1]; p.Aliases = p.Aliases[:1] }, []UserKey{disabled}},
		{"deleted and created again", func(p *Payload) {
			p.Mailboxes[1].ID = 3
			p.Aliases = p.Aliases[:1]
		}, []UserKey{disabled}},
		{"added", func(p *Payload) {
			m := p.Mailboxes[0]
			m.ID, m.LocalPart = 3, "added"
			p.Mailboxes = append(p.Mailboxes, m)
		}, nil},
		{"alias, alias domain, send-as, group name", func(p *Payload) {
			p.Aliases, p.AliasDomains, p.SendAs = p.Aliases[:1], []AliasDomain{}, []SendAs{}
			p.Groups[0].Name = "group-new"
		}, nil},
		{"everything for sending", func(p *Payload) {
			p.Domains[0].Sending, p.AliasDomains[0].Sending = true, true
			p.MailboxLimits, p.SendingLimits = []MailboxLimit{{1, ptr(1), nil}, {2, nil, ptr(1)}}, SendingLimits{1, 2, 3}
			p.ExternalTargets, p.MailName, p.BanExempt = []ExternalTarget{{1, "b@outside.test"}}, "mail.example.test", []string{"192.0.2.0/24"}
			p.Filters = []Filter{{1, "mail-one.filter.nuntius.internal", nil, nil}}
			p.Role.SRSKeys = []string{testKey(t)}
		}, nil},
		{"master credential", func(p *Payload) {
			p.Role.MasterPassword = strings.Repeat("B", 42) + "A"
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			old, err := Baseline(f.wire(t), f.id)
			if err != nil {
				t.Fatal(err)
			}
			c.change(&f.p)
			f.renew(t, 2, 2, fixtureTime)
			next := usersOf(t, f)
			if next.Len() != len(f.p.Mailboxes) {
				t.Fatalf("%d users indexed", next.Len())
			}
			want := slices.Clone(c.want)
			slices.SortFunc(want, func(a, b UserKey) int { return bytes.Compare(a[:], b[:]) })
			if got := old.Revoked(next); !slices.Equal(got, want) {
				t.Fatalf("revoked %x, want %x", got, want)
			}
		})
	}
	x := usersOf(t, newFixture(t))
	if got := x.Revoked(nil); len(got) != 2 {
		t.Fatalf("a missing next index keeps %d of 2 users", 2-len(got))
	}
}

// TestBaselineDates: a baseline decodes whatever the time is, a candidate only
// inside its dates. Everything else stays checked.
func TestBaselineDates(t *testing.T) {
	f := newFixture(t)
	wire := f.wire(t)
	for _, now := range []time.Time{fixtureTime.AddDate(30, 0, 0), fixtureTime.AddDate(-1, 0, 0), {}} {
		if _, err := Inspect(wire, f.id, now); err == nil {
			t.Fatalf("a candidate outside its dates (%s) was accepted", now)
		}
	}
	if x, err := Baseline(wire, f.id); err != nil || x.Len() != 2 {
		t.Fatalf("baseline: %v", err)
	}
	refused := func(name string, data []byte, id Identity) {
		if _, err := Baseline(data, id); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	other := f.id
	other.DeploymentID = strings.Repeat("cd", 16)
	refused("another deployment", wire, other)
	other = f.id
	other.EdgeServerID = 2
	refused("another server", wire, other)
	refused("no bytes", nil, f.id)
	refused("a cut file", wire[:len(wire)-1], f.id)
	refused("a changed row", rewriteEnvelope(t, wire, func(e *Envelope) { e.Payload = bytes.Replace(e.Payload, []byte("disabled"), []byte("disablee"), 1) }), f.id)
	// A list another anchor signed.
	g := newFixture(t)
	mixed := f
	mixed.p.Role.StoreClientMaterial.CRLDER = g.p.Role.StoreClientMaterial.CRLDER
	refused("a list of another anchor", mixed.wire(t), f.id)
}

// TestUserKeyOf: one address, one key; no address has the "every user" key.
func TestUserKeyOf(t *testing.T) {
	a, b := UserKeyOf("one@example.test"), UserKeyOf("two@example.test")
	if a == b || a == (UserKey{}) || a != UserKeyOf("one@example.test") {
		t.Fatal("keys do not name addresses")
	}
}
