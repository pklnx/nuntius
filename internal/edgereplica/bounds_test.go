package edgereplica

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// maximumFixture reaches exactly the total record cap and mailbox cap, uses
// maximum local-part lengths and long salts/digests, and stays inside 8 MiB.
func maximumFixture(t testing.TB) fixture {
	t.Helper()
	f := newFixture(t)
	f.p.Mailboxes = make([]Mailbox, MaxMailboxes)
	salt := bytes.Repeat([]byte{'s'}, 48)
	digest := sha512.Sum512(append([]byte("fixture"), salt...))
	stored := "{SSHA512}" + base64.StdEncoding.EncodeToString(append(digest[:], salt...))
	for i := range f.p.Mailboxes {
		f.p.Mailboxes[i] = Mailbox{int64(i + 1), 1, fmt.Sprintf("m%063d", i), 1, stored, true, true, true, "active"}
	}
	f.p.Aliases = make([]Alias, 792)
	for i := range f.p.Aliases {
		targets := make([]int64, 100)
		for j := range targets {
			targets[j] = int64(j + 1)
		}
		f.p.Aliases[i] = Alias{int64(i + 1), 1, ptr(fmt.Sprintf("a%063d", i)), true, targets}
	}
	f.p.SendAs = []SendAs{{1, 1, 1, ptr("first"), true}, {2, 1, 1, ptr("second"), true}, {3, 1, 1, ptr("third"), true}, {4, 1, 1, ptr("fourth"), true}}
	return f
}
func TestReplicaAdmissionBounds(t *testing.T) {
	f := maximumFixture(t)
	data := f.wire(t)
	c := count(f.p, 0)
	total := c.Groups + c.Domains + c.AliasDomains + c.Stores + c.Mailboxes + c.Aliases + c.Targets + c.SendAs
	if total != MaxRecords || len(data) > MaxBytes || len(data) < MaxBytes*3/4 {
		t.Fatalf("maximum-shape fixture: %d records, %d bytes", total, len(data))
	}
	if Validate(data, f.id, fixtureTime) != nil {
		t.Fatal("maximum valid shape rejected")
	}
	f.p.SendAs = append(f.p.SendAs, SendAs{5, 1, 1, ptr("fifth"), true})
	if Validate(f.wire(t), f.id, fixtureTime) == nil {
		t.Fatal("record cap omitted")
	}
	f = newFixture(t)
	for i := 3; i <= MaxMailboxes+1; i++ {
		m := f.p.Mailboxes[0]
		m.ID = int64(i)
		m.LocalPart = fmt.Sprintf("mail%d", i)
		f.p.Mailboxes = append(f.p.Mailboxes, m)
	}
	if Validate(f.wire(t), f.id, fixtureTime) == nil {
		t.Fatal("mailbox cap omitted")
	}
	f = newFixture(t)
	f.p.Aliases = []Alias{}
	for i := 1; i <= MaxAliases+1; i++ {
		f.p.Aliases = append(f.p.Aliases, Alias{int64(i), 1, ptr(fmt.Sprintf("alias%d", i)), true, []int64{1}})
	}
	if Validate(f.wire(t), f.id, fixtureTime) == nil {
		t.Fatal("alias cap omitted")
	}
	f = newFixture(t)
	for i := 2; i <= MaxStores+1; i++ {
		st := f.p.Stores[0]
		st.ID = int64(i)
		st.ServerID = int64(i)
		st.GateName = fmt.Sprintf("store-%d", i)
		st.EgressPort = ptr(20000 + i*4)
		f.p.Stores = append(f.p.Stores, st)
	}
	if Validate(f.wire(t), f.id, fixtureTime) == nil {
		t.Fatal("routed store cap omitted")
	}
	f = newFixture(t)
	for i := 3; i <= MaxTargets+1; i++ {
		m := f.p.Mailboxes[0]
		m.ID = int64(i)
		m.LocalPart = fmt.Sprintf("target%d", i)
		f.p.Mailboxes = append(f.p.Mailboxes, m)
	}
	f.p.Aliases[0].Targets = make([]int64, MaxTargets+1)
	for i := range f.p.Aliases[0].Targets {
		f.p.Aliases[0].Targets[i] = int64(i + 1)
	}
	if Validate(f.wire(t), f.id, fixtureTime) == nil {
		t.Fatal("target cap omitted")
	}
}

// TestSendingMaximumSize measures the largest file with everything that
// version 2 adds: 1,000 long outside targets, a limit of its own for every
// mailbox, full lists and both keys. The records stay at MaxRecords.
func TestSendingMaximumSize(t *testing.T) {
	f := maximumFixture(t)
	before := len(f.wire(t))
	f.p.MailboxLimits = make([]MailboxLimit, MaxMailboxes)
	for i := range f.p.MailboxLimits {
		f.p.MailboxLimits[i] = MailboxLimit{int64(i + 1), ptr(MaxLimit), ptr(MaxLimit)}
	}
	limits := len(f.wire(t)) - before
	domain := strings.Repeat("d", 60) + "." + strings.Repeat("e", 60) + "." + strings.Repeat("f", 60) + ".test"
	for i := range 10 {
		f.p.Aliases[i].Targets = []int64{}
		for j := range MaxTargets {
			f.p.ExternalTargets = append(f.p.ExternalTargets, ExternalTarget{int64(i + 1), fmt.Sprintf("b%063d@%s", j, domain)})
		}
	}
	for i := range MaxFilters {
		f.p.Filters = append(f.p.Filters, Filter{int64(i + 1), strings.Repeat("s", 40) + fmt.Sprint(i) + ".filter.nuntius.internal", ptr("10.100.100.100"), ptr("fd00:1111:2222:3333:4444:5555:6666:7777")})
	}
	f.p.MailName, f.p.Role.SRSKeys = domain, []string{testKey(t), testKey(t)}
	data := f.wire(t)
	t.Logf("largest file: %d bytes before version 2, %d for the limits, %d in all, limit %d", before, limits, len(data), MaxBytes)
	if _, err := Encode(f.id, 1, f.p, fixtureTime); err != nil {
		t.Fatal(err)
	}
}
func TestReplicaMaximumShapeRetires(t *testing.T) {
	f := maximumFixture(t)
	l := loadFixture(t, f, newClock(fixtureTime))
	name := f.p.Mailboxes[0].LocalPart + "@example.test"
	candidate, status := l.BeginAuth(name, "imap")
	if status != Found {
		t.Fatal("fixture not ready")
	}
	copied := l.LookupLMTP(name)
	retired := make(chan struct{})
	// The cleanup callback proves the actual large old snapshot becomes unreachable
	// while a slow request still retains both its auth input and route result.
	runtime.AddCleanup(l.current, func(ch chan struct{}) { close(ch) }, retired)
	f.renew(t, 2, 2, fixtureTime)
	if l.Load(f.wire(t)) != nil {
		t.Fatal("reload")
	}
	runtime.GC()
	await(t, retired)
	if copied.Route.Port != 20002 || candidate.StoredHash() == "" {
		t.Fatal("copied request lost data")
	}
	runtime.KeepAlive(copied)
	runtime.KeepAlive(candidate)
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	t.Logf("maximum shape encoded=%d records=%d retained_heap=%d; old index retired with outstanding copies", len(f.wire(t)), MaxRecords, mem.HeapAlloc)
	// This is a library heap bound, not the later full-service cgroup budget proof.
	if mem.HeapAlloc > 128<<20 {
		t.Fatal("replica retained heap exceeds 128 MiB library budget")
	}
}
func TestReplicaSenderWildcardAndOverflow(t *testing.T) {
	f := newFixture(t)
	f.p.SendAs[0].LocalPart = nil
	l := loadFixture(t, f, newClock(fixtureTime))
	if l.SenderLogins("arbitrary@example.test").Status != Found || l.SenderLogins("arbitrary@other.test").Status != Absent {
		t.Fatal("wildcard crossed domain")
	}
	f = maximumFixture(t)
	f.p.Aliases = []Alias{}
	f.p.Mailboxes = f.p.Mailboxes[:1500]
	f.p.SendAs = []SendAs{}
	for _, m := range f.p.Mailboxes {
		f.p.SendAs = append(f.p.SendAs, SendAs{m.ID, m.ID, 1, nil, true})
	}
	l = loadFixture(t, f, newClock(fixtureTime))
	r := l.SenderLogins(strings.Repeat("x", 64) + "@example.test")
	if r.Status != Temporary || len(r.Recipients) != 0 {
		t.Fatal("oversize ownership result leaked partial data")
	}
}
