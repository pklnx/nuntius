package edgereplica

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/testwait"
)

var fixtureTime = time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)

func ptr[T any](v T) *T { return &v }

type fixture struct {
	id Identity
	p  Payload
	a  *pki.Anchor
}

func newFixture(t testing.TB) fixture {
	t.Helper()
	id := Identity{strings.Repeat("ab", 16), 1, "172.30.1.2"}
	deployment, _ := hex.DecodeString(id.DeploymentID)
	a, err := pki.NewAnchor(pki.AnchorStoreClient, deployment, fixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("legacy-fixturesalt"))
	hash := "{SSHA256}" + base64.StdEncoding.EncodeToString(append(digest[:], []byte("salt")...))
	p := Payload{
		Groups: []Group{{1, "group-one"}}, Domains: []Domain{{1, 1, "example.test", true, false}}, AliasDomains: []AliasDomain{{1, "alias.test", 1, true, false}},
		Stores:    []Store{{1, 1, false, "store-one", ptr("10.1.0.1"), ptr("fd00::1"), ptr(20000), "active"}},
		Mailboxes: []Mailbox{{1, 1, "one", 1, hash, true, true, true, "active"}, {2, 1, "disabled", 1, hash, true, true, true, "disabled"}},
		Aliases:   []Alias{{1, 1, ptr("list"), true, []int64{1}}, {2, 1, ptr("inactive"), false, []int64{2}}, {3, 1, ptr("empty"), true, []int64{2}}, {4, 1, nil, true, []int64{1}}},
		SendAs:    []SendAs{{1, 1, 1, ptr("send"), true}},
		Role:      Role{"172.30.1.2", "nuntius-master", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), Material{}, nil},
	}.WithoutSending()
	f := fixture{id, p, a}
	f.renew(t, 1, 1, fixtureTime)
	return f
}

// sendingFixture has a row in every list of version 2.
func sendingFixture(t testing.TB) fixture {
	t.Helper()
	f := newFixture(t)
	f.p.Domains[0].Sending, f.p.AliasDomains[0].Sending = true, true
	f.p.MailboxLimits = []MailboxLimit{{1, ptr(10), nil}, {2, ptr(20), ptr(500)}}
	f.p.ExternalTargets = []ExternalTarget{{1, "b@outside.test"}, {1, "name+word@outside.test"}, {2, "c@outside.test"}}
	f.p.SendingLimits = SendingLimits{300, 1500, 2500}
	f.p.MailName, f.p.BanExempt = "mail.example.test", []string{"192.0.2.0/24", "2001:db8::/32"}
	f.p.Filters = []Filter{{1, "mail-one.filter.nuntius.internal", ptr("10.1.0.9"), ptr("fd00::9")}, {4, "mail-two.filter.nuntius.internal", nil, nil}}
	f.p.Role.SRSKeys = []string{testKey(t), testKey(t)}
	return f
}

func testKey(t testing.TB) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func (f *fixture) renew(t testing.TB, g uint64, n int64, now time.Time) {
	t.Helper()
	der, err := pki.CreateCRL(f.a, n, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	f.p.Role.StoreClientMaterial = Material{g, base64.StdEncoding.EncodeToString(f.a.Cert.Raw), base64.StdEncoding.EncodeToString(der)}
}

// uncheckedWire is deliberately independent of Encode's validation so negative
// fixtures still carry correct lengths/checksums/counts unless that is the fault.
func (f fixture) wire(t testing.TB) []byte {
	t.Helper()
	raw, err := json.Marshal(f.p)
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := materialEntries(f.p.Role.StoreClientMaterial)
	sum := sha256.Sum256(raw)
	e := Envelope{Version, f.id.DeploymentID, f.id.EdgeServerID, f.p.Role.StoreClientMaterial.Generation, len(raw), hex.EncodeToString(sum[:]), count(f.p, entries), raw}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func loadFixture(t testing.TB, f fixture, c Clock) *Loader {
	t.Helper()
	l, err := NewLoader(f.id, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	if err := l.Load(f.wire(t)); err != nil {
		t.Fatal(err)
	}
	return l
}
func TestReplicaRoundTripTypedNamespaces(t *testing.T) {
	f := newFixture(t)
	data, err := Encode(f.id, 1, f.p, fixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	if Validate(data, f.id, fixtureTime) != nil {
		t.Fatal("same numeric ID in group/domain/store/mailbox rejected")
	}
	l := loadFixture(t, f, newClock(fixtureTime))
	h := l.Health()
	if h.Generation != 1 || !h.Loaded || !h.StoreReady || h.ReloadError != "" {
		t.Fatalf("health %+v", h)
	}
}
func TestReplicaEntityInvariants(t *testing.T) {
	cases := map[string]func(*fixture){
		"duplicate-domain":       func(f *fixture) { f.p.Domains = append(f.p.Domains, f.p.Domains[0]) },
		"duplicate-alias-domain": func(f *fixture) { f.p.AliasDomains = append(f.p.AliasDomains, f.p.AliasDomains[0]) },
		"duplicate-store":        func(f *fixture) { f.p.Stores = append(f.p.Stores, f.p.Stores[0]) },
		"duplicate-mailbox-id":   func(f *fixture) { f.p.Mailboxes = append(f.p.Mailboxes, f.p.Mailboxes[0]) },
		"duplicate-alias-id":     func(f *fixture) { f.p.Aliases = append(f.p.Aliases, f.p.Aliases[0]) },
		"duplicate-send-as-id":   func(f *fixture) { f.p.SendAs = append(f.p.SendAs, f.p.SendAs[0]) },
		"duplicate-group":        func(f *fixture) { f.p.Groups = append(f.p.Groups, f.p.Groups[0]) },
		"group-name":             func(f *fixture) { f.p.Groups[0].Name = "Bad" },
		"typed-group-reference":  func(f *fixture) { f.p.Domains[0].GroupID = 2 },
		"domain-syntax":          func(f *fixture) { f.p.Domains[0].Name = "127.0.0.1" },
		"domain-namespace":       func(f *fixture) { f.p.AliasDomains[0].Name = "example.test" },
		"alias-domain-reference": func(f *fixture) { f.p.AliasDomains[0].DomainID = 2 },
		"store-name":             func(f *fixture) { f.p.Stores[0].GateName = "bad..host" },
		"store-ipv4":             func(f *fixture) { f.p.Stores[0].GateIPv4 = ptr("::1") },
		"store-ipv6":             func(f *fixture) { f.p.Stores[0].GateIPv6 = ptr("127.0.0.1") },
		"store-base-alignment":   func(f *fixture) { f.p.Stores[0].EgressPort = ptr(20001) },
		"store-base-low":         func(f *fixture) { f.p.Stores[0].EgressPort = ptr(19996) },
		"store-base-high":        func(f *fixture) { f.p.Stores[0].EgressPort = ptr(30000) },
		"store-missing-base":     func(f *fixture) { f.p.Stores[0].EgressPort = nil },
		"store-missing-ips":      func(f *fixture) { f.p.Stores[0].GateIPv4 = nil; f.p.Stores[0].GateIPv6 = nil },
		"store-state":            func(f *fixture) { f.p.Stores[0].State = "ready" },
		"mailbox-domain":         func(f *fixture) { f.p.Mailboxes[0].DomainID = 2 },
		"mailbox-store":          func(f *fixture) { f.p.Mailboxes[0].StoreID = 2 },
		"mailbox-address":        func(f *fixture) { f.p.Mailboxes[0].LocalPart = "one+tag" },
		"mailbox-state":          func(f *fixture) { f.p.Mailboxes[0].State = "enabled" },
		"mailbox-password":       func(f *fixture) { f.p.Mailboxes[0].PasswordHash = "{PLAIN}synthetic" },
		"mailbox-duplicate":      func(f *fixture) { f.p.Mailboxes[1].LocalPart = "one" },
		"alias-overlaps-mailbox": func(f *fixture) { f.p.Aliases[0].LocalPart = ptr("one") },
		"alias-empty-targets":    func(f *fixture) { f.p.Aliases[0].Targets = []int64{} },
		"alias-wrong-typed-target": func(f *fixture) {
			f.p.Groups = append(f.p.Groups, Group{3, "other"})
			f.p.Aliases[0].Targets = []int64{3}
		},
		"alias-duplicate-target": func(f *fixture) { f.p.Aliases[0].Targets = []int64{1, 1} },
		"alias-cross-group": func(f *fixture) {
			f.p.Groups = append(f.p.Groups, Group{2, "other"})
			f.p.Domains = append(f.p.Domains, Domain{2, 2, "other.test", true, false})
			f.p.Aliases[0].DomainID = 2
		},
		"send-as-cross-group": func(f *fixture) {
			f.p.Groups = append(f.p.Groups, Group{2, "other"})
			f.p.Domains = append(f.p.Domains, Domain{2, 2, "other.test", true, false})
			f.p.SendAs[0].DomainID = 2
		},
		"send-as-missing-mailbox": func(f *fixture) { f.p.SendAs[0].MailboxID = 3 },
		"send-as-address":         func(f *fixture) { f.p.SendAs[0].LocalPart = ptr("bad..local") },
		"send-as-duplicate":       func(f *fixture) { v := f.p.SendAs[0]; v.ID = 2; f.p.SendAs = append(f.p.SendAs, v) },
		"negative-id":             func(f *fixture) { f.p.Groups[0].ID = -1 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			mutate(&f)
			if Validate(f.wire(t), f.id, fixtureTime) == nil {
				t.Fatal("invalid entity accepted")
			}
		})
	}
}
func rewriteEnvelope(t testing.TB, data []byte, change func(*Envelope)) []byte {
	t.Helper()
	var e Envelope
	if json.Unmarshal(data, &e) != nil {
		t.Fatal("fixture envelope")
	}
	change(&e)
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func rewritePayload(t testing.TB, data []byte, change func([]byte) []byte) []byte {
	return rewriteEnvelope(t, data, func(e *Envelope) {
		e.Payload = change(e.Payload)
		sum := sha256.Sum256(e.Payload)
		e.PayloadBytes = len(e.Payload)
		e.PayloadSHA256 = hex.EncodeToString(sum[:])
	})
}
func TestReplicaEnvelopeInvariants(t *testing.T) {
	f := newFixture(t)
	good := f.wire(t)
	cases := map[string]func(*Envelope){
		"version": func(e *Envelope) { e.Version = 3 }, "deployment": func(e *Envelope) { e.DeploymentID = strings.Repeat("cd", 16) },
		"edge": func(e *Envelope) { e.EdgeServerID = 2 }, "generation": func(e *Envelope) { e.Generation = 0 },
		"length": func(e *Envelope) { e.PayloadBytes++ }, "checksum": func(e *Envelope) { e.PayloadSHA256 = strings.Repeat("0", 64) },
		"count": func(e *Envelope) { e.Counts.Targets++ }, "signed-generation": func(e *Envelope) { e.Generation = 2 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			if Validate(rewriteEnvelope(t, good, change), f.id, fixtureTime) == nil {
				t.Fatal("invalid envelope accepted")
			}
		})
	}
	for name, data := range map[string][]byte{"empty": {}, "truncated": good[:len(good)-1], "trailing": append(bytes.Clone(good), []byte(" {}")...), "oversize": append(bytes.Clone(good), bytes.Repeat([]byte{' '}, MaxBytes+1-len(good))...), "invalid-utf8": append(bytes.Clone(good), 255)} {
		t.Run(name, func(t *testing.T) {
			if Validate(data, f.id, fixtureTime) == nil {
				t.Fatal("invalid wire accepted")
			}
		})
	}
}

// Walk every concrete object in a real publication, including nested material
// and counts, and omit/duplicate each field. This detects accidental optionality
// when the schema grows instead of testing only selected top-level members.
func TestReplicaMandatoryAndDuplicateFields(t *testing.T) {
	f := sendingFixture(t)
	var envelope map[string]json.RawMessage
	if json.Unmarshal(f.wire(t), &envelope) != nil {
		t.Fatal("fixture")
	}
	var walk func([]byte, string, func([]byte) []byte)
	walk = func(raw []byte, path string, wrap func([]byte) []byte) {
		if len(raw) == 0 {
			return
		}
		if raw[0] == '{' {
			var obj map[string]json.RawMessage
			if json.Unmarshal(raw, &obj) != nil {
				t.Fatal("fixture object")
			}
			for field, value := range obj {
				key, _ := json.Marshal(field)
				t.Run(path+"/omit-"+field, func(t *testing.T) {
					delete(obj, field)
					b, _ := json.Marshal(obj)
					obj[field] = value
					if Validate(wrap(b), f.id, fixtureTime) == nil {
						t.Fatal("omitted mandatory field accepted")
					}
				})
				t.Run(path+"/duplicate-"+field, func(t *testing.T) {
					b := append(bytes.Clone(raw[:len(raw)-1]), ',')
					b = append(b, key...)
					b = append(b, ':')
					b = append(b, value...)
					b = append(b, '}')
					if Validate(wrap(b), f.id, fixtureTime) == nil {
						t.Fatal("duplicate member accepted")
					}
				})
				if path == "envelope" && field == "payload" {
					continue
				}
				saved := bytes.Clone(value)
				walk(saved, path+"/"+field, func(changed []byte) []byte {
					obj[field] = changed
					b, _ := json.Marshal(obj)
					obj[field] = saved
					return wrap(b)
				})
			}
			t.Run(path+"/unknown", func(t *testing.T) {
				obj["not_a_field"] = json.RawMessage(`true`)
				b, _ := json.Marshal(obj)
				delete(obj, "not_a_field")
				if Validate(wrap(b), f.id, fixtureTime) == nil {
					t.Fatal("unknown member accepted")
				}
			})
		} else if raw[0] == '[' {
			var arr []json.RawMessage
			_ = json.Unmarshal(raw, &arr)
			if len(arr) > 0 {
				saved := bytes.Clone(arr[0])
				walk(saved, path+"/0", func(changed []byte) []byte {
					arr[0] = changed
					b, _ := json.Marshal(arr)
					arr[0] = saved
					return wrap(b)
				})
			}
		}
	}
	// Recompute envelope checksum for payload changes, so nested checks actually
	// exercise the strict parser rather than failing the outer checksum first.
	walk(envelope["payload"], "payload", func(b []byte) []byte { return rewritePayload(t, f.wire(t), func([]byte) []byte { return b }) })
	raw, _ := json.Marshal(envelope)
	walk(raw, "envelope", func(b []byte) []byte { return b })
}

func TestReplicaJSONTypes(t *testing.T) {
	f := newFixture(t)
	good := f.wire(t)
	for _, pair := range [][2]string{{`"imap":true`, `"imap":null`}, {`"active":true`, `"active":"true"`}, {`"targets":[1]`, `"targets":null`}, {`"id":1`, `"id":1.0`}, {`"id":1`, `"id":9223372036854775808`}, {`"local_part":"list"`, `"local_part":false`}, {`"groups":[`, `"groups":null,"extra":[`}} {
		t.Run(pair[1], func(t *testing.T) {
			data := rewritePayload(t, good, func(b []byte) []byte { return bytes.Replace(b, []byte(pair[0]), []byte(pair[1]), 1) })
			if Validate(data, f.id, fixtureTime) == nil {
				t.Fatal("wrong JSON type accepted")
			}
		})
	}
	for _, n := range []string{"1.0", "1e0", "-1", "18446744073709551616"} {
		t.Run("generation-"+n, func(t *testing.T) {
			data := bytes.Replace(good, []byte(`"generation":1`), []byte(`"generation":`+n), 1)
			if Validate(data, f.id, fixtureTime) == nil {
				t.Fatal("non-uint64 generation accepted")
			}
		})
	}
}

// fakeClock executes due callbacks synchronously AFTER releasing its own lock.
// Tests explicitly advance dates; no sleep or elapsed-time non-event assertion.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}
type fakeTimer struct {
	c       *fakeClock
	at      time.Time
	f       func()
	stopped bool
}

func newClock(now time.Time) *fakeClock { return &fakeClock{now: now} }
func (c *fakeClock) Now() time.Time     { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) AfterFunc(d time.Duration, f func()) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c, c.now.Add(d), f, false}
	c.timers = append(c.timers, t)
	return t
}
func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	active := !t.stopped
	t.stopped = true
	return active
}
func (c *fakeClock) set(now time.Time) {
	c.mu.Lock()
	c.now = now
	var due []func()
	for _, t := range c.timers {
		if !t.stopped && !now.Before(t.at) {
			t.stopped = true
			due = append(due, t.f)
		}
	}
	c.mu.Unlock()
	for _, f := range due {
		f()
	}
}
func await[T any](t testing.TB, c <-chan T) T {
	t.Helper()
	timer := time.NewTimer(testwait.Limit(t))
	defer timer.Stop()
	select {
	case v := <-c:
		return v
	case <-timer.C:
		t.Fatal("operation did not complete")
		var zero T
		return zero
	}
}

func TestReplicaGenerationsAndLastGood(t *testing.T) {
	f := newFixture(t)
	clock := newClock(fixtureTime)
	l := loadFixture(t, f, clock)
	original := f.wire(t)
	if err := l.Load(original); err != nil {
		t.Fatal("identical publication rejected")
	}
	f.p.Mailboxes[0].SMTP = false
	if l.Load(f.wire(t)) == nil {
		t.Fatal("same-generation conflict accepted")
	}
	if !l.Health().StoreReady || l.Health().ReloadError == "" {
		t.Fatal("last-good/error missing")
	}
	f.renew(t, 2, 2, fixtureTime)
	if l.Load(f.wire(t)) != nil {
		t.Fatal("higher generation rejected")
	}
	if l.Load(original) == nil {
		t.Fatal("rollback accepted")
	}
	f.renew(t, 1, 3, fixtureTime)
	if l.Load(f.wire(t)) == nil {
		t.Fatal("lower logical generation with fresh signed list accepted")
	}
	f.renew(t, 3, 3, fixtureTime)
	f.p.Mailboxes = []Mailbox{}
	f.p.Aliases = []Alias{}
	f.p.SendAs = []SendAs{}
	if l.Load(f.wire(t)) == nil {
		t.Fatal("empty regression accepted")
	}
	empty := loadFixture(t, f, clock)
	if empty.Resolve("missing@example.test").Status != Absent {
		t.Fatal("initial empty deployment not usable")
	}
	if l.Health().Generation != 2 {
		t.Fatal("invalid candidate replaced last-good")
	}
	f.id.EdgeServerID = 2
	if l.Load(f.wire(t)) == nil {
		t.Fatal("identity replacement accepted")
	}
}

func TestReplicaFreshnessOutageRenewal(t *testing.T) {
	for _, age := range []time.Duration{0, 24 * time.Hour} {
		t.Run(age.String(), func(t *testing.T) {
			f := newFixture(t)
			f.renew(t, 1, 1, fixtureTime.Add(-age))
			clock := newClock(fixtureTime)
			l := loadFixture(t, f, clock)
			deadline := fixtureTime.Add(-age + 6*24*time.Hour)
			clock.set(deadline.Add(-time.Nanosecond))
			candidate, status := l.BeginAuth("one@example.test", "imap")
			if status != Found {
				t.Fatal("too early deferral")
			}
			clock.set(deadline)
			// Direct internal state assertion proves the TIMER updated idle health before
			// any lookup had a chance to latch it (a per-request-only check is insufficient).
			l.mu.RLock()
			expired := l.expired
			l.mu.RUnlock()
			if !expired {
				t.Fatal("idle timer omitted")
			}
			if l.FinishAuth(candidate, true).Status != Temporary {
				t.Fatal("slow auth crossed deadline")
			}
			for name, r := range map[string]Result{"recipient": l.Resolve("one@example.test"), "alias": l.Aliases("list@example.test"), "lmtp": l.LookupLMTP("disabled@example.test")} {
				if r.Status != Temporary || r.Route != nil || len(r.Recipients) != 0 {
					t.Fatalf("%s leaked success %+v", name, r)
				}
			}
			for _, protocol := range []string{"imap", "pop3", "smtp"} {
				if _, s := l.BeginAuth("one@example.test", protocol); s != Temporary {
					t.Fatal("auth margin missing", protocol)
				}
			}
			if l.Domain("example.test").Status != Found || l.SenderLogins("one@example.test").Status != Found || l.Resolve("disabled@example.test").Status != Absent {
				t.Fatal("metadata/disabled semantics changed")
			}
			clock.set(deadline.Add(-time.Hour))
			if l.Health().StoreReady {
				t.Fatal("clock rollback resurrected held material")
			}
			// Restart recomputes from signed dates instead of granting six more days.
			clock.set(deadline)
			restarted := loadFixture(t, f, clock)
			if restarted.Health().StoreReady {
				t.Fatal("restart reset margin")
			}
			f.renew(t, 2, 2, deadline)
			if err := l.Load(f.wire(t)); err != nil {
				t.Fatal(err)
			}
			if !l.Health().StoreReady || l.VerifyAuth("one@example.test", "imap", []byte("legacy-fixture")).Status != Found || l.LookupLMTP("disabled@example.test").Status != Found || l.Aliases("list@example.test").Status != Found {
				t.Fatal("fresh renewal failed recovery")
			}
			clock.set(deadline.Add(-pki.CRLClockSkew - time.Nanosecond))
			if l.Health().StoreReady {
				t.Fatal("clock before signed issuance accepted")
			}
		})
	}
}

func TestReplicaSignedMaterial(t *testing.T) {
	cases := map[string]func(*fixture){
		"generation": func(f *fixture) { f.p.Role.StoreClientMaterial.Generation = 0 },
		"tampered-signature": func(f *fixture) {
			b, _ := base64.StdEncoding.DecodeString(f.p.Role.StoreClientMaterial.CRLDER)
			b[len(b)-1] ^= 1
			f.p.Role.StoreClientMaterial.CRLDER = base64.StdEncoding.EncodeToString(b)
		},
		"bad-base64": func(f *fixture) { f.p.Role.StoreClientMaterial.CRLDER = "!" },
		"oversize-anchor": func(f *fixture) {
			f.p.Role.StoreClientMaterial.AnchorDER = base64.StdEncoding.EncodeToString(make([]byte, MaxAnchorBytes+1))
		},
		"oversize-crl": func(f *fixture) {
			f.p.Role.StoreClientMaterial.CRLDER = base64.StdEncoding.EncodeToString(make([]byte, MaxCRLBytes+1))
		},
		"wrong-signature": func(f *fixture) {
			other := newFixture(t)
			f.p.Role.StoreClientMaterial.AnchorDER = other.p.Role.StoreClientMaterial.AnchorDER
		},
		"wrong-deployment": func(f *fixture) { f.id.DeploymentID = strings.Repeat("cd", 16) },
		"expired":          func(f *fixture) { f.renew(t, 1, 1, fixtureTime.Add(-7*24*time.Hour)) },
		"future":           func(f *fixture) { f.renew(t, 1, 1, fixtureTime.Add(pki.CRLClockSkew+time.Second)) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			change(&f)
			if Validate(f.wire(t), f.id, fixtureTime) == nil {
				t.Fatal("invalid signed material accepted")
			}
		})
	}
	f := newFixture(t)
	l := loadFixture(t, f, newClock(fixtureTime))
	f.p.Role.StoreClientMaterial.Generation = 2
	if l.Load(f.wire(t)) == nil {
		t.Fatal("new logical G reused old signed list")
	}
	f.renew(t, 2, 2, fixtureTime)
	if l.Load(f.wire(t)) != nil {
		t.Fatal("fresh list rejected")
	}
	f.renew(t, 3, 1, fixtureTime)
	if l.Load(f.wire(t)) == nil {
		t.Fatal("signed rollback accepted")
	}
	f.renew(t, 3, 2, fixtureTime)
	if l.Load(f.wire(t)) == nil {
		t.Fatal("equal-number conflicting bytes accepted")
	}
	// An authenticated complete anchor rotation scopes CRL numbering to that key.
	other := newFixture(t)
	f.a = other.a
	f.renew(t, 3, 1, fixtureTime)
	if l.Load(f.wire(t)) != nil {
		t.Fatal("new anchor's independent number rejected")
	}
}

func TestReplicaAuthAndRecipientContracts(t *testing.T) {
	f := newFixture(t)
	l := loadFixture(t, f, newClock(fixtureTime))
	for _, protocol := range []string{"imap", "pop3", "smtp"} {
		t.Run(protocol, func(t *testing.T) {
			got := l.VerifyAuth("ONE@EXAMPLE.TEST", protocol, []byte("legacy-fixture"))
			if got.Status != Found || got.User != "one@example.test" {
				t.Fatalf("canonical auth %+v", got)
			}
			if protocol == "smtp" {
				if got.Route != nil {
					t.Fatal("SMTP leaked proxy")
				}
			} else {
				want := 20000
				if protocol == "pop3" {
					want++
				}
				if got.Route == nil || got.Route.Port != want {
					t.Fatal("wrong protocol port")
				}
			}
			for _, user := range []string{"one@alias.test", "list@example.test", "catchall-only@example.test", "disabled@example.test"} {
				if l.VerifyAuth(user, protocol, []byte("legacy-fixture")).Status != Absent {
					t.Fatal("noncanonical/disabled login accepted", user)
				}
			}
			if l.VerifyAuth("one@example.test", protocol, []byte("wrong")).Status != Absent {
				t.Fatal("wrong password accepted")
			}
		})
	}
	if l.VerifyAuth("one@example.test", "sieve", []byte("legacy-fixture")).Status != Absent {
		t.Fatal("unsupported protocol")
	}
	for _, a := range []string{"one@example.test", "one@alias.test", "list@example.test", "inactive@example.test", "catchall-only@example.test"} {
		r := l.Resolve(a)
		if r.Status != Found || !reflect.DeepEqual(r.Recipients, []string{"one@example.test"}) {
			t.Fatalf("%s: %+v", a, r)
		}
	}
	for _, a := range []string{"disabled@example.test", "empty@example.test", "@example.test"} {
		if l.Resolve(a).Status != Absent {
			t.Fatal("disabled/invalid was rescued", a)
		}
	}
	if l.Aliases("one@example.test").Status != Absent || l.Aliases("@example.test").Status != Absent || l.Aliases("one@alias.test").Status != Found {
		t.Fatal("rewrite/fallback contract")
	}
	if r := l.LookupLMTP("disabled@example.test"); r.Status != Found || r.Route.Port != 20002 {
		t.Fatal("in-flight delivery/offset")
	}
	for _, a := range []string{"one@alias.test", "unknown@example.test", "list@example.test"} {
		if l.LookupLMTP(a).Status != Temporary {
			t.Fatal("LMTP re-expanded or bounced")
		}
	}
	for _, a := range []string{"one@example.test", "one@alias.test", "send@example.test", "send@alias.test"} {
		if l.SenderLogins(a).Status != Found {
			t.Fatal("owner missing", a)
		}
	}
	for _, a := range []string{"list@example.test", "", "other@example.test"} {
		if l.SenderLogins(a).Status != Absent {
			t.Fatal("implicit authority", a)
		}
	}
}

// name+word arrives at name (pklnx/nuntius#5), and only there: a login, an
// owner of a sender address and the store's lookup know no such name.
func TestReplicaPlusAddresses(t *testing.T) {
	f := newFixture(t)
	f.p.Mailboxes = append(f.p.Mailboxes, f.p.Mailboxes[0])
	f.p.Mailboxes[2].ID, f.p.Mailboxes[2].LocalPart = 3, "all"
	f.p.Aliases[3].Targets = []int64{3} // the catch-all
	with := loadFixture(t, f, newClock(fixtureTime))
	f.p.Aliases[3].Active = false
	without := loadFixture(t, f, newClock(fixtureTime))
	long := strings.Repeat("w", 254-len("one+@example.test"))
	for _, c := range []struct{ address, with, without string }{
		{"one+word@example.test", "one", "one"},
		{"ONE+Word@Example.Test", "one", "one"},
		{"one+word@alias.test", "one", "one"},
		{"one+a+b@example.test", "one", "one"},
		{"one+@example.test", "one", "one"},
		{"one+a=b%c!d@example.test", "one", "one"},
		// Every special character that needs no quotes.
		{"one+a!#$%&'*+-/=?^_`{|}~b@example.test", "one", "one"},
		{"one+.a.b@example.test", "one", "one"},
		{"one+" + long + "@example.test", "one", "one"},
		{"one+w" + long + "@example.test", "", ""},
		{"list+word@example.test", "one", "one"},
		{"inactive+word@example.test", "all", ""},
		{"nobody+word@example.test", "all", ""},
		{"disabled+word@example.test", "", ""},
		{"empty+word@example.test", "", ""},
		{"+word@example.test", "", ""},
		{"on+e@example.test", "all", ""},
		{"one+a b@example.test", "", ""},
		{"one+a\x7f@example.test", "", ""},
		{"one+\u00f6@example.test", "", ""},
		{"one+word@foreign.test", "", ""},
		{"one+word@foreign.test@example.test", "", ""},
	} {
		for name, l := range map[string]*Loader{"with": with, "without": without} {
			want := c.with
			if name == "without" {
				want = c.without
			}
			r, a := l.Resolve(c.address), l.Aliases(c.address)
			if want == "" {
				if r.Status != Absent || a.Status != Absent {
					t.Errorf("%q, %s a catch-all: %+v, rewrite %+v, want both absent", c.address, name, r, a)
				}
				continue
			}
			recipients := []string{want + "@example.test"}
			if r.Status != Found || a.Status != Found || !reflect.DeepEqual(a.Recipients, recipients) {
				t.Errorf("%q, %s a catch-all: %+v, rewrite %+v, want a rewrite to %s", c.address, name, r, a, recipients)
			}
			if l.LookupLMTP(recipients[0]).Status != Found {
				t.Errorf("%s: no route for the rewritten name", recipients[0])
			}
		}
	}
	// A word that needs quotes: absent for a mailbox, an alias, a catch-all and an
	// alias domain, as it is written and in the quoted form that Postfix asks for.
	for _, word := range []string{"a(b", "a)b", "a<b", "a>b", "a[b", "a]b", "a:b", "a;b", "a@b", `a\b`, "a,b", `a"b`, "a.", ".", "a..b", "a b", "a\tb"} {
		for _, name := range []string{"one+%s@example.test", "list+%s@example.test", "nobody+%s@example.test", "one+%s@alias.test"} {
			for _, form := range []string{name, `"` + strings.Replace(name, "@", `"@`, 1)} {
				address := fmt.Sprintf(form, word)
				if r, a := with.Resolve(address), with.Aliases(address); r.Status != Absent || a.Status != Absent {
					t.Errorf("%q: %+v, rewrite %+v, want both absent", address, r, a)
				}
			}
		}
	}
	if with.VerifyAuth("one+word@example.test", "imap", []byte("legacy-fixture")).Status != Absent || with.SenderLogins("one+word@example.test").Status != Absent {
		t.Error("a plus address is a login or a sender")
	}
}

// A mailbox or alias with a plus in its own name wins over the split. The
// replica accepts no such name today, so the test puts them into the index.
func TestReplicaPlusInOwnName(t *testing.T) {
	f := newFixture(t)
	f.p.Mailboxes = append(f.p.Mailboxes, f.p.Mailboxes[0])
	f.p.Mailboxes[2].ID, f.p.Mailboxes[2].LocalPart = 3, "two"
	f.p.Aliases[0].Targets = []int64{3}
	l := loadFixture(t, f, newClock(fixtureTime))
	s := l.current
	s.addresses[addressKey{1, "one+box"}] = 3
	s.aliases[addressKey{1, "one+list"}] = s.aliases[addressKey{1, "list"}]
	if r := l.Aliases("one+box@example.test"); r.Status != Absent {
		t.Errorf("mailbox one+box: %+v, want no rewrite", r)
	}
	if r := l.Aliases("one+list@example.test"); !reflect.DeepEqual(r.Recipients, []string{"two@example.test"}) {
		t.Errorf("alias one+list: %+v", r)
	}
	if r := l.Aliases("one+other@example.test"); !reflect.DeepEqual(r.Recipients, []string{"one@example.test"}) {
		t.Errorf("one+other: %+v", r)
	}
}

func TestReplicaInactiveAndUnavailable(t *testing.T) {
	cases := []struct {
		name    string
		change  func(*fixture)
		address string
		status  Status
	}{
		{"inactive-alias-domain", func(f *fixture) { f.p.AliasDomains[0].Active = false }, "one@alias.test", Absent},
		{"inactive-canonical-domain", func(f *fixture) { f.p.Domains[0].Active = false }, "one@example.test", Absent},
		{"inactive-catchall", func(f *fixture) { f.p.Aliases[3].Active = false }, "unknown@example.test", Absent},
		{"joining", func(f *fixture) { f.p.Stores[0].State = "joining"; f.p.Stores[0].EgressPort = nil }, "one@example.test", Temporary},
		{"removed", func(f *fixture) { f.p.Stores[0].Removed = true }, "list@example.test", Temporary},
		{"whole-expansion", func(f *fixture) {
			st := f.p.Stores[0]
			st.ID = 2
			st.ServerID = 2
			st.GateName = "store-two"
			st.State = "joining"
			st.EgressPort = nil
			f.p.Stores = append(f.p.Stores, st)
			m := f.p.Mailboxes[0]
			m.ID = 3
			m.LocalPart = "three"
			m.StoreID = 2
			f.p.Mailboxes = append(f.p.Mailboxes, m)
			f.p.Aliases[0].Targets = []int64{1, 3}
		}, "list@example.test", Temporary},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			c.change(&f)
			l := loadFixture(t, f, newClock(fixtureTime))
			r := l.Resolve(c.address)
			if r.Status != c.status || len(r.Recipients) != 0 {
				t.Fatalf("partial/wrong result %+v", r)
			}
		})
	}
	for _, protocol := range []string{"imap", "pop3", "smtp"} {
		t.Run("flag-"+protocol, func(t *testing.T) {
			f := newFixture(t)
			switch protocol {
			case "imap":
				f.p.Mailboxes[0].IMAP = false
			case "pop3":
				f.p.Mailboxes[0].POP3 = false
			case "smtp":
				f.p.Mailboxes[0].SMTP = false
			}
			l := loadFixture(t, f, newClock(fixtureTime))
			if _, s := l.BeginAuth("one@example.test", protocol); s != Absent {
				t.Fatal("disabled protocol accepted")
			}
		})
	}
	f := newFixture(t)
	f.p.Domains[0].Active = false
	l := loadFixture(t, f, newClock(fixtureTime))
	if l.LookupLMTP("one@example.test").Status != Found || l.Domain("example.test").Status != Found || l.SenderLogins("one@example.test").Status != Absent {
		t.Fatal("inactive metadata/in-flight contract")
	}
}

func TestReplicaAtomicCopiesAndRetirement(t *testing.T) {
	f := newFixture(t)
	l := loadFixture(t, f, newClock(fixtureTime))
	candidate, status := l.BeginAuth("one@example.test", "imap")
	if status != Found {
		t.Fatal(status)
	}
	old := l.LookupLMTP("one@example.test")
	old.Route.Host = "caller mutation"
	if l.LookupLMTP("one@example.test").Route.Host == old.Route.Host {
		t.Fatal("result mutates live snapshot")
	}
	// Hold only a copied result and auth candidate while many generations retire.
	var results []Result
	for generation := uint64(2); generation < 24; generation++ {
		f.renew(t, generation, int64(generation), fixtureTime)
		f.p.Stores[0].EgressPort = ptr(20000 + int(generation%2)*4)
		if l.Load(f.wire(t)) != nil {
			t.Fatal("reload")
		}
		r := l.LookupLMTP("one@example.test")
		if r.Generation != generation || r.Route.Port != *f.p.Stores[0].EgressPort+2 {
			t.Fatal("mixed generation")
		}
		results = append(results, r)
	}
	if l.FinishAuth(candidate, true).Status != Temporary {
		t.Fatal("retired auth grant survives")
	}
	// Structural ownership proof: neither returned type may hold snapshot, payload,
	// map, callback or hidden pointer capable of retaining an index across reloads.
	for _, typ := range []reflect.Type{reflect.TypeFor[Result](), reflect.TypeFor[AuthCandidate](), reflect.TypeFor[Route]()} {
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i).Type
			if field.Kind() == reflect.Map || field == reflect.TypeFor[*snapshot]() || field == reflect.TypeFor[Payload]() {
				t.Fatal("snapshot escaped short read lease")
			}
		}
	}
	if len(results) != 22 {
		t.Fatal("stalled results lost")
	}
}

func TestReplicaConcurrentWholeGenerations(t *testing.T) {
	f := newFixture(t)
	l := loadFixture(t, f, newClock(fixtureTime))
	start := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		<-start
		for range 1000 {
			r := l.LookupLMTP("one@example.test")
			want := 20002
			if r.Generation%2 == 0 {
				want = 20006
			}
			if r.Status != Found || r.Route.Port != want {
				done <- fmt.Errorf("mixed publication: %+v", r)
				return
			}
		}
		done <- nil
	}()
	close(start)
	for generation := uint64(2); generation <= 12; generation++ {
		f.renew(t, generation, int64(generation), fixtureTime)
		port := 20000
		if generation%2 == 0 {
			port = 20004
		}
		f.p.Stores[0].EgressPort = ptr(port)
		if l.Load(f.wire(t)) != nil {
			t.Fatal("reload")
		}
	}
	if err := await(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestReplicaASCIINormalization(t *testing.T) {
	f := newFixture(t)
	f.p.Domains[0].Name = "kelvin.test"
	l := loadFixture(t, f, newClock(fixtureTime))
	if l.Domain("KELVIN.TEST").Status != Found || l.Domain("KELVIN.TEST").Status != Absent {
		t.Fatal("domain normalization is not ASCII-only")
	}
	if l.Resolve("ONE@KELVIN.TEST").Status != Found || l.Resolve("ONE@KELVIN.TEST").Status != Absent {
		t.Fatal("address normalization is not ASCII-only")
	}
}

func TestReplicaRoleIdentity(t *testing.T) {
	for name, change := range map[string]func(*fixture){
		"master-user":     func(f *fixture) { f.p.Role.MasterUser = "other" },
		"master-password": func(f *fixture) { f.p.Role.MasterPassword = base64.RawURLEncoding.EncodeToString(make([]byte, 31)) },
		"edge-gate":       func(f *fixture) { f.p.Role.EdgeGateIPv4 = "172.30.1.3" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			change(&f)
			if Validate(f.wire(t), f.id, fixtureTime) == nil {
				t.Fatal("invalid role identity accepted")
			}
		})
	}
}
