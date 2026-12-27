package edgereplica

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// v1File is a file that the code of 0.2.0 (b58d5cc) wrote. Only the hash, the
// credential and the signed material are of this run, so that none is stored.
func v1File(t testing.TB, f fixture, hash string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/v1-replica.json")
	if err != nil {
		t.Fatal(err)
	}
	m := f.p.Role.StoreClientMaterial
	s := strings.NewReplacer("@HASH@", hash, "@MASTER@", f.p.Role.MasterPassword, "@ANCHOR@", m.AnchorDER, "@LIST@", m.CRLDER).Replace(strings.TrimSpace(string(raw)))
	_, payload, _ := strings.Cut(s, `"payload":`)
	payload = strings.TrimSuffix(payload, "}")
	sum := sha256.Sum256([]byte(payload))
	return []byte(strings.NewReplacer(`"@BYTES@"`, strconv.Itoa(len(payload)), "@SHA256@", hex.EncodeToString(sum[:])).Replace(s))
}

type v1Answer struct {
	Lookup, Input string
	Status        Status
	User          string
	Recipients    []string
	Port          int
}

// TestVersion1 reads a file of 0.2.0. testdata/v1-answers.json is what 0.2.0
// itself answered from the same file.
func TestVersion1(t *testing.T) {
	f := newFixture(t)
	hash := f.p.Mailboxes[0].PasswordHash
	data := v1File(t, f, hash)
	if err := Validate(data, f.id, fixtureTime); err != nil {
		t.Fatal(err)
	}
	l, err := NewLoader(f.id, newClock(fixtureTime))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	if err := l.Load(data); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/v1-answers.json")
	if err != nil {
		t.Fatal(err)
	}
	var want []v1Answer
	if err := json.Unmarshal(raw, &want); err != nil || len(want) < 100 {
		t.Fatalf("%d answers: %v", len(want), err)
	}
	pw := []byte("legacy-fixture")
	for _, w := range want {
		_, domain, _ := strings.Cut(w.Input, "@")
		r := map[string]func() Result{
			"resolve": func() Result { return l.Resolve(w.Input) }, "aliases": func() Result { return l.Aliases(w.Input) }, "domain": func() Result { return l.Domain(domain) },
			"sender": func() Result { return l.SenderLogins(w.Input) }, "lmtp": func() Result { return l.LookupLMTP(w.Input) },
			"imap": func() Result { return l.VerifyAuth(w.Input, "imap", pw) }, "pop3": func() Result { return l.VerifyAuth(w.Input, "pop3", pw) }, "smtp": func() Result { return l.VerifyAuth(w.Input, "smtp", pw) },
		}[w.Lookup]()
		got := v1Answer{w.Lookup, w.Input, r.Status, r.User, r.Recipients, 0}
		if r.Route != nil {
			got.Port = r.Route.Port
		}
		if !reflect.DeepEqual(got, w) {
			t.Errorf("%+v, 0.2.0 answered %+v", got, w)
		}
	}
	// What version 1 does not say: nobody sends, and the default limits hold.
	if l.Sending("example.test") != Absent || l.Sending("alias.test") != Absent {
		t.Error("a file of 0.2.0 lets a domain send")
	}
	if got, w := l.SendingLimits("one@example.test"), (Limits{Found, 1, 200, 1000, 2000}); got != w {
		t.Errorf("limits %+v, want %+v", got, w)
	}
}

// The update ends no session: the same rows in version 2 are no change.
func TestVersion1Baseline(t *testing.T) {
	f := newFixture(t)
	hash := f.p.Mailboxes[0].PasswordHash
	data := v1File(t, f, hash)
	old, err := Baseline(data, f.id)
	if err != nil || old.Len() != 6 {
		t.Fatalf("baseline: %v", err)
	}
	s, err := decode(data, f.id, fixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	f.p = s.payload
	f.p.Domains[0].Sending = true
	f.p.MailboxLimits = []MailboxLimit{{1, ptr(5), nil}}
	f.renew(t, 2, 2, fixtureTime)
	if revoked := old.Revoked(usersOf(t, f)); len(revoked) != 0 {
		t.Fatalf("the update ends the sessions of %d users", len(revoked))
	}
	digest := sha256.Sum256([]byte("another-fixturesalt"))
	f.p.Mailboxes[2].PasswordHash = "{SSHA256}" + base64.StdEncoding.EncodeToString(append(digest[:], []byte("salt")...))
	if revoked := old.Revoked(usersOf(t, f)); !slices.Equal(revoked, []UserKey{UserKeyOf("two@example.test")}) {
		t.Fatalf("a changed password ends %x", revoked)
	}
}

// Each version has its own fields, and version 1 needs no less than before.
func TestVersionsDoNotMix(t *testing.T) {
	f := newFixture(t)
	v1 := v1File(t, f, f.p.Mailboxes[0].PasswordHash)
	for name, data := range map[string][]byte{
		"version 1 called 2":       rewriteEnvelope(t, v1, func(e *Envelope) { e.Version = 2 }),
		"version 2 called 1":       rewriteEnvelope(t, f.wire(t), func(e *Envelope) { e.Version = 1 }),
		"version 1 with sending":   rewritePayload(t, v1, func(b []byte) []byte { return replaceOnce(t, b, `"active":true}`, `"active":true,"sending":true}`) }),
		"version 1 without active": rewritePayload(t, v1, func(b []byte) []byte { return replaceOnce(t, b, `,"active":true}`, `}`) }),
		"version 1 without a role": rewritePayload(t, v1, func(b []byte) []byte { return replaceOnce(t, b, `"master_user":"nuntius-master",`, ``) }),
		"version 1, empty alias": rewriteEnvelope(t, rewritePayload(t, v1, func(b []byte) []byte { return replaceOnce(t, b, `"targets":[2]`, `"targets":[]`) }),
			func(e *Envelope) { e.Counts.Targets-- }),
		"version 1, unknown domain": rewritePayload(t, v1, func(b []byte) []byte { return replaceOnce(t, b, `"domain_id":2`, `"domain_id":9`) }),
	} {
		if Validate(data, f.id, fixtureTime) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var e Envelope
	if err := json.Unmarshal(v1, &e); err != nil {
		t.Fatal(err)
	}
	var a, b v1Payload
	if errA, errB := strictJSON(e.Payload, &a), legacyStrictJSON(e.Payload, &b); errA != nil || errB != nil || !reflect.DeepEqual(a, b) {
		t.Fatalf("the decoders differ on version 1: %v and %v", errA, errB)
	}
}

func replaceOnce(t testing.TB, b []byte, from, to string) []byte {
	t.Helper()
	if !strings.Contains(string(b), from) {
		t.Fatalf("the file has no %s", from)
	}
	return []byte(strings.Replace(string(b), from, to, 1))
}
