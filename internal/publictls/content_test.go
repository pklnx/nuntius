package publictls

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
)

func sampleContent() Content {
	return Content{
		Mode: "acme", Names: []string{"imap.example.org", "mail.example.org"},
		Edges: []int64{1, 2}, Dropped: []int64{3}, DropSequences: []int64{2},
		CertificateVersion: 4, Chain: []byte("synthetic leaf, synthetic issuer"),
		Challenge: &Challenge{Epoch: 5, Expires: "2026-12-24T12:00:00Z", Certificates: []ChallengeCertificate{
			{Name: "imap.example.org", Digest: strings.Repeat("b", 64)},
			{Name: "mail.example.org", Digest: strings.Repeat("c", 64)},
		}},
	}
}

// The ID of one fixed content per formula version. If this test fails, the
// formula changed: raise ContentVersion and add a line. Never edit one.
func TestContentFormulaVersion(t *testing.T) {
	want := map[int]string{
		1: "d76cc5cfea2efac0e00ea1ef7ddf18c8e3f2417b23af757962817451d5101926",
		2: "4b5b18dc59df329bb4a04dcf2d2a8f3742ecdc0991eae454ae555ca587dca80b",
	}
	if got := sampleContent().ID(); got != want[ContentVersion] {
		t.Fatalf("content ID of formula version %d is %s, want %s", ContentVersion, got, want[ContentVersion])
	}
}

func TestContentIDCoversEveryFact(t *testing.T) {
	seen := map[string]string{sampleContent().ID(): "unchanged"}
	for name, change := range map[string]func(*Content){
		"mode":        func(c *Content) { c.Mode = "imported" },
		"name":        func(c *Content) { c.Names[1] = "smtp.example.org" },
		"fewer names": func(c *Content) { c.Names = c.Names[:1] },
		// The same characters, cut at another place.
		"name boundary":       func(c *Content) { c.Names = []string{"imap.example.orgm", "ail.example.org"} },
		"edge":                func(c *Content) { c.Edges = []int64{1} },
		"dropped":             func(c *Content) { c.Dropped, c.DropSequences = nil, nil },
		"dropped again":       func(c *Content) { c.DropSequences[0]++ },
		"edge becomes drop":   func(c *Content) { c.Edges, c.Dropped = []int64{1}, []int64{2, 3} },
		"certificate version": func(c *Content) { c.CertificateVersion++ },
		"leaf":                func(c *Content) { c.Chain = []byte("another leaf, synthetic issuer") },
		"issuer":              func(c *Content) { c.Chain = []byte("synthetic leaf") },
		"no certificate":      func(c *Content) { c.CertificateVersion, c.Chain = 0, nil },
		"challenge gone":      func(c *Content) { c.Challenge = nil },
		"challenge epoch":     func(c *Content) { c.Challenge.Epoch++ },
		"challenge deadline":  func(c *Content) { c.Challenge.Expires = "2026-12-24T12:00:01Z" },
		"challenge digest":    func(c *Content) { c.Challenge.Certificates[0].Digest = strings.Repeat("e", 64) },
		"challenge name":      func(c *Content) { c.Challenge.Certificates[0].Name = "smtp.example.org" },
		"fewer challenges":    func(c *Content) { c.Challenge.Certificates = c.Challenge.Certificates[:1] },
	} {
		c := sampleContent()
		change(&c)
		if other, ok := seen[c.ID()]; ok {
			t.Errorf("%s has the ID of %s", name, other)
		}
		seen[c.ID()] = name
	}
	keyed := sampleContent()
	keyed.Challenge.Key = "a private key"
	if keyed.ID() != sampleContent().ID() {
		t.Error("the content ID depends on a private key")
	}
}

// What may travel with each answer (pklnx/nuntius#6, plan, section 4).
func TestEnvelopeStates(t *testing.T) {
	m, err := ParseBundle(publictlsfixture.Bundle(t, publictlsfixture.Key(t), names, 0), names, publictlsfixture.Now)
	if err != nil {
		t.Fatal(err)
	}
	der := []byte("synthetic challenge")
	challenge := &Challenge{Epoch: 1, Expires: "2026-12-24T12:00:00Z", Key: string(m.KeyPEM), Certificates: []ChallengeCertificate{{Name: names[0], DER: base64.StdEncoding.EncodeToString(der), Digest: hash(der)}}}
	bare := func(state string, sequence int64) Envelope {
		e := envelope(m)
		e.State, e.Sequence, e.Mode, e.Names, e.Active = state, sequence, "", []string{}, nil
		return e
	}
	with := func(e Envelope, change func(*Envelope)) Envelope { change(&e); return e }
	// dropped is a drop at T 5 in an answer with T 7.
	dropped := func(change func(*Envelope)) Envelope {
		return with(bare(StateDropped, 7), func(e *Envelope) { e.DroppedSequence = 5; change(e) })
	}
	for name, e := range map[string]Envelope{
		"certificate":               envelope(m),
		"certificate and challenge": with(envelope(m), func(e *Envelope) { e.Challenge = challenge }),
		"none":                      with(envelope(m), func(e *Envelope) { e.State, e.Active = StateNone, nil }),
		"none and challenge":        with(envelope(m), func(e *Envelope) { e.State, e.Active, e.Challenge = StateNone, nil, challenge }),
		"no profile":                bare(StateNone, 0),
		"not assigned":              bare(StateNotAssigned, 7),
		"dropped":                   dropped(func(*Envelope) {}),
		"dropped just now":          dropped(func(e *Envelope) { e.DroppedSequence = 7 }),
	} {
		b, err := Validate(e)
		if err != nil {
			t.Errorf("%s refused: %v", name, err)
			continue
		}
		if got, err := Decode(b); err != nil || got.State != e.State {
			t.Errorf("%s does not decode: %v", name, err)
		}
	}
	for name, e := range map[string]Envelope{
		"unknown":                    bare("unknown", 7),
		"certificate without one":    with(envelope(m), func(e *Envelope) { e.Active = nil }),
		"none with a certificate":    with(envelope(m), func(e *Envelope) { e.State = StateNone }),
		"none, no profile, with T":   bare(StateNone, 7),
		"profile without T":          with(envelope(m), func(e *Envelope) { e.Sequence = 0 }),
		"not assigned with a key":    with(envelope(m), func(e *Envelope) { e.State = StateNotAssigned }),
		"dropped with a key":         with(envelope(m), func(e *Envelope) { e.State = StateDropped }),
		"dropped with a certificate": dropped(func(e *Envelope) { e.Active = envelope(m).Active }),
		"dropped with a challenge":   dropped(func(e *Envelope) { e.Challenge = challenge }),
		"dropped with names":         dropped(func(e *Envelope) { e.Names = names }),
		"dropped without T":          bare(StateDropped, 0),
		"dropped without its own T":  bare(StateDropped, 7),
		"dropped in the future":      dropped(func(e *Envelope) { e.DroppedSequence = 8 }),
		"dropped at a negative T":    dropped(func(e *Envelope) { e.DroppedSequence = -1 }),
		"not assigned with a drop":   with(bare(StateNotAssigned, 7), func(e *Envelope) { e.DroppedSequence = 5 }),
		"no content ID":              with(envelope(m), func(e *Envelope) { e.ContentID = "" }),
		"null names":                 dropped(func(e *Envelope) { e.Names = nil }),
	} {
		if _, err := Validate(e); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
}

// An expired certificate and one with the names from before a configuration
// must stay deliverable: the challenge that repairs both travels with them.
func TestExpiredAndRenamedCertificateDelivered(t *testing.T) {
	old := publictlsfixture.Now.Add(-200 * 24 * time.Hour)
	bundle := publictlsfixture.BundleAt(t, publictlsfixture.Key(t), names, 0, old)
	if _, err := ParseBundle(bundle, names, publictlsfixture.Now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("import of an expired certificate: %v, want a refusal", err)
	}
	m, err := ParseBundle(bundle, names, old)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Leaf.NotAfter.Before(publictlsfixture.Now) {
		t.Fatal("fixture has not expired")
	}
	e := envelope(m)
	e.Names = []string{"new.example.org"}
	out, err := Preflight(e)
	if err != nil {
		t.Fatal("expired certificate with the old names refused:", err)
	}
	got, err := Decode(out)
	if err != nil || !slices.Equal(got.Active.Names, names) || !slices.Equal(got.Names, e.Names) {
		t.Fatal("expired certificate with the old names not delivered:", err)
	}
	// Its own names still bind it.
	e.Active.Names = e.Names
	if _, err := Validate(e); !errors.Is(err, ErrInvalid) {
		t.Fatalf("certificate under foreign names: %v, want a refusal", err)
	}
	if bytes.Contains(out, []byte("configuration_revision")) {
		t.Fatal("a field outside the content ID travels in the envelope")
	}
}
