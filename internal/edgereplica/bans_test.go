package edgereplica

import (
	"net/netip"
	"testing"
)

// Every name for which BeginAuth looks for a mailbox has a LoginName, and equal
// mailboxes have the same.
func TestLoginName(t *testing.T) {
	l := loadFixture(t, newFixture(t), newClock(fixtureTime))
	for input, want := range map[string]string{
		"one@example.test": "one@example.test", "One@Example.TEST": "one@example.test", "missing@foreign.test": "missing@foreign.test",
		"one": "", "@example.test": "", "one@": "", "öne@example.test": "", "one@example.test ": "", "one+word@example.test": "", "": "",
	} {
		got, ok := LoginName(input)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", input, got, ok, want)
		}
		if _, status := l.BeginAuth(input, "imap"); status == Found && want != "one@example.test" {
			t.Errorf("%q can log in as %q", input, got)
		}
	}
	if _, status := l.BeginAuth("One@Example.TEST", "imap"); status != Found {
		t.Errorf("capital letters: %s", status)
	}
}

func TestBanExempt(t *testing.T) {
	f := newFixture(t)
	l := loadFixture(t, f, newClock(fixtureTime))
	want := func(address string, want bool) {
		t.Helper()
		if got := l.BanExempt(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: %v, want %v", address, got, want)
		}
	}
	want("192.0.2.1", false)
	f.p.BanExempt = []string{"192.0.2.0/25", "2001:db8:1::/48"}
	f.renew(t, 2, 2, fixtureTime)
	if err := l.Load(f.wire(t)); err != nil {
		t.Fatal(err)
	}
	want("192.0.2.127", true)
	want("192.0.2.128", false)
	want("2001:db8:1:2::3", true)
	want("2001:db8:2::3", false)
	if l.BanExempt(netip.Addr{}) {
		t.Error("the zero address is in a network")
	}
	// A network that was taken away is not left over.
	f.p.BanExempt = []string{"2001:db8:1::/48"}
	f.renew(t, 3, 3, fixtureTime)
	if err := l.Load(f.wire(t)); err != nil {
		t.Fatal(err)
	}
	want("192.0.2.127", false)
	want("2001:db8:1:2::3", true)
}
