package agentprotocol

import (
	"errors"
	"strings"
	"testing"
)

func TestPlainAddress(t *testing.T) {
	for _, s := range []string{"alice@example.org", "a.b+c_d-e=f@mail.example.org", "'o{}|~!#$%&*/?^`@x", strings.Repeat("a", maxRefusedSender-2) + "@x"} {
		if !PlainAddress(s) {
			t.Errorf("%.40q is one", s)
		}
	}
	bad := []string{"", "alice", "@example.org", "alice@", "a@b@example.org", strings.Repeat("a", maxRefusedSender-1) + "@x", "\u00e4@example.org", "a\x7f@example.org", "a\x00@example.org"}
	for _, c := range "\r\n\t <>()[]\\,;:\"" {
		bad = append(bad, "a"+string(c)+"b@example.org", "a@example.org"+string(c))
	}
	bad = append(bad, "a@example.org\r\nb")
	for _, s := range bad {
		if PlainAddress(s) {
			t.Errorf("%.40q is none", s)
		}
	}
}

func TestValidateRefusedTry(t *testing.T) {
	boxes := func(n int) (out []RefusedMailbox) {
		for i := range n {
			out = append(out, RefusedMailbox{ID: int64(i + 1), Address: "alice@example.org"})
		}
		return out
	}
	claim := strings.Repeat("0a", 16)
	for name, c := range map[string]struct {
		change func(*RefusedTry)
		ok     bool
	}{
		"two mailboxes":         {func(*RefusedTry) {}, true},
		"the most":              {func(x *RefusedTry) { x.Mailboxes, x.Size = boxes(MaxRefusedMailboxes), MaxRefusedMail }, true},
		"an empty mail":         {func(x *RefusedTry) { x.Size = 0 }, true},
		"no claim":              {func(x *RefusedTry) { x.Claim = "" }, false},
		"a short claim":         {func(x *RefusedTry) { x.Claim = claim[2:] }, false},
		"a claim in capitals":   {func(x *RefusedTry) { x.Claim = strings.ToUpper(claim) }, false},
		"no mail":               {func(x *RefusedTry) { x.Mail = 0 }, false},
		"a size below zero":     {func(x *RefusedTry) { x.Size = -1 }, false},
		"too large":             {func(x *RefusedTry) { x.Size = MaxRefusedMail + 1 }, false},
		"no mailbox":            {func(x *RefusedTry) { x.Mailboxes = nil }, false},
		"too many mailboxes":    {func(x *RefusedTry) { x.Mailboxes = boxes(MaxRefusedMailboxes + 1) }, false},
		"a mailbox without id":  {func(x *RefusedTry) { x.Mailboxes[1].ID = 0 }, false},
		"one mailbox twice":     {func(x *RefusedTry) { x.Mailboxes[1].ID = 1 }, false},
		"an address with CR LF": {func(x *RefusedTry) { x.Mailboxes[1].Address = "bob@example.org\r\nb" }, false},
		"with a blank":          {func(x *RefusedTry) { x.Mailboxes[1].Address = "bob b@example.org" }, false},
		"with a bracket":        {func(x *RefusedTry) { x.Mailboxes[1].Address = "bob@example.org>" }, false},
	} {
		x := RefusedTry{Claim: claim, Mail: 1, Size: 1, Mailboxes: boxes(2)}
		c.change(&x)
		if err := ValidateRefusedTry(x); (err == nil) != c.ok || err != nil && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
