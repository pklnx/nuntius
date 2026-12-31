package edgereplica

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"slices"
	"strings"
	"time"
)

// Mail from outside to an alias with targets outside goes through Postfix twice
// (pklnx/nuntius#166; docs/development/edge-service.md, "Forwarding"). Between the two
// passes a target outside has the form
//
//	ann#other.test#team@example.test.forward.invalid
//
// for ann@other.test behind team@example.test. No target outside has a '#'
// (ValidExternalAddress), so the form is unique. The rest is the recipient as the sender
// wrote it, in lower case, so that a failure notice can name it.

// forwardSuffix ends the domain of a recipient of the second pass. Nobody can own it
// (RFC 2606).
const forwardSuffix = ".forward.invalid"

// The return addresses of forwarded mail (SRS): SRS0=<check>=<day>=<domain>=<name>@<mail name>.
const (
	returnTag  = "srs0="
	returnDays = 21 // `srs rotate` keeps the key before for longer (docs/development/index.md)
	// 60 bits. The usual 4 characters can be guessed over the network.
	returnCheck = 12
	// maxPath is the longest address that every server takes (RFC 5321, 4.5.3.1.3).
	maxPath = 254
	letters = "abcdefghijklmnopqrstuvwxyz234567"
)

var returnEncoding = base32.NewEncoding(letters).WithPadding(base32.NoPadding)

// Forward says what is known about a recipient that leads outside.
type Forward struct {
	// Status is Found if the recipient is an alias with targets outside, or a recipient
	// of the second pass whose alias has this target now.
	Status Status
	// Alias is the address of the alias itself, the same for all of its spellings.
	Alias string
	// Target is the address outside, only of a recipient of the second pass.
	Target string
	// Ready: the alias's domain may send, and there is a key and a mail name.
	Ready    bool
	MailName string
}

// ForwardAlias looks at a recipient of port 25.
func (l *Loader) ForwardAlias(input string) Forward {
	return l.forward(input, func([]ExternalTarget) bool { return true })
}

// ForwardTarget looks at a recipient of the second pass. second is true for every address
// under the internal domain, whatever bytes stand before it.
func (l *Loader) ForwardTarget(input string) (f Forward, second bool) {
	form, second := strings.CutSuffix(lowerASCII(input), forwardSuffix)
	if !second {
		return Forward{Status: Absent}, false
	}
	name, rest, _ := strings.Cut(form, "#")
	domain, alias, _ := strings.Cut(rest, "#")
	target := name + "@" + domain
	f = l.forward(alias, func(targets []ExternalTarget) bool {
		return slices.ContainsFunc(targets, func(t ExternalTarget) bool { return t.Address == target })
	})
	if f.Status == Found {
		f.Target = target
	}
	return f, true
}

func (l *Loader) forward(input string, wanted func([]ExternalTarget) bool) Forward {
	s, ok := l.begin()
	defer l.mu.Unlock()
	if !ok {
		return Forward{Status: Temporary}
	}
	d, _, _, a := s.find(input)
	targets := s.external(a.ID)
	if len(targets) == 0 || !wanted(targets) {
		return Forward{Status: Absent}
	}
	return Forward{Status: Found, Alias: address(d, *a.LocalPart), Ready: s.forwards(d), MailName: strings.Clone(s.payload.MailName)}
}

// forwards tells whether mail from outside to an alias in this domain can go on.
func (s *snapshot) forwards(d Domain) bool {
	return d.Active && d.Sending && s.payload.MailName != "" && len(s.payload.Role.SRSKeys) > 0
}

// secondPass returns the form of a target outside for the second pass, or nil while
// mail to this alias cannot be forwarded.
func (s *snapshot) secondPass(input string) func(string) string {
	local, _, name, _ := parseRecipient(input)
	if d, active := s.recipientDomain(name); !active || !s.forwards(d) {
		return nil
	}
	return func(target string) string {
		to, domain, _ := strings.Cut(target, "@")
		return to + "#" + domain + "#" + local + "@" + name + forwardSuffix
	}
}

// ForwardSender is the sender of a forwarded mail: a return address that leads to this
// one. It is "<>", the empty sender, if no such address can be made, or if the sender has a
// byte that Postfix would write as "?" in the notice that comes back. Absent means that
// the sender stays: Postfix asks again with each answer until nothing changes.
func (l *Loader) ForwardSender(sender string) (string, Status) {
	s, ok := l.begin()
	defer l.mu.Unlock()
	if !ok || !s.canReturn() {
		return "", Temporary
	}
	i := strings.LastIndexByte(sender, '@')
	if i < 0 {
		return "", Absent
	}
	name, domain, now := unquote(sender[:i]), sender[i+1:], l.clock.Now()
	if lowerASCII(domain) == s.payload.MailName {
		// "@" and the domain alone is Postfix's second question about such an address.
		if _, _, status := s.returnAddress(sender, now); status == Found || i == 0 {
			return "", Absent
		}
	}
	day, written := returnDay(now, 0), returnName(name)
	local := "SRS0=" + s.returnCheck(s.payload.Role.SRSKeys[0], day, domain, written) + "=" + day + "=" + domain + "=" + written
	out := local + "@" + s.payload.MailName
	odd := strings.ContainsFunc(sender, func(r rune) bool { return r < ' ' || r > '~' })
	if name == "" || odd || quote(local) != local || len(out) > maxPath {
		return "<>", Found
	}
	return out, Found
}

// returnName is the name of the first sender as it stands in a return address: as it is, or
// "=" and its base32. So no return address needs quotes, which not every server keeps, or
// has a sign that port 25 refuses.
func returnName(name string) string {
	if quote(name) == name && name[0] != '=' && !strings.ContainsAny(name, "%!") {
		return name
	}
	return "=" + returnEncoding.EncodeToString([]byte(name))
}

// ReturnAddress returns the first sender behind an address of ForwardSender, in lower
// case where another server made it so. form is true for every address that looks like
// one, also if it is wrong or too old: then the status is Absent.
func (l *Loader) ReturnAddress(input string) (first string, form bool, status Status) {
	s, ok := l.begin()
	defer l.mu.Unlock()
	if !ok {
		return "", false, Temporary
	}
	return s.returnAddress(input, l.clock.Now())
}

func (s *snapshot) canReturn() bool {
	return s.payload.MailName != "" && len(s.payload.Role.SRSKeys) > 0
}

func (s *snapshot) returnAddress(input string, now time.Time) (first string, form bool, status Status) {
	i := strings.LastIndexByte(input, '@')
	if i < 0 || s.payload.MailName == "" || lowerASCII(input[i+1:]) != s.payload.MailName {
		return "", false, Absent
	}
	local := unquote(input[:i])
	if len(local) < len(returnTag) || lowerASCII(local[:len(returnTag)]) != returnTag {
		return "", false, Absent
	}
	if !s.canReturn() {
		return "", true, Temporary
	}
	part := strings.SplitN(local, "=", 5)
	if len(part) != 5 {
		return "", true, Absent
	}
	check, day, domain, name := lowerASCII(part[1]), lowerASCII(part[2]), part[3], part[4]
	young := false
	for age := -1; age <= returnDays; age++ { // -1: the clock of another edge is ahead
		young = young || day == returnDay(now, age)
	}
	good := false
	for _, key := range s.payload.Role.SRSKeys {
		good = hmac.Equal([]byte(s.returnCheck(key, day, domain, name)), []byte(check)) || good
	}
	if !young || !good {
		return "", true, Absent
	}
	if code, coded := strings.CutPrefix(name, "="); coded {
		plain, _ := returnEncoding.DecodeString(lowerASCII(code))
		name = string(plain)
	}
	// It counts only in the form that we write. Postfix asks in the same way about a name with
	// quotes and one whose quotes are missing.
	if name == "" || input[:i] != local || lowerASCII(returnName(name)) != lowerASCII(part[4]) {
		return "", true, Absent
	}
	return quote(name) + "@" + domain, true, Found
}

// returnCheck signs all parts in lower case, because servers on the way can change
// capitals.
func (s *snapshot) returnCheck(key, day, domain, name string) string {
	raw, _ := base64.RawURLEncoding.DecodeString(key) // checked in decodeAt
	mac := hmac.New(sha256.New, raw)
	mac.Write([]byte("nuntius-return-address-v1\x00" + lowerASCII(day+"\x00"+domain+"\x00"+name) + "\x00" + s.payload.MailName))
	return returnEncoding.EncodeToString(mac.Sum(nil))[:returnCheck]
}

// returnDay names the day that was so many days ago, in two letters: it comes again
// after 1024 days.
func returnDay(now time.Time, ago int) string {
	n := (now.Unix()/(24*60*60) - int64(ago)) & 1023
	return string([]byte{letters[n>>5], letters[n&31]})
}

// lowerASCII changes only A to Z, and no byte of a name in another character set.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// unquote takes the quotes off the name of an address.
func unquote(local string) string {
	if len(local) < 2 || local[0] != '"' || local[len(local)-1] != '"' {
		return local
	}
	var out strings.Builder
	for i := 1; i < len(local)-1; i++ {
		if local[i] == '\\' && i < len(local)-2 {
			i++
		}
		out.WriteByte(local[i])
	}
	return out.String()
}

// quote puts the name of an address into quotes if it needs them (RFC 5321, Dot-string).
func quote(local string) string {
	plain := local != "" && local[0] != '.' && local[len(local)-1] != '.' && !strings.Contains(local, "..")
	for _, c := range []byte(local) {
		plain = plain && c > ' ' && c != 127 && strings.IndexByte("()<>[]:;@\\,\"", c) < 0
	}
	if plain {
		return local
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(local) + `"`
}
