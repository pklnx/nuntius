package operate

import (
	"strings"

	"github.com/pklnx/nuntius/internal/store"
)

// LowerASCII lowercases A-Z only. strings.ToLower would also map
// non-ASCII letters, some of them to ASCII (U+212A KELVIN SIGN to 'k'),
// so that a name the check below refuses could turn into one it accepts.
func LowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// The name patterns of the schema (00004_data_model.sql), in Go, so that
// a value is refused before the database is contacted.

// IsLabel reports whether s is a DNS label: ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$.
func IsLabel(s string) bool {
	if len(s) < 1 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// isHost: one or more labels joined by dots, at most 253 characters, not
// only digits and dots.
func isHost(s string) bool {
	if len(s) > 253 || strings.Trim(s, "0123456789.") == "" {
		return false
	}
	for l := range strings.SplitSeq(s, ".") {
		if !IsLabel(l) {
			return false
		}
	}
	return true
}

// IsDomain reports whether s is a host of two or more labels.
func IsDomain(s string) bool { return strings.Contains(s, ".") && isHost(s) }

// isLocalPart: ^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$ without "..".
func isLocalPart(s string) bool {
	if len(s) < 1 || len(s) > 64 || strings.Contains(s, "..") {
		return false
	}
	end := func(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }
	if !end(s[0]) || !end(s[len(s)-1]) {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !end(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// IsAdminName reports whether an administrator can have the name s:
// ^[a-z0-9]([a-z0-9._-]{0,56}[a-z0-9])?$ (00017_admins.sql).
func IsAdminName(s string) bool {
	end := func(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }
	if s == "" || len(s) > store.MaxAdminName || !end(s[0]) || !end(s[len(s)-1]) {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !end(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ParseGroup is the group name s, lowercased: a DNS label.
func ParseGroup(s string) (string, error) {
	if n := LowerASCII(s); IsLabel(n) {
		return n, nil
	}
	return "", invalidf("invalid group name %q: want a DNS label (a-z, 0-9 and -, at most 63 characters)", s)
}

// ParseDomain is the domain name s, lowercased: two or more DNS labels,
// IDNs as A-labels (xn--...).
func ParseDomain(s string) (string, error) {
	if n := LowerASCII(s); IsDomain(n) {
		return n, nil
	}
	return "", invalidf("invalid domain %q: want two or more DNS labels (a-z, 0-9 and -; IDNs as xn--...), at most 253 characters", s)
}

// ParseStoreName is the host name s (a store's gate name), lowercased.
func ParseStoreName(s string) (string, error) {
	if n := LowerASCII(s); isHost(n) {
		return n, nil
	}
	return "", invalidf("invalid store gate name %q: want one or more DNS labels", s)
}

// ParseAddress is the mailbox address local@domain, lowercased. With
// domainOnly, @domain (an empty local part) is accepted too: a catch-all
// alias or a send-as grant for a whole domain.
func ParseAddress(s string, domainOnly bool) (store.Address, error) {
	local, domain, ok := strings.Cut(LowerASCII(s), "@")
	bad := func() (store.Address, error) {
		want := "local@domain"
		if domainOnly {
			want = "local@domain or @domain"
		}
		return store.Address{}, invalidf("invalid address %q: want %s (local part: a-z, 0-9, '.', '_' and '-', at most 64 characters)", s, want)
	}
	if !ok || !IsDomain(domain) || (local == "" && !domainOnly) || (local != "" && !isLocalPart(local)) {
		return bad()
	}
	if len(local)+1+len(domain) > 254 {
		return store.Address{}, invalidf("invalid address %q: longer than 254 characters", s)
	}
	return store.Address{LocalPart: local, Domain: domain}, nil
}

// ParseState is the state of a mailbox: active or disabled.
func ParseState(s string) (string, error) {
	if s == store.MailboxActive || s == store.MailboxDisabled {
		return s, nil
	}
	return "", invalidf("invalid state %q: want active or disabled", s)
}
