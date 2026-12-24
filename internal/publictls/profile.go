// Package publictls defines the local public mail TLS contract. It performs no
// network access. Producers and future consumers share its exact encoders.
package publictls

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// Encoded artifact and profile admission bounds; no runtime may widen them.
const (
	MaxNames        = 10
	MaxEdges        = 64
	MaxBundle       = 65536
	MaxChain        = 32768
	MaxKey          = 8192
	MaxResponse     = 131072
	MaxCombined     = 40960
	MaxChallengeDER = 4096
)

// ErrInvalid is a sanitized semantic refusal.
var ErrInvalid = errors.New("public TLS material or profile refused")

// ErrSize is an exact encoded byte-limit refusal.
var ErrSize = errors.New("public TLS encoded size exceeds limit")

// Names canonicalizes DNS A-labels without resolving them. Internal identifiers,
// IPs, wildcards and duplicate names are refused, not silently discarded.
func Names(in []string) ([]string, error) {
	if len(in) < 1 || len(in) > MaxNames {
		return nil, ErrInvalid
	}
	out := make([]string, len(in))
	for i, s := range in {
		if len(s) > 253 {
			return nil, ErrInvalid
		}
		for _, c := range []byte(s) {
			if c >= 128 {
				return nil, ErrInvalid
			}
		}
		s = strings.ToLower(s)
		if len(s) > 253 || !strings.Contains(s, ".") || strings.Trim(s, "0123456789.") == "" {
			return nil, ErrInvalid
		}
		if _, err := netip.ParseAddr(s); err == nil {
			return nil, ErrInvalid
		}
		for _, suffix := range []string{".internal", ".local", ".localhost", ".invalid", ".test", ".onion", ".home.arpa"} {
			if strings.HasSuffix(s, suffix) {
				return nil, ErrInvalid
			}
		}
		for _, l := range strings.Split(s, ".") {
			if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
				return nil, ErrInvalid
			}
			for _, c := range []byte(l) {
				if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
					return nil, ErrInvalid
				}
			}
		}
		out[i] = s
	}
	slices.Sort(out)
	for i := 1; i < len(out); i++ {
		if out[i] == out[i-1] {
			return nil, ErrInvalid
		}
	}
	return out, nil
}

// Edges validates the bounded, unique exact server identifiers.
func Edges(in []int64) ([]int64, error) {
	if len(in) < 1 || len(in) > MaxEdges {
		return nil, ErrInvalid
	}
	out := slices.Clone(in)
	slices.Sort(out)
	for i, id := range out {
		if id < 1 || i > 0 && id == out[i-1] {
			return nil, ErrInvalid
		}
	}
	return out, nil
}
