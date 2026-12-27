// Package sourcelimit bounds how many places one source holds at once, so that
// a single client cannot take all places of a service. A source is an IPv4
// address or an IPv6 /64, which is what one client usually has.
package sourcelimit

import (
	"net/netip"
	"sync"
)

// Limit counts the places in use. It remembers a source only while that source
// holds a place, so the caller's bound on all places bounds it too.
type Limit struct {
	most int
	mu   sync.Mutex
	held map[netip.Prefix]int
}

// New allows each source most places at once.
func New(most int) *Limit { return &Limit{most: most, held: map[netip.Prefix]int{}} }

// Source is the source of an address. It is the zero prefix for the zero address:
// clients whose address is not known are one source together.
func Source(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	bits := a.BitLen()
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p
}

// Take takes a place for a's source. ok is false if the source has all of its
// own; otherwise release gives the place back and must run exactly once.
func (l *Limit) Take(a netip.Addr) (release func(), ok bool) {
	s := Source(a)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held[s] >= l.most {
		return nil, false
	}
	l.held[s]++
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.held[s]--; l.held[s] == 0 {
			delete(l.held, s)
		}
	}, true
}
