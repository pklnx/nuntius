package edge

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/sourcelimit"
)

// Bans (edge-service.md, "Bans"): an address that guesses passwords gets a
// temporary error for an hour, before any password check, over IMAP, POP3 and
// SMTP together.
const (
	// banGuesses different wrong logins within banWindow lead to a ban, or
	// banGuessesKnown from an address with a good login in the last banMemory.
	banGuesses      = 10
	banGuessesKnown = 30
	banWindow       = 10 * time.Minute
	banLength       = time.Hour
	banMemory       = 24 * time.Hour
	// maxWrongLogins that one address used last are remembered. It is above
	// banGuessesKnown, so nothing counts twice within banWindow.
	maxWrongLogins = 32
	// maxGuessers addresses are remembered; when they are reached, the oldest
	// guessersDropped go.
	maxGuessers     = 5000
	guessersDropped = 500
	maxBans         = 1000
)

// bans remembers wrong logins and bans, only in memory. Times are those since
// the start of the process, so the time of day does not matter.
type bans struct {
	key      [32]byte // of login
	mu       sync.Mutex
	guessers map[origin]*guesser
	ends     map[netip.Prefix]time.Duration
	cleaned  time.Duration
	// No further warning before these times.
	quietNever, quietFull time.Duration
}

// origin is where logins come from: an IPv4 address or an IPv6 /64. Logins from
// a network that is never banned count apart from the rest of their /64.
type origin struct {
	network netip.Prefix
	never   bool
}

// guesser is what is remembered of one origin.
type guesser struct {
	wrong   []wrongLogin    // the one that was used last is the last
	guesses []time.Duration // of the different wrong logins in the last banWindow
	good    time.Duration   // the last good login
	seen    time.Duration
}

type wrongLogin struct {
	login uint64
	used  time.Duration
}

// counted is what the log has to say about a wrong login.
type counted struct {
	guesses     int  // above 0: the origin has reached its limit
	never, full bool // the warnings that are due
}

func newBans() bans {
	return bans{guessers: map[origin]*guesser{}, ends: map[netip.Prefix]time.Duration{}}
}

// login is the name of one login in memory. The stored hash is part of it, so
// after a new password nothing old applies. Each field has its length in front:
// two different logins never have the same text.
func (b *bans) login(user, stored string, pw []byte) uint64 {
	h := hmac.New(sha256.New, b.key[:])
	for _, field := range [][]byte{[]byte(user), []byte(stored), pw} {
		_, _ = fmt.Fprintf(h, "%d:", len(field))
		_, _ = h.Write(field)
	}
	return binary.BigEndian.Uint64(h.Sum(nil))
}

func (b *bans) banned(from origin, now time.Duration) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !from.never && b.active(from.network, now)
}

func (b *bans) active(network netip.Prefix, now time.Duration) bool {
	end, ok := b.ends[network]
	return ok && now < end
}

// repeated reports whether this origin had this login refused before.
func (b *bans) repeated(from origin, login uint64, now time.Duration) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	g := b.guessers[from]
	return g != nil && g.repeats(login, now)
}

// repeats moves a remembered login to the newest place, so that a device that
// goes on with its old password stays remembered.
func (g *guesser) repeats(login uint64, now time.Duration) bool {
	i := slices.IndexFunc(g.wrong, func(w wrongLogin) bool { return w.login == login && now-w.used < banMemory })
	if i < 0 {
		return false
	}
	g.wrong = append(slices.Delete(g.wrong, i, i+1), wrongLogin{login, now})
	g.seen = now
	return true
}

// good remembers a login with the right password. It does not take back the
// wrong ones.
func (b *bans) good(from origin, now time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	g := b.guesser(from, now)
	g.good, g.seen = now, now
}

// wrong remembers a login that was refused for good, and counts it if it is
// new. The last guess bans the origin. Then only the count starts again: what
// is remembered stays, or the old devices of an office would ban it again.
func (b *bans) wrong(from origin, login uint64, now time.Duration) (c counted) {
	b.mu.Lock()
	defer b.mu.Unlock()
	g := b.guesser(from, now)
	if g.repeats(login, now) {
		return c
	}
	if len(g.wrong) >= maxWrongLogins {
		g.wrong = slices.Delete(g.wrong, 0, len(g.wrong)-maxWrongLogins+1)
	}
	g.wrong = append(g.wrong, wrongLogin{login, now})
	g.seen = now
	g.guesses = append(slices.DeleteFunc(g.guesses, func(t time.Duration) bool { return now-t >= banWindow }), now)
	if len(g.guesses) < g.limit(now) {
		return c
	}
	c.guesses, g.guesses = len(g.guesses), nil
	if from.never {
		c.never = due(&b.quietNever, now)
		return c
	}
	if len(b.ends) >= maxBans {
		first := from.network
		for network, end := range b.ends {
			if old, ok := b.ends[first]; !ok || end < old {
				first = network
			}
		}
		c.full = b.active(first, now) && due(&b.quietFull, now)
		delete(b.ends, first)
	}
	b.ends[from.network] = now + banLength
	return c
}

// limit is the number of different wrong logins that leads to a ban.
func (g *guesser) limit(now time.Duration) int {
	if g.known(now) {
		return banGuessesKnown
	}
	return banGuesses
}

func (g *guesser) known(now time.Duration) bool { return now-g.good < banMemory }

// due is true once an hour.
func due(quiet *time.Duration, now time.Duration) bool {
	if now < *quiet {
		return false
	}
	*quiet = now + time.Hour
	return true
}

// guesser returns the entry of an origin and makes one if there is none.
func (b *bans) guesser(from origin, now time.Duration) *guesser {
	if now-b.cleaned >= time.Minute {
		b.clean(now)
	}
	g := b.guessers[from]
	if g != nil {
		return g
	}
	if len(b.guessers) >= maxGuessers {
		b.makeRoom(now)
	}
	g = &guesser{good: now - banMemory, seen: now}
	b.guessers[from] = g
	return g
}

// clean drops what does not count any more.
func (b *bans) clean(now time.Duration) {
	b.cleaned = now
	for network, end := range b.ends {
		if now >= end {
			delete(b.ends, network)
		}
	}
	for from, g := range b.guessers {
		if now-g.seen >= banMemory {
			delete(b.guessers, from)
			continue
		}
		g.wrong = slices.DeleteFunc(g.wrong, func(w wrongLogin) bool { return now-w.used >= banMemory })
	}
}

// makeRoom drops the oldest origins, first those without a good login. It always
// drops the full number, also if that takes some with a good login: otherwise
// new addresses would only push out each other, and none would reach its limit.
func (b *bans) makeRoom(now time.Duration) {
	type entry struct {
		from  origin
		known int
		seen  time.Duration
	}
	all := make([]entry, 0, len(b.guessers))
	for from, g := range b.guessers {
		e := entry{from: from, seen: g.seen}
		if g.known(now) {
			e.known = 1
		}
		all = append(all, e)
	}
	slices.SortFunc(all, func(a, b entry) int { return cmp.Or(cmp.Compare(a.known, b.known), cmp.Compare(a.seen, b.seen)) })
	for _, e := range all[:guessersDropped] {
		delete(b.guessers, e.from)
	}
}

// sharedAddresses is RFC 6598: private overlay networks use it, and nobody
// comes from there over the internet.
var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// neverBanned is true for a missing address, where the fault would be ours, and
// for the addresses of private networks, the edge gate's included.
func neverBanned(a netip.Addr) bool {
	return !a.IsValid() || a.IsUnspecified() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || sharedAddresses.Contains(a)
}

// origin asks for the networks that are never banned. The caller asks for a ban
// only after that.
func (s *service) origin(l *edgereplica.Loader, client netip.Addr) origin {
	client = client.Unmap().WithZone("") // a network contains no other form
	return origin{sourcelimit.Source(client), neverBanned(client) || l.BanExempt(client)}
}

// elapsed is the time since the start of the process.
func (s *service) elapsed() time.Duration { return s.clock.Now().Sub(s.started) }

// wrongLogin counts a login that was refused for good, and writes the log. That
// names neither the user nor the password.
func (s *service) wrongLogin(from origin, protocol string, login uint64) {
	c := s.bans.wrong(from, login, s.elapsed())
	address := from.network.String()
	if !from.network.IsValid() {
		address = "unknown"
	}
	switch {
	case c.never:
		s.log.Warn("many wrong logins from an address that is never banned", "address", address, "protocol", protocol, "guesses", c.guesses)
	case c.guesses > 0 && !from.never:
		s.log.Info("address banned", "address", address, "protocol", protocol, "guesses", c.guesses, "duration", banLength.String())
	}
	if c.full {
		s.log.Warn("too many bans, the one that ends first is dropped", "limit", maxBans)
	}
}
