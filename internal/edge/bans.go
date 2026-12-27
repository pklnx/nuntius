package edge

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/banlist"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/sourcelimit"
)

// Bans (edge-service.md, "Bans"): an address that guesses passwords gets a
// temporary error for an hour, before any password check, over IMAP, POP3 and
// SMTP together. The agent takes the bans to control and brings back those of
// every edge, which can be longer.
const (
	// banGuesses different wrong logins within banWindow lead to a ban, or
	// banGuessesKnown from an address with a good login in the last banMemory.
	banGuesses      = banlist.MinGuesses
	banGuessesKnown = 30
	banWindow       = 10 * time.Minute
	banLength       = banlist.First
	banMemory       = 24 * time.Hour
	// maxWrongLogins that one address used last are remembered. It is above
	// banGuessesKnown, so of new wrong logins nothing counts twice within
	// banWindow. Old ones that are repeated take some of the places too: beside
	// more than two of them, a new one can be forgotten and count again.
	maxWrongLogins = 32
	// maxGuessers addresses are remembered; when they are reached, the oldest
	// guessersDropped go.
	maxGuessers     = 5000
	guessersDropped = 500
	maxBans         = banlist.MaxOwn
)

// bans remembers wrong logins and bans, only in memory. Times are those since
// the start of the process, so the time of day does not matter.
type bans struct {
	key      [32]byte // of login
	mu       sync.Mutex
	guessers map[origin]*guesser
	// own are the bans that this edge made and control does not have yet. list
	// is control's: the bans of every edge and when they end. An address is
	// banned if one of the two says so.
	own     map[netip.Prefix]*ownBan
	list    map[netip.Prefix]time.Duration
	cleaned time.Duration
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
	// ended is when the last ban of the origin ended or will end. The wrong
	// logins from before it are remembered for banMemory after it: during a ban
	// no device can use its old password, and after a ban of a day all of them
	// would else count as new.
	ended time.Duration
}

type wrongLogin struct {
	login uint64
	used  time.Duration
}

// ownBan is a ban that this edge made.
type ownBan struct {
	id         string // random: control takes each ban once
	start, end time.Duration
	protocol   string
	guesses    int
	offered    int // how often the agent has got it
}

// counted is what the log has to say about a wrong login.
type counted struct {
	guesses     int  // above 0: the origin has reached its limit
	never, full bool // the warnings that are due
}

func newBans() bans {
	return bans{guessers: map[origin]*guesser{}, own: map[netip.Prefix]*ownBan{}, list: map[netip.Prefix]time.Duration{}}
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
	own := b.own[network]
	return (own != nil && now < own.end) || now < b.list[network]
}

// repeated reports whether this origin had this login refused before.
func (b *bans) repeated(from origin, login uint64, now time.Duration) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	g := b.guessers[from]
	return g != nil && g.repeats(login, now)
}

// remembers is true for a day after the last use of a wrong login, and after a
// ban for a day after its end.
func (g *guesser) remembers(w wrongLogin, now time.Duration) bool {
	return now-max(w.used, g.ended) < banMemory
}

// forget drops the wrong logins that are not remembered any more.
func (g *guesser) forget(now time.Duration) {
	g.wrong = slices.DeleteFunc(g.wrong, func(w wrongLogin) bool { return !g.remembers(w, now) })
}

// bannedUntil keeps the memory over a ban. What was too old before it goes.
func (g *guesser) bannedUntil(end, now time.Duration) {
	g.forget(now)
	g.ended = end
}

// repeats moves a remembered login to the newest place, so that a device that
// goes on with its old password stays remembered.
func (g *guesser) repeats(login uint64, now time.Duration) bool {
	i := slices.IndexFunc(g.wrong, func(w wrongLogin) bool { return w.login == login && g.remembers(w, now) })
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
func (b *bans) wrong(from origin, protocol string, login uint64, now time.Duration) (c counted) {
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
	if len(b.own) >= maxBans {
		first := from.network
		for network, ban := range b.own {
			if old := b.own[first]; old == nil || ban.end < old.end {
				first = network
			}
		}
		c.full = now < b.own[first].end && due(&b.quietFull, now)
		delete(b.own, first)
	}
	b.own[from.network] = &ownBan{id: newBanID(), start: now, end: now + banLength, protocol: protocol, guesses: c.guesses}
	g.bannedUntil(max(now+banLength, b.list[from.network]), now)
	return c
}

func newBanID() string {
	var id [16]byte
	_, _ = rand.Read(id[:]) // it never fails
	return hex.EncodeToString(id[:])
}

// reports is up to a hundred of this edge's own bans for the agent. Those that
// it got least often come first, then the oldest: a ban that control does not
// take, or whose answer was lost, does not stand in front of a newer one.
func (b *bans) reports(now time.Duration) banlist.Reports {
	b.mu.Lock()
	defer b.mu.Unlock()
	networks := make([]netip.Prefix, 0, len(b.own))
	for network, ban := range b.own {
		if now < ban.end {
			networks = append(networks, network)
		}
	}
	slices.SortFunc(networks, func(x, y netip.Prefix) int {
		p, q := b.own[x], b.own[y]
		return cmp.Or(cmp.Compare(p.offered, q.offered), cmp.Compare(p.start, q.start), x.Compare(y))
	})
	networks = networks[:min(len(networks), banlist.MaxReports)]
	out := banlist.Reports{Version: banlist.Version, Bans: make([]banlist.Report, 0, len(networks))}
	for _, network := range networks {
		ban := b.own[network]
		ban.offered++
		age := (now - ban.start + time.Second - 1) / time.Second
		out.Bans = append(out.Bans, banlist.Report{ID: ban.id, Network: network.String(), Protocol: ban.protocol, Guesses: ban.guesses, Age: int(age)})
	}
	return out
}

// replace takes control's list and drops the own bans that control took, in one
// step: a ban that both have is never missing in between, and one that control
// took and the operator removed ends here too.
func (b *bans) replace(l banlist.List, now time.Duration) error {
	if l.Version != banlist.Version || banlist.ValidList(l.Taken, l.Bans) != nil {
		return banlist.ErrInvalid
	}
	list := make(map[netip.Prefix]time.Duration, len(l.Bans))
	for _, ban := range l.Bans {
		network, err := banlist.ParseNetwork(ban.Network)
		if err != nil {
			return err
		}
		list[network] = max(list[network], now+time.Duration(ban.Left)*time.Second)
	}
	taken := make(map[string]bool, len(l.Taken))
	for _, id := range l.Taken {
		taken[id] = true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.list = list
	for network, ban := range b.own {
		if taken[ban.id] {
			delete(b.own, network)
		}
	}
	for from, g := range b.guessers {
		if from.never {
			continue
		}
		end := list[from.network]
		if own := b.own[from.network]; own != nil {
			end = max(end, own.end)
		}
		if end > now {
			g.bannedUntil(end, now)
		} else if g.ended > now {
			g.ended = now // the operator removed the ban
		}
	}
	return nil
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
	g = &guesser{good: now - banMemory, seen: now, ended: now - banMemory}
	b.guessers[from] = g
	return g
}

// clean drops what does not count any more.
func (b *bans) clean(now time.Duration) {
	b.cleaned = now
	for network, ban := range b.own {
		if now >= ban.end {
			delete(b.own, network)
		}
	}
	for network, end := range b.list {
		if now >= end {
			delete(b.list, network)
		}
	}
	for from, g := range b.guessers {
		if now-max(g.seen, g.ended) >= banMemory {
			delete(b.guessers, from)
			continue
		}
		g.forget(now)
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

// origin asks for the networks that are never banned. The caller asks for a ban
// only after that.
func (s *service) origin(l *edgereplica.Loader, client netip.Addr) origin {
	client = client.Unmap().WithZone("") // a network contains no other form
	return origin{sourcelimit.Source(client), banlist.Never(client) || l.BanExempt(client)}
}

// elapsed is the time since the start of the process.
func (s *service) elapsed() time.Duration { return s.clock.Now().Sub(s.started) }

// wrongLogin counts a login that was refused for good, and writes the log. That
// names neither the user nor the password.
func (s *service) wrongLogin(from origin, protocol string, login uint64) {
	c := s.bans.wrong(from, protocol, login, s.elapsed())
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
