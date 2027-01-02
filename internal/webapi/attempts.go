package webapi

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Guessing. A page counts the wrong logins of the last 10 minutes in two ways.
//
// A guess is a password for an account that its address has not tried in the last 24
// hours. Guesses have limits that others share: for an account and in all. The limit
// for an address leads to a ban. So it follows the edges (internal/edge/bans.go): an
// address with a good login in the last 24 hours has more guesses.
//
// A repeat tells nobody anything new and counts for none of these. But each try, a
// repeat too, counts for its own address, which is then held back alone, without a
// ban. These limits are so low that one address never fills a shared one before it is
// banned or held back itself (TestOneAddressHoldsNobodyBack).
//
// No account is locked for good, and an account that does not exist has the same limits.
// All of it is only in memory: a restart starts from zero.
const (
	guessWindow = 10 * time.Minute
	// The numbers of the edges: a ban is one for all of them.
	guessesOfSource = 10
	guessesOfKnown  = 30
	addressMemory   = 24 * time.Hour
	maxWrongLogins  = 32
	maxAddresses    = 5000

	guessesOfAccount = 10
	guessesOfAdmins  = 50  // in all
	guessesOfUsers   = 200 // in all

	// For one address alone, without a ban.
	triesOfSource    = 30
	triesAtAccount   = 10
	guessesAtAccount = 5 // below guessesOfAccount: others need the rest
	warnAgainAfter   = time.Hour
	// wrongCodes with the right password, for one TOTP secret in 24 hours.
	wrongCodes = 10
)

// attempts counts the logins of one page that were wrong or still run. Its limits
// do not change; one of 0 is none.
type attempts struct {
	window               time.Duration
	all, source, account int
	quiet                time.Time // no further warning about all before
	// known is source for an address with a good login.
	known int
	key   [32]byte // of login

	mu sync.Mutex
	// list is short: an address has at most triesOfSource in it.
	list      []*attempt
	addresses map[netip.Prefix]*address
}

// address is what is remembered of an address for addressMemory.
type address struct {
	good  time.Time    // the last good login
	seen  time.Time    // the last login, good or wrong
	wrong []wrongLogin // the one that was used last is the last
}

type wrongLogin struct {
	login uint64
	used  time.Time
}

func newAttempts(all int) *attempts {
	l := &attempts{window: guessWindow, all: all, source: guessesOfSource, known: guessesOfKnown, account: guessesOfAccount, addresses: map[netip.Prefix]*address{}}
	_, _ = rand.Read(l.key[:]) // it never fails
	return l
}

// login is the name of a login in memory, as the edges make it: never the password
// or a hash that somebody could try passwords against. Each field has its length in
// front. A code is not part of it: whether only the code was wrong must not show in
// what counts.
func (l *attempts) login(account, pw string) uint64 {
	h := hmac.New(sha256.New, l.key[:])
	for _, field := range []string{account, pw} {
		_, _ = fmt.Fprintf(h, "%d:%s", len(field), field)
	}
	return binary.BigEndian.Uint64(h.Sum(nil))
}

type attempt struct {
	at      time.Time
	source  netip.Prefix // zero: it does not count for an address
	exempt  bool         // the address is never banned
	account string
	login   uint64
	wrong   bool
	repeat  bool // no guess: the address had this login refused before
}

// take counts a login before its check, so that many at once cannot pass a limit
// together. At a limit it gives nil and how long that lasts, and warn says that it is
// time to log that the limit in all is reached.
func (l *attempts) take(now time.Time, source netip.Prefix, exempt bool, account string, login uint64) (t *attempt, wait time.Duration, warn bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = slices.DeleteFunc(l.list, func(t *attempt) bool { return now.Sub(t.at) >= l.window })
	full := func(limit int, counts func(*attempt) bool) bool {
		n, first := 0, now
		for _, t := range l.list {
			if counts(t) {
				n++
				if t.at.Before(first) {
					first = t.at
				}
			}
		}
		if limit == 0 || n < limit {
			return false
		}
		wait = max(wait, l.window-now.Sub(first))
		return true
	}
	if full(l.all, func(t *attempt) bool { return !t.repeat }) && !now.Before(l.quiet) {
		l.quiet, warn = now.Add(warnAgainAfter), true
	}
	full(l.account, func(t *attempt) bool { return !t.repeat && t.account == account })
	repeat := false
	if source.IsValid() {
		a := l.addresses[source]
		repeat = a != nil && a.remembers(login, now)
		if !exempt {
			limit := l.source
			if a != nil && now.Sub(a.good) < addressMemory {
				limit = l.known
			}
			full(limit, func(t *attempt) bool { return !t.repeat && !t.exempt && t.source == source })
		}
		full(triesOfSource, func(t *attempt) bool { return t.source == source })
		full(triesAtAccount, func(t *attempt) bool { return t.source == source && t.account == account })
		if !repeat {
			full(guessesAtAccount, func(t *attempt) bool { return !t.repeat && t.source == source && t.account == account })
		}
	}
	if wait > 0 {
		return nil, wait, warn
	}
	t = &attempt{at: now, source: source, exempt: exempt, account: account, login: login, repeat: repeat}
	l.list = append(l.list, t)
	return t, 0, false
}

// undo forgets t: nobody knows whether it was right.
func (l *attempts) undo(t *attempt) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.drop(t)
}

// good forgets t, which was right, and remembers its address. It does not take
// back the wrong ones: who has one account could else guess at others without end.
func (l *attempts) good(t *attempt, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.drop(t)
	if t.source.IsValid() {
		l.address(t.source, now).good = now
	}
}

func (l *attempts) drop(t *attempt) {
	l.list = slices.DeleteFunc(l.list, func(o *attempt) bool { return o == t })
}

// fail says that t was wrong. It returns the number of guesses from t's address if
// that has reached the limit for a ban, else 0.
func (l *attempts) fail(t *attempt, now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	t.wrong = true
	if !t.source.IsValid() {
		return 0
	}
	a := l.address(t.source, now)
	if t.repeat = a.repeats(t.login, now); t.repeat || t.exempt {
		return 0
	}
	limit, n := l.source, 0
	if now.Sub(a.good) < addressMemory {
		limit = l.known
	}
	for _, o := range l.list {
		if o.wrong && !o.repeat && !o.exempt && o.source == t.source {
			n++
		}
	}
	if n < limit {
		return 0
	}
	return n
}

func (a *address) remembers(login uint64, now time.Time) bool {
	return slices.ContainsFunc(a.wrong, func(w wrongLogin) bool { return w.login == login && now.Sub(w.used) < addressMemory })
}

// repeats notes the wrong login and tells whether it was remembered before.
func (a *address) repeats(login uint64, now time.Time) bool {
	repeated := a.remembers(login, now)
	a.wrong = slices.DeleteFunc(a.wrong, func(w wrongLogin) bool { return w.login == login || now.Sub(w.used) >= addressMemory })
	if len(a.wrong) >= maxWrongLogins {
		a.wrong = slices.Delete(a.wrong, 0, 1)
	}
	a.wrong = append(a.wrong, wrongLogin{login, now})
	return repeated
}

// address returns the entry of source and makes one if there is none. At the limit
// the one seen longest ago goes, first one without a good login.
func (l *attempts) address(source netip.Prefix, now time.Time) *address {
	a := l.addresses[source]
	if a == nil {
		maps.DeleteFunc(l.addresses, func(_ netip.Prefix, o *address) bool { return now.Sub(o.seen) >= addressMemory })
		if len(l.addresses) >= maxAddresses {
			var oldest netip.Prefix
			for p, o := range l.addresses {
				old := l.addresses[oldest]
				if old == nil || (o.good.IsZero() && !old.good.IsZero()) || (o.good.IsZero() == old.good.IsZero() && o.seen.Before(old.seen)) {
					oldest = p
				}
			}
			delete(l.addresses, oldest)
		}
		a = &address{}
		l.addresses[source] = a
	}
	a.seen = now
	return a
}

// banned takes source out of the count: its ban is in the database now, and if the
// operator removes that, the address starts again.
func (l *attempts) banned(source netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, t := range l.list {
		if t.source == source {
			t.source = netip.Prefix{}
		}
	}
}
