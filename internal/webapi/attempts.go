package webapi

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/banlist"
)

// Guessing. A page lets only so many wrong logins through in the last 10 minutes:
// from one address, for one account and in all. The limit for an address leads to
// a ban. No account is locked for good, and an account that does not exist has the
// same limit. The counters are only in memory: a restart starts from zero.
const (
	guessWindow     = 10 * time.Minute
	guessesOfSource = banlist.MinGuesses
)

// attempts counts the logins of one page that were wrong or still run. Its limits
// do not change; one of 0 is none.
type attempts struct {
	window               time.Duration
	all, source, account int

	mu sync.Mutex
	// list is short: it never has more than all, or account for each account.
	list []*attempt
}

type attempt struct {
	at      time.Time
	source  netip.Prefix // zero: it does not count for an address
	account string
	wrong   bool
}

// take counts a login before its check, so that many at once cannot pass a limit
// together. At a limit it gives nil and how long that lasts.
func (l *attempts) take(now time.Time, source netip.Prefix, account string) (*attempt, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = slices.DeleteFunc(l.list, func(t *attempt) bool { return now.Sub(t.at) >= l.window })
	var wait time.Duration
	full := func(limit int, counts func(*attempt) bool) {
		n, first := 0, now
		for _, t := range l.list {
			if counts(t) {
				n++
				if t.at.Before(first) {
					first = t.at
				}
			}
		}
		if limit > 0 && n >= limit {
			wait = max(wait, l.window-now.Sub(first))
		}
	}
	full(l.all, func(*attempt) bool { return true })
	full(l.account, func(t *attempt) bool { return t.account == account })
	if source.IsValid() {
		full(l.source, func(t *attempt) bool { return t.source == source })
	}
	if wait > 0 {
		return nil, wait
	}
	t := &attempt{at: now, source: source, account: account}
	l.list = append(l.list, t)
	return t, 0
}

// undo forgets t: the login was right, or nobody checked it.
func (l *attempts) undo(t *attempt) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = slices.DeleteFunc(l.list, func(o *attempt) bool { return o == t })
}

// fail says that t was wrong. It returns the number of wrong ones from t's address
// if that has reached its limit, else 0.
func (l *attempts) fail(t *attempt) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	t.wrong = true
	n := 0
	for _, o := range l.list {
		if o.wrong && o.source == t.source {
			n++
		}
	}
	if !t.source.IsValid() || n < l.source {
		return 0
	}
	return n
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
