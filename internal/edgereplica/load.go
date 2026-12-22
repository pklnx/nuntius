package edgereplica

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
)

// Clock drives both per-operation checks and idle-health expiry.
type Clock interface {
	Now() time.Time
	AfterFunc(time.Duration, func()) Timer
}

// Timer is a scheduled callback; callbacks run in their own goroutine.
type Timer interface{ Stop() bool }

// SystemClock is wall time. Restart recomputes deadlines from signed dates.
type SystemClock struct{}

// Now returns the current time.
func (SystemClock) Now() time.Time { return time.Now() }

// AfterFunc schedules a callback.
func (SystemClock) AfterFunc(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }

// Loader owns one immutable index. No API returns an index or a lease. Lookups
// clone only bounded results under a short read lock, before crypto/network I/O.
// A serial reload holds at most old+new indexes and one encoded candidate.
type Loader struct {
	id          Identity
	clock       Clock
	reload      sync.Mutex
	mu          sync.RWMutex
	current     *snapshot
	timer       Timer
	expired     bool
	reloadError string
	// refused is set by a refused candidate (invalid, rollback, mixed bytes at
	// one generation, empty after nonempty, unreadable file) and cleared only
	// by a candidate that is applied or equals the applied one.
	refused bool
	closed  bool
}

// NewLoader pins a local identity and clock for this process lifetime.
func NewLoader(id Identity, clock Clock) (*Loader, error) {
	if !validIdentity(id) {
		return nil, errInvalid
	}
	if clock == nil {
		clock = SystemClock{}
	}
	return &Loader{id: id, clock: clock}, nil
}

// Load validates and atomically installs a higher publication. Errors keep the
// last good index and its absolute expiry. Equal generation and bytes is a no-op.
func (l *Loader) Load(data []byte) error {
	l.reload.Lock()
	defer l.reload.Unlock()
	return l.load(data)
}

func (l *Loader) load(data []byte) error {
	next, err := decode(data, l.id, l.clock.Now())
	l.mu.Lock()
	defer l.mu.Unlock()
	fail := func() error { l.reloadError = "replica reload refused"; l.refused = true; return errInvalid }
	if l.closed || err != nil {
		return fail()
	}
	if old := l.current; old != nil {
		if next.generation < old.generation {
			return fail()
		}
		if next.generation == old.generation {
			if next.digest != old.digest {
				return fail()
			}
			l.reloadError = ""
			l.refused = false
			return nil
		}
		if len(old.mailboxes) > 0 && len(next.mailboxes) == 0 {
			return fail()
		}
		if materialAdvance(next.material, old.material, l.clock.Now()) != nil {
			return fail()
		}
	}
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	l.current = next
	l.expired = false
	l.reloadError = ""
	l.refused = false
	l.latchLocked()
	if !l.expired {
		deadline := minTime(next.material.readyUntil, next.material.anchor.NotAfter)
		generation := next.generation
		l.timer = l.clock.AfterFunc(deadline.Sub(l.clock.Now()), func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.current != nil && l.current.generation == generation && !l.closed {
				// A fired absolute deadline is never resurrected by a later clock step.
				l.expired = true
			}
		})
	}
	return nil
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func (l *Loader) latchLocked() {
	if l.current == nil {
		return
	}
	m := l.current.material
	now := l.clock.Now()
	if !now.Before(m.readyUntil) || !now.Before(m.anchor.NotAfter) {
		l.expired = true
	}
}
func (l *Loader) readyLocked() bool {
	if l.closed || l.current == nil || l.expired {
		return false
	}
	m := l.current.material
	now := l.clock.Now()
	return now.Before(m.readyUntil) && now.Before(m.anchor.NotAfter) && !now.Before(m.anchor.NotBefore) && !now.Add(pki.CRLClockSkew).Before(m.list.ThisUpdate)
}

// Health reports structural availability, local store readiness and a sanitized
// reload failure separately. Metadata lookups remain usable at the CRL margin.
type Health struct {
	Generation  uint64
	Loaded      bool
	StoreReady  bool
	ReloadError string
}

// Health updates the expiry latch even if the timer is delayed by scheduling.
func (l *Loader) Health() Health {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.latchLocked()
	h := Health{ReloadError: l.reloadError}
	if l.current != nil && !l.closed {
		h.Loaded = true
		h.Generation = l.current.generation
		h.StoreReady = l.readyLocked()
	}
	return h
}

// Receipt is the applied-state view the edge status socket reports. SHA256 is
// the digest of the applied replica.json bytes; a refused candidate leaves the
// applied generation, digest and deadline unchanged and only sets Refused.
type Receipt struct {
	Loaded        bool
	Generation    uint64
	SHA256        [32]byte
	StoreDeadline time.Time
	StoreReady    bool
	Expired       bool
	Refused       bool
}

// Receipt checks time on every call, like Health, and latches the expiry.
func (l *Loader) Receipt() Receipt {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.latchLocked()
	r := Receipt{Refused: l.refused}
	if l.current != nil && !l.closed {
		m := l.current.material
		r.Loaded = true
		r.Generation = l.current.generation
		r.SHA256 = l.current.digest
		r.StoreDeadline = minTime(m.readyUntil, m.anchor.NotAfter)
		r.StoreReady = l.readyLocked()
		r.Expired = l.expired
	}
	return r
}

// Close stops the owned timer and retires its snapshot. It is safe to repeat.
func (l *Loader) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	l.current = nil
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
}

// Reload reads the fixed filename using descriptor-relative non-following,
// nonblocking opens. Only the trusted owner's private regular 0400 file is read.
func (l *Loader) Reload(dir string) error {
	l.reload.Lock()
	defer l.reload.Unlock()
	data, err := readReplica(dir)
	if err != nil {
		l.mu.Lock()
		l.reloadError = "replica file unavailable"
		// An absent file is no candidate; anything else present is refused.
		if !errors.Is(err, errAbsent) {
			l.refused = true
		}
		l.mu.Unlock()
		return errors.New("replica file unavailable")
	}
	return l.load(data)
}

// Watch observes atomic renames, reloads at startup and periodically recovers
// from missed events. It owns no listener. Cancellation closes its event source.
func (l *Loader) Watch(ctx context.Context, dir string) error { return l.watch(ctx, dir) }
