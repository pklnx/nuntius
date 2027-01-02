package webapi

import (
	"context"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/sourcelimit"
)

// The pages have one place for Argon2id, which takes 64 MiB. It is beside the hash
// lock of the store, so a flood of logins does not hold up a command, and no command
// a login. A login waits for it in a short queue of its page, and one of an
// administrator goes before all users.
const (
	maxWaiting = 8
	// maxOfSource logins from one address run or wait at once, for each page.
	maxOfSource = 4
	placeWait   = 5 * time.Second
)

type place struct {
	sources map[Page]*sourcelimit.Limit
	wait    time.Duration
	free    func() // debug.FreeOSMemory, outside of tests

	mu      sync.Mutex
	busy    bool
	waiting map[Page][]chan struct{}
}

func newPlace() place {
	return place{
		sources: map[Page]*sourcelimit.Limit{Admin: sourcelimit.New(maxOfSource), User: sourcelimit.New(maxOfSource)},
		wait:    placeWait,
		free:    debug.FreeOSMemory,
		waiting: map[Page][]chan struct{}{},
	}
}

// run runs compute, which checks or makes password hashes, in the place. It gives
// errBusy if the queue is full or the wait too long.
func (p *place) run(ctx context.Context, c *Call, compute func() error) error {
	leave, ok := p.sources[c.page].Take(c.client)
	if !ok {
		return errBusy
	}
	defer leave()
	if err := p.enter(ctx, c.page); err != nil {
		return err
	}
	defer p.next()
	// Before the next one starts, the memory goes back to the system.
	defer p.free()
	return compute()
}

func (p *place) enter(ctx context.Context, page Page) error {
	p.mu.Lock()
	if !p.busy {
		p.busy = true
		p.mu.Unlock()
		return nil
	}
	if len(p.waiting[page]) >= maxWaiting {
		p.mu.Unlock()
		return errBusy
	}
	turn := make(chan struct{})
	p.waiting[page] = append(p.waiting[page], turn)
	p.mu.Unlock()

	timer := time.NewTimer(p.wait)
	defer timer.Stop()
	select {
	case <-turn:
		return nil
	case <-ctx.Done():
	case <-timer.C:
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	i := slices.Index(p.waiting[page], turn)
	if i < 0 {
		return nil // its turn came at the same moment
	}
	p.waiting[page] = slices.Delete(p.waiting[page], i, i+1)
	return errBusy
}

// next gives the place to the one that waits longest, administrators first.
func (p *place) next() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, page := range []Page{Admin, User} {
		if q := p.waiting[page]; len(q) > 0 {
			p.waiting[page] = q[1:]
			close(q[0])
			return
		}
	}
	p.busy = false
}
