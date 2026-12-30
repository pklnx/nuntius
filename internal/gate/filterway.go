package gate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Whether a filter gate really answers (pklnx/nuntius#163). Good material and an open
// listener do not say it, and on a quiet server no mail would show it. So the edge
// gate itself opens a connection to every filter gate of its list, all at once, as
// Postfix would, and ends it before any mail. One that answers is enough: Postfix's
// connections find it too (findFilter), unless one before it in the list takes them
// and stays silent. The listener stays open all the time, so this changes only what
// the gate says.

const (
	// NoFilterAnswers is Status.Mail while no filter gate of the list answers.
	NoFilterAnswers = "no filter gate answers"

	// wayOpen and wayClosed are the times between two tries: after one that was
	// answered, and after one that was not.
	wayOpen   = 60 * time.Second
	wayClosed = 30 * time.Second
	// wayTries is how many in a row must fail before the gate says so: a filter that
	// starts again or is busy for a moment is no fault. The first try after the
	// listener opened counts alone, because nothing has answered before it.
	wayTries = 2
)

// watchWay tries the filter gates until ctx ends: at once when the listener for the
// filter opens, and then again and again.
func (g *Gate) watchWay(ctx context.Context) {
	defer g.wg.Done()
	var failed int
	var again chan struct{} // closed when the next try is due
	stop := func() bool { return true }
	for {
		select {
		case <-ctx.Done():
			stop()
			return
		case <-g.wayOpened:
			stop()
			failed = wayTries - 1
		case <-again:
		}
		next := wayClosed
		m := g.mat.Load() // there is one since the listener opened
		usable := m.filter.usable(g.clock.Now())
		if usable {
			err := g.tryWay(ctx, m.filter)
			if ctx.Err() != nil {
				return
			}
			next = g.judgeWay(err, &failed)
		}
		due := make(chan struct{})
		again, stop = due, g.clock.AfterFunc(next, func() { close(due) }).Stop
		if h := g.hooks.wayTried; h != nil && usable {
			h(next)
		}
	}
}

// judgeWay notes how a try ended, and returns the time until the next one.
func (g *Gate) judgeWay(err error, failed *int) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	was := g.wayLost
	if err == nil {
		*failed, g.wayLost = 0, false
		if was {
			g.log.Info("a filter gate answers again")
		}
	} else {
		*failed++
		g.wayLost = *failed >= wayTries
		if g.wayLost {
			// With every try, so that the newest lines of the log have the reason.
			g.log.Warn("mail waits: "+NoFilterAnswers, "err", err.Error())
		}
	}
	if g.wayLost != was {
		g.observeLocked()
	}
	if err != nil {
		return wayClosed
	}
	return wayOpen
}

// tryWay is nil when a filter gate of f answers.
func (g *Gate) tryWay(ctx context.Context, f *filterPart) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // the others end with the first answer
	t := g.clock.AfterFunc(filterSearch, cancel)
	defer t.Stop()
	ends := make(chan error, len(f.gates))
	for _, to := range f.gates {
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			if err := g.greetFilter(ctx, f, to); err != nil {
				ends <- fmt.Errorf("%s: %w", to.Name, err)
				return
			}
			ends <- nil
		}()
	}
	var errs []string
	for range f.gates {
		err := <-ends
		if err == nil {
			return nil
		}
		errs = append(errs, err.Error())
	}
	return errors.New(strings.Join(errs, "; "))
}

// greetFilter connects to one filter gate and waits for the filter's first answer. The
// handshake alone would not do: in TLS 1.3 it ends here before the filter gate has
// checked our certificate.
func (g *Gate) greetFilter(ctx context.Context, f *filterPart, to FilterGate) error {
	tc, err := g.dialFilter(ctx, f, to)
	if err != nil {
		return err
	}
	defer func() { _ = tc.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = tc.NetConn().Close() })
	defer stop()
	return greetMilter(tc, tc)
}
