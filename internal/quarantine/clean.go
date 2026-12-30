package quarantine

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/pklnx/nuntius/internal/store"
)

const (
	// Interval is how often the clean-up runs.
	Interval = time.Hour
	// wakeAt is how much space of deleted copies and broken uploads wakes the
	// clean-up before its time, and wakePause how long it then rests at least:
	// while a backup runs, VACUUM frees nothing.
	wakeAt    = 256 << 20
	wakePause = time.Minute
	// uploadLimit is the age from which an unfinished upload is given up.
	uploadLimit = 5 * time.Minute
)

// Cleaner deletes refused mails that are due, gives up unfinished uploads and
// makes the space usable again. It needs no key, so it also runs while the
// control secrets are locked.
type Cleaner struct {
	Store *store.Store
	Log   *slog.Logger
	Now   func() time.Time

	wake   chan struct{}
	wakeAt int64
	pause  time.Duration
}

// NewCleaner returns a Cleaner that has not started.
func NewCleaner(st *store.Store, log *slog.Logger) *Cleaner {
	return &Cleaner{Store: st, Log: log, Now: time.Now, wake: make(chan struct{}, 1), wakeAt: wakeAt, pause: wakePause}
}

// wakeFor wakes the clean-up if much space is not free again yet. A nil Cleaner
// does nothing.
func (c *Cleaner) wakeFor(use store.RefusedUse) {
	if c == nil || use.Dead < c.wakeAt {
		return
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Start gives up every upload that an earlier serve left. It comes before the
// first upload of this one.
func (c *Cleaner) Start(ctx context.Context) error {
	_, err := c.Store.FailUnfinishedRefusedMails(ctx, c.Now(), 0)
	return err
}

// Run cleans up at once, with every tick and when it is woken, until ctx ends.
func (c *Cleaner) Run(ctx context.Context, ticks <-chan time.Time) {
	for {
		if err := c.Once(ctx); err != nil && ctx.Err() == nil {
			c.Log.Error("the clean-up of refused mails failed; it runs again within an hour", "err", err)
		}
		rest := time.After(c.pause)
		wake := (<-chan struct{})(nil)
	wait:
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticks:
				break wait
			case <-rest:
				wake = c.wake
			case <-wake:
				break wait
			}
		}
	}
}

// Once does one clean-up. No step waits for the success of another one. It
// always runs VACUUM: during a backup the last one may have freed nothing, and
// without work it takes a moment only.
func (c *Cleaner) Once(ctx context.Context) error {
	now := c.Now()
	_, err := c.Store.FailUnfinishedRefusedMails(ctx, now, uploadLimit)
	return errors.Join(err, c.deleteDue(ctx, now), c.Store.VacuumRefusedMails(ctx))
}

func (c *Cleaner) deleteDue(ctx context.Context, now time.Time) error {
	days, err := c.Store.RefusedMailDays(ctx)
	if err != nil {
		return err
	}
	deleted, err := c.Store.DeleteRefusedMails(ctx, store.RefusedFilter{Before: store.RefusedMailsDue(now, days)})
	if deleted == 0 {
		return err
	}
	c.Log.Info("refused mails deleted", "mails", deleted, "days", days)
	// Also when serve stops just now.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return errors.Join(err, c.Store.LogRefusedMails(ctx, "quarantine.delete", "due", map[string]any{"mails": deleted, "days": days}))
}
