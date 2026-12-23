package desiredstate

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testwait"
)

func TestProjectionWorkersJoinOnCancellationAndFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "cancel"
		if fail {
			name = "failure"
		}
		t.Run(name, func(t *testing.T) {
			guard, stop := context.WithTimeout(context.Background(), testwait.Limit(t))
			defer stop()
			ctx, cancel := context.WithCancel(guard)
			defer cancel()
			started := make(chan struct{}, 8)
			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()
			var active, calls atomic.Int64
			p := &Publisher{project: func(*Publication, string, int64, *secrets.Keyring, time.Time) ([]byte, error) {
				active.Add(1)
				calls.Add(1)
				defer active.Add(-1)
				started <- struct{}{}
				select {
				case <-release:
				case <-guard.Done():
					return nil, guard.Err()
				}
				if fail {
					return nil, ErrInvalid
				}
				return nil, nil
			}}
			pub := &Publication{}
			for id := int64(1); id <= 8; id++ {
				pub.source.Servers = append(pub.source.Servers, sourceServer{ID: id, Joined: true})
			}
			done := make(chan error, 1)
			go func() { done <- p.validateProjections(ctx, pub, nil, time.Time{}) }()
			for range 2 {
				select {
				case <-started:
				case <-guard.Done():
					t.Fatal("two projections were not admitted concurrently")
				}
			}
			want := ErrInvalid
			if !fail {
				cancel()
				want = context.Canceled
			}
			unblock()
			select {
			case err := <-done:
				if !errors.Is(err, want) || active.Load() != 0 || calls.Load() != 2 {
					t.Fatalf("workers returned: err=%v active=%d calls=%d", err, active.Load(), calls.Load())
				}
			case <-guard.Done():
				t.Fatal("projection workers did not join")
			}
		})
	}
}

func TestParallelProjectionFailureRollsBack(t *testing.T) {
	p, first, now := newEdgePublisher(t)
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	defer cancel()
	second, err := p.Store.CreateServer(ctx, "edge-two", []string{"edge"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Store.ConfigureServer(ctx, second.Name, store.DesiredConfig{EdgeIPv4: netip.MustParseAddr("172.20.0.3"), EdgePrivate: p.EdgePrivate}); err != nil {
		t.Fatal(err)
	}
	if err := p.Store.PKIWrite(ctx, "fixture.join", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		return second.Name, nil, tx.SetServerJoined(ctx, second.ID, now)
	}); err != nil {
		t.Fatal(err)
	}
	secondRendered := make(chan struct{})
	p.project = func(pub *Publication, kind string, server int64, kr *secrets.Keyring, at time.Time) ([]byte, error) {
		if server == first.ID {
			select {
			case <-secondRendered:
				return nil, ErrInvalid
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		out, err := pub.Bundle(kind, server, kr, at)
		if kind == "agent" {
			close(secondRendered)
		}
		return out, err
	}
	if wrote, err := p.Publish(ctx, now); wrote || !errors.Is(err, ErrInvalid) {
		t.Fatalf("parallel refusal: wrote=%v err=%v", wrote, err)
	}
	if _, err := p.Current(ctx); !errors.Is(err, store.ErrDesiredStateUnavailable) {
		t.Fatalf("partial generation became current: %v", err)
	}
	p.project = nil
	if wrote, err := p.Publish(ctx, now); !wrote || err != nil {
		t.Fatalf("recovery after joining workers: wrote=%v err=%v", wrote, err)
	}
	current, err := p.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if current.Generation != 1 {
		t.Fatalf("failed attempt advanced generation: %d", current.Generation)
	}
}
