package desiredstate

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/store"
)

// One publisher owns the transaction and immutable candidate. At most two
// servers are rendered at once, with one role at a time per worker. Workers never
// access the transaction, sign material, retain a server queue or outlive this
// call. Failure cancels admission and joins both workers before rollback.
func (p *Publisher) validateProjections(ctx context.Context, pub *Publication, lists []store.CRLRow, now time.Time) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan sourceServer)
	var workers sync.WaitGroup
	var failure sync.Once
	var firstErr error
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for server := range jobs {
				if err := p.validateServerProjection(ctx, pub, server, lists, now); err != nil {
					failure.Do(func() { firstErr = err; cancel() })
					return
				}
			}
		}()
	}
admit:
	for _, server := range pub.source.Servers {
		if server.Removed || !server.Joined {
			continue
		}
		select {
		case <-ctx.Done():
			break admit
		case jobs <- server:
		}
	}
	close(jobs)
	workers.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

func (p *Publisher) validateServerProjection(ctx context.Context, pub *Publication, server sourceServer, lists []store.CRLRow, now time.Time) error {
	for _, kind := range []string{"agent", "edge", "edge-dovecot", KindEdgeGate, "store", "filter"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		role := kind
		if kind == "edge-dovecot" || kind == KindEdgeGate {
			role = "edge"
		}
		if kind != "agent" && !slices.Contains(server.Roles, role) {
			continue
		}
		project := p.project
		if project == nil {
			project = (*Publication).Bundle
		}
		encoded, err := project(pub, kind, server.ID, p.Keyring, now)
		if cancelled := ctx.Err(); cancelled != nil {
			return cancelled
		}
		if errors.Is(err, ErrConfiguration) {
			continue
		}
		if err != nil && kind == "filter" {
			// The filter's own data stop only the filter: the agent API leaves this
			// bundle out of the server's manifest. The trust below is that of all
			// roles, so a fault in it still stops the publication.
			if p.Log != nil {
				p.Log.Error("the data for a filter cannot be built: this server's filter keeps its last data, everything else is published", "server", server.Name, "err", err)
			}
			continue
		}
		if err != nil {
			return err
		}
		if err := verifyProjectionTrust(kind, encoded, pub.Generation, lists, p.Keyring); err != nil {
			return err
		}
	}
	return nil
}
