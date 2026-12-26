package agentapi

import (
	"context"
	"net/http"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/store"
)

// releaseSeen is how often the same release of a server is recorded again.
const releaseSeen = 10 * time.Minute

// recordRefused is recordRelease for a request that is refused for its release. It
// holds the place of the peer's server like every other request, and does without
// when that is taken.
func (s *Service) recordRefused(r *http.Request) {
	id, known := pki.ClientServerID(peer(r))
	if !known || !s.claim(id) {
		return
	}
	defer s.release(id)
	s.recordRelease(r, false)
}

// recordRelease stores which release the peer's server runs, for `server list`
// and for the warnings of the commands. It is an observation: a failure changes
// no answer, and the next request tries again. Nothing is recorded without a
// certificate that is valid now. compatible is the answer that the request gets.
func (s *Service) recordRelease(r *http.Request, compatible bool) {
	leaf := peer(r)
	claimed, known := pki.ClientServerID(leaf)
	if !known {
		return
	}
	next := store.AgentRelease{Release: agentprotocol.CleanRelease(r.Header.Values(agentprotocol.ReleaseHeader)), Compatible: compatible, SeenAt: s.now()}
	s.mu.Lock()
	last, seen := s.releases[claimed]
	s.mu.Unlock()
	changed := !seen || last.Release != next.Release || last.Compatible != next.Compatible
	if !changed && next.SeenAt.Sub(last.SeenAt) < releaseSeen {
		return
	}
	var server store.Server
	err := s.transaction(r.Context(), func(ctx context.Context, tx *store.AgentTx) error {
		var err error
		if server, err = s.authorize(ctx, tx.PKI, leaf); err != nil {
			return err
		}
		return tx.RecordRelease(ctx, server.ID, next)
	})
	if err != nil {
		return
	}
	s.mu.Lock()
	s.releases[server.ID] = next
	s.mu.Unlock()
	if changed && !compatible && s.Log != nil {
		s.Log.Warn("a server gets no changes: its release does not work with this control, update it now", "server", server.Name, "release", next.Release, "control", s.Release)
	}
}
