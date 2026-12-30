package agentapi

import (
	"context"
	"net/http"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/gatehttp"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/store"
)

const (
	// releaseSeen is how often the same release of a server is recorded again.
	releaseSeen = 10 * time.Minute
	// refusedAgain and warnedAgain limit what a server can cause with refused
	// requests, also when it names another release in each of them.
	refusedAgain = time.Minute
	warnedAgain  = time.Hour
)

// releaseNote is the release of a server as last recorded, and when control last
// recorded a refused request of it and last warned about it.
type releaseNote struct {
	store.AgentRelease
	refused, warned time.Time
}

// due tells whether next must be recorded. The step from refused to working is
// recorded at once, and it needs a refused request before it, so the limit for
// those holds for both.
func (n releaseNote) due(next store.AgentRelease) bool {
	switch {
	case next.Compatible && !n.Compatible:
		return true
	case n.Release == next.Release && n.Compatible == next.Compatible:
		return next.SeenAt.Sub(n.SeenAt) >= releaseSeen
	default:
		return next.SeenAt.Sub(n.refused) >= refusedAgain
	}
}

// recordRefused is recordRelease for a request that is refused for its release. It
// holds the place of the peer's server like every other request, and does without
// when that is taken.
func (s *Service) recordRefused(r *http.Request) {
	id, known := pki.ClientServerID(gatehttp.Peer(r))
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
	leaf := gatehttp.Peer(r)
	claimed, known := pki.ClientServerID(leaf)
	if !known {
		return
	}
	next := store.AgentRelease{Release: agentprotocol.CleanRelease(r.Header.Values(agentprotocol.ReleaseHeader)), Compatible: compatible, SeenAt: s.now()}
	s.mu.Lock()
	note, seen := s.releases[claimed]
	s.mu.Unlock()
	if seen && !note.due(next) {
		return
	}
	changed := !seen || note.Release != next.Release || note.Compatible != next.Compatible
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
	note.AgentRelease = next
	warn := false
	if !compatible {
		note.refused = next.SeenAt
		if warn = changed && next.SeenAt.Sub(note.warned) >= warnedAgain; warn {
			note.warned = next.SeenAt
		}
	}
	s.mu.Lock()
	s.releases[server.ID] = note
	s.mu.Unlock()
	// The name of the release comes from the request and stays out of the log.
	if warn && s.Log != nil {
		s.Log.Warn("a server gets no changes: its release does not work with this control, update it now; nuntius server list shows its release", "server", server.Name, "control", s.Release)
	}
}
