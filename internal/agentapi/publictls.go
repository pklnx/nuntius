package agentapi

import (
	"context"
	"net/http"
	"slices"
	"strconv"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/store"
)

// authorizeEdge authorizes the peer as a joined server with the role edge.
func (s *Service) authorizeEdge(r *http.Request, fn func(context.Context, *store.AgentTx, store.Server) error) error {
	return s.transaction(r.Context(), func(ctx context.Context, tx *store.AgentTx) error {
		sv, err := s.authorize(ctx, tx.PKI, peer(r))
		if err != nil {
			return err
		}
		if !slices.Contains(sv.Roles, "edge") {
			return errForbidden
		}
		return fn(ctx, tx, sv)
	})
}

// publicTLS answers what this edge is to do about public TLS. An error is no
// answer: the edge then goes on with the last one it took. The ETag is T and
// the content ID, not a digest of the bytes, so that one content under another
// encoding is still the same.
func (s *Service) publicTLS(w http.ResponseWriter, r *http.Request) {
	if !take(s.small) {
		failure(w, errBusy)
		return
	}
	defer drop(s.small)
	var id int64
	claimed := false
	err := s.authorizeEdge(r, func(_ context.Context, _ *store.AgentTx, sv store.Server) error {
		if !s.claim(sv.ID) {
			return errBusy
		}
		id, claimed = sv.ID, true
		return nil
	})
	if claimed {
		defer s.release(id)
	}
	if err != nil {
		failure(w, err)
		return
	}
	if s.afterSelect != nil {
		s.afterSelect()
	}
	if !take(s.db) {
		failure(w, errBusy)
		return
	}
	d, err := s.Store.TLSDelivery(r.Context(), id)
	drop(s.db)
	if err != nil {
		failure(w, err)
		return
	}
	// The delivery is read in a snapshot of its own, which cannot see whether the
	// certificate was revoked since the check above. So it is checked again after
	// the read: that waits for a removal or rejoin that holds the server row, and
	// nothing of d leaves when one has committed.
	if err := s.authorizeEdge(r, func(context.Context, *store.AgentTx, store.Server) error { return nil }); err != nil {
		failure(w, err)
		return
	}
	content, err := d.State.ContentID()
	if err != nil {
		failure(w, err)
		return
	}
	var sequence int64
	if d.State.Profile != nil {
		sequence = d.State.Profile.Sequence
	}
	if unchanged(w, r, `"`+strconv.FormatInt(sequence, 10)+"-"+content+`"`) {
		return
	}
	b, err := s.Keyring.TLSEnvelope(d, id)
	if err != nil {
		w.Header().Del("ETag")
		failure(w, err)
		return
	}
	write(w, b)
}

// publicTLSStatus stores the edge's report. It may name a T that control does
// not have: that is how an edge reports a restored database.
func (s *Service) publicTLSStatus(w http.ResponseWriter, r *http.Request) {
	if !take(s.small) {
		failure(w, errBusy)
		return
	}
	defer drop(s.small)
	var req agentprotocol.TLSStatusRequest
	if body(r, &req) != nil || agentprotocol.ValidateTLSStatus(req) != nil {
		fixed(w, 400, "invalid_request")
		return
	}
	err := s.authorizeEdge(r, func(ctx context.Context, tx *store.AgentTx, sv store.Server) error {
		return tx.ObserveTLS(ctx, store.TLSObservation{ServerID: sv.ID, Sequence: req.TLSSequence, ContentID: req.ContentID, State: req.State, Conflict: req.Conflict, Challenge: req.Challenge, ChallengeEpoch: req.ChallengeEpoch, ChallengeID: req.ChallengeID, PostfixVersion: req.PostfixVersion, DovecotVersion: req.DovecotVersion, At: s.now()})
	})
	if err != nil {
		failure(w, err)
		return
	}
	b, err := jsonBytes(agentprotocol.TLSStatusResponse{Version: 1}, agentprotocol.MaxSmallResponse)
	if err != nil {
		failure(w, err)
		return
	}
	output(w, r, b, false)
}
