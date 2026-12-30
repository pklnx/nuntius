package agentapi

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/gatehttp"
	"github.com/pklnx/nuntius/internal/store"
)

// mailStatus stores what a server says about its mail, for `nuntius status`. The
// ages count back from control's clock, so a wrong clock of a server does no harm.
func (s *Service) mailStatus(w http.ResponseWriter, r *http.Request) {
	var req agentprotocol.MailStatusRequest
	if body(r, &req) != nil || agentprotocol.ValidateMailStatus(req) != nil {
		fixed(w, 400, "invalid_request")
		return
	}
	leave, ok := s.admit(w, r, s.small)
	if !ok {
		return
	}
	defer leave()
	now := s.now()
	ago := func(seconds int64) time.Time { return now.Add(-time.Duration(seconds) * time.Second) }
	status := store.MailStatus{Reported: now, FilterOpen: req.FilterOpen}
	if req.DataAge != nil {
		at := ago(*req.DataAge)
		status.Data = &at
	}
	if q := req.Queue; q != nil {
		group := func(g agentprotocol.MailGroup) store.MailGroup {
			if g.Mails == 0 {
				return store.MailGroup{}
			}
			at := ago(q.Age + g.Oldest)
			return store.MailGroup{Mails: g.Mails, Oldest: &at}
		}
		status.Queue = &store.MailQueue{Counted: ago(q.Age), Here: group(q.Here), Outside: group(q.Outside), Untried: group(q.Untried), NoConnection: q.NoConnection, Servers: q.Servers}
	}
	err := s.transaction(r.Context(), func(ctx context.Context, tx *store.AgentTx) error {
		sv, err := s.authorize(ctx, tx.PKI, gatehttp.Peer(r))
		if err != nil {
			return err
		}
		edge := slices.Contains(sv.Roles, "edge")
		if !edge && (!slices.Contains(sv.Roles, "filter") || req.Queue != nil || req.DataAge != nil) {
			return errForbidden
		}
		return tx.ReportMailStatus(ctx, sv.ID, status)
	})
	if err != nil {
		failure(w, err)
		return
	}
	b, err := jsonBytes(agentprotocol.MailStatusResponse{Version: agentprotocol.Version}, agentprotocol.MaxSmallResponse)
	if err != nil {
		failure(w, err)
		return
	}
	output(w, r, b, false)
}
