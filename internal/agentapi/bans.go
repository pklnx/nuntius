package agentapi

import (
	"context"
	"net/http"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/banlist"
	"github.com/pklnx/nuntius/internal/store"
)

// bans takes the bans that an edge made itself and answers with those of all
// edges. One wrong report refuses the request: only a broken edge sends it.
// Whether a network may be banned is decided for each report.
func (s *Service) bans(w http.ResponseWriter, r *http.Request) {
	var req agentprotocol.BansRequest
	if body(r, &req) != nil || agentprotocol.ValidateBans(req) != nil {
		fixed(w, 400, "invalid_request")
		return
	}
	reports := make([]store.BanReport, 0, len(req.Reports))
	for _, b := range req.Reports {
		network, err := banlist.ParseNetwork(b.Network)
		if err != nil {
			fixed(w, 400, "invalid_request")
			return
		}
		reports = append(reports, store.BanReport{ID: b.ID, Network: network, Protocol: b.Protocol, Guesses: b.Guesses, Age: time.Duration(b.Age) * time.Second})
	}
	leave, ok := s.admit(w, r, s.small)
	if !ok {
		return
	}
	defer leave()
	var x store.BanExchange
	var server string
	var now time.Time
	err := s.authorizeEdge(r, func(ctx context.Context, tx *store.AgentTx, sv store.Server) (err error) {
		now, server = s.now(), sv.Name
		x, err = tx.ExchangeBans(ctx, sv.ID, reports, now)
		return err
	})
	if err != nil {
		failure(w, err)
		return
	}
	if x.Full && s.Log != nil && s.dueWarning("bans") {
		s.Log.Warn("there are too many bans: control takes no more, and a new one counts only at the edge that made it", "server", server, "max_of_all", banlist.MaxActive, "max_of_one_edge", banlist.MaxOwn)
	}
	resp := agentprotocol.BansResponse{Version: agentprotocol.Version, Taken: x.Taken, Bans: make([]banlist.Ban, 0, len(x.Active))}
	for _, b := range x.Active {
		// Rounded down, so that no edge goes on after the end here.
		if left := int(b.Ends.Sub(now) / time.Second); left > 0 {
			// After the clock was set back more than the longest ban can be
			// left, and the edges would refuse the whole list.
			left = min(left, int(banlist.Longest/time.Second))
			resp.Bans = append(resp.Bans, banlist.Ban{Network: b.Network.String(), Left: left})
		}
	}
	b, err := jsonBytes(resp, agentprotocol.MaxSmallResponse)
	if err != nil {
		failure(w, err)
		return
	}
	output(w, r, b, false)
}
