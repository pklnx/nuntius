package agent

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/banlist"
	"github.com/pklnx/nuntius/internal/desiredstate"
)

// bansTime is for the three requests of one exchange together.
const bansTime = 5 * time.Second

// What stops the exchange, for the log. A nuntius-edge that does not answer at
// all is none: the reports already say that it is not ready.
const (
	bansOldEdge    = "nuntius-edge does not know the bans of other edges: it needs the release of this agent"
	bansBadEdge    = "nuntius-edge gives a list of bans that cannot be right"
	bansNoControl  = "control gives no answer: this edge goes on with the bans that it knows, and new ones last an hour here"
	bansBadControl = "control's answer cannot be right"
	bansNotTaken   = "nuntius-edge does not take the list of control"
)

// bansPass takes the bans that nuntius-edge made to control and brings it those
// of all edges (docs/development/agent.md, "Bans"). It never fails the pass.
func (a *Agent) bansPass(ctx context.Context) {
	path, ok := a.cfg.Status[EdgeReplica]
	if !ok || !slices.Contains(a.cfg.Roles, "edge") {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, bansTime)
	defer cancel()
	cause, done := a.exchangeBans(ctx, path)
	if !done || cause == a.bansWarned {
		return
	}
	a.bansWarned = cause
	if cause == "" {
		a.log().Info("bans: this edge shares them with control again")
		return
	}
	a.log().Warn("bans: " + cause)
}

// exchangeBans returns what stopped it, "" for nothing. Without done there is
// nothing to say: nuntius-edge does not run.
func (a *Agent) exchangeBans(ctx context.Context, path string) (cause string, done bool) {
	var own banlist.Reports
	if e := askSocket(ctx, path, "GET", "/bans", nil, banlist.MaxReportBytes, &own); errors.Is(e, errSocketRefused) {
		return bansOldEdge, true
	} else if e != nil {
		return "", false
	}
	if own.Version != banlist.Version || banlist.ValidReports(own.Bans) != nil {
		return bansBadEdge, true
	}
	body, e := json.Marshal(agentprotocol.BansRequest{Version: agentprotocol.Version, Reports: own.Bans})
	if e != nil {
		return bansBadEdge, true
	}
	raw, e := a.transport.small(ctx, false, [32]byte{}, nil, "POST", "/agent/v1/bans", body, agentprotocol.MaxSmallResponse)
	if e != nil {
		return bansNoControl, true
	}
	var all agentprotocol.BansResponse
	if desiredstate.DecodeJSON(raw, &all) != nil || all.Version != agentprotocol.Version || banlist.ValidList(all.Taken, all.Bans) != nil {
		return bansBadControl, true
	}
	// In one request: a ban that control took is never missing in between.
	body, e = json.Marshal(banlist.List{Version: banlist.Version, Taken: all.Taken, Bans: all.Bans})
	if e != nil {
		return bansBadControl, true
	}
	var answer struct {
		Version int `json:"version"`
	}
	if askSocket(ctx, path, "PUT", "/bans", body, banlist.MaxReportBytes, &answer) != nil {
		return bansNotTaken, true
	}
	return "", true
}
