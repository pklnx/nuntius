package agentapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/quarantine"
	"github.com/pklnx/nuntius/internal/store"
)

// The release of refused mail (pklnx/nuntius#167): what the operator ordered goes to the
// edge that asks first. Only an edge gets anything here, only a mail that is to be
// delivered, and only as long as its try lasts. Every other question gets the same answer.

// claimRounds is how many mails one request looks at when they cannot be delivered.
const claimRounds = 5

// refusedClaim gives an edge the mail that waits longest.
func (s *Service) refusedClaim(w http.ResponseWriter, r *http.Request) {
	var req agentprotocol.RefusedClaimRequest
	if body(r, &req) != nil || req.Version != agentprotocol.Version {
		fixed(w, 400, "invalid_request")
		return
	}
	leave, ok := s.admit(w, r, s.small)
	if !ok {
		return
	}
	defer leave()
	resp := agentprotocol.RefusedClaimResponse{Version: agentprotocol.Version}
	for range claimRounds {
		try, more, err := s.nextRefused(r)
		if err != nil {
			failure(w, err)
			return
		}
		if resp.Try = try; try != nil || !more {
			break
		}
	}
	b, err := jsonBytes(resp, agentprotocol.MaxSmallResponse)
	if err != nil {
		failure(w, err)
		return
	}
	output(w, r, b, false)
}

// nextRefused is one look for a mail. more says that another look can find one.
func (s *Service) nextRefused(r *http.Request) (try *agentprotocol.RefusedTry, more bool, err error) {
	var claim [16]byte
	if _, err := rand.Read(claim[:]); err != nil {
		return nil, false, err
	}
	var m store.RefusedMail
	var to []store.ReleaseTarget
	err = s.authorizeEdge(r, func(ctx context.Context, tx *store.AgentTx, sv store.Server) error {
		expired, e := tx.ExpireReleases(ctx, s.now())
		if e != nil || expired {
			more = true // the locks of those mails end first
			return e
		}
		m, to, more, e = tx.ClaimRelease(ctx, sv.ID, claim, s.now())
		return e
	})
	if err != nil || len(to) == 0 {
		return nil, more, err
	}
	d, err := quarantine.Open(s.Keyring.Quarantine(), m)
	if err != nil || m.Copy != store.CopyKept || quarantine.Missing(m) || m.Size > agentprotocol.MaxRefusedMail {
		return nil, true, s.endRefused(r, m.ID, err)
	}
	try = &agentprotocol.RefusedTry{Claim: hex.EncodeToString(claim[:]), Mail: m.ID, Size: m.Size}
	if agentprotocol.PlainAddress(d.From) { // the agent checks it as well
		try.Sender = d.From
	}
	for _, b := range to {
		try.Mailboxes = append(try.Mailboxes, agentprotocol.RefusedMailbox{ID: b.MailboxID, Address: b.Address})
	}
	return try, false, nil
}

// endRefused ends the release of a mail whose copy cannot be read.
func (s *Service) endRefused(r *http.Request, mail int64, cause error) error {
	if s.Log != nil {
		s.Log.Error("a refused mail cannot be released: its copy is damaged or not all there", "mail", mail, "err", cause)
	}
	return s.authorizeEdge(r, func(ctx context.Context, tx *store.AgentTx, _ store.Server) error {
		return tx.FailReleases(ctx, mail, s.now())
	})
}

// refusedPiece gives a piece of a mail to the edge that delivers it now. Pieces have one
// place of their own, so they never take one that another server needs.
func (s *Service) refusedPiece(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) != 2 || len(q["claim"]) != 1 || len(q["n"]) != 1 {
		fixed(w, 400, "invalid_request")
		return
	}
	claim, err := agentprotocol.RefusedClaim(q.Get("claim"))
	n, err2 := agentprotocol.RefusedPieceNumber(q.Get("n"))
	if err != nil || err2 != nil {
		fixed(w, 400, "invalid_request")
		return
	}
	leave, ok := s.admit(w, r, s.pieces)
	if !ok {
		return
	}
	defer leave()
	var m store.RefusedMail
	var sealed []byte
	err = s.authorizeEdge(r, func(ctx context.Context, tx *store.AgentTx, sv store.Server) (e error) {
		m, sealed, e = tx.ReleasePiece(ctx, sv.ID, claim, n, quarantine.LastPiece, s.now())
		return e
	})
	if errors.Is(err, store.ErrNotFound) {
		err = errForbidden
	}
	if err != nil {
		failure(w, err)
		return
	}
	plain, err := quarantine.OpenPiece(s.Keyring.Quarantine(), m, n, sealed)
	if err != nil {
		if err = s.endRefused(r, m.ID, err); err == nil {
			err = errForbidden
		}
		failure(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(plain)))
	w.WriteHeader(200)
	_, _ = w.Write(plain) //nolint:gosec // bytes for the agent, and nosniff
}

// refusedReport takes what became of a try. A report that comes too late is taken as well:
// the edge must not repeat it for ever.
func (s *Service) refusedReport(w http.ResponseWriter, r *http.Request) {
	var req agentprotocol.RefusedReportRequest
	if body(r, &req) != nil || agentprotocol.ValidateRefusedReport(req) != nil {
		fixed(w, 400, "invalid_request")
		return
	}
	claim, err := agentprotocol.RefusedClaim(req.Claim)
	if err != nil {
		fixed(w, 400, "invalid_request")
		return
	}
	results := make([]store.ReleaseResult, 0, len(req.Results))
	for _, x := range req.Results {
		state := map[string]string{agentprotocol.RefusedStored: store.ReleaseDone, agentprotocol.RefusedFailed: store.ReleaseFailed, agentprotocol.RefusedUnknown: store.ReleaseUnclear}[x.Result]
		results = append(results, store.ReleaseResult{MailboxID: x.Mailbox, State: state, Cause: x.Cause})
	}
	leave, ok := s.admit(w, r, s.small)
	if !ok {
		return
	}
	defer leave()
	err = s.authorizeEdge(r, func(ctx context.Context, tx *store.AgentTx, _ store.Server) error {
		return tx.ReportRelease(ctx, claim, results, s.now())
	})
	if err != nil {
		failure(w, err)
		return
	}
	b, err := jsonBytes(agentprotocol.RefusedReportResponse{Version: agentprotocol.Version}, agentprotocol.MaxSmallResponse)
	if err != nil {
		failure(w, err)
		return
	}
	output(w, r, b, false)
}
