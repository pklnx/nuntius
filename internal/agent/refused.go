package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
)

const (
	// refusedFetch is for all pieces of one mail. With lmtpOpen and lmtpLast it stays far
	// below the ten minutes that the mail belongs to this edge (store.ReleaseLease).
	refusedFetch = 90 * time.Second
	// refusedAgain is the wait before a piece is asked for again: control was busy.
	refusedAgain = time.Second
	// refusedWait is how long a pass waits for the stores. After it the next passes look
	// for their answers, so a slow store does not hold up what else the agent does.
	refusedWait = 3 * time.Second
)

const refusedNoReport = "released mail: control does not take what became of it; the agent repeats it and delivers no other one until then"

// refusedMemory is the release that is not over yet.
type refusedMemory struct {
	// answers comes when the stores have answered for the mail.
	answers chan []agentprotocol.RefusedResult
	// report is what control does not know yet. It has mail for the log.
	report *agentprotocol.RefusedReportRequest
	mail   int64
	warned bool
}

// refusedPass delivers one refused mail that the operator released (pklnx/nuntius#167;
// docs/development/agent.md, "Released mail"). It never fails the pass.
func (a *Agent) refusedPass(ctx context.Context) {
	if !slices.Contains(a.cfg.Roles, "edge") || a.opt.LMTP == nil && !a.cfg.DovecotIMAP[EdgeDovecot].IsValid() {
		return
	}
	m := &a.refused
	if m.answers == nil && m.report == nil {
		try, e := a.claimRefused(ctx)
		if e != nil || try == nil {
			return // the other requests of the pass say that control is away
		}
		a.deliverRefused(ctx, *try)
	}
	if m.answers != nil {
		if results, ok := a.awaitRefused(ctx); ok {
			m.answers = nil
			m.report.Results = append(m.report.Results, results...)
		} else {
			return
		}
	}
	a.reportRefused(ctx)
}

// awaitRefused waits a moment for the answers of the stores.
func (a *Agent) awaitRefused(ctx context.Context) ([]agentprotocol.RefusedResult, bool) {
	t := time.NewTimer(refusedWait)
	defer t.Stop()
	select {
	case r := <-a.refused.answers:
		return r, true
	case <-t.C:
	case <-ctx.Done():
	}
	return nil, false
}

// deliverRefused sends the mail to every mailbox of the try. Afterwards refused.report has
// what is known, and refused.answers the rest if the mail went out.
func (a *Agent) deliverRefused(ctx context.Context, try agentprotocol.RefusedTry) {
	m := &a.refused
	m.mail, m.report = try.Mail, &agentprotocol.RefusedReportRequest{Version: agentprotocol.Version, Claim: try.Claim}
	times := defaultLMTPTimes
	if a.lmtpTimes != nil {
		times = *a.lmtpTimes
	}
	// No piece leaves control before a mailbox was accepted.
	s, refused := openLMTP(ctx, a.dialLMTP, times, try.Mailboxes)
	m.report.Results = refused
	if s == nil {
		return
	}
	fetch, cancel := context.WithTimeout(ctx, refusedFetch)
	defer cancel()
	e := s.send(func(w *releasedMail) error {
		w.add("X-Nuntius-Released", a.now().UTC().Format(time.RFC1123Z))
		if agentprotocol.PlainAddress(try.Sender) {
			w.add("X-Nuntius-Sender", try.Sender)
		}
		left := try.Size
		for n := range try.Pieces() {
			p, e := a.refusedPiece(fetch, try, n)
			if e != nil {
				return e
			}
			if left -= int64(len(p)); left < 0 {
				break
			}
			_, _ = w.Write(p)
			if a.hook != nil {
				if e := a.hook(EdgeDovecot, fmt.Sprintf("refused-piece-%d", n)); e != nil {
					return e
				}
			}
		}
		if left != 0 {
			return errors.New("the size is wrong")
		}
		return nil
	})
	if e != nil {
		// Without its end nobody has the mail.
		a.log().Warn("released mail: it could not be sent to the edge's Dovecot whole; control tries again", "mail", try.Mail, "err", e)
		m.report.Results = append(m.report.Results, s.each(agentprotocol.RefusedFailed, "edge")...)
		return
	}
	m.answers = make(chan []agentprotocol.RefusedResult, 1)
	go func(answers chan<- []agentprotocol.RefusedResult) { answers <- s.end() }(m.answers)
}

func (a *Agent) dialLMTP(ctx context.Context) (net.Conn, error) {
	if a.opt.LMTP != nil {
		return a.opt.LMTP(ctx)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", netip.AddrPortFrom(a.cfg.DovecotIMAP[EdgeDovecot], 24).String())
}

func (a *Agent) claimRefused(ctx context.Context) (*agentprotocol.RefusedTry, error) {
	body, e := json.Marshal(agentprotocol.RefusedClaimRequest{Version: agentprotocol.Version})
	if e != nil {
		return nil, e
	}
	raw, e := a.transport.small(ctx, false, [32]byte{}, nil, "POST", "/agent/v1/refused/claim", body, agentprotocol.MaxSmallResponse)
	if e != nil {
		return nil, e
	}
	var answer agentprotocol.RefusedClaimResponse
	if e := desiredstate.DecodeJSON(raw, &answer); e != nil {
		return nil, e
	}
	if answer.Version != agentprotocol.Version || answer.Try != nil && agentprotocol.ValidateRefusedTry(*answer.Try) != nil {
		a.log().Warn("released mail: control's answer cannot be right")
		return nil, errTransport
	}
	return answer.Try, nil
}

// refusedPiece is one piece. A control that is busy or starts again is asked again as long
// as ctx lasts; a refusal is final.
func (a *Agent) refusedPiece(ctx context.Context, try agentprotocol.RefusedTry, n int) ([]byte, error) {
	for {
		r, done, e := a.transport.request(ctx, false, [32]byte{}, nil, "GET", fmt.Sprintf("/agent/v1/refused/piece?claim=%s&n=%d", try.Claim, n), nil, "") //nolint:bodyclose // done closes it
		if e == nil {
			var p []byte
			if r.ContentLength > agentprotocol.RefusedPiece {
				e = errTransport
			} else if p, e = io.ReadAll(io.LimitReader(r.Body, agentprotocol.RefusedPiece+1)); e == nil && int64(len(p)) != r.ContentLength {
				e = errTransport
			}
			done()
			if e == nil {
				return p, nil
			}
		}
		if errors.Is(e, errForbidden) {
			return nil, e
		}
		if a.wait(ctx, refusedAgain) != nil || ctx.Err() != nil {
			return nil, e
		}
	}
}

// reportRefused tells control what became of the try, until control takes it.
func (a *Agent) reportRefused(ctx context.Context) {
	m := &a.refused
	e := agentprotocol.ValidateRefusedReport(*m.report)
	if e == nil {
		var body, raw []byte
		if body, e = json.Marshal(m.report); e == nil {
			raw, e = a.transport.small(ctx, false, [32]byte{}, nil, "POST", "/agent/v1/refused/report", body, agentprotocol.MaxSmallResponse)
		}
		var answer agentprotocol.RefusedReportResponse
		if e == nil {
			if e = desiredstate.DecodeJSON(raw, &answer); e == nil && answer.Version != agentprotocol.Version {
				e = errTransport
			}
		}
		if e != nil && !errors.Is(e, errForbidden) {
			if !m.warned {
				m.warned = true
				a.log().Warn(refusedNoReport, "mail", m.mail)
			}
			return
		}
	}
	count := map[string]int{}
	for _, r := range m.report.Results {
		count[r.Result]++
	}
	a.log().Info("released mail", "mail", m.mail, "arrived", count[agentprotocol.RefusedStored], "failed", count[agentprotocol.RefusedFailed], "no answer", count[agentprotocol.RefusedUnknown])
	*m = refusedMemory{}
}
