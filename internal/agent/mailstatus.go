package agent

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/pki"
)

const (
	// mailStatusTime is for one report, with what it reads before.
	mailStatusTime = 5 * time.Second
	// mailStatusEvery: Postfix counts once a minute.
	mailStatusEvery = time.Minute
	// maxQueueFile is far above what nuntius-queue writes.
	maxQueueFile = 4 << 10
)

// What stops the report, for the log.
const (
	mailStatusNoControl  = "control does not take the report, so `nuntius status` shows old figures"
	mailStatusBadFigures = "the figures of Postfix cannot be right: it needs the release of this agent"
)

// mailStatusMemory is what the last report was about.
type mailStatusMemory struct {
	tried  time.Time
	open   bool
	warned string
}

// queueFile is what the health check of the edge's Postfix writes (nuntius-queue
// --count in images/postfix). Its times are of the clock of this host.
type queueFile struct {
	Version      int        `json:"version"`
	Time         int64      `json:"time"`
	Here         queueGroup `json:"here"`
	Outside      queueGroup `json:"outside"`
	Untried      queueGroup `json:"untried"`
	NoConnection int        `json:"no_connection"`
	Servers      int        `json:"servers"`
}

type queueGroup struct {
	Mails  int   `json:"mails"`
	Oldest int64 `json:"oldest"`
}

// mailStatusPass tells control how mail goes here (docs/development/agent.md,
// "Mail status"), once a minute and when the way to the filter opens or closes. It
// never fails the pass.
func (a *Agent) mailStatusPass(ctx context.Context) {
	edge, filter := slices.Contains(a.cfg.Roles, "edge"), slices.Contains(a.cfg.Roles, roleFilter)
	if a.cfg.QueueDir == "" || !edge && !filter {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, mailStatusTime)
	defer cancel()
	req := agentprotocol.MailStatusRequest{Version: agentprotocol.Version, FilterOpen: true}
	for v, here := range map[Volume]bool{EdgeGate: edge, FilterGate: filter} {
		if here {
			st, e := readGateStatus(ctx, a.cfg.Status[v])
			req.FilterOpen = req.FilterOpen && e == nil && st.Ready && st.Mail == gate.MailReady
		}
	}
	m, now := &a.mailStatus, a.now()
	if since := now.Sub(m.tried); req.FilterOpen == m.open && since >= 0 && since < mailStatusEvery {
		return
	}
	m.tried, m.open = now, req.FilterOpen
	cause := ""
	if edge {
		var ok bool
		if req.Queue, ok = readQueue(a.cfg.QueueDir, now); !ok {
			cause = mailStatusBadFigures
		}
		if st, e := a.edgeStatus(ctx); e == nil && st.StoreDeadline != "" {
			// The edge uses signed data up to a day before the end of its list.
			if t, e := time.Parse(time.RFC3339, st.StoreDeadline); e == nil {
				req.DataAge = new(secondsSince(t.Add(24*time.Hour-pki.CRLLifetime), now))
			}
		}
	}
	if a.sendMailStatus(ctx, req) != nil {
		cause = mailStatusNoControl
	}
	if cause == m.warned {
		return
	}
	m.warned = cause
	if cause == "" {
		a.log().Info("mail status: control has the figures again")
		return
	}
	a.log().Warn("mail status: " + cause)
}

func (a *Agent) sendMailStatus(ctx context.Context, req agentprotocol.MailStatusRequest) error {
	body, e := json.Marshal(req)
	if e != nil {
		return e
	}
	raw, e := a.transport.small(ctx, false, [32]byte{}, nil, "POST", "/agent/v1/mail-status", body, agentprotocol.MaxSmallResponse)
	if e != nil {
		return e
	}
	var answer agentprotocol.MailStatusResponse
	if e := desiredstate.DecodeJSON(raw, &answer); e != nil {
		return e
	}
	if answer.Version != agentprotocol.Version {
		return errTransport
	}
	return nil
}

// secondsSince is an age as a report can have it. The clock can have been wrong, and one
// mail that seems to be of 1970 must not stop all figures.
func secondsSince(t, now time.Time) int64 {
	return min(max(0, int64(now.Sub(t)/time.Second)), agentprotocol.MaxMailAge)
}

// readQueue reads the figures of Postfix. None without a file: Postfix has not
// counted yet. Without ok there is one, but it cannot be right.
func readQueue(dir string, now time.Time) (q *agentprotocol.MailQueue, ok bool) {
	// Postfix's container writes it as root, so this is no private directory.
	fd, e := unix.Open(filepath.Join(dir, "queue.json"), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e == unix.ENOENT //nolint:errorlint // unix.Open returns the bare number.
	}
	f := os.NewFile(uintptr(fd), "queue.json") // #nosec G115 -- a descriptor
	defer func() { _ = f.Close() }()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxQueueFile+1))
	var c queueFile
	if e != nil || len(raw) > maxQueueFile || desiredstate.DecodeJSON(raw, &c) != nil || c.Version != 1 {
		return nil, false
	}
	counted := time.Unix(c.Time, 0)
	group := func(g queueGroup) agentprotocol.MailGroup {
		if g.Mails == 0 {
			return agentprotocol.MailGroup{}
		}
		return agentprotocol.MailGroup{Mails: g.Mails, Oldest: secondsSince(time.Unix(g.Oldest, 0), counted)}
	}
	q = &agentprotocol.MailQueue{Age: secondsSince(counted, now), Here: group(c.Here), Outside: group(c.Outside), Untried: group(c.Untried), NoConnection: c.NoConnection, Servers: c.Servers}
	if agentprotocol.ValidateMailStatus(agentprotocol.MailStatusRequest{Version: agentprotocol.Version, Queue: q}) != nil {
		return nil, false
	}
	return q, true
}
