package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"slices"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/edge"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/privatefile"
)

func (a *Agent) observe(ctx context.Context, v Volume, role gate.Role, n uint64, digest string) error {
	observe := a.opt.Observe
	if observe == nil {
		observe = readGateStatus
	}
	status, e := observe(ctx, a.cfg.Status[v])
	if e != nil || status.Schema != 1 || status.Role != role || !status.Ready || status.RefusalCode != "" || status.AppliedGeneration == nil || *status.AppliedGeneration != n {
		return ErrNotReady
	}
	if v == EdgeGate {
		if status.RoutesSHA256 != digest || status.MaterialSHA256 != "" || len(status.Trust) != 0 {
			return ErrNotReady
		}
	} else if status.MaterialSHA256 != digest {
		return ErrNotReady
	}
	return nil
}
func readGateStatus(ctx context.Context, path string) (gate.Status, error) {
	var status gate.Status
	e := readStatus(ctx, path, gate.MaxStatusBytes, &status)
	return status, e
}

// readStatus reads GET /status of a private status socket.
func readStatus(ctx context.Context, path string, limit int, status any) error {
	if askSocket(ctx, path, "GET", "/status", nil, limit, status) != nil {
		return ErrNotReady
	}
	return nil
}

// errSocketRefused is ErrNotReady for a request that the peer does not know.
var errSocketRefused = fmt.Errorf("%w: refused", ErrNotReady)

// askSocket is the one bounded client of a private status socket (a gate's or
// nuntius-edge's): own directory and socket, two seconds, no redirect, no
// proxy, no compression, at most limit bytes of closed JSON. Every failure is
// ErrNotReady, never the peer's text.
func askSocket(ctx context.Context, path, method, target string, body []byte, limit int, answer any) error {
	d, e := privatefile.Open(path)
	if e != nil {
		return ErrNotReady
	}
	defer func() { _ = d.Close() }()
	var st unix.Stat_t
	if unix.Fstatat(d.FD(), "status.sock", &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Mode&07777 != 0600 || int(st.Uid) != os.Geteuid() {
		return ErrNotReady
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 1024, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dial net.Dialer
		return dial.DialContext(ctx, "unix", fmt.Sprintf("/proc/self/fd/%d/status.sock", d.FD()))
	}}
	defer tr.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, method, "http://local"+target, bytes.NewReader(body))
	if e != nil {
		return ErrNotReady
	}
	client := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrNotReady }}
	resp, e := client.Do(req)
	if e != nil {
		return ErrNotReady
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusBadRequest {
		return errSocketRefused
	}
	if resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "" {
		return ErrNotReady
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if e != nil || len(b) > limit || desiredstate.DecodeJSON(b, answer) != nil {
		return ErrNotReady
	}
	return nil
}

func readEdgeStatus(ctx context.Context, path string) (edge.Status, error) {
	var status edge.Status
	e := readStatus(ctx, path, edge.MaxStatusBytes, &status)
	return status, e
}

// edgeStatus reads nuntius-edge's status; without a configured directory there
// is never one.
func (a *Agent) edgeStatus(ctx context.Context) (edge.Status, error) {
	path, ok := a.cfg.Status[EdgeReplica]
	if !ok {
		return edge.Status{}, ErrNotReady
	}
	if a.opt.EdgeStatus != nil {
		return a.opt.EdgeStatus(ctx, path)
	}
	return readEdgeStatus(ctx, path)
}

// validEdgeStatus tells whether an answer of nuntius-edge can be true. written
// is the replica row the agent journaled last or is about to journal
// (Written 0: none), staged that it is this G's finished write, highest the
// newest G. The answer is untrusted: an impossible one is unhealthy, raises
// nothing and is logged once. What an accepted answer changes is the applied
// generation of the row, at most up to written. The counters are not looked
// at, the store deadline only with ready, and neither is ever logged.
func validEdgeStatus(st edge.Status, written Floor, staged bool, highest int64, now time.Time) bool {
	codes := []string{"", edge.RefusalWaiting, edge.RefusalIdentityRefused, edge.RefusalCandidateRefused, edge.RefusalExpired, edge.RefusalStopped}
	if st.Schema != edge.StatusSchema || !slices.Contains(codes, st.RefusalCode) || st.Ready != (st.RefusalCode == "") {
		return false
	}
	if st.AppliedGeneration == nil {
		return !st.Ready && st.ReplicaSHA256 == ""
	}
	if st.RefusalCode == edge.RefusalIdentityRefused || !digest(st.ReplicaSHA256) || *st.AppliedGeneration < 1 || *st.AppliedGeneration > math.MaxInt64 {
		return false
	}
	if st.Ready {
		// The deadline is cut to seconds on the wire: the edge may truly be
		// ready for the rest of that second.
		deadline, e := time.Parse(time.RFC3339, st.StoreDeadline)
		if e != nil || !now.Before(deadline.Add(time.Second)) {
			return false
		}
	}
	applied := int64(*st.AppliedGeneration)
	if written.Written == 0 {
		return applied <= highest
	}
	// Before this G's write is journaled, the volume may already hold a
	// newer replica than the row (a crash after the rename).
	limit := written.Written
	if !staged {
		limit = highest
	}
	return applied <= limit && (applied > written.Written || (applied == written.Written) == (st.ReplicaSHA256 == written.SHA256))
}
