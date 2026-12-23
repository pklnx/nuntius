package agent

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/desiredstate"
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
	d, e := privatefile.Open(path)
	if e != nil {
		return status, ErrNotReady
	}
	defer func() { _ = d.Close() }()
	var st unix.Stat_t
	if unix.Fstatat(d.FD(), "status.sock", &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Mode&07777 != 0600 || int(st.Uid) != os.Geteuid() {
		return status, ErrNotReady
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 1024, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dial net.Dialer
		return dial.DialContext(ctx, "unix", fmt.Sprintf("/proc/self/fd/%d/status.sock", d.FD()))
	}}
	defer tr.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, "GET", "http://gate/status", nil)
	if e != nil {
		return status, ErrNotReady
	}
	client := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrNotReady }}
	resp, e := client.Do(req)
	if e != nil {
		return status, ErrNotReady
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "" {
		return status, ErrNotReady
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, gate.MaxStatusBytes+1))
	if e != nil || len(b) > gate.MaxStatusBytes || desiredstate.DecodeJSON(b, &status) != nil {
		return status, ErrNotReady
	}
	return status, nil
}
