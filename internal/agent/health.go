package agent

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// PassLimit is how long ago the last pass may have ended while the agent still
// counts as alive. The longest wait between two passes is one minute, and every
// step of a pass has its own deadline.
const PassLimit = 10 * time.Minute

func (a *Agent) passEnded() {
	now := time.Now()
	a.passed.Store(&now)
}

// Alive reports that passes go on. It says nothing about the roles, so a server
// that is not enrolled is alive too: the log and the reports to control name
// what is wrong.
func (a *Agent) Alive(now time.Time) bool { return now.Sub(*a.passed.Load()) < PassLimit }

// ListenHealth opens the health listener, on loopback only.
func ListenHealth(address string) (net.Listener, error) {
	ap, e := netip.ParseAddrPort(address)
	if e != nil || !ap.Addr().IsLoopback() {
		return nil, ErrConfig
	}
	return net.Listen("tcp", ap.String())
}

// ServeHealth answers GET /healthz on ln until ctx ends.
func (a *Agent) ServeHealth(ctx context.Context, ln net.Listener) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if !a.Alive(time.Now()) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "no pass ended lately\n")
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	_ = srv.Serve(ln)
}
