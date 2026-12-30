package gatehttp

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

// Start serves the API of each port on every address of bind, which must be exact
// private ones, for the gate at peers. It binds all of them before it returns. If
// one cannot be bound, or fails later, all of them close. The channel gives the
// first error, or nil after ctx has ended, when every connection is done.
func Start(ctx context.Context, bind, peers []netip.Addr, apis map[uint16]*Server) (<-chan error, error) {
	if len(bind) == 0 || len(bind) > 2 || len(peers) == 0 || len(peers) > 2 {
		return nil, errors.New("private addresses for the listeners behind the gate required")
	}
	type endpoint struct {
		ln  net.Listener
		api *Server
	}
	var endpoints []endpoint
	closeAll := func() {
		for _, e := range endpoints {
			_ = e.ln.Close()
		}
	}
	var lc net.ListenConfig
	for _, ip := range bind {
		if !ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" {
			closeAll()
			return nil, errors.New("listeners behind the gate must have private IP literals")
		}
		for port, api := range apis {
			ln, err := lc.Listen(ctx, "tcp", netip.AddrPortFrom(ip, port).String())
			if err != nil {
				closeAll()
				return nil, errors.New("private listener unavailable")
			}
			endpoints = append(endpoints, endpoint{ln, api})
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	results := make(chan error, len(endpoints))
	done := make(chan error, 1)
	for _, e := range endpoints {
		go func() { results <- e.api.Serve(ctx, e.ln, peers) }()
	}
	go func() {
		defer cancel()
		defer close(done)
		defer closeAll()
		var first error
		for range endpoints {
			err := <-results
			if err != nil && first == nil {
				first = err
				cancel()
				closeAll()
			}
		}
		done <- first
	}()
	return done, nil
}
