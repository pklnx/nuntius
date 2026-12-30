package agentapi

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/gatehttp"
)

// server is one of the two disjoint APIs. The agent opens a connection for each
// request. On the join side, where anybody in the mesh gets in, a connection ends
// with its first answer.
func (s *Service) server(agent bool) *gatehttp.Server {
	places := s.bootstrapSlots
	if agent {
		places = s.agentSlots
	}
	return &gatehttp.Server{
		Handler: func(w http.ResponseWriter, r *http.Request) { s.handle(w, r, agent) },
		Places:  places, Proxy: agent, KeepAlive: agent, MaxBody: agentprotocol.MaxRequest,
		ReadTime: 5 * time.Second, Time: 20 * time.Second,
	}
}

// Serve runs one of the APIs on an already bound listener.
func (s *Service) Serve(ctx context.Context, ln net.Listener, allowed []netip.Addr, agent bool) error {
	return s.server(agent).Serve(ctx, ln, allowed)
}

// Start runs both APIs on every address. All listeners share the same connection
// and operation budgets.
func (s *Service) Start(ctx context.Context, bind, peers []netip.Addr) (<-chan error, error) {
	done, err := gatehttp.Start(ctx, bind, peers, map[uint16]*gatehttp.Server{8081: s.server(true), 8082: s.server(false)})
	if err != nil {
		return nil, fmt.Errorf("agent API: %w", err)
	}
	return done, nil
}
