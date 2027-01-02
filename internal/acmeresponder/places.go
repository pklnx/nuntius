package acmeresponder

import (
	"container/list"
	"net"
	"net/netip"
	"sync"

	"github.com/pklnx/nuntius/internal/sourcelimit"
)

const (
	// maxOpening is the most connections that are not passed on: their first
	// message is still coming, or a validation is being answered. Each ends after
	// connTimeout.
	maxOpening = 64
	// maxWeb is the most connections that are passed on.
	maxWeb = 64
	// maxSource of all of them are for one client address (IPv6: one /64) at most.
	// One validation server can ask for all ten names of a certificate at once.
	maxSource = 16
)

// places says which connections may stay. Anybody on the Internet decides how
// many there are and how slowly they speak, so:
//
//   - a new connection never waits and never needs one of the web places: with all
//     of those taken its first message is still read, and a validation answered;
//   - if maxOpening are taken, the oldest goes and the new one stays. A validation
//     needs a few round trips, so silent connections are always older. To push it
//     out somebody needs 64 new connections within that time, again and again, and
//     from at least four addresses;
//   - a connection that is passed on is never pushed out. Without a free web place
//     the new one is closed.
type places struct {
	sources *sourcelimit.Limit

	mu      sync.Mutex
	opening *list.List // of *place, the oldest first
	web     int
}

// place is one connection's. places.mu protects at and web.
type place struct {
	conn    net.Conn
	release func()        // gives its source's place back
	at      *list.Element // in opening, or nil
	web     bool
}

func newPlaces() *places {
	return &places{sources: sourcelimit.New(maxSource), opening: list.New()}
}

// enter gives conn a place and closes the oldest without a web place if there are
// too many. ok is false if conn's source has all of its own.
func (s *places) enter(conn net.Conn) (p *place, ok bool) {
	var client netip.Addr // zero, one source, if there is no address
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		client = a.AddrPort().Addr()
	}
	release, ok := s.sources.Take(client)
	if !ok {
		return nil, false
	}
	p = &place{conn: conn, release: release}
	s.mu.Lock()
	var oldest *place
	if s.opening.Len() == maxOpening {
		oldest = s.opening.Remove(s.opening.Front()).(*place)
		oldest.at = nil
	}
	p.at = s.opening.PushBack(p)
	s.mu.Unlock()
	if oldest != nil {
		_ = oldest.conn.Close()
	}
	return p, true
}

// toWeb changes p's place for a web place. It is false if none is free or p was
// pushed out.
func (s *places) toWeb(p *place) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.at == nil || s.web == maxWeb {
		return false
	}
	s.opening.Remove(p.at)
	s.web++
	p.at, p.web = nil, true
	return true
}

// leave gives p's place back, once, after its connection is closed.
func (s *places) leave(p *place) {
	s.mu.Lock()
	if p.at != nil {
		s.opening.Remove(p.at)
	}
	if p.web {
		s.web--
	}
	p.at, p.web = nil, false
	s.mu.Unlock()
	p.release()
}
