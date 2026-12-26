package agentapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/proxyproto"
)

const headerLimit = 4096

var errTransport = errors.New("agent transport refused")

type connectionKey struct{}

// listener reserves capacity before Accept, including pre-header clients. There
// is no goroutine or parse allocation for connections still in the kernel queue.
type listener struct {
	net.Listener
	allowed []netip.Addr
	agent   bool
	slots   chan struct{}
	done    chan struct{}
	once    sync.Once
}

func (l *listener) Accept() (net.Conn, error) {
	for {
		select {
		case l.slots <- struct{}{}:
		case <-l.done:
			return nil, net.ErrClosed
		}
		c, err := l.Listener.Accept()
		if err != nil {
			<-l.slots
			return nil, err
		}
		peer, ok := c.RemoteAddr().(*net.TCPAddr)
		if !ok || !slices.Contains(l.allowed, peer.AddrPort().Addr().Unmap()) {
			_ = c.Close()
			<-l.slots
			continue
		}
		return &connection{Conn: c, release: func() { <-l.slots }, agent: l.agent, reader: bufio.NewReaderSize(c, headerLimit), first: true}, nil
	}
}
func (l *listener) Close() error { l.once.Do(func() { close(l.done) }); return l.Listener.Close() }

type connection struct {
	net.Conn
	release      func()
	closeOnce    sync.Once
	agent, first bool
	leaf         *x509.Certificate // immutable after the first HTTP bytes become visible
	reader       *bufio.Reader
	header       []byte
	body         int64
}

func (c *connection) Close() error { err := c.Conn.Close(); c.closeOnce.Do(c.release); return err }

func (c *connection) refuse() (int, error) { _ = c.Close(); return 0, errTransport }

// Read performs PROXY decoding in this connection's serving goroutine, never in
// the listener's accept loop. Its exact 4KiB HTTP framing cap also covers every
// keepalive request; net/http's extra 4KiB read-ahead cannot widen it. Chunked
// bodies are not part of this fixed, bounded API.
func (c *connection) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.first {
		c.first = false
		deadline := time.Now().Add(2 * time.Second)
		if c.agent {
			h, err := proxyproto.Decode(c.Conn, deadline)
			if err != nil {
				return c.refuse()
			}
			c.leaf, err = x509.ParseCertificate(h.LeafDER)
			if err != nil {
				return c.refuse()
			}
		}
		if err := c.SetReadDeadline(deadline); err != nil {
			return 0, err
		}
	}
	if len(c.header) > 0 {
		n := copy(p, c.header)
		c.header = c.header[n:]
		return n, nil
	}
	if c.body > 0 {
		if int64(len(p)) > c.body {
			p = p[:c.body]
		}
		n, err := c.reader.Read(p)
		c.body -= int64(n)
		return n, err
	}
	// The first byte may wait under the 15s keepalive deadline. Every remaining
	// header byte has one absolute two-second deadline, not a per-byte timeout.
	b, err := c.reader.ReadByte()
	if err != nil {
		return 0, err
	}
	if err = c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return 0, err
	}
	raw := make([]byte, 1, headerLimit)
	raw[0] = b
	for !bytes.HasSuffix(raw, []byte("\r\n\r\n")) {
		if len(raw) == headerLimit {
			return c.refuse()
		}
		b, err = c.reader.ReadByte()
		if err != nil {
			return 0, err
		}
		raw = append(raw, b)
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return c.refuse()
	}
	if len(req.TransferEncoding) != 0 || req.ContentLength < 0 || req.ContentLength > agentprotocol.MaxRequest {
		return c.refuse()
	}
	c.body = req.ContentLength
	c.header = raw
	n := copy(p, c.header)
	c.header = c.header[n:]
	return n, nil
}

// Serve runs one of the disjoint routes on an already bound real TCP listener.
// The peer addresses must be exact IPs of the control gate, never subnets.
func (s *Service) Serve(ctx context.Context, ln net.Listener, allowed []netip.Addr, agent bool) error {
	if len(allowed) == 0 || len(allowed) > 2 {
		return errors.New("agent listener requires control gate addresses")
	}
	for _, a := range allowed {
		if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.Is4In6() {
			return errors.New("invalid control gate address")
		}
	}
	slots := s.bootstrapSlots
	if agent {
		slots = s.agentSlots
	}
	l := &listener{Listener: ln, allowed: slices.Clone(allowed), agent: agent, slots: slots, done: make(chan struct{})}
	var sessions sync.WaitGroup
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handle(w, r, agent) }),
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, MaxHeaderBytes: headerLimit,
		ErrorLog: log.New(io.Discard, "", 0), // raw HTTP parser errors must not quote input
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connectionKey{}, c.(*connection))
		},
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnState: func(_ net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				sessions.Add(1)
			case http.StateClosed, http.StateHijacked:
				sessions.Done()
			}
		},
	}
	// The agent opens a connection for each request. On the join side, where
	// anybody in the mesh gets in, a connection then ends with its first answer.
	srv.SetKeepAlivesEnabled(agent)
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = srv.Close()
		case <-done:
		}
	}()
	err := srv.Serve(l)
	_ = srv.Close()
	sessions.Wait() // synchronous handlers finish signing/rollback before shutdown returns
	close(done)
	if ctx.Err() != nil || errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}
