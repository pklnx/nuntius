// Package gatehttp serves small HTTP APIs behind the control gate: it takes
// connections only from the gate's addresses, reads the certificate that the gate
// has verified from the PROXY header, and bounds places, sizes and times.
package gatehttp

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

	"github.com/pklnx/nuntius/internal/proxyproto"
)

const headerLimit = 4096

var errTransport = errors.New("transport behind the gate refused")

// Server is one API. Its fields do not change after Serve.
type Server struct {
	Handler http.HandlerFunc
	// Places holds the open connections. Several listeners can share it; each one
	// that waits for a connection holds a place too.
	Places chan struct{}
	// Proxy: the gate sends the client's certificate first (Peer).
	Proxy bool
	// KeepAlive: a connection can carry more than one request.
	KeepAlive bool
	// MaxBody is the longest body. A longer one ends the connection.
	MaxBody int64
	// ReadBuffer is the kernel's buffer for what a connection receives, which Linux
	// counts to the container; 0 lets it grow.
	ReadBuffer int
	// ReadTime is for reading a request, and Time for all of it: then the
	// request's context ends, and with it the connection.
	ReadTime, Time time.Duration
}

type connectionKey struct{}

// Peer is the certificate that the gate sent for the request's connection; nil
// without Server.Proxy.
func Peer(r *http.Request) *x509.Certificate {
	c, _ := r.Context().Value(connectionKey{}).(*connection)
	if c == nil {
		return nil
	}
	return c.leaf
}

// WithPeer is ctx with a connection of leaf, for tests of a handler.
func WithPeer(ctx context.Context, leaf *x509.Certificate) context.Context {
	return context.WithValue(ctx, connectionKey{}, &connection{leaf: leaf})
}

// Plain tells whether r is a request as these APIs take it: HTTP/1, a path
// without escapes, and a body of known length without an encoding.
func Plain(r *http.Request) bool {
	return r.ProtoMajor == 1 && !r.URL.IsAbs() && r.URL.RawPath == "" && r.Header.Get("Upgrade") == "" && r.Header.Get("Expect") == "" &&
		r.Header.Get("Content-Encoding") == "" && len(r.TransferEncoding) == 0 && (r.Method != http.MethodGet || r.ContentLength == 0)
}

// listener reserves capacity before Accept, including pre-header clients. There
// is no goroutine or parse allocation for connections still in the kernel queue.
type listener struct {
	net.Listener
	allowed []netip.Addr
	proxy   bool
	maxBody int64
	buffer  int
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
		if l.buffer != 0 {
			_ = c.(*net.TCPConn).SetReadBuffer(l.buffer)
		}
		return &connection{Conn: c, release: func() { <-l.slots }, proxy: l.proxy, maxBody: l.maxBody, reader: bufio.NewReaderSize(c, headerLimit), first: true}, nil
	}
}
func (l *listener) Close() error { l.once.Do(func() { close(l.done) }); return l.Listener.Close() }

type connection struct {
	net.Conn
	release      func()
	closeOnce    sync.Once
	proxy, first bool
	maxBody      int64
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
		if c.proxy {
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
	if len(req.TransferEncoding) != 0 || req.ContentLength < 0 || req.ContentLength > c.maxBody {
		return c.refuse()
	}
	c.body = req.ContentLength
	c.header = raw
	n := copy(p, c.header)
	c.header = c.header[n:]
	return n, nil
}

// Serve runs the API on an already bound real TCP listener. The peer addresses must
// be exact IPs of the control gate, never subnets.
func (s *Server) Serve(ctx context.Context, ln net.Listener, allowed []netip.Addr) error {
	if len(allowed) == 0 || len(allowed) > 2 {
		return errors.New("a listener behind the gate requires control gate addresses")
	}
	for _, a := range allowed {
		if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.Is4In6() {
			return errors.New("invalid control gate address")
		}
	}
	l := &listener{Listener: ln, allowed: slices.Clone(allowed), proxy: s.Proxy, maxBody: s.MaxBody, buffer: s.ReadBuffer, slots: s.Places, done: make(chan struct{})}
	var sessions sync.WaitGroup
	srv := &http.Server{
		Handler: http.HandlerFunc(s.handle),
		// Else net/http answers OPTIONS * itself, before any check.
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            2 * time.Second, ReadTimeout: s.ReadTime, IdleTimeout: 15 * time.Second, WriteTimeout: s.Time, MaxHeaderBytes: headerLimit,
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
	srv.SetKeepAlivesEnabled(s.KeepAlive)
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

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.Time)
	defer cancel()
	// It closes blocked reads and writes too; what the handler holds is released
	// only when it returns.
	c := ctx.Value(connectionKey{}).(*connection)
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	s.Handler(w, r.WithContext(ctx))
}
