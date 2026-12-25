// Package acmeresponder answers the CA's TLS-ALPN-01 validations (RFC 8737) on
// an edge's public port 443 (`nuntius acme-responder`, the service edge-acme).
//
// Once a second it looks at a read-only volume that the agent writes. The port
// is open only while a valid challenge is there and before its deadline. A
// connection gets a certificate only if it offers exactly the protocol
// acme-tls/1 and a name that has a challenge; it is closed after the handshake,
// and no application data is read. The process holds no key but the
// challenge's, which is worth nothing after the validation.
package acmeresponder

import (
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/privatefile"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/sourcelimit"
)

const (
	// MaxOpen is how long one challenge can keep the port open. Control gives a
	// challenge one hour; a host clock that is behind must not extend that.
	MaxOpen = time.Hour
	// maxConns and connTimeout bound all connections together and each one.
	maxConns = 64
	// maxSource of them are for one client address (IPv6: one /64) at most. One
	// validation server can ask for all ten names of a certificate at once.
	maxSource   = 16
	connTimeout = 5 * time.Second
	// lookEvery is how often the volume and the deadline are looked at.
	lookEvery = time.Second
)

// Options are the responder's dependencies; tests replace them.
type Options struct {
	Log *slog.Logger
	// Now is the clock.
	Now func() time.Time
	// Looks makes the responder look at the volume (a ticker by default).
	Looks <-chan time.Time
	// Listen opens one TCP listener.
	Listen func(ctx context.Context, address string) (net.Listener, error)
}

// challenge is one accepted challenge.
type challenge struct {
	*publictls.Challenge
	id              string
	expires, loaded time.Time
	certs           map[string]*tls.Certificate
}

func (c *challenge) valid(now time.Time) bool {
	return now.Before(c.expires) && now.Before(c.loaded.Add(MaxOpen))
}

// Responder is one running responder. Only Run's goroutine touches the fields
// without a type of their own for concurrent use.
type Responder struct {
	cfg Config
	opt Options

	// generation is the one that held was read from; 0 reads the volume again.
	generation uint64
	held       *challenge
	// stop closes the open listeners and their connections; nil while closed.
	stop func()

	status            atomic.Pointer[Status]
	answered, refused atomic.Uint64
	slots             chan struct{}
	sources           *sourcelimit.Limit
	timeout           time.Duration // connTimeout, except in a test
	wg                sync.WaitGroup
}

// New checks cfg and returns a responder that Run starts.
func New(cfg Config, opt Options) (*Responder, error) {
	if err := cfg.Check(); err != nil {
		return nil, err
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Listen == nil {
		opt.Listen = func(ctx context.Context, address string) (net.Listener, error) {
			return new(net.ListenConfig).Listen(ctx, "tcp", address)
		}
	}
	r := &Responder{cfg: cfg, opt: opt, slots: make(chan struct{}, maxConns), sources: sourcelimit.New(maxSource), timeout: connTimeout}
	r.status.Store(&Status{Schema: StatusSchema, RefusalCode: RefusalWaiting})
	return r, nil
}

// Status is what the last look found.
func (r *Responder) Status() Status {
	s := *r.status.Load()
	s.Counters = Counters{Answered: r.answered.Load(), Refused: r.refused.Load()}
	return s
}

// Run answers validations until ctx ends. It fails only if the status socket
// cannot be served.
func (r *Responder) Run(ctx context.Context) error {
	stopStatus, err := gate.ListenStatus(r.cfg.StatusDir, gate.StatusHandler(func() any { return r.Status() }), &r.wg)
	if err != nil {
		return errors.New("ACME responder: " + err.Error())
	}
	looks := r.opt.Looks
	if looks == nil {
		t := time.NewTicker(lookEvery)
		defer t.Stop()
		looks = t.C
	}
	r.look(ctx)
	for {
		select {
		case <-ctx.Done():
			r.shut()
			r.observe(RefusalStopped)
			stopStatus()
			r.wg.Wait()
			return nil
		case <-looks:
			r.look(ctx)
		}
	}
}

// look brings the port in line with the volume and the clock.
func (r *Responder) look(ctx context.Context) {
	before := r.held
	refusal := r.read()
	if r.held != before {
		r.shut()
	}
	switch {
	case r.held == nil:
	case !r.held.valid(r.opt.Now()):
		r.shut()
		refusal = RefusalExpired
	case r.stop == nil:
		if err := r.listen(ctx); err != nil {
			refusal = RefusalNotListening
		}
	}
	r.observe(refusal)
}

// read sets held to the volume's challenge, or to nil with the reason. A new
// generation with the challenge already held keeps it, and its age.
func (r *Responder) read() (refusal string) {
	generation, b, err := readVolume(r.cfg.Dir, r.generation)
	if err == nil && b == nil {
		return "" // nothing new
	}
	r.generation = 0
	if err != nil {
		r.held = nil
		if errors.Is(err, fs.ErrNotExist) {
			return RefusalWaiting
		}
		return RefusalChallenge
	}
	c, certs, err := publictls.DecodeChallenge(b)
	if err != nil {
		r.held = nil
		return RefusalChallenge
	}
	r.generation = generation
	if id := c.ID(); r.held == nil || r.held.id != id {
		expires, _ := time.Parse(time.RFC3339, c.Expires) // checked by DecodeChallenge
		r.held = &challenge{Challenge: c, id: id, expires: expires, loaded: r.opt.Now(), certs: certs}
	}
	return ""
}

// readVolume reads the challenge file if the generation is not known. The error
// is fs.ErrNotExist if either file is missing: then there is no challenge.
func readVolume(dir string, known uint64) (uint64, []byte, error) {
	d, err := privatefile.Open(dir)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = d.Close() }()
	generation, err := gatebundle.ReadCounter(d)
	if err != nil {
		return 0, nil, err
	}
	if generation == known {
		return generation, nil, nil
	}
	b, err := d.Read(publictls.ChallengeFile, publictls.MaxChallengeFile, 0o400)
	return generation, b, err
}

// observe publishes the state and logs a change of it.
func (r *Responder) observe(refusal string) {
	s := &Status{Schema: StatusSchema, Listening: r.stop != nil, RefusalCode: refusal}
	if r.held != nil {
		s.Epoch, s.ChallengeID, s.ExpiresAt = r.held.Epoch, r.held.id, r.held.Expires
	}
	if old := r.status.Swap(s); *old == *s {
		return
	}
	level := slog.LevelInfo
	if refusal == RefusalChallenge || refusal == RefusalExpired || refusal == RefusalNotListening {
		level = slog.LevelWarn
	}
	r.opt.Log.Log(context.Background(), level, "ACME responder", "listening", s.Listening, "epoch", s.Epoch, "expires", s.ExpiresAt, "reason", refusal)
}

// listen opens the port on every address, or on none.
func (r *Responder) listen(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var open []net.Listener
	stop := func() {
		for _, l := range open {
			_ = l.Close()
		}
		cancel()
	}
	for _, a := range r.cfg.Listen {
		l, err := r.opt.Listen(ctx, netip.AddrPortFrom(a, Port).String())
		if err != nil {
			stop()
			return err
		}
		open = append(open, l)
	}
	config := r.tlsConfig(r.held)
	for _, l := range open {
		r.wg.Add(1)
		go r.accept(ctx, l, config)
	}
	r.stop = stop
	return nil
}

// shut closes the port and every open connection.
func (r *Responder) shut() {
	if r.stop != nil {
		r.stop()
		r.stop = nil
	}
}

// accept takes every connection at once and closes the ones without a place.
// None waits in the kernel's queue, where one source could stand before others.
func (r *Responder) accept(ctx context.Context, l net.Listener, config *tls.Config) {
	defer r.wg.Done()
	for {
		conn, err := l.Accept()
		if err != nil {
			// Out of descriptors or memory for a moment, or closed.
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
				continue
			}
		}
		leave, ok := r.place(conn)
		if !ok {
			_ = conn.Close()
			r.refused.Add(1)
			continue
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer leave()
			r.serve(ctx, conn, config)
		}()
	}
}

// place takes a place for conn, of all and of its source's.
func (r *Responder) place(conn net.Conn) (leave func(), ok bool) {
	var client netip.Addr // zero, one source, if there is no address
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		client = a.AddrPort().Addr()
	}
	leaveSource, ok := r.sources.Take(client)
	if !ok {
		return nil, false
	}
	select {
	case r.slots <- struct{}{}:
		return func() { <-r.slots; leaveSource() }, true
	default:
		leaveSource()
		return nil, false
	}
}

// serve does the handshake and closes the connection.
func (r *Responder) serve(ctx context.Context, conn net.Conn, config *tls.Config) {
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	t := tls.Server(conn, config)
	if t.HandshakeContext(ctx) != nil {
		r.refused.Add(1)
		return
	}
	r.answered.Add(1)
	_ = t.Close()
}

var errNotAValidation = errors.New("not a TLS-ALPN-01 validation of an open challenge")

// tlsConfig refuses in GetConfigForClient, before any certificate is chosen.
// NextProtos alone would not do: Go also serves a client without ALPN, and one
// that offers other protocols beside acme-tls/1.
func (r *Responder) tlsConfig(c *challenge) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		cert := c.certs[strings.ToLower(h.ServerName)]
		if len(h.SupportedProtos) != 1 || h.SupportedProtos[0] != publictls.ACMEProtocol || cert == nil || !c.valid(r.opt.Now()) {
			return nil, errNotAValidation
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{publictls.ACMEProtocol}, Certificates: []tls.Certificate{*cert}, SessionTicketsDisabled: true}, nil
	}}
}
