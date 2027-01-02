// Package acmeresponder is the process on an edge's public port 443
// (`nuntius front`, the service edge-front). It answers the CA's TLS-ALPN-01
// validations (RFC 8737), and it is the front of the web pages.
//
// Of each connection it reads only the first message of TLS, the ClientHello
// (hello.go). A validation with a waiting challenge for its name is answered
// here. Every other connection with a name is passed on unopened to the next hop
// (pass.go); without one it is closed, like everything else. places.go says how
// many connections there can be, and which one goes when there are too many.
//
// Once a second it looks at a read-only volume, where the agent puts the
// challenge. With the profile acme alone the port is open only while a valid
// challenge is there and before its deadline, and nothing is passed on. With the
// profile front it is always open. The process holds no key but the challenge's,
// which is worth nothing after the validation.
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
)

const (
	// MaxOpen is how long one challenge can keep the port open. Control gives a
	// challenge one hour; a host clock that is behind must not extend that.
	MaxOpen = time.Hour
	// connTimeout bounds a connection until it is passed on: its first message,
	// and the answer to a validation.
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
	// Next connects to the next hop for a connection of client that is passed
	// on. It may send something of its own first, such as the client's address.
	// The command does not set it yet (pklnx/nuntius#220, part E2): without it
	// such a connection is closed.
	Next func(ctx context.Context, client netip.AddrPort) (net.Conn, error)
}

// challenge is one accepted challenge.
type challenge struct {
	*publictls.Challenge
	id              string
	expires, loaded time.Time
	certs           map[string]*tls.Certificate
}

// certificate is the answer to a client's first message, or nil if that is no
// validation of this challenge. NextProtos of crypto/tls alone would not do: Go
// also serves a client without ALPN, and one that offers other protocols beside
// acme-tls/1.
func (c *challenge) certificate(h hello, now time.Time) *tls.Certificate {
	if c == nil || len(h.protocols) != 1 || h.protocols[0] != publictls.ACMEProtocol || !c.valid(now) {
		return nil
	}
	return c.certs[strings.ToLower(h.name)]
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

	// open is the challenge that is answered now: held while it is valid.
	open atomic.Pointer[challenge]

	status                    atomic.Pointer[Status]
	answered, passed, refused atomic.Uint64
	places                    *places
	timeout, idle             time.Duration // connTimeout and idleTimeout, except in a test
	wg                        sync.WaitGroup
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
			return (&net.ListenConfig{Control: boundBuffers}).Listen(ctx, "tcp", address)
		}
	}
	r := &Responder{cfg: cfg, opt: opt, places: newPlaces(), timeout: connTimeout, idle: idleTimeout}
	r.status.Store(&Status{Schema: StatusSchema, RefusalCode: RefusalWaiting})
	return r, nil
}

// Status is what the last look found.
func (r *Responder) Status() Status {
	s := *r.status.Load()
	s.Counters = Counters{Answered: r.answered.Load(), Passed: r.passed.Load(), Refused: r.refused.Load()}
	return s
}

// Run serves the port until ctx ends. It fails only if the status socket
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

// look brings the challenge that is answered and the port in line with the volume
// and the clock.
func (r *Responder) look(ctx context.Context) {
	before := r.held
	refusal := r.read()
	valid := r.held != nil && r.held.valid(r.opt.Now())
	if valid {
		r.open.Store(r.held)
	} else {
		r.open.Store(nil)
	}
	if r.held != nil && !valid {
		refusal = RefusalExpired
	}
	if !r.cfg.Front && (!valid || r.held != before) {
		r.shut()
	}
	if r.stop == nil && (r.cfg.Front || valid) {
		if err := r.listen(ctx); err != nil {
			refusal = RefusalNotListening
		} else if r.cfg.Front {
			r.opt.Log.Info("front: port 443 is open")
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
	s := &Status{Schema: StatusSchema, Listening: refusal == "", RefusalCode: refusal}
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
	for _, l := range open {
		r.wg.Add(1)
		go r.accept(ctx, l)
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

// accept takes every connection at once. None waits in the kernel's queue, where
// one source could stand before others.
func (r *Responder) accept(ctx context.Context, l net.Listener) {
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
		// Who is refused leaves nothing in the kernel, where no place counts it.
		setLinger(conn, 0)
		p, ok := r.places.enter(conn)
		if !ok {
			_ = conn.Close()
			r.refused.Add(1)
			continue
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer r.places.leave(p)
			if !r.serve(ctx, p) {
				r.refused.Add(1)
			}
		}()
	}
}

// serve reads the first message, answers it or passes the connection on, and
// closes it. It sends nothing before it has decided, and nothing to a client that
// it refuses: ok is false for those.
func (r *Responder) serve(ctx context.Context, p *place) (ok bool) {
	defer func() { _ = p.conn.Close() }()
	defer context.AfterFunc(ctx, func() { _ = p.conn.Close() })()
	_ = p.conn.SetDeadline(time.Now().Add(r.timeout))
	h, first, err := readHello(p.conn)
	if err != nil {
		return false
	}
	if cert := r.open.Load().certificate(h, r.opt.Now()); cert != nil {
		return r.answer(&replay{Conn: p.conn, first: first}, cert)
	}
	if h.name == "" || !r.cfg.Front || r.opt.Next == nil || !r.places.toWeb(p) {
		return false
	}
	return r.pass(ctx, p.conn, first)
}

// answer does the handshake of a validation. No application data is read.
func (r *Responder) answer(conn *replay, cert *tls.Certificate) bool {
	t := tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{publictls.ACMEProtocol}, Certificates: []tls.Certificate{*cert}, SessionTicketsDisabled: true})
	if t.Handshake() != nil {
		return false
	}
	r.answered.Add(1)
	setLinger(conn.Conn, -1) // the CA gets a proper end, a few bytes
	_ = t.Close()
	return true
}
