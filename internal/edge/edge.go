// Package edge serves the private, bounded Dovecot authentication socket,
// the Postfix socketmaps, SMTP logins and sending limits, the loopback health endpoint and the agent's status
// socket of `nuntius edge`. It has no database client, no network
// listener beyond loopback health, and writes no credentials.
package edge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/password"
)

const (
	ioTimeout = 2 * time.Second
	// mapGroup is Postfix's supplementary group for the map, SASL and policy sockets.
	mapGroup = 2525
	// authGroup is the dedicated auth-socket group, shared only by the edge
	// Dovecot and nuntius-edge (not 61143, which owns Dovecot's key files).
	authGroup = 2526
)

// Config contains only local role paths and addresses, never a database URL.
// The SASL and the policy socket lie beside MapSocket (saslSocketName,
// policySocketName).
type Config struct {
	ReplicaDir   string
	IdentityFile string
	EdgeGateIP   string
	AuthSocket   string
	MapSocket    string
	StatusSocket string
	HealthListen string
}

// Options supplies the log, and the clock and readiness notification used by command
// tests. Ready means listeners exist, not that a valid publication has been applied.
type Options struct {
	Log   *slog.Logger // nil: slog.Default()
	Clock edgereplica.Clock
	Ready func(net.Addr)
	// AnyGroup is for tests alone: they run without the groups of the sockets,
	// so these get no group and theirs is not checked.
	AnyGroup bool
}

// socketPolicy is the owner-checked parent and socket mode of one listener.
// gid < 0 leaves the group unchecked and unchanged (owner-only sockets).
type socketPolicy struct {
	gid      int
	dirMode  uint32
	sockMode uint32
}

var (
	authPolicy   = socketPolicy{gid: authGroup, dirMode: 0o750, sockMode: 0o660}
	mapPolicy    = socketPolicy{gid: mapGroup, dirMode: 0o750, sockMode: 0o660}
	statusPolicy = socketPolicy{gid: -1, dirMode: 0o700, sockMode: 0o600}
)

func (c Config) validate() error {
	bad := errors.New("invalid edge configuration")
	ip, err := netip.ParseAddr(c.EdgeGateIP)
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.String() != c.EdgeGateIP {
		return bad
	}
	paths := []string{c.ReplicaDir, filepath.Dir(c.AuthSocket), filepath.Dir(c.MapSocket), filepath.Dir(c.StatusSocket)}
	for i, p := range paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return bad
		}
		for j, other := range paths {
			if i != j && (p == other || strings.HasPrefix(p, other+"/")) {
				return bad
			}
		}
	}
	if c.IdentityFile != filepath.Join(c.ReplicaDir, "identity.json") || filepath.Base(c.AuthSocket) != "auth.sock" || filepath.Base(c.MapSocket) != "maps.sock" || filepath.Base(c.StatusSocket) != "status.sock" {
		return bad
	}
	for _, path := range []string{c.AuthSocket, c.MapSocket, c.StatusSocket} {
		if filepath.Clean(path) != path {
			return bad
		}
	}
	address, err := netip.ParseAddrPort(c.HealthListen)
	if err != nil || !address.Addr().IsLoopback() {
		return bad
	}
	return nil
}

// identityState is what the identity wait last saw, for the status socket.
type identityState int32

const (
	identityWaiting identityState = iota
	identityRefused
	identityPinned
)

type service struct {
	loader   atomic.Pointer[edgereplica.Loader]
	identity atomic.Int32
	stopped  atomic.Bool
	clock    edgereplica.Clock
	counters counters
	gateIP   string
	// lifecycle guards closing; handlers counts auth handlers that may still
	// own crypto admission, so shutdown waits for their memory release.
	lifecycle sync.Mutex
	closing   bool
	handlers  sync.WaitGroup
	passwords *passwordAdmission
	requests  chan struct{}
	sasl      chan struct{}
	places    loginPlaces
	verify    func(string, []byte) (bool, error)
	nameKey   [32]byte // smtpName
	log       *slog.Logger
	started   time.Time // with the monotonic clock's reading: sending limits and bans need elapsed time
	sending   sending
	forwards  limited // by alias
	notices   limited // by first sender
	bans      bans
}

func newService(clock edgereplica.Clock, gateIP string) *service {
	if clock == nil {
		clock = edgereplica.SystemClock{}
	}
	s := &service{clock: clock, gateIP: gateIP, passwords: defaultPasswordAdmission(), requests: make(chan struct{}, maxAuthRequests), sasl: make(chan struct{}, maxSASLVerify), verify: password.Verify,
		log: slog.Default(), started: clock.Now(), sending: sending{mailboxes: map[string]*sender{}}, bans: newBans(),
		forwards: newLimited(forwardHour, forwardDay, forwardEdge), notices: newLimited(noticeHour, noticeEdge*24, noticeEdge)}
	_, _ = rand.Read(s.nameKey[:]) // never fails (crypto/rand)
	_, _ = rand.Read(s.bans.key[:])
	return s
}

// Run starts private IPC while identity/publication is absent. Health, every
// map and the status socket fail safely until a trusted identity and a signed
// complete replica load.
func Run(ctx context.Context, cfg Config, opt Options) error {
	ensureMemoryLimit()
	bind := privateListener
	if opt.AnyGroup {
		bind = func(path string, p socketPolicy) (net.Listener, error) {
			p.gid = -1
			return privateListener(path, p)
		}
	}
	return run(ctx, cfg, opt, bind)
}

func run(ctx context.Context, cfg Config, opt Options, bind func(string, socketPolicy) (net.Listener, error)) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := newService(opt.Clock, cfg.EdgeGateIP)
	if opt.Log != nil {
		s.log = opt.Log
	}
	auth, err := bind(cfg.AuthSocket, authPolicy)
	if err != nil {
		return err
	}
	defer func() { _ = auth.Close() }()
	maps, err := bind(cfg.MapSocket, mapPolicy)
	if err != nil {
		return err
	}
	defer func() { _ = maps.Close() }()
	sasl, err := siblingListener(maps, saslSocketName)
	if err != nil {
		return err
	}
	defer func() { _ = sasl.Close() }()
	policy, err := siblingListener(maps, policySocketName)
	if err != nil {
		return err
	}
	defer func() { _ = policy.Close() }()
	status, err := bind(cfg.StatusSocket, statusPolicy)
	if err != nil {
		return err
	}
	defer func() { _ = status.Close() }()
	health, err := net.Listen("tcp", cfg.HealthListen)
	if err != nil {
		return errors.New("edge health listener unavailable")
	}
	defer func() { _ = health.Close() }()
	healthServer := s.healthServer()
	statusServer := s.statusServer()
	authServer := s.authServer()
	results := make(chan error, 7)
	go func() { results <- authServer.Serve(s.authListener(auth)) }()
	go func() { results <- s.serveMaps(ctx, s.mapListener(maps)) }()
	go func() { results <- s.serveSASL(ctx, sasl) }()
	go func() { results <- s.servePolicy(ctx, policy) }()
	go func() { results <- healthServer.Serve(healthListener(health)) }()
	go func() { results <- statusServer.Serve(newStatusListener(status)) }()
	go func() { results <- s.load(ctx, cfg) }()
	if opt.Ready != nil {
		opt.Ready(health.Addr())
	}
	var failure error
	remaining := 7
	select {
	case <-ctx.Done():
	case failure = <-results:
		remaining--
	}
	s.stopped.Store(true)
	cancel()
	s.lifecycle.Lock()
	s.closing = true
	s.lifecycle.Unlock()
	_ = authServer.Close()
	_ = healthServer.Close()
	_ = maps.Close()
	_ = sasl.Close()
	_ = policy.Close()
	if l := s.loader.Load(); l != nil {
		l.Close()
	}
	_ = statusServer.Close()
	// HTTP Close does not wait for noncancelable verifications: admission
	// stays owned until their handlers finish, memory release included.
	s.handlers.Wait()
	for range remaining {
		<-results
	}
	if failure != nil && !errors.Is(failure, http.ErrServerClosed) && !errors.Is(failure, net.ErrClosed) {
		return errors.New("edge service stopped")
	}
	return nil
}

// mapListener bounds the map socket's accepted connections before Accept.
func (s *service) mapListener(l net.Listener) net.Listener {
	return limitListener(l, maxMapConnections)
}

// healthServer serves the loopback health endpoint with short deadlines.
func (s *service) healthServer() *http.Server {
	return &http.Server{Handler: http.HandlerFunc(s.healthHTTP), ReadHeaderTimeout: ioTimeout, ReadTimeout: ioTimeout, WriteTimeout: ioTimeout, IdleTimeout: ioTimeout, MaxHeaderBytes: 1024, ErrorLog: log.New(io.Discard, "", 0)}
}

// healthListener bounds the health endpoint's accepted connections.
func healthListener(l net.Listener) net.Listener { return limitListener(l, 8) }

func (s *service) healthHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/healthz" || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	h := edgereplica.Health{}
	if l := s.loader.Load(); l != nil {
		h = l.Health()
	}
	w.Header().Set("Content-Type", "application/json")
	if !h.Loaded || !h.StoreReady {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(h)
}

// load waits for the agent-written identity, then hands the replica directory
// to the loader's watcher. An absent identity is "waiting"; a present but
// unusable one is "identity_refused". Both are retried every ioTimeout, so
// provisioning after start needs no restart and no agent-health dependency.
func (s *service) load(ctx context.Context, cfg Config) error {
	for {
		data, err := readIdentityFile(cfg.IdentityFile)
		if err == nil {
			var identity struct {
				Deployment string `json:"deployment_id"`
				Server     int64  `json:"edge_server_id"`
			}
			if exactObject(data, "deployment_id", "edge_server_id") == nil && json.Unmarshal(data, &identity) == nil {
				l, err := edgereplica.NewLoader(edgereplica.Identity{DeploymentID: identity.Deployment, EdgeServerID: identity.Server, EdgeGateIP: cfg.EdgeGateIP}, s.clock)
				if err == nil {
					s.loader.Store(l)
					s.identity.Store(int32(identityPinned))
					defer l.Close()
					return l.Watch(ctx, cfg.ReplicaDir)
				}
			}
			s.identity.Store(int32(identityRefused))
		} else if errors.Is(err, errIdentityAbsent) {
			s.identity.Store(int32(identityWaiting))
		} else {
			s.identity.Store(int32(identityRefused))
		}
		tick := make(chan struct{}, 1)
		timer := s.clock.AfterFunc(ioTimeout, func() { tick <- struct{}{} })
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-tick:
		}
	}
}

// exactObject validates a closed, flat JSON object before decoding fields;
// encoding/json alone would accept duplicate fields and case-insensitive names.
func exactObject(data []byte, fields ...string) error {
	bad := errors.New("invalid local object")
	if !utf8.Valid(data) {
		return bad
	}
	d := json.NewDecoder(bytes.NewReader(data))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return bad
	}
	seen := make(map[string]bool, len(fields))
	for d.More() {
		token, err = d.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return bad
		}
		allowed := false
		for _, field := range fields {
			if name == field {
				allowed = true
			}
		}
		if !allowed {
			return bad
		}
		seen[name] = true
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(value, []byte("null")) {
			return bad
		}
	}
	if _, err = d.Token(); err != nil || len(seen) != len(fields) {
		return bad
	}
	if d.Decode(new(any)) != io.EOF {
		return bad
	}
	return nil
}

// boundListener reserves admission BEFORE Accept, so partial frames and idle
// clients cannot allocate unbounded server goroutines. Overflow stays only in
// the kernel's finite listen backlog until a currently accepted socket closes.
type boundListener struct {
	net.Listener
	slots chan struct{}
	done  chan struct{}
	once  sync.Once
}

func limitListener(l net.Listener, maximum int) *boundListener {
	return &boundListener{Listener: l, slots: make(chan struct{}, maximum), done: make(chan struct{})}
}
func (l *boundListener) Accept() (net.Conn, error) {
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
	return &boundedConn{Conn: c, release: func() { <-l.slots }}, nil
}
func (l *boundListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type boundedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *boundedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
