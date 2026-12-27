package edge

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/banlist"
)

// Status socket bounds (gate-style admission, edge-service.md "Status socket").
const (
	maxStatusConnections = 4
	maxStatusRequests    = 2
	statusDeadline       = 2 * time.Second
)

// MaxStatusBytes bounds the status answer; the agent's reader uses it too.
const MaxStatusBytes = 4 << 10

// Refusal codes of status schema 1, and its number.
const (
	RefusalWaiting           = "waiting"
	RefusalIdentityRefused   = "identity_refused"
	RefusalCandidateRefused  = "candidate_refused"
	RefusalExpired           = "expired"
	RefusalStopped           = "stopped"
	StatusSchema             = 1
	statusDeadlineTimeLayout = time.RFC3339
)

// Status is schema 1, exactly these fields. It carries no credentials,
// routes or user data. A refused candidate keeps the applied generation and
// digest and only sets Ready=false and RefusalCode.
type Status struct {
	Schema            int      `json:"schema"`
	Ready             bool     `json:"ready"`
	AppliedGeneration *uint64  `json:"applied_generation"`
	ReplicaSHA256     string   `json:"replica_sha256"`
	RefusalCode       string   `json:"refusal_code"`
	StoreDeadline     string   `json:"store_deadline"`
	Counters          Counters `json:"counters"`
}

// Counters is the closed key set of schema 1. Every key is always present.
// They count events of the auth socket only: never a user, password,
// payload or route (edge-service.md, "Status socket").
type Counters struct {
	AuthRequests      uint64 `json:"auth_requests"`
	AuthOK            uint64 `json:"auth_ok"`
	AuthFailed        uint64 `json:"auth_failed"`
	AuthTempfail      uint64 `json:"auth_tempfail"`
	ClosesClientFirst uint64 `json:"closes_client_first"`
	ClosesServerIdle  uint64 `json:"closes_server_idle"`
	QueueFull         uint64 `json:"queue_full"`
}

// status builds one observation and checks time on every read (Receipt
// latches the store deadline even if its timer has not run yet). Precedence:
// stopped, identity_refused, candidate_refused, expired, waiting.
func (s *service) status() Status {
	st := Status{Schema: StatusSchema, Counters: s.counters.snapshot()}
	l := s.loader.Load()
	switch {
	case s.stopped.Load():
		st.RefusalCode = RefusalStopped
	case l == nil && identityState(s.identity.Load()) == identityRefused:
		st.RefusalCode = RefusalIdentityRefused
	case l == nil:
		st.RefusalCode = RefusalWaiting
	}
	if l == nil {
		return st
	}
	r := l.Receipt()
	if r.Loaded {
		g := r.Generation
		st.AppliedGeneration = &g
		st.ReplicaSHA256 = hex.EncodeToString(r.SHA256[:])
		st.StoreDeadline = r.StoreDeadline.UTC().Format(statusDeadlineTimeLayout)
	}
	if st.RefusalCode != "" {
		return st
	}
	switch {
	case r.Refused:
		st.RefusalCode = RefusalCandidateRefused
	case !r.Loaded:
		st.RefusalCode = RefusalWaiting
	case r.Expired:
		st.RefusalCode = RefusalExpired
	case !r.StoreReady:
		st.RefusalCode = RefusalWaiting
	default:
		st.Ready = true
	}
	return st
}

// statusHandler serves GET /status, GET /bans and PUT /bans, with its own
// two-request budget. The listener supplies the raw connection cap and the absolute deadline.
func (s *service) statusHandler() http.Handler {
	active := make(chan struct{}, maxStatusRequests)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		get := r.Method == http.MethodGet && r.ContentLength == 0 && (r.RequestURI == "/status" || r.RequestURI == "/bans")
		put := r.Method == http.MethodPut && r.RequestURI == "/bans" && r.ContentLength > 0 && r.ContentLength <= banlist.MaxListBytes
		if (!get && !put) || len(r.TransferEncoding) != 0 {
			http.Error(w, "request_refused", http.StatusBadRequest)
			return
		}
		select {
		case active <- struct{}{}:
			defer func() { <-active }()
		default:
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if put && s.putBans(r.Body) != nil {
			http.Error(w, "request_refused", http.StatusBadRequest)
			return
		}
		var answer any = s.status()
		limit := MaxStatusBytes
		switch {
		case put:
			answer = struct {
				Version int `json:"version"`
			}{banlist.Version}
		case r.RequestURI == "/bans":
			answer, limit = s.bans.reports(s.elapsed()), banlist.MaxReportBytes
		}
		b, err := json.Marshal(answer)
		if err != nil || len(b) > limit {
			http.Error(w, "status_refused", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	})
}

// putBans takes the list that the agent brings from control. One that is not
// complete or not in the right form changes nothing.
func (s *service) putBans(body io.Reader) error {
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	var l banlist.List
	if err := dec.Decode(&l); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return banlist.ErrInvalid
	}
	return s.bans.replace(l, s.elapsed())
}

func (s *service) statusServer() *http.Server {
	srv := &http.Server{Handler: s.statusHandler(), ReadHeaderTimeout: time.Second, ReadTimeout: statusDeadline, WriteTimeout: statusDeadline, MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	srv.SetKeepAlivesEnabled(false)
	return srv
}

// statusListener caps raw accepted connections before any HTTP parsing and
// gives each an absolute deadline that later deadline calls cannot extend.
// A connection beyond the cap is closed at once, as on the gate status socket.
type statusListener struct {
	net.Listener
	slots chan struct{}
}

func newStatusListener(ln net.Listener) *statusListener {
	return &statusListener{Listener: ln, slots: make(chan struct{}, maxStatusConnections)}
}

type statusConn struct {
	net.Conn
	until   time.Time
	release func()
	once    sync.Once
}

func (c *statusConn) Close() error                       { err := c.Conn.Close(); c.once.Do(c.release); return err }
func (c *statusConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(c.bound(t)) }
func (c *statusConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(c.bound(t)) }
func (c *statusConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(c.bound(t)) }
func (c *statusConn) bound(t time.Time) time.Time {
	if t.IsZero() || t.After(c.until) {
		return c.until
	}
	return t
}
func (l *statusListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			sc := &statusConn{Conn: c, until: time.Now().Add(statusDeadline), release: func() { <-l.slots }}
			if err := sc.SetDeadline(sc.until); err != nil {
				_ = sc.Close()
				continue
			}
			return sc, nil
		default:
			_ = c.Close()
		}
	}
}
