package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/pklnx/nuntius/internal/pki"
)

// MaxStatusBytes is the maximum status JSON body length.
const MaxStatusBytes = 4 << 10

// Status is an immutable applied-state receipt, never a generation-file read.
// Matching a target requires Ready AND the expected counter AND its digest.
type Status struct {
	Schema            int           `json:"schema"`
	Role              Role          `json:"role"`
	Ready             bool          `json:"ready"`
	AppliedGeneration *uint64       `json:"applied_generation"`
	MaterialSHA256    string        `json:"material_sha256"`
	RoutesSHA256      string        `json:"routes_sha256"`
	Trust             []StatusTrust `json:"trust"`
	RefusalCode       string        `json:"refusal_code"`
	// Mail is the way of mail to the filter: MailReady, or why mail waits. Empty
	// where there is no such way; the agent wants every member. At the edge gate it
	// does not change Ready: logins and the way to control do not need the filter.
	Mail string `json:"mail"`
}

// StatusTrust fingerprints one active anchor and its actually held list.
type StatusTrust struct {
	Anchor       string `json:"anchor"`
	AnchorSHA256 string `json:"anchor_sha256"`
	ListSHA256   string `json:"list_sha256"`
	Number       string `json:"number"`
}
type observation struct {
	status   Status
	material *material
}

func sha(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

// materialReceipt hashes public applied material in a canonical JSON frame.
// It deliberately never serializes a private key. A key is already proven to
// match the leaf before material is accepted. Held lists, not refused input,
// appear here when loading expired candidate lists retains previous state.
func materialReceipt(m *material) (string, []StatusTrust) {
	names := make([]pki.AnchorName, 0, len(m.anchors))
	for n := range m.anchors {
		names = append(names, n)
	}
	slices.Sort(names)
	trust := make([]StatusTrust, 0, len(names))
	for _, n := range names {
		r := StatusTrust{Anchor: string(n), AnchorSHA256: sha(m.anchors[n].Raw)}
		if l := m.lists[n]; l != nil {
			r.ListSHA256 = sha(l.Raw)
			r.Number = l.Number.String()
		}
		trust = append(trust, r)
	}
	var leaf string
	if m.leaf != nil {
		leaf = sha(m.leaf.Raw)
	}
	b, _ := json.Marshal(struct {
		Leaf  string        `json:"leaf_sha256"`
		Trust []StatusTrust `json:"trust"`
	}{leaf, trust})
	return sha(b), trust
}

// RouteDigest is the canonical digest of validated, port-sorted applied routes.
// The agent uses the same function after shared route validation.
func RouteDigest(routes []Route) string {
	r := slices.Clone(routes)
	slices.SortFunc(r, func(a, b Route) int { return int(a.Port) - int(b.Port) })
	if r == nil {
		r = []Route{}
	}
	b, _ := json.Marshal(r)
	return sha(b)
}

// observeLocked runs only after a complete listener transition, under g.mu.
// HTTP readers need neither that lock nor material files, so slow status users
// cannot hold up forwarding, expiry, revocation or a candidate bind.
func (g *Gate) observeLocked() {
	m := g.mat.Load()
	s := Status{Schema: 1, Role: g.cfg.Role, Trust: []StatusTrust{}, RefusalCode: "waiting"}
	if m != nil {
		n := m.gen
		s.AppliedGeneration = &n
		s.Ready = true
		s.RefusalCode = ""
		if hasBundle(g.cfg.Role) {
			s.MaterialSHA256, s.Trust = materialReceipt(m)
		} else {
			s.RoutesSHA256 = RouteDigest(m.routes)
		}
		switch {
		case m.filter == nil:
		case g.filter.lns == nil:
			s.Mail = "the listener for the filter is not open"
		case g.wayLost:
			s.Mail = NoFilterAnswers
		}
		for _, grp := range g.allGroups() {
			if grp == g.filter {
				continue
			}
			if len(grp.lns) != len(grp.addrs) {
				s.Ready = false
				s.RefusalCode = "not_listening"
			}
		}
	}
	if g.cfg.Role == RoleFilter {
		s.Mail = MailReady
		if !g.passed {
			s.Mail = "the filter has not refused the test virus"
		}
	}
	if g.refused {
		s.Ready = false
		s.RefusalCode = "target_refused"
	}
	if g.stopped {
		s.Ready = false
		s.RefusalCode = "stopped"
	}
	g.observed.Store(&observation{status: s, material: m})
}

// Status returns one coherent observation, checking time on every read even if
// the expiry timer has not yet run. No liveness-200 waiting response is ready.
func (g *Gate) Status() Status {
	o := g.observed.Load()
	if o == nil {
		return Status{Schema: 1, Role: g.cfg.Role, Trust: []StatusTrust{}, RefusalCode: "waiting"}
	}
	s := o.status
	s.Trust = slices.Clone(s.Trust)
	if s.AppliedGeneration != nil {
		n := *s.AppliedGeneration
		s.AppliedGeneration = &n
	}
	if m := o.material; m != nil && m.filter != nil && g.cfg.Role == RoleEdge {
		if why := m.filter.state(g.clock.Now()); why != MailReady || s.Mail == "" {
			s.Mail = why
		}
	}
	if m := o.material; m != nil && hasBundle(g.cfg.Role) {
		now := g.clock.Now()
		if !m.leafValid(now) {
			s.Ready = false
			s.RefusalCode = "expired"
		}
		for _, a := range requiredAnchors(g.cfg.Role) {
			if !m.listValid(a, now) {
				s.Ready = false
				s.RefusalCode = "expired"
			}
		}
	}
	return s
}

// StatusHandler answers with the gate's Status.
func (g *Gate) StatusHandler() http.Handler {
	return StatusHandler(func() any { return g.Status() })
}

// StatusHandler answers GET /status with status() as JSON, and nothing else. It
// has a separate two-request admission budget. The Unix server supplies the raw
// connection cap and absolute deadlines.
func StatusHandler(status func() any) http.Handler {
	active := make(chan struct{}, 2)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != "GET" || r.RequestURI != "/status" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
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
		b, err := json.Marshal(status())
		if err != nil || len(b) > MaxStatusBytes {
			http.Error(w, "status_refused", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	})
}
