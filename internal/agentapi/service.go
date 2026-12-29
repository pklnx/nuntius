// Package agentapi serves authenticated desired state behind the control gate.
// A truthful healthy report of a store server makes its joining store active
// (activate.go). It performs no agent installation or password transfer.
package agentapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

var (
	errForbidden  = errors.New("forbidden")
	errBusy       = errors.New("busy")
	errChanged    = errors.New("generation_changed")
	errIncomplete = errors.New("configuration_incomplete")
)

// Service owns admission across both families and all listeners. Store must be
// the dedicated four-connection HTTP pool, not health's or the publisher's.
type Service struct {
	Store                      *store.Store
	Keyring                    *secrets.Keyring
	Release                    string
	Now                        func() time.Time
	Log                        *slog.Logger  // nil logs nothing
	activateLimit              time.Duration // bounds one activation; New sets activationLimit
	activation                 activationHooks
	afterSelect                func() // test-only barrier after authorization releases its DB transaction
	small, large, db, joins    chan struct{}
	lists                      chan struct{} // the join side's reads, which never take small
	agentSlots, bootstrapSlots chan struct{}
	mu                         sync.Mutex
	rendering                  map[int64]bool
	limitWarned                map[string]time.Time  // last WARN of dueWarning
	releases                   map[int64]releaseNote // last recorded, so that not every request writes
}

// New creates one admission domain for every listener of this control process.
func New(st *store.Store, kr *secrets.Keyring, release string) (*Service, error) {
	if st == nil || len(agentprotocol.Compatible(release)) == 0 {
		return nil, errors.New("unsupported control release")
	}
	return &Service{Store: st, Keyring: kr, Release: release, activateLimit: activationLimit, agentSlots: make(chan struct{}, 32), bootstrapSlots: make(chan struct{}, 8), small: make(chan struct{}, 4), large: make(chan struct{}, 2), db: make(chan struct{}, 4), joins: make(chan struct{}, 1), lists: make(chan struct{}, 1), rendering: map[int64]bool{}, limitWarned: map[string]time.Time{}, releases: map[int64]releaseNote{}}, nil
}
func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}
func take(c chan struct{}) bool {
	select {
	case c <- struct{}{}:
		return true
	default:
		return false
	}
}
func drop(c chan struct{}) { <-c }
func (s *Service) claim(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rendering[id] {
		return false
	}
	s.rendering[id] = true
	return true
}

// admit takes the one place of the peer's server and then lanes, or answers busy.
// So one server never holds more than one place of a lane that all share. The
// gate has verified the certificate that names the server; the request's own
// authorization still follows. A handler reads the request's body before it.
func (s *Service) admit(w http.ResponseWriter, r *http.Request, lanes ...chan struct{}) (leave func(), ok bool) {
	id, known := pki.ClientServerID(peer(r))
	if !known {
		failure(w, errForbidden)
		return nil, false
	}
	if !s.claim(id) {
		failure(w, errBusy)
		return nil, false
	}
	taken := 0
	leave = func() {
		for _, l := range lanes[:taken] {
			drop(l)
		}
		s.release(id)
	}
	for _, l := range lanes {
		if !take(l) {
			leave()
			failure(w, errBusy)
			return nil, false
		}
		taken++
	}
	return leave, true
}
func (s *Service) release(id int64) { s.mu.Lock(); defer s.mu.Unlock(); delete(s.rendering, id) }
func fixed(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"error":"`+code+`"}`+"\n")
}
func failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errForbidden):
		fixed(w, 403, "forbidden")
	case errors.Is(err, errBusy):
		fixed(w, 503, "busy")
	case errors.Is(err, errChanged), errors.Is(err, store.ErrRefused):
		fixed(w, 409, "generation_changed")
	case errors.Is(err, errIncomplete), errors.Is(err, desiredstate.ErrConfiguration):
		fixed(w, 503, "configuration_incomplete")
	default:
		fixed(w, 503, "not_ready")
	}
}
func (s *Service) handle(w http.ResponseWriter, r *http.Request, agent bool) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	c, _ := ctx.Value(connectionKey{}).(*connection)
	if c == nil {
		fixed(w, 403, "forbidden")
		return
	}
	// A deadline closes blocked writes too; admission is released only when the
	// actual handler (including signing or transaction rollback) returns.
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	w.Header().Set("Cache-Control", "no-store")
	if r.ProtoMajor != 1 || r.URL.IsAbs() || r.URL.RawPath != "" || r.Header.Get("Upgrade") != "" || r.Header.Get("Expect") != "" || r.Header.Get("Content-Encoding") != "" || len(r.TransferEncoding) != 0 {
		fixed(w, 400, "invalid_request")
		return
	}
	if r.Method == http.MethodGet && r.ContentLength != 0 {
		fixed(w, 400, "invalid_request")
		return
	}
	if s.Keyring == nil {
		fixed(w, 503, "not_ready")
		return
	}
	if agent {
		if !agentprotocol.Supports(s.Release, r.Header.Get(agentprotocol.ReleaseHeader), r.Header.Get(agentprotocol.SchemaHeader)) || len(r.Header.Values(agentprotocol.ReleaseHeader)) != 1 || len(r.Header.Values(agentprotocol.SchemaHeader)) != 1 {
			s.recordRefused(r)
			fixed(w, 426, "incompatible_release")
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/agent/v1/manifest" && r.URL.RawQuery == "":
			s.read(w, r, "")
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/agent/v1/bundles/"):
			s.read(w, r, strings.TrimPrefix(r.URL.Path, "/agent/v1/bundles/"))
		case r.Method == http.MethodPost && r.URL.Path == "/agent/v1/certificates" && r.URL.RawQuery == "":
			s.certificate(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/agent/v1/status" && r.URL.RawQuery == "":
			s.status(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/agent/v1/tls" && r.URL.RawQuery == "":
			s.publicTLS(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/agent/v1/tls-status" && r.URL.RawQuery == "":
			s.publicTLSStatus(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/agent/v1/bans" && r.URL.RawQuery == "":
			s.bans(w, r)
		default:
			fixed(w, 404, "not_found")
		}
	} else {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/join/v1/lists":
			s.readLists(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/join/v1/redeem" && r.URL.RawQuery == "":
			s.redeem(w, r)
		default:
			fixed(w, 404, "not_found")
		}
	}
}
func body(r *http.Request, v any) error {
	typ, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" || len(params) != 0 || len(r.Header.Values("Content-Type")) != 1 || r.ContentLength <= 0 || r.ContentLength > agentprotocol.MaxRequest {
		return agentprotocol.ErrInvalid
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, agentprotocol.MaxRequest+1))
	if err != nil || int64(len(b)) != r.ContentLength {
		return agentprotocol.ErrInvalid
	}
	return agentprotocol.Decode(b, v)
}
func jsonBytes(v any, limit int) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil || len(b) > limit {
		return nil, store.ErrDesiredStateUnavailable
	}
	return b, nil
}
func output(w http.ResponseWriter, r *http.Request, b []byte, etag bool) {
	tag := ""
	if etag {
		sum := sha256.Sum256(b)
		tag = `"` + hex.EncodeToString(sum[:]) + `"`
	}
	if !unchanged(w, r, tag) {
		write(w, b)
	}
}

// unchanged answers a conditional request that already has tag. An empty tag is
// none.
func unchanged(w http.ResponseWriter, r *http.Request, tag string) bool {
	if tag == "" {
		return false
	}
	w.Header().Set("ETag", tag)
	if r.Header.Get("If-None-Match") != tag {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNotModified)
	return true
}
func write(w http.ResponseWriter, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(200)
	_, _ = io.CopyN(w, bytes.NewReader(b), int64(len(b)))
}
func (s *Service) transaction(ctx context.Context, fn func(context.Context, *store.AgentTx) error) error {
	if !take(s.db) {
		return errBusy
	}
	defer drop(s.db)
	return s.Store.AgentTransaction(ctx, fn)
}
func (s *Service) verify(ctx context.Context, tx *store.PKITx, leaf *x509.Certificate) (int64, error) {
	if leaf == nil {
		return 0, errForbidden
	}
	lists, err := tx.AgentCRLs(ctx)
	if err != nil {
		return 0, err
	}
	a := s.Keyring.Anchor(pki.AnchorAgent)
	if a == nil {
		return 0, errForbidden
	}
	for _, l := range lists {
		if l.Anchor == string(pki.AnchorAgent) {
			crl, e := pki.VerifyCRL(l.DER, a.Cert, nil, s.now())
			if e != nil {
				return 0, errForbidden
			}
			id, e := pki.VerifyClient([]*x509.Certificate{leaf}, a.Cert, []pki.Purpose{pki.PurposeAgent}, crl, s.now())
			if e != nil {
				return 0, errForbidden
			}
			return id.ServerID, nil
		}
	}
	return 0, errForbidden
}
func (s *Service) authorize(ctx context.Context, tx *store.PKITx, leaf *x509.Certificate) (store.Server, error) {
	id, err := s.verify(ctx, tx, leaf)
	if err != nil {
		return store.Server{}, err
	}
	sv, err := tx.LockServerID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.Server{}, errForbidden
	}
	if err != nil {
		return store.Server{}, err
	}
	// READ COMMITTED rereads the current list after the row lock. A completed
	// removal or role change cannot be hidden by the first authentication read.
	id, err = s.verify(ctx, tx, leaf)
	if err != nil || id != sv.ID || sv.JoinedAt == nil || sv.RemovedAt != nil {
		return store.Server{}, errForbidden
	}
	return sv, nil
}
func peer(r *http.Request) *x509.Certificate {
	c, _ := r.Context().Value(connectionKey{}).(*connection)
	if c == nil {
		return nil
	}
	return c.leaf
}

func (s *Service) selectPublication(r *http.Request, kind string) (store.Server, store.DesiredPublication, error) {
	var sv store.Server
	var raw store.DesiredPublication
	err := s.transaction(r.Context(), func(ctx context.Context, tx *store.AgentTx) error {
		var err error
		sv, err = s.authorize(ctx, tx.PKI, peer(r))
		if err != nil {
			return err
		}
		if kind != "" && !slices.Contains(agentprotocol.Kinds(sv.Roles), kind) {
			return errForbidden
		}
		raw, err = tx.Publication(ctx)
		return err
	})
	return sv, raw, err
}
func (s *Service) read(w http.ResponseWriter, r *http.Request, kind string) {
	if kind == "" && r.URL.Path != "/agent/v1/manifest" {
		fixed(w, 404, "not_found")
		return
	}
	var generation int64
	if kind != "" {
		if !slices.Contains([]string{"agent", "edge", "edge-dovecot", agentprotocol.KindEdgeGate, "store", agentprotocol.KindFilter}, kind) {
			fixed(w, 404, "not_found")
			return
		}
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(q) != 1 || len(q["generation"]) != 1 {
			fixed(w, 400, "invalid_request")
			return
		}
		generation, err = agentprotocol.Generation(q.Get("generation"))
		if err != nil {
			fixed(w, 400, "invalid_request")
			return
		}
	}
	lanes := []chan struct{}{s.large}
	if kind == "" {
		lanes = []chan struct{}{s.small, s.large}
	}
	leave, ok := s.admit(w, r, lanes...)
	if !ok {
		return
	}
	defer leave()
	if kind == "" {
		s.recordRelease(r, true)
	}
	sv, raw, err := s.selectPublication(r, kind)
	if err != nil {
		failure(w, err)
		return
	}
	if s.afterSelect != nil {
		s.afterSelect()
	}
	if kind != "" && generation != raw.Generation {
		failure(w, errChanged)
		return
	}
	b, err := s.render(raw, sv, kind)
	if err != nil {
		failure(w, err)
		return
	}
	output(w, r, b, true)
}

// render owns the only decoded source reference and releases it before any
// potentially slow response write; a reader retains just its bounded wire bytes.
func (s *Service) render(raw store.DesiredPublication, sv store.Server, kind string) ([]byte, error) {
	pub, err := desiredstate.FromStored(raw, s.Keyring, s.now())
	if err != nil {
		return nil, err
	}
	if kind != "" {
		return pub.Bundle(kind, sv.ID, s.Keyring, s.now())
	}
	m := agentprotocol.Manifest{Version: 1, DeploymentID: pub.DeploymentID, ServerID: sv.ID, Generation: pub.Generation, Release: s.Release, CompatibleReleases: agentprotocol.Compatible(s.Release), Bundles: []agentprotocol.Bundle{}}
	for _, k := range agentprotocol.Kinds(sv.Roles) {
		b, err := pub.Bundle(k, sv.ID, s.Keyring, s.now())
		if err != nil && k == agentprotocol.KindFilter {
			// A manifest without the filter: the server's other roles go on, and its
			// filter keeps its last data.
			if s.Log != nil && s.dueWarning(sv.Name+"/bundle filter") {
				s.Log.Error("the data for a filter cannot be built and are left out: this server's filter keeps its last data, its other roles go on", "server", sv.Name, "err", err)
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		m.Bundles = append(m.Bundles, agentprotocol.Bundle{Kind: k, Bytes: len(b), SHA256: hex.EncodeToString(sum[:])})
	}
	return jsonBytes(m, agentprotocol.MaxManifest)
}

// readLists needs no client certificate. So that its callers cannot keep the
// agents out, it has places of its own, gives its place back before the answer
// is written, and with redeem leaves one of the database places free.
func (s *Service) readLists(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) > 1 || len(q["anchors"]) > 1 || len(q) == 1 && len(q["anchors"]) != 1 {
		fixed(w, 400, "invalid_request")
		return
	}
	names := []string{"service"}
	if v, ok := q["anchors"]; ok {
		names = strings.Split(v[0], ",")
	}
	if len(names) == 0 || len(names) > 4 {
		fixed(w, 400, "invalid_request")
		return
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] || !slices.Contains([]string{"agent", "service", "store-client", "groupware-client"}, n) {
			fixed(w, 400, "invalid_request")
			return
		}
		seen[n] = true
	}
	slices.Sort(names)
	if !take(s.lists) {
		failure(w, errBusy)
		return
	}
	var lists []store.CRLRow
	err = s.transaction(r.Context(), func(ctx context.Context, tx *store.AgentTx) error {
		var e error
		lists, e = tx.PKI.AgentCRLs(ctx)
		return e
	})
	drop(s.lists)
	if err != nil {
		failure(w, err)
		return
	}
	out := make([]byte, 0, 4096)
	for _, n := range names {
		found := false
		for _, l := range lists {
			if l.Anchor == n {
				out = append(out, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: l.DER})...)
				found = true
				break
			}
		}
		if !found {
			failure(w, store.ErrDesiredStateUnavailable)
			return
		}
	}
	if len(out) > agentprotocol.MaxSmallResponse {
		failure(w, store.ErrDesiredStateUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(200)
	_, _ = w.Write(out)
}

// redeem reads and checks the whole request before it takes the one join place:
// anybody in the mesh can open a request here and leave it unfinished.
func (s *Service) redeem(w http.ResponseWriter, r *http.Request) {
	var req agentprotocol.RedeemRequest
	if body(r, &req) != nil || req.Version != 1 || len(req.Token) > 512 {
		fixed(w, 400, "invalid_request")
		return
	}
	csr, err := agentprotocol.CSR(req.CSR)
	if err != nil {
		fixed(w, 400, "invalid_request")
		return
	}
	token, err := join.ParseToken(req.Token)
	if err != nil {
		fixed(w, 403, "join_refused")
		return
	}
	if !take(s.joins) {
		failure(w, errBusy)
		return
	}
	if !take(s.db) {
		drop(s.joins)
		failure(w, errBusy)
		return
	}
	resp, err := join.Redeem(r.Context(), s.Store, s.Keyring, token, csr, s.now())
	drop(s.db)
	drop(s.joins)
	if err != nil {
		if errors.Is(err, pki.ErrListsTooLarge) && s.Log != nil {
			s.Log.Warn("a server cannot join again: its certificates cannot be revoked, the revocation lists would be too large")
		}
		fixed(w, 403, "join_refused")
		return
	}
	if j := resp.Rejoin; j != nil && s.Log != nil {
		s.Log.Warn("a server joined again; its earlier certificates are revoked", "server", j.Server, "serial", j.Serial, "revoked_certificates", j.Revoked)
	}
	enc := base64.StdEncoding.EncodeToString
	b, err := jsonBytes(agentprotocol.RedeemResponse{Version: 1, DeploymentID: hex.EncodeToString(s.Keyring.DeploymentID()), ServerID: resp.ServerID, AgentCert: enc(resp.AgentCert), AgentAnchor: enc(resp.AgentAnchor), AgentCRL: enc(resp.AgentCRL), ServiceAnchor: enc(resp.ServiceAnchor), ServiceCRL: enc(resp.ServiceCRL)}, agentprotocol.MaxSmallResponse)
	if err != nil {
		failure(w, err)
		return
	}
	output(w, r, b, false)
}
func (s *Service) certificate(w http.ResponseWriter, r *http.Request) {
	var req agentprotocol.CertificateRequest
	if body(r, &req) != nil || req.Version != 1 {
		fixed(w, 400, "invalid_request")
		return
	}
	csr, err := agentprotocol.CSR(req.CSR)
	if err != nil {
		fixed(w, 400, "invalid_request")
		return
	}
	pub, err := pki.CSRPublicKey(csr)
	if err != nil {
		fixed(w, 400, "invalid_request")
		return
	}
	if !slices.Contains([]string{"agent/agent", "edge-dovecot/edge-dovecot", "edge/" + agentprotocol.KindEdgeGate, "gate/store", "gate/filter"}, req.Purpose+"/"+req.Role) {
		fixed(w, 403, "forbidden")
		return
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		fixed(w, 400, "invalid_request")
		return
	}
	sum := sha256.Sum256(spki)
	leave, ok := s.admit(w, r, s.small)
	if !ok {
		return
	}
	defer leave()
	if !take(s.db) {
		failure(w, errBusy)
		return
	}
	var sv store.Server
	var cert *x509.Certificate
	err = s.Store.PKIWriteChanged(r.Context(), "certificate.issue", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, bool, error) {
		var e error
		sv, e = s.authorize(ctx, tx, peer(r))
		if e != nil {
			return "", nil, false, e
		}
		var leaf pki.Leaf
		purpose := pki.Purpose(req.Purpose)
		if purpose == pki.PurposeGate {
			leaf, e = pki.GateLeaf(req.Role, sv.Name, sv.ID)
		} else {
			leaf, e = pki.ClientLeaf(purpose, sv.ID)
		}
		if e != nil || pki.CheckPolicy(leaf, sv.Roles) != nil {
			return "", nil, false, errForbidden
		}
		der, e := tx.CurrentCertificate(ctx, sv.ID, req.Purpose, sum[:], s.now())
		if e != nil {
			return "", nil, false, e
		}
		if der != nil {
			cert, e = x509.ParseCertificate(der)
			if e != nil {
				return "", nil, false, store.ErrDesiredStateUnavailable
			}
			if !pki.NeedsRenewal(cert, s.now()) {
				if e = s.verifyIssued(ctx, tx, cert, sv, purpose, leaf.DNSName, sum[:]); e != nil {
					return "", nil, false, e
				}
				return "", nil, false, nil
			}
		}
		cert, e = pki.IssueInTx(ctx, tx, s.Keyring, sv, purpose, req.Role, pub, s.now())
		if e != nil {
			return "", nil, false, e
		}
		return sv.Name, map[string]any{"purpose": req.Purpose, "serial": cert.SerialNumber.Text(16)}, true, nil
	})
	drop(s.db)
	if errors.Is(err, pki.ErrTooManyCertificates) {
		s.warnCertificateLimit(sv.Name, req.Purpose, req.Role)
		fixed(w, http.StatusTooManyRequests, "certificate_limit")
		return
	}
	if err != nil {
		failure(w, err)
		return
	}
	b, err := jsonBytes(agentprotocol.CertificateResponse{Version: 1, DeploymentID: hex.EncodeToString(s.Keyring.DeploymentID()), ServerID: sv.ID, Purpose: req.Purpose, Role: req.Role, LeafDER: base64.StdEncoding.EncodeToString(cert.Raw), SPKISHA256: hex.EncodeToString(sum[:])}, agentprotocol.MaxSmallResponse)
	if err != nil {
		failure(w, err)
		return
	}
	output(w, r, b, false)
}

// dueWarning is true at most once an hour for each key.
func (s *Service) dueWarning(key string) bool {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	last, warned := s.limitWarned[key]
	due := !warned || now.Sub(last) >= time.Hour
	if due {
		s.limitWarned[key] = now
	}
	return due
}

// warnCertificateLimit tells the operator, at most once an hour for each server
// and role of a certificate: the server repeats its request.
func (s *Service) warnCertificateLimit(server, purpose, role string) {
	if s.dueWarning(server+"/"+purpose+"/"+role) && s.Log != nil {
		s.Log.Warn("a server asks for more certificates than it may have; none is issued", "server", server, "purpose", purpose, "role", role, "max_in_10_days", pki.MaxNewCertificates)
	}
}
func (s *Service) status(w http.ResponseWriter, r *http.Request) {
	var req agentprotocol.StatusRequest
	if body(r, &req) != nil || agentprotocol.ValidateStatus(req) != nil {
		fixed(w, 400, "invalid_request")
		return
	}
	leave, ok := s.admit(w, r, s.small, s.large)
	if !ok {
		return
	}
	defer leave()
	sv, raw, err := s.selectPublication(r, req.RoleDigest.Kind)
	if err != nil {
		failure(w, err)
		return
	}
	if s.afterSelect != nil {
		s.afterSelect()
	}
	if req.Generation != raw.Generation {
		failure(w, errChanged)
		return
	}
	b, err := s.render(raw, sv, req.RoleDigest.Kind)
	if err != nil {
		failure(w, err)
		return
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != req.RoleDigest.SHA256 {
		failure(w, errChanged)
		return
	}
	observation := store.AgentObservation{ServerID: sv.ID, Generation: req.Generation, Role: req.RoleDigest.Kind, Digest: sum[:], Healthy: req.Healthy, ErrorCode: req.ErrorCode, At: s.now()}
	for _, c := range req.Components {
		digest, _ := agentprotocol.Digest(c.SHA256)
		observation.Components = append(observation.Components, store.AgentComponent{Name: c.Name, Written: c.Written, Applied: c.Applied, Counter: c.Counter, Digest: digest, Healthy: c.Healthy})
	}
	joining := false
	err = s.transaction(r.Context(), func(ctx context.Context, tx *store.AgentTx) error {
		current, e := s.authorize(ctx, tx.PKI, peer(r))
		if e != nil {
			return e
		}
		if current.ID != sv.ID || !slices.Contains(agentprotocol.Kinds(current.Roles), req.RoleDigest.Kind) {
			return errForbidden
		}
		generation, e := tx.CurrentGeneration(ctx)
		if e != nil {
			return e
		}
		if generation != req.Generation {
			return errChanged
		}
		if e = tx.Observe(ctx, observation); e != nil {
			return e
		}
		if s.activation.afterObserve != nil {
			s.activation.afterObserve()
		}
		if req.Healthy && req.RoleDigest.Kind == "store" {
			joining, e = tx.StoreJoining(ctx, sv.ID)
		}
		return e
	})
	if err != nil {
		failure(w, err)
		return
	}
	// The observation is committed and its answer is fixed: whatever becomes of
	// the activation, the agent is told only that its report was accepted.
	if joining {
		s.activate(r.Context(), peer(r), sv, req.Generation)
	}
	b, err = jsonBytes(agentprotocol.StatusResponse{Version: 1, AcceptedGeneration: req.Generation, DesiredGeneration: req.Generation}, agentprotocol.MaxSmallResponse)
	if err != nil {
		failure(w, err)
		return
	}
	output(w, r, b, false)
}

// verifyIssued checks the recorded DER, not merely its indexed metadata, before
// idempotent reuse. A different anchor, role identity, key or current list fails.
func (s *Service) verifyIssued(ctx context.Context, tx *store.PKITx, cert *x509.Certificate, sv store.Server, purpose pki.Purpose, dns string, spki []byte) error {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	if !slices.Equal(sum[:], spki) {
		return store.ErrDesiredStateUnavailable
	}
	name, ok := purpose.Anchor()
	if !ok {
		return errForbidden
	}
	anchor := s.Keyring.Anchor(name)
	if anchor == nil {
		return errForbidden
	}
	lists, err := tx.AgentCRLs(ctx)
	if err != nil {
		return err
	}
	for _, l := range lists {
		if l.Anchor == string(name) {
			crl, e := pki.VerifyCRL(l.DER, anchor.Cert, nil, s.now())
			if e != nil {
				return errForbidden
			}
			if purpose == pki.PurposeGate {
				return pki.VerifyServer([]*x509.Certificate{cert}, anchor.Cert, dns, crl, s.now())
			}
			id, e := pki.VerifyClient([]*x509.Certificate{cert}, anchor.Cert, []pki.Purpose{purpose}, crl, s.now())
			if e != nil || id.ServerID != sv.ID {
				return errForbidden
			}
			return nil
		}
	}
	return errForbidden
}
