package agent

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
)

type joinFixture struct {
	cfg      Config
	opt      Options
	token    join.Token
	requests atomic.Int64
	redeems  atomic.Int64
	a        *Agent
	respond  atomic.Pointer[func(http.ResponseWriter, *http.Request) bool]
}

func newJoinFixture(t *testing.T, mode string) *joinFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	keys := pkitest.NewKeys(t, now)
	csr, controlKey := pkitest.CSR(t)
	_ = csr
	leafSpec := pki.ControlGateLeaf()
	if mode == "name" {
		var e error
		leafSpec, e = pki.GateLeaf("store", "other", 8)
		must(t, e)
	}
	issued := now
	if mode == "expired" {
		issued = now.Add(-31 * 24 * time.Hour)
	}
	leaf, e := pki.Issue(keys.Anchor(pki.AnchorService), leafSpec, &controlKey.PublicKey, issued)
	must(t, e)
	revoked := []pki.Revoked{}
	if mode == "revoked" {
		revoked = append(revoked, pki.Revoked{Serial: leaf.SerialNumber, RevokedAt: now, NotAfter: leaf.NotAfter})
	}
	serviceList, e := pki.CreateCRL(keys.Anchor(pki.AnchorService), 1, revoked, now)
	must(t, e)
	agentList, e := pki.CreateCRL(keys.Anchor(pki.AnchorAgent), 1, nil, now)
	must(t, e)
	f := &joinFixture{cfg: configFixture(t, []string{"control"})}
	f.token.Pin = join.Pin(keys.Anchor(pki.AnchorService).Cert)
	_, e = rand.Read(f.token.Secret[:])
	must(t, e)
	_, e = rand.Read(f.token.ID[:])
	must(t, e)
	if mode == "pin" {
		f.token.Pin[0] ^= 1
	}
	tokenDir := ownDir(t)
	f.cfg.TokenFile = filepath.Join(tokenDir, "token")
	must(t, os.WriteFile(f.cfg.TokenFile, []byte(f.token.String()), 0600))
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		if respond := f.respond.Load(); respond != nil && (*respond)(w, r) {
			return
		}
		if r.Method == "GET" && r.URL.Path == "/join/v1/lists" {
			if mode == "missing-list" {
				w.Header().Set("Content-Length", "0")
				return
			}
			list := serviceList
			if mode == "wrong-list" {
				list = agentList
			}
			raw := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: list})
			w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
			_, _ = w.Write(raw)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/join/v1/redeem" {
			http.NotFound(w, r)
			return
		}
		f.redeems.Add(1)
		if mode == "ambiguous" {
			h := w.(http.Hijacker)
			c, _, e := h.Hijack()
			if e == nil {
				_ = c.Close()
			}
			return
		}
		var req agentprotocol.RedeemRequest
		raw, e := io.ReadAll(io.LimitReader(r.Body, agentprotocol.MaxRequest+1))
		if e != nil || agentprotocol.Decode(raw, &req) != nil || req.Token != f.token.String() {
			w.WriteHeader(400)
			return
		}
		der, e := agentprotocol.CSR(req.CSR)
		if e != nil {
			w.WriteHeader(400)
			return
		}
		pub, e := pki.CSRPublicKey(der)
		if e != nil {
			w.WriteHeader(400)
			return
		}
		profile, e := pki.ClientLeaf(pki.PurposeAgent, 7)
		must(t, e)
		if mode == "wrong-purpose" {
			profile, e = pki.ClientLeaf(pki.PurposeEdgeDovecot, 7)
			must(t, e)
		}
		anchor := keys.Anchor(pki.AnchorAgent)
		if mode == "wrong-purpose" {
			anchor = keys.Anchor(pki.AnchorStoreClient)
		}
		if mode == "wrong-key" {
			_, other := pkitest.CSR(t)
			pub = &other.PublicKey
		}
		cert, e := pki.Issue(anchor, profile, pub, now)
		must(t, e)
		enc := base64.StdEncoding.EncodeToString
		response := agentprotocol.RedeemResponse{Version: 1, DeploymentID: keys.Anchor(pki.AnchorService).Cert.Subject.Organization[0], ServerID: 7, AgentCert: enc(cert.Raw), AgentAnchor: enc(keys.Anchor(pki.AnchorAgent).Cert.Raw), AgentCRL: enc(agentList), ServiceAnchor: enc(keys.Anchor(pki.AnchorService).Cert.Raw), ServiceCRL: enc(serviceList)}
		b, e := json.Marshal(response)
		must(t, e)
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		_, _ = w.Write(b)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw, keys.Anchor(pki.AnchorService).Cert.Raw}, PrivateKey: controlKey}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	f.opt = Options{Now: func() time.Time { return now }, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "10.2.0.20:7401" && address != "10.2.0.20:7400" {
			return nil, errors.New("unexpected bootstrap destination")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, server.Listener.Addr().String())
	}}
	f.a, e = Open(f.cfg, f.opt)
	must(t, e)
	t.Cleanup(func() { _ = f.a.Close() })
	return f
}
func TestAgentJoinPreverification(t *testing.T) {
	for _, mode := range []string{"pin", "name", "expired", "missing-list", "wrong-list", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			f := newJoinFixture(t, mode)
			if e := f.a.transport.bootstrap(context.Background()); e == nil {
				t.Fatal("invalid bootstrap accepted")
			}
			if f.redeems.Load() != 0 || f.a.id.state.ServerID != 0 || f.a.id.state.JoinSent {
				t.Fatal("token sent before full service/list verification")
			}
			if f.a.id.key("agent") == nil || len(f.a.id.key("agent").Pending) == 0 {
				t.Fatal("pending key was not saved")
			}
		})
	}
}
func TestAgentJoinIdentityAndAmbiguity(t *testing.T) {
	for _, mode := range []string{"valid", "wrong-key", "wrong-purpose", "ambiguous"} {
		t.Run(mode, func(t *testing.T) {
			f := newJoinFixture(t, mode)
			e := f.a.transport.bootstrap(context.Background())
			if mode == "valid" {
				must(t, e)
				if f.a.id.state.ServerID != 7 || f.a.id.key("agent").Current == nil {
					t.Fatal("verified identity not installed")
				}
				return
			}
			if !errors.Is(e, ErrJoinUnknown) || !f.a.id.state.JoinSent || f.a.id.state.ServerID != 0 {
				t.Fatal("ambiguous redemption not latched")
			}
			saved := sum(f.a.id.key("agent").Pending)
			must(t, f.a.Close())
			f.a, e = Open(f.cfg, f.opt)
			must(t, e)
			if e = f.a.transport.bootstrap(context.Background()); !errors.Is(e, ErrJoinUnknown) {
				t.Fatal("restart retried ambiguous join")
			}
			if f.redeems.Load() != 1 || sum(f.a.id.key("agent").Pending) != saved {
				t.Fatal("ambiguous key/token reused")
			}
		})
	}
}
func TestAgentPrivateIdentityAndConfiguration(t *testing.T) {
	f := newJoinFixture(t, "valid")
	must(t, f.a.transport.bootstrap(context.Background()))
	if _, e := Open(f.cfg, f.opt); e == nil {
		t.Fatal("concurrent identity writer admitted")
	}
	must(t, f.a.Close())
	file := filepath.Join(f.cfg.IdentityDir, "identity.json")
	raw, e := os.ReadFile(file)
	must(t, e)
	must(t, os.WriteFile(file, append(raw, []byte(" ")...), 0600))
	if _, e = Open(f.cfg, f.opt); e == nil {
		t.Fatal("noncanonical identity accepted")
	}
	must(t, os.WriteFile(file, raw, 0600))
	for _, mutate := range []func(*Config){func(c *Config) { c.Gates = map[string]netip.Addr{"control": netip.MustParseAddr("1.1.1.1")} }, func(c *Config) { c.Gates = map[string]netip.Addr{"control": netip.MustParseAddr("10.8.0.30")} }, func(c *Config) { c.Gates = map[string]netip.Addr{"store": fixtureGate} }, func(c *Config) { c.StagingDir = c.IdentityDir }, func(c *Config) { c.Roles = []string{"filter"} }, func(c *Config) { c.Release = "0.1.0" }} {
		c := f.cfg
		mutate(&c)
		if c.Check() == nil {
			t.Fatal("unsafe agent configuration accepted")
		}
	}
	if _, e = ParseFlags([]string{"--token", hex.EncodeToString(f.token.Secret[:])}, "dev"); e == nil {
		t.Fatal("token accepted in argv")
	}
}

func TestAgentRunBoundedBackoffAndCancellation(t *testing.T) {
	f := newJoinFixture(t, "pin")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waits := 0
	f.a.opt.Jitter = func() time.Duration { return 500 * time.Millisecond }
	f.a.opt.Wait = func(_ context.Context, d time.Duration) error {
		waits++
		if d > 60*time.Second || d < 5*time.Second {
			t.Fatalf("retry delay escaped bounds: %s", d)
		}
		if waits == 8 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	must(t, f.a.Run(ctx))
	if waits != 8 || f.redeems.Load() != 0 {
		t.Fatal("run did not honor injected cancellation/preverification")
	}
}
