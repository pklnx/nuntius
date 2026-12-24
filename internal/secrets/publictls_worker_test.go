package secrets

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/acmeclient"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
	"github.com/pklnx/nuntius/internal/testwait"
)

const (
	issuerURL = "https://acme-v02.api.letsencrypt.org"
	testTerms = "https://terms.example.test/v1"
)

var errDown = &acmeclient.Error{Code: acmeclient.CodeIssuer, Err: errors.New("synthetic outage")}

// fakeOrder is the issuer's side of one order.
type fakeOrder struct {
	status, name string
	chain        []byte
	told         bool
}

// fakeIssuer is an ACME issuer in memory. It checks what a real one checks: a
// request is certified once, and only for an order that is ready.
type fakeIssuer struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	ca     *x509.Certificate
	caDER  []byte
	now    func() time.Time
	terms  string
	life   time.Duration
	orders map[string]*fakeOrder
	// certificates and requests count over all orders.
	certificates int
	requests     []string
	registered   []string
	validations  int
	// authorized skips the challenge; invalid refuses every validation.
	authorized, invalid bool
	// failing answers the named call with its error.
	failing map[string]error
	// mangle changes a chain on its way out.
	mangle func([]byte) []byte
	// calls counts all calls; crash runs before (after false) and after each.
	calls int
	crash func(call int, after bool)
}

func newFakeIssuer(t *testing.T, now func() time.Time) *fakeIssuer {
	t.Helper()
	f := &fakeIssuer{t: t, key: publictlsfixture.Key(t), now: now, terms: testTerms, life: 90 * day, orders: map[string]*fakeOrder{}, failing: map[string]error{}}
	f.ca = &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic issuer"}, NotBefore: now().Add(-day), NotAfter: now().Add(3650 * day), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, f.ca, f.ca, f.key.Public(), f.key)
	tlsMust(t, err)
	f.caDER = der
	return f
}

func (f *fakeIssuer) call(ctx context.Context, name string, fn func() error) error {
	f.calls++
	n := f.calls
	if f.crash != nil {
		f.crash(n, false)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := f.failing[name]; err != nil {
		return err
	}
	err := fn()
	if f.crash != nil {
		f.crash(n, true)
	}
	return err
}

func (f *fakeIssuer) order(url string, fn func(o *fakeOrder) error) error {
	o := f.orders[url]
	if o == nil {
		return &acmeclient.Error{Code: acmeclient.CodeIssuer, Gone: true}
	}
	return fn(o)
}

func (f *fakeIssuer) Terms(context.Context) (string, error) { return f.terms, nil }
func (f *fakeIssuer) Register(_ context.Context, key *ecdsa.PrivateKey, _, contact string) (string, error) {
	if err := f.failing["register"]; err != nil {
		delete(f.failing, "register")
		return "", err
	}
	id, err := key.PublicKey.Bytes()
	tlsMust(f.t, err)
	f.registered = append(f.registered, contact)
	return fmt.Sprintf("%s/account/%x", issuerURL, id[1:9]), nil
}
func (f *fakeIssuer) NewOrder(ctx context.Context, _ acmeclient.Account, names []string) (out *acmeclient.Order, terms string, err error) {
	err = f.call(ctx, "new", func() error {
		o := &fakeOrder{status: "pending", name: names[0]}
		if f.authorized {
			o.status = "ready"
		}
		url := fmt.Sprintf("%s/order/%d", issuerURL, len(f.orders)+1)
		f.orders[url] = o
		out = &acmeclient.Order{URL: url, Status: o.status}
		return nil
	})
	return out, f.terms, err
}
func (f *fakeIssuer) Order(ctx context.Context, _ acmeclient.Account, url string) (out *acmeclient.Order, err error) {
	err = f.call(ctx, "order", func() error {
		return f.order(url, func(o *fakeOrder) error {
			if o.told && o.status == "pending" {
				o.status = "ready"
				if f.invalid {
					o.status = "invalid"
				}
			}
			out = &acmeclient.Order{URL: url, Status: o.status}
			return nil
		})
	})
	return out, err
}
func (f *fakeIssuer) Challenges(ctx context.Context, _ acmeclient.Account, r *acmeclient.Order, key *ecdsa.PrivateKey) (out []acmeclient.ChallengeCertificate, err error) {
	err = f.call(ctx, "challenges", func() error {
		return f.order(r.URL, func(o *fakeOrder) error {
			b := publictlsfixture.Bundle(f.t, key, []string{o.name}, 0)
			_, rest := pem.Decode(b)
			leaf, _ := pem.Decode(rest)
			out = []acmeclient.ChallengeCertificate{{Name: o.name, DER: leaf.Bytes}}
			return nil
		})
	})
	return out, err
}
func (f *fakeIssuer) Accept(ctx context.Context, _ acmeclient.Account, r *acmeclient.Order) error {
	return f.call(ctx, "accept", func() error {
		return f.order(r.URL, func(o *fakeOrder) error {
			if !o.told {
				f.validations++
			}
			o.told = true
			return nil
		})
	})
}
func (f *fakeIssuer) Refusal(context.Context, acmeclient.Account, *acmeclient.Order) *acmeclient.Error {
	return &acmeclient.Error{Code: acmeclient.CodeAuthorization, Name: "mail.example.org", Problem: "urn:ietf:params:acme:error:connection"}
}
func (f *fakeIssuer) Finalize(ctx context.Context, _ acmeclient.Account, r *acmeclient.Order, csr []byte) error {
	return f.call(ctx, "finalize", func() error {
		return f.order(r.URL, func(o *fakeOrder) error {
			if o.status != "ready" {
				return &acmeclient.Error{Code: acmeclient.CodeIssuer, Problem: "urn:ietf:params:acme:error:orderNotReady"}
			}
			request, err := x509.ParseCertificateRequest(csr)
			tlsMust(f.t, err)
			tlsMust(f.t, request.CheckSignature())
			f.certificates++
			f.requests = append(f.requests, string(csr))
			leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(f.certificates) + 1), DNSNames: request.DNSNames, NotBefore: f.now(), NotAfter: f.now().Add(f.life), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			der, err := x509.CreateCertificate(rand.Reader, leaf, f.ca, request.PublicKey, f.key)
			tlsMust(f.t, err)
			for _, b := range [][]byte{der, f.caDER} {
				o.chain = append(o.chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})...)
			}
			o.status = "valid"
			return nil
		})
	})
}
func (f *fakeIssuer) Certificate(ctx context.Context, _ acmeclient.Account, r *acmeclient.Order) (out []byte, err error) {
	err = f.call(ctx, "certificate", func() error {
		return f.order(r.URL, func(o *fakeOrder) error {
			if o.status != "valid" {
				return errDown
			}
			out = slices.Clone(o.chain)
			if f.mangle != nil {
				out = f.mangle(out)
			}
			return nil
		})
	})
	return out, err
}

// tlsWorld is a deployment with one worker, its issuer, and edges that answer
// every challenge at once. The clock moves only when the worker waits.
type tlsWorld struct {
	t      *testing.T
	st     *store.Store
	c      Config
	db     *pgx.Conn
	ca     *fakeIssuer
	clock  time.Time
	log    strings.Builder
	edges  []int64
	kr     *Keyring
	w      *TLSWorker
	ss     *store.TLSWorkerSession
	behind time.Duration
}

func acmeConfig() TLSConfiguration {
	return TLSConfiguration{Mode: "acme", Names: []string{"mail.example.org"}, Edges: []int64{101}, AgreeTerms: testTerms}
}

func newTLSWorld(t *testing.T) *tlsWorld {
	t.Helper()
	st, c, db := tlsFixture(t)
	x := &tlsWorld{t: t, st: st, c: c, db: db, clock: publictlsfixture.Now, edges: []int64{101}}
	x.c.Now = func() time.Time { return x.clock.Add(-x.behind) }
	x.ca = newFakeIssuer(t, func() time.Time { return x.clock })
	x.c.Issuer = x.ca
	kr, err := Read(t.Context(), st, c)
	tlsMust(t, err)
	x.kr = kr
	tlsMust(t, ConfigureTLS(t.Context(), st, x.c, acmeConfig()))
	x.restart()
	t.Cleanup(func() { x.ss.Close(context.Background()) })
	return x
}

// restart is a new process: everything but the database is gone.
func (x *tlsWorld) restart() {
	x.t.Helper()
	if x.ss != nil {
		x.ss.Close(context.Background())
	}
	x.w = &TLSWorker{Store: x.st, Keyring: x.kr, Issuer: x.ca, Log: slog.New(slog.NewTextHandler(&x.log, nil)), now: x.c.Now, random: func() float64 { return 0 }}
	x.w.init()
	// PostgreSQL frees the lock of the closed connection in its own time.
	ctx, cancel := context.WithTimeout(x.t.Context(), testwait.Limit(x.t))
	defer cancel()
	for {
		var err error
		if x.ss, err = x.st.LockTLSWorker(ctx); err == nil {
			return
		}
		if !errors.Is(err, store.ErrTLSWorkerRunning) {
			x.t.Fatal(err)
		}
	}
}

func (x *tlsWorld) state() store.TLSState { x.t.Helper(); return tlsState(x.t, x.st, x.c) }

// answer lets the edges report that they serve the open challenge.
func (x *tlsWorld) answer() {
	x.t.Helper()
	_, err := x.db.Exec(x.t.Context(), `UPDATE public_tls_status SET observed_at=$1 WHERE server_id=ANY($2)`, x.clock, x.edges)
	tlsMust(x.t, err)
	ch, err := x.state().Challenge()
	tlsMust(x.t, err)
	if ch == nil {
		return
	}
	for _, id := range x.edges {
		_, err := x.db.Exec(x.t.Context(), `INSERT INTO public_tls_status(server_id,tls_sequence,state,conflict,challenge,challenge_epoch,challenge_id,observed_at) VALUES($1,0,'unknown','','ready',$2,$3,$4) ON CONFLICT(server_id) DO UPDATE SET challenge='ready',challenge_epoch=excluded.challenge_epoch,challenge_id=excluded.challenge_id`, id, ch.Epoch, ch.ID(), x.clock)
		tlsMust(x.t, err)
	}
}

// step runs one step and moves the clock by what the worker would wait.
func (x *tlsWorld) step(ctx context.Context) error {
	d, err := x.w.step(ctx, x.ss)
	if errors.Is(err, store.ErrTLSConflict) {
		return nil
	}
	x.clock = x.clock.Add(d)
	return err
}

// until steps on until done, at most limit of the world's own time.
func (x *tlsWorld) until(limit time.Duration, done func() bool) {
	x.t.Helper()
	for end := x.clock.Add(limit); !done(); {
		if x.clock.After(end) {
			x.t.Fatalf("not reached within %s:\n%s", limit, x.log.String())
		}
		x.answer()
		tlsMust(x.t, x.step(x.t.Context()))
	}
}

func (x *tlsWorld) active() int {
	x.t.Helper()
	if c := x.state().Certificate; c != nil {
		return c.Version
	}
	return 0
}

func (x *tlsWorld) keys(name string) (n int) {
	x.t.Helper()
	tlsMust(x.t, x.db.QueryRow(x.t.Context(), `SELECT count(*) FROM control_secrets WHERE name=$1`, name).Scan(&n))
	return n
}

func TestTLSWorkerIssuesAndRenews(t *testing.T) {
	x := newTLSWorld(t)
	sequence := x.state().Profile.Sequence
	x.until(time.Hour, func() bool { return x.active() == 1 })
	s := x.state()
	if s.Order != nil || s.Profile.LastError != nil || x.ca.certificates != 1 || s.Profile.Sequence < sequence+3 {
		t.Fatalf("after the first issue: %+v, %d certificates", s.Profile, x.ca.certificates)
	}
	// A third of the lifetime is left at the renewal.
	if want := s.Certificate.NotAfter.Add(-30 * day); !s.Profile.NextDue.Equal(want) {
		t.Errorf("due %v, want %v", s.Profile.NextDue, want)
	}
	issued := x.clock
	x.until(70*day, func() bool { return x.active() == 2 })
	if d := x.clock.Sub(issued); d < 59*day || d > 61*day || x.ca.certificates != 2 {
		t.Errorf("renewed after %v, %d certificates", d, x.ca.certificates)
	}
	if x.keys("tls/edge") != 2 || x.ca.requests[0] == x.ca.requests[1] {
		t.Error("the second certificate has no key of its own")
	}
	var audits int
	tlsMust(t, x.db.QueryRow(t.Context(), `SELECT count(*) FROM audit_log WHERE actor='acme-worker' AND action='tls.issue'`).Scan(&audits))
	if audits != 2 {
		t.Errorf("%d audit rows", audits)
	}
}

func TestNextDue(t *testing.T) {
	from := publictlsfixture.Now
	for _, c := range []struct {
		life   time.Duration
		random float64
		left   time.Duration
	}{{90 * day, 0, 30 * day}, {45 * day, 0, 15 * day}, {90 * day, 1, 33 * day}, {6 * day, 0, 3 * day}} {
		if got := from.Add(c.life).Sub(nextDue(from, from.Add(c.life), c.random)); got != c.left {
			t.Errorf("life %v random %v: %v left, want %v", c.life, c.random, got, c.left)
		}
	}
}

// A crash before or after any request, and after every step, leads to exactly
// one certificate, for the request that was stored first.
func TestTLSWorkerCrashRows(t *testing.T) {
	x := newTLSWorld(t)
	points := 0
	for n := 1; ; n++ {
		crashed := false
		for _, after := range []bool{false, true} {
			crashed = false
			had, certificates, keys := x.active(), x.ca.certificates, x.keys("tls/edge")
			if had > 0 {
				x.clock = x.clock.Add(61 * day)
			}
			ctx, cancel := context.WithCancel(t.Context())
			x.ca.calls = 0
			x.ca.crash = func(call int, at bool) {
				if call == n && at == after && !crashed {
					crashed = true
					cancel()
				}
			}
			for i := 0; x.active() == had; i++ {
				if i > 200 {
					t.Fatalf("call %d after=%t: no certificate\n%s", n, after, x.log.String())
				}
				x.answer()
				err := x.step(ctx)
				if err != nil && ctx.Err() == nil {
					t.Fatal(err)
				}
				// Every step is a process of its own here.
				if ctx.Err() != nil {
					ctx = t.Context()
				}
				x.restart()
			}
			cancel()
			if x.ca.certificates != certificates+1 || x.keys("tls/edge") != keys+1 || x.state().Order != nil {
				t.Errorf("call %d after=%t: %d certificates and %d keys more, want 1 and 1", n, after, x.ca.certificates-certificates, x.keys("tls/edge")-keys)
			}
			if crashed {
				points++
			}
		}
		if !crashed {
			break
		}
	}
	// new order, order, challenges, order, order, accept, order, order,
	// finalize, order, order, certificate
	if points < 20 {
		t.Errorf("only %d crash points", points)
	}
}

func TestTLSWorkerSkipsAuthorizedNames(t *testing.T) {
	x := newTLSWorld(t)
	x.ca.authorized, x.edges = true, nil
	x.until(time.Hour, func() bool { return x.active() == 1 })
	if x.ca.validations != 0 {
		t.Error("asked for a validation")
	}
}

func TestTLSWorkerFailures(t *testing.T) {
	x := newTLSWorld(t)
	x.ca.invalid = true
	start := x.clock
	var tries []time.Duration
	for range 50 {
		n := x.state().Profile.Failures
		x.until(2*day, func() bool { return x.state().Profile.Failures > n })
		tries = append(tries, x.clock.Sub(start))
	}
	p := x.state().Profile
	if *p.LastError != "authorization_failed" || *p.LastErrorName != "mail.example.org" || *p.LastProblem != "urn:ietf:params:acme:error:connection" {
		t.Errorf("last failure: %s %v %v", *p.LastError, p.LastErrorName, p.LastProblem)
	}
	for i, want := range []time.Duration{time.Minute, 11 * time.Minute, 111 * time.Minute, 111*time.Minute + day} {
		if d := tries[i+1] - tries[0] - want; d < 0 || d > 5*time.Minute {
			t.Errorf("try %d came %v after the first, want %v", i+2, tries[i+1]-tries[0], want)
		}
	}
	if x.keys("tls/edge") != 1 || x.keys("acme/challenge") != 1 {
		t.Errorf("50 failures left %d mail keys and %d challenge keys", x.keys("tls/edge"), x.keys("acme/challenge"))
	}
	// Without a valid certificate there is one ERROR a day, not one per failure.
	if n := strings.Count(x.log.String(), "level=ERROR"); n < 40 || n > 48 {
		t.Errorf("%d ERROR lines for 50 failures in about 47 days", n)
	}
	x.ca.invalid = false
	x.until(2*day, func() bool { return x.active() == 1 })
	if p := x.state().Profile; p.Failures != 0 || p.LastError != nil {
		t.Error("success left a failure")
	}
}

func TestTLSWorkerObeysRetryAfter(t *testing.T) {
	x := newTLSWorld(t)
	x.ca.failing["new"] = &acmeclient.Error{Code: acmeclient.CodeRateLimited, RetryAfter: 5 * time.Hour}
	x.until(time.Hour, func() bool { return x.state().Profile.Failures == 1 })
	if d := x.state().Profile.RetryAt.Sub(x.clock); d != 5*time.Hour {
		t.Errorf("next try in %v", d)
	}
}

func TestTLSWorkerOrderGone(t *testing.T) {
	x := newTLSWorld(t)
	x.until(time.Hour, func() bool { return len(x.ca.orders) == 1 && x.state().Order != nil })
	x.until(time.Hour, func() bool { o, _ := x.state().OpenOrder(); return o.URL != "" })
	clear(x.ca.orders)
	x.until(time.Hour, func() bool { return x.active() == 1 })
	if x.keys("tls/edge") != 1 || x.ca.certificates != 1 {
		t.Error("the new order did not use the same keys")
	}
}

// goneIssuer answers 404 so many times: finalize after it has issued, download
// for the certificate, order for an order that is ready or issued.
type goneIssuer struct {
	*fakeIssuer
	finalize, download, order int
}

var errNotFound = &acmeclient.Error{Code: acmeclient.CodeIssuer, Gone: true}

func (g *goneIssuer) Finalize(ctx context.Context, a acmeclient.Account, o *acmeclient.Order, csr []byte) error {
	if err := g.fakeIssuer.Finalize(ctx, a, o, csr); err != nil {
		return err
	}
	if g.finalize > 0 {
		g.finalize--
		return errNotFound
	}
	return nil
}
func (g *goneIssuer) Certificate(ctx context.Context, a acmeclient.Account, o *acmeclient.Order) ([]byte, error) {
	if g.download > 0 {
		g.download--
		return nil, errNotFound
	}
	return g.fakeIssuer.Certificate(ctx, a, o)
}
func (g *goneIssuer) Order(ctx context.Context, a acmeclient.Account, url string) (*acmeclient.Order, error) {
	if g.order > 0 && g.certificates > 0 {
		g.order--
		return nil, errNotFound
	}
	return g.fakeIssuer.Order(ctx, a, url)
}

// One 404 after the issue costs neither the certificate nor a second one.
func TestTLSNotFoundAfterIssue(t *testing.T) {
	for name, g := range map[string]*goneIssuer{"finalize": {finalize: 1}, "download": {download: 1}, "order": {order: 1}} {
		t.Run(name, func(t *testing.T) {
			x := newTLSWorld(t)
			g.fakeIssuer = x.ca
			x.w.Issuer = g
			x.until(time.Hour, func() bool { return x.active() > 0 })
			if x.ca.certificates != 1 {
				t.Errorf("%d certificates within an hour", x.ca.certificates)
			}
		})
	}
}

// An issuer that never finds what it has issued gets a new order, but only
// after the issuance distance.
func TestTLSNotFoundForEver(t *testing.T) {
	for name, g := range map[string]*goneIssuer{"download": {finalize: 1000, download: 1000}, "order": {finalize: 1000, order: 1000}} {
		t.Run(name, func(t *testing.T) {
			x := newTLSWorld(t)
			g.fakeIssuer = x.ca
			x.w.Issuer = g
			for start := x.clock; x.clock.Sub(start) < 7*day; {
				x.answer()
				tlsMust(t, x.step(t.Context()))
				if g.order > 0 && len(x.ca.orders) == 2 {
					g.order = 0
				}
			}
			if n := x.ca.certificates; n < 2 || n > 3 {
				t.Errorf("%d certificates in 7 days, want 2 or 3", n)
			}
		})
	}
}

// An order that is not found while it is ready is finalized when it is back.
func TestTLSNotFoundWhileReady(t *testing.T) {
	x := newTLSWorld(t)
	x.until(time.Hour, func() bool {
		o, err := x.state().OpenOrder()
		tlsMust(t, err)
		return o != nil && o.Status == "processing"
	})
	orders := x.ca.orders
	x.ca.orders = nil
	x.until(time.Hour, func() bool { return x.state().Profile.Failures > 0 })
	x.ca.orders = orders
	x.until(time.Hour, func() bool { return x.active() > 0 })
	if x.ca.certificates != 1 || len(x.ca.orders) != 1 {
		t.Errorf("%d certificates from %d orders", x.ca.certificates, len(x.ca.orders))
	}
}

// The budget holds across restarts, renewals and lost orders; only --new-key
// passes it.
func TestTLSBudget(t *testing.T) {
	x := newTLSWorld(t)
	x.until(time.Hour, func() bool { return x.active() == 1 })
	issued := *x.state().Profile.LastIssuedAt
	tlsMust(t, RenewTLS(t.Context(), x.st, x.c, false))
	tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, acmeConfig()))
	x.restart()
	x.until(4*day, func() bool { return x.active() == 2 })
	if d := x.state().Profile.LastIssuedAt.Sub(issued); d < 56*time.Hour || d > 57*time.Hour {
		t.Errorf("%v between two certificates", d)
	}
	at := x.clock
	tlsMust(t, RenewTLS(t.Context(), x.st, x.c, true))
	x.until(time.Hour, func() bool { return x.active() == 3 })
	if x.clock.Sub(at) > time.Hour || x.ca.certificates != 3 {
		t.Error("--new-key did not order at once")
	}
	// A time of issue in the future blocks for 56 hours from now, not longer.
	_, err := x.db.Exec(t.Context(), `UPDATE public_tls_profile SET last_issued_at=$1`, x.clock.Add(1000*day))
	tlsMust(t, err)
	at = x.clock
	tlsMust(t, RenewTLS(t.Context(), x.st, x.c, false))
	x.until(4*day, func() bool { return x.active() == 4 })
	if d := x.clock.Sub(at); d < 56*time.Hour || d > 57*time.Hour {
		t.Errorf("a time of issue in the future blocked for %v", d)
	}
}

// The clock of this server is two hours behind at the issue and right later.
func TestTLSClockBehind(t *testing.T) {
	x := newTLSWorld(t)
	x.behind = 2 * time.Hour
	x.until(time.Hour, func() bool { return x.state().Profile.LastError != nil })
	status, err := TLSStatus(t.Context(), x.st, x.c)
	tlsMust(t, err)
	if !strings.Contains(status, "\nwaiting_certificate not valid before retry_at") || !strings.Contains(status, "\nlast_error certificate_refused\n") {
		t.Error("the waiting certificate is not in the status:\n" + status)
	}
	x.restart()
	x.behind = 0
	x.until(3*time.Hour, func() bool { return x.active() == 1 })
	if x.ca.certificates != 1 || len(x.ca.orders) != 1 {
		t.Errorf("%d certificates, %d orders", x.ca.certificates, len(x.ca.orders))
	}
}

func TestTLSRefusedChain(t *testing.T) {
	x := newTLSWorld(t)
	x.ca.mangle = func(b []byte) []byte { return b[:len(b)-200] }
	x.until(time.Hour, func() bool { return x.state().Profile.LastError != nil })
	issued := *x.state().Profile.LastIssuedAt
	status, err := TLSStatus(t.Context(), x.st, x.c)
	tlsMust(t, err)
	if !strings.Contains(status, "\nwaiting_certificate refused") {
		t.Error("the refused chain is not in the status:\n" + status)
	}
	// Restarts and tls renew order nothing.
	for x.clock.Sub(issued) < 55*time.Hour {
		calls := x.ca.calls
		tlsMust(t, x.step(t.Context()))
		x.restart()
		if x.ca.calls-calls > 2 || len(x.ca.orders) != 1 {
			t.Fatalf("%d calls in one step, %d orders", x.ca.calls-calls, len(x.ca.orders))
		}
	}
	tlsMust(t, RenewTLS(t.Context(), x.st, x.c, false))
	for range 5 {
		tlsMust(t, x.step(t.Context()))
	}
	if len(x.ca.orders) != 1 {
		t.Fatal("tls renew ordered while a certificate was waiting")
	}
	if n := x.ca.calls; n > 150 {
		t.Errorf("%d calls in 55 hours", n)
	}
	// N4: nobody has to act. After 56 hours there is a new order.
	x.until(2*day, func() bool { return len(x.ca.orders) == 2 })
	if d := x.clock.Sub(issued); d < 56*time.Hour || d > 58*time.Hour {
		t.Errorf("new order after %v", d)
	}
	// A chain that is good at the next download is taken without a new order.
	x.until(time.Hour, func() bool { return x.ca.certificates == 2 && x.state().Profile.LastIssuedAt.After(issued) })
	x.until(time.Hour, func() bool { return x.state().Profile.RetryAt != nil && x.state().Profile.RetryAt.After(x.clock) })
	x.ca.mangle = nil
	x.until(2*time.Hour, func() bool { return x.active() > 0 })
	if x.ca.certificates != 2 {
		t.Errorf("%d certificates", x.ca.certificates)
	}
}

// --new-key discards a waiting certificate.
func TestTLSRenewNewKeyDiscardsWaiting(t *testing.T) {
	x := newTLSWorld(t)
	x.ca.mangle = func([]byte) []byte { return []byte("no chain") }
	x.until(time.Hour, func() bool { return x.state().Profile.LastError != nil })
	x.ca.mangle = nil
	tlsMust(t, RenewTLS(t.Context(), x.st, x.c, true))
	x.until(time.Hour, func() bool { return x.active() > 0 })
	if x.active() != 2 || x.ca.certificates != 2 || x.ca.requests[0] == x.ca.requests[1] {
		t.Error("the waiting certificate or its key was used")
	}
	if e := RenewTLS(t.Context(), x.st, x.c, true); e != nil {
		t.Fatal(e)
	}
	tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, importedConfig()))
	if e := RenewTLS(t.Context(), x.st, x.c, false); !errors.Is(e, ErrTLSNotACME) {
		t.Error("renewal of an imported certificate", e)
	}
}

// An import while the issuer works on the certificate wins.
func TestTLSImportBeatsTheWorker(t *testing.T) {
	x := newTLSWorld(t)
	bundle := publictlsfixture.BundleAt(t, publictlsfixture.Key(t), acmeConfig().Names, 0, x.clock)
	for _, name := range []string{"finalize", "certificate"} {
		imported := 0
		tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, acmeConfig()))
		tlsMust(t, RenewTLS(t.Context(), x.st, x.c, true))
		x.ca.failing["import"] = nil
		x.ca.crash = func(_ int, after bool) {
			o := x.state().Order
			if after && imported == 0 && (name == "finalize" && strings.Contains(string(o), `"processing"`) || name == "certificate" && strings.Contains(string(o), `"valid"`)) {
				tlsMust(t, ImportTLS(t.Context(), x.st, x.c, bundle))
				imported = x.active()
			}
		}
		x.until(time.Hour, func() bool { return imported > 0 })
		x.ca.crash = nil
		for range 5 {
			tlsMust(t, x.step(t.Context()))
		}
		if s := x.state(); s.Certificate.Version != imported || s.Order != nil || s.Profile.Mode != "imported" {
			t.Errorf("%s: the late result was stored: version %d, want %d", name, s.Certificate.Version, imported)
		}
	}
}

// A new order that replaces the open one during any request stays as it is: the
// answer for the old one changes nothing.
func TestTLSNewOrderDuringARequest(t *testing.T) {
	x := newTLSWorld(t)
	x.until(time.Hour, func() bool { return x.active() == 1 })
	n := 1
	for ; ; n++ {
		tlsMust(t, RenewTLS(t.Context(), x.st, x.c, true))
		x.restart()
		fresh := ""
		x.ca.calls = 0
		x.ca.crash = func(call int, after bool) {
			if call == n && after {
				tlsMust(t, RenewTLS(t.Context(), x.st, x.c, true))
				fresh = string(x.state().Order)
			}
		}
		had := x.active()
		for range 200 {
			x.answer()
			tlsMust(t, x.step(t.Context()))
			if fresh != "" || x.active() != had {
				break
			}
		}
		x.ca.crash = nil
		if fresh == "" {
			break
		}
		if s := x.state(); string(s.Order) != fresh || s.Profile.Failures != 0 || x.active() != had {
			t.Errorf("call %d: the answer for the old order changed the new one:\n%s\nwant\n%s", n, s.Order, fresh)
		}
	}
	if n < 10 {
		t.Errorf("only %d requests", n-1)
	}
}

// C1: a new name is ordered at once, whatever the worker waits for. A
// configuration that changes neither names nor mode keeps the order.
func TestTLSConfigurationAndTheOrder(t *testing.T) {
	x := newTLSWorld(t)
	x.until(time.Hour, func() bool { return x.active() == 1 })
	_, err := x.db.Exec(t.Context(), `UPDATE public_tls_profile SET retry_at=$1,attempted_at=$1,failures=7,last_error='issuer_unavailable'`, x.clock.Add(day))
	tlsMust(t, err)
	cfg := acmeConfig()
	cfg.Names = []string{"mail.example.org", "new.example.org"}
	tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, cfg))
	if p := x.state().Profile; p.RetryAt != nil || p.AttemptedAt != nil || p.NextDue != nil || p.Failures != 0 || p.LastIssuedAt == nil {
		t.Errorf("the configuration left a waiting time or lost the budget: %+v", p)
	}
	x.until(time.Hour, func() bool { s := x.state(); return s.Order != nil && len(x.ca.orders) == 2 })
	order := string(x.state().Order)
	tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, cfg))
	if string(x.state().Order) != order {
		t.Error("the same names and mode ended the order")
	}
	x.until(time.Hour, func() bool { return x.active() == 2 })
	if got := x.state().Certificate.Names; !slices.Equal(got, cfg.Names) {
		t.Errorf("names %v", got)
	}
	// Superseded before the issue: the next order takes the unused key.
	tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, acmeConfig()))
	x.until(time.Hour, func() bool { return x.state().Order != nil })
	tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, importedConfig()))
	if x.state().Order != nil {
		t.Error("the imported mode kept the order")
	}
	tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, acmeConfig()))
	x.until(4*day, func() bool { return x.active() == 3 })
	if x.keys("tls/edge") != 3 {
		t.Errorf("%d mail keys for 3 certificates", x.keys("tls/edge"))
	}
}

// An edge that serves an older challenge is not ready.
func TestTLSStaleReady(t *testing.T) {
	x := newTLSWorld(t)
	for i := 0; ; i++ {
		ch, err := x.state().Challenge()
		tlsMust(t, err)
		if ch != nil {
			break
		}
		if i > 20 {
			t.Fatal("no challenge")
		}
		tlsMust(t, x.step(t.Context()))
	}
	x.answer()
	_, err := x.db.Exec(t.Context(), `UPDATE public_tls_status SET challenge_id=repeat('0',64)`)
	tlsMust(t, err)
	for end := x.clock.Add(9 * time.Minute); x.clock.Before(end); {
		tlsMust(t, x.step(t.Context()))
	}
	if x.ca.validations != 0 {
		t.Error("validated against an edge that serves another challenge")
	}
}

// C4: with one dead edge and no certificate there is one try a day.
func TestTLSDeadEdgeOnceADay(t *testing.T) {
	x := newTLSWorld(t)
	_, err := x.db.Exec(t.Context(), `INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(104,'tls-dead','{edge}',now())`)
	tlsMust(t, err)
	cfg := acmeConfig()
	cfg.Edges = []int64{101, 104}
	tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, cfg))
	x.ca.invalid = true
	start := x.clock
	x.until(2*day, func() bool { return x.clock.Sub(start) > 20*time.Hour })
	if x.ca.validations != 1 {
		t.Errorf("%d validations in 20 hours", x.ca.validations)
	}
}

// C4: with one dead edge of two there is no try before the last quarter, and
// then one a day.
func TestTLSOneDeadEdge(t *testing.T) {
	x := newTLSWorld(t)
	x.until(time.Hour, func() bool { return x.active() == 1 })
	_, err := x.db.Exec(t.Context(), `INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(104,'tls-dead','{edge}',now())`)
	tlsMust(t, err)
	cfg := acmeConfig()
	cfg.Edges = []int64{101, 104}
	tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, cfg))
	x.ca.invalid = true
	end := x.state().Certificate.NotAfter
	x.until(68*day, func() bool { return end.Sub(x.clock) < 23*day })
	if x.ca.validations != 1 {
		t.Fatalf("%d validations before the last quarter", x.ca.validations-1)
	}
	if e := x.state().Profile.LastError; e == nil || *e != "challenge_not_ready" {
		t.Error("the reason is not stored")
	}
	from := x.clock
	x.until(12*day, func() bool { return x.clock.Sub(from) > 10*day })
	if n := x.ca.validations - 1; n < 7 || n > 10 {
		t.Errorf("%d validations in the first 10 days of the last quarter", n)
	}
	x.ca.invalid = false
	x.until(2*day, func() bool { return x.active() == 2 })
}

func TestTLSTermsAndAccount(t *testing.T) {
	st, c, _ := tlsFixture(t)
	x := &tlsWorld{t: t, st: st, c: c}
	cfg := acmeConfig()
	cfg.Contact = "postmaster@example.test"
	if e := ConfigureTLS(t.Context(), st, c, cfg); !errors.Is(e, ErrNoTLSIssuer) {
		t.Error("without a way to the issuer", e)
	}
	ca := newFakeIssuer(t, c.now)
	c.Issuer = ca
	for _, terms := range []string{"", "https://terms.example.test/v0", "true"} {
		bad := cfg
		bad.AgreeTerms = terms
		if e := ConfigureTLS(t.Context(), st, c, bad); !errors.Is(e, ErrTLSTerms) {
			t.Errorf("terms %q: %v", terms, e)
		}
	}
	for _, contact := range []string{"no address", "Name <a@example.test>", "a@example.test,b@example.test", "a@example.test?subject=x"} {
		bad := cfg
		bad.Contact = contact
		if e := ConfigureTLS(t.Context(), st, c, bad); !errors.Is(e, ErrTLSContact) {
			t.Errorf("contact %q: %v", contact, e)
		}
	}
	if len(ca.registered) != 0 || x.state().Profile != nil {
		t.Fatal("a refusal reached the issuer or the database")
	}
	tlsMust(t, ConfigureTLS(t.Context(), st, c, cfg))
	s := x.state()
	if *s.Profile.TermsURL != testTerms || !s.Profile.AgreedAt.Equal(c.now()) || s.Account == nil || s.Account.KeyVersion != 1 || !slices.Equal(ca.registered, []string{cfg.Contact}) {
		t.Errorf("agreement not stored: %+v %+v", s.Profile, s.Account)
	}
	status, err := TLSStatus(t.Context(), st, c)
	tlsMust(t, err)
	if strings.Contains(status, "postmaster") || !strings.Contains(status, `caa_record mail.example.org. CAA 0 issue "letsencrypt.org; accounturi=`+s.Account.URL+`; validationmethods=tls-alpn-01"`) {
		t.Error("status:\n" + status)
	}
	// The same account again, and a new one only when the issuer refuses it.
	tlsMust(t, ConfigureTLS(t.Context(), st, c, cfg))
	if got := x.state().Account; *got != *s.Account {
		t.Error("another account without a reason")
	}
	ca.failing["register"] = errDown
	if e := ConfigureTLS(t.Context(), st, c, cfg); !errors.Is(e, errDown) || *x.state().Account != *s.Account {
		t.Error("an outage replaced the account", e)
	}
	ca.failing["register"] = &acmeclient.Error{Code: acmeclient.CodeAccount}
	tlsMust(t, ConfigureTLS(t.Context(), st, c, cfg))
	if got := x.state().Account; got.KeyVersion != 2 || got.URL == s.Account.URL {
		t.Error("a closed account was not replaced")
	}
}

// New terms are shown, and the renewal goes on until the issuer refuses.
func TestTLSNewTerms(t *testing.T) {
	x := newTLSWorld(t)
	x.ca.terms = "https://terms.example.test/v2"
	x.until(time.Hour, func() bool { return x.active() == 1 })
	if e := x.state().Profile.LastError; e == nil || *e != "terms_changed" {
		t.Error("the new terms are not shown")
	}
	cfg := acmeConfig()
	cfg.AgreeTerms = x.ca.terms
	tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, cfg))
	if x.state().Profile.LastError != nil {
		t.Error("the new agreement did not clear them")
	}
}

func TestCheckTLS(t *testing.T) {
	x := newTLSWorld(t)
	check := func(want error) {
		t.Helper()
		if e := CheckTLS(t.Context(), x.st, x.c); !errors.Is(e, want) {
			t.Errorf("at %v: %v, want %v", x.clock, e, want)
		}
	}
	check(ErrTLSUnhealthy)
	x.until(time.Hour, func() bool { return x.active() == 1 })
	check(nil)
	x.clock = x.state().Certificate.NotAfter.Add(-90 * day / 4)
	check(nil)
	x.clock = x.clock.Add(time.Minute)
	check(ErrTLSUnhealthy)
	x.clock = x.clock.Add(90 * day)
	check(ErrTLSUnhealthy)
	if x.active() != 1 {
		t.Error("the expired certificate was taken away")
	}
	// An edge that is ahead does not hide the certificate that has run out.
	_, err := x.db.Exec(t.Context(), `INSERT INTO public_tls_status(server_id,tls_sequence,content_id,state,conflict,challenge,observed_at) SELECT server_id,1000,repeat('a',64),'unknown','control_rollback','none',now() FROM public_tls_edge LIMIT 1
		ON CONFLICT(server_id) DO UPDATE SET tls_sequence=excluded.tls_sequence,content_id=excluded.content_id`)
	tlsMust(t, err)
	check(ErrTLSUnhealthy)
	check(ErrTLSBehind)
}

// An old copy of control does not raise T by itself: while an assigned edge is
// ahead, no order starts and an open one rests, over the whole renewal time and
// past the end of the certificate. After the operator's word it goes on at once.
func TestTLSWorkerRestsBehindAnEdge(t *testing.T) {
	report := func(x *tlsWorld, id, sequence int64) {
		t.Helper()
		_, err := x.db.Exec(t.Context(), `INSERT INTO public_tls_status(server_id,tls_sequence,content_id,state,conflict,challenge,observed_at) VALUES($1,$2,repeat('a',64),'certificate','control_rollback','none',$3)
			ON CONFLICT(server_id) DO UPDATE SET tls_sequence=excluded.tls_sequence,content_id=excluded.content_id,challenge='none',challenge_epoch=NULL,challenge_id=NULL,observed_at=excluded.observed_at`, id, sequence, x.clock)
		tlsMust(t, err)
	}
	for _, open := range []bool{false, true} {
		for _, end := range []string{"after-restore", "server remove"} {
			t.Run(fmt.Sprintf("open=%t/%s", open, end), func(t *testing.T) {
				x := newTLSWorld(t)
				_, err := x.db.Exec(t.Context(), `INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(104,'tls-false','{edge}',now())`)
				tlsMust(t, err)
				cfg := acmeConfig()
				cfg.Edges = []int64{101, 104}
				x.edges = cfg.Edges
				tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, cfg))
				x.until(time.Hour, func() bool { return x.active() == 1 })
				if open {
					x.edges = nil // the edges report, but do not answer the challenge
					x.clock = *x.state().Profile.NextDue
					_, err := x.db.Exec(t.Context(), `UPDATE public_tls_status SET observed_at=$1`, x.clock)
					tlsMust(t, err)
					x.until(time.Minute, func() bool { ch, _ := x.state().Challenge(); return ch != nil })
				}
				before, calls := x.state(), x.ca.calls
				report(x, 104, before.Profile.Sequence+3)
				x.edges = nil
				last := before.Certificate.NotAfter.Add(day)
				for n := 0; x.clock.Before(last); n++ {
					tlsMust(t, x.step(t.Context()))
					if n%5 == 0 { // more minutes of the same day add nothing
						x.clock = x.clock.Add(6 * time.Hour)
						report(x, 104, before.Profile.Sequence+3)
					}
				}
				after := x.state()
				if after.Profile.Sequence != before.Profile.Sequence || x.ca.calls != calls || (after.Order != nil) != open || after.Profile.RetryAt != nil {
					t.Fatalf("T went from %d to %d, %d requests, order %t, retry %v", before.Profile.Sequence, after.Profile.Sequence, x.ca.calls-calls, after.Order != nil, after.Profile.RetryAt)
				}
				if n := strings.Count(x.log.String(), "not renewed until this is solved"); n != 1 || !strings.Contains(x.log.String(), "edge 104 (tls-false) refuses this control") {
					t.Fatalf("%d lines say why the worker rests:\n%s", n, x.log.String())
				}
				x.edges = []int64{101, 104}
				if end == "after-restore" {
					_, err := RaiseTLSAfterRestore(t.Context(), x.st, x.c)
					tlsMust(t, err)
				} else {
					x.edges = []int64{101}
					_, err := x.db.Exec(t.Context(), `DELETE FROM public_tls_edge WHERE server_id=104`)
					tlsMust(t, err)
					_, err = x.db.Exec(t.Context(), `UPDATE servers SET removed_at=now() WHERE id=104`)
					tlsMust(t, err)
				}
				x.until(time.Hour, func() bool { return x.active() == 2 })
			})
		}
	}
}

// A server that gets no certificate cannot stop the renewal with its report.
func TestTLSWorkerIgnoresOtherReports(t *testing.T) {
	x := newTLSWorld(t)
	_, err := x.db.Exec(t.Context(), `INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(104,'tls-false','{edge}',now())`)
	tlsMust(t, err)
	_, err = x.db.Exec(t.Context(), `INSERT INTO public_tls_status(server_id,tls_sequence,content_id,state,conflict,challenge,observed_at) VALUES(104,900,repeat('a',64),'unknown','','none',now())`)
	tlsMust(t, err)
	x.until(time.Hour, func() bool { return x.active() == 1 })
}

// A copy of control that no edge reaches any more does not raise T either.
func TestTLSWorkerSilentEdges(t *testing.T) {
	x := newTLSWorld(t)
	x.until(time.Hour, func() bool { return x.active() == 1 })
	before := x.state().Profile.Sequence
	x.edges = nil
	_, err := x.db.Exec(t.Context(), `UPDATE public_tls_profile SET failures=5`)
	tlsMust(t, err)
	calls := x.ca.calls
	x.clock = x.state().Profile.NextDue.Add(-time.Hour)
	x.until(day, func() bool { return x.clock.After(x.state().Profile.NextDue.Add(12 * time.Hour)) })
	p := x.state().Profile
	if p.Sequence != before || p.Failures != 5 || p.RetryAt != nil || x.ca.calls != calls+1 || strings.Count(x.log.String(), "until an edge reports again") != 1 {
		t.Fatalf("T went from %d to %d, %d failures, retry %v, %d requests\n%s", before, p.Sequence, p.Failures, p.RetryAt, x.ca.calls-calls, x.log.String())
	}
	// It is no failure: the first report is enough, without a wait of a day.
	x.edges = []int64{101}
	x.until(10*time.Minute, func() bool { return x.active() == 2 })
}

// One assigned edge that has reported in the last ten minutes is enough for a
// challenge, and a dropped one is not.
func TestTLSWorkerReportAge(t *testing.T) {
	for _, c := range []struct {
		name       string
		one, other time.Duration
		dropped    bool
		want       bool
	}{
		{"both nine minutes old", 9 * time.Minute, 9 * time.Minute, false, true},
		{"both eleven minutes old", 11 * time.Minute, 11 * time.Minute, false, false},
		{"one edge down", time.Minute, 30 * day, false, true},
		{"only a dropped edge reports", 11 * time.Minute, time.Minute, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newTLSWorld(t)
			exec := func(sql string, args ...any) {
				t.Helper()
				_, err := x.db.Exec(t.Context(), sql, args...)
				tlsMust(t, err)
			}
			exec(`INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(104,'tls-second-age','{edge}',now())`)
			cfg := acmeConfig()
			cfg.Edges = []int64{101, 104}
			tlsMust(t, ConfigureTLS(t.Context(), x.st, x.c, cfg))
			if c.dropped {
				exec(`UPDATE public_tls_edge SET dropped_at=now(),dropped_sequence=1 WHERE server_id=104`)
			}
			for id, age := range map[int64]time.Duration{101: c.one, 104: c.other} {
				exec(`INSERT INTO public_tls_status(server_id,tls_sequence,state,conflict,challenge,observed_at) VALUES($1,0,'unknown','','none',$2)`, id, x.clock.Add(-age))
			}
			for range 5 {
				tlsMust(t, x.step(t.Context()))
			}
			if ch, err := x.state().Challenge(); err != nil || (ch != nil) != c.want {
				t.Fatalf("challenge %t, want %t, %v", ch != nil, c.want, err)
			}
		})
	}
}

// A report that comes while the worker asks the issuer still holds the challenge back.
func TestTLSWorkerReportDuringAStep(t *testing.T) {
	x := newTLSWorld(t)
	before := x.state().Profile.Sequence
	came := false
	x.ca.crash = func(call int, after bool) { // new order, order, challenges
		if call == 3 && !after {
			came = true
			_, err := x.db.Exec(t.Context(), `INSERT INTO public_tls_status(server_id,tls_sequence,content_id,state,conflict,challenge,observed_at) VALUES(101,$1,repeat('a',64),'certificate','control_rollback','none',$2)`, before, x.clock)
			tlsMust(t, err)
		}
	}
	x.ca.calls = 0
	for range 5 {
		tlsMust(t, x.step(t.Context()))
	}
	if after := x.state().Profile.Sequence; !came || after != before {
		t.Fatalf("report %t, T went from %d to %d", came, before, after)
	}
}

// One worker at a time, and Run ends with its context.
func TestTLSWorkerLockAndStop(t *testing.T) {
	x := newTLSWorld(t)
	if _, e := x.st.LockTLSWorker(t.Context()); !errors.Is(e, store.ErrTLSWorkerRunning) {
		t.Fatal("two workers", e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	waits := 0
	w := &TLSWorker{Store: x.st, Keyring: x.kr, Issuer: x.ca, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: x.c.Now}
	w.wait = func(ctx context.Context, d time.Duration) error {
		if d > workerIdle {
			t.Errorf("a wait of %v hides a command", d)
		}
		x.clock = x.clock.Add(d)
		switch waits++; {
		case waits == 1:
			x.ss.Close(ctx)
		case x.active() == 1:
			cancel()
		case waits > 100000:
			t.Error("no certificate")
			cancel()
		}
		x.answer()
		return ctx.Err()
	}
	w.Run(ctx)
	if x.ca.certificates != 1 {
		t.Errorf("%d certificates", x.ca.certificates)
	}
}
