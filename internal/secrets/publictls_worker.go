package secrets

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/pklnx/nuntius/internal/acmeclient"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store"
)

const (
	// issueDistance lies between two certificates for the same names: at most 3
	// in 7 days, where the issuer allows 5.
	issueDistance = 56 * time.Hour
	challengeLife = time.Hour
	// edgeWait is how long all edges get to become ready.
	edgeWait = 10 * time.Minute
	edgePoll = 5 * time.Second
	// workerIdle is the longest wait between two looks at the state. A command
	// takes effect within it.
	workerIdle = time.Minute
	// chainRetry lies between two downloads of a refused chain.
	chainRetry = time.Hour
	day        = 24 * time.Hour
)

// TLSWorker gets and renews the public certificate from the ACME issuer. All
// its state is in the database: it does one step at a time, with a short
// transaction before and after each network call and none during it, and after a
// crash it goes on from the stored step. The steps are the values of
// acme_order.status, which docs/development/public-tls.md describes.
type TLSWorker struct {
	Store   *store.Store
	Keyring *Keyring
	Issuer  TLSIssuer
	Log     *slog.Logger

	// Test seams; nil is the real thing.
	now    func() time.Time
	wait   func(context.Context, time.Duration) error
	random func() float64

	// What this process knows about the order at url. A new process asks the
	// issuer once and then knows it too.
	url         string
	asked, told bool
	polls       int
	// loud is when the last ERROR was logged.
	loud time.Time
	// rests and silent say that the worker has logged why it waits: for an edge
	// that is ahead, or for any report.
	rests, silent bool
}

func (w *TLSWorker) init() {
	if w.now == nil {
		w.now = time.Now
	}
	if w.random == nil {
		w.random = rand.Float64
	}
	if w.wait == nil {
		w.wait = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
}

// Run works until ctx ends. Without the worker lock, which another process
// holds, or without the database it tries again every minute.
func (w *TLSWorker) Run(ctx context.Context) {
	w.init()
	for ctx.Err() == nil {
		if err := w.session(ctx); err != nil && ctx.Err() == nil {
			w.Log.Warn("ACME worker stopped, trying again", "err", err)
		}
		if w.wait(ctx, workerIdle) != nil {
			return
		}
	}
}

func (w *TLSWorker) session(ctx context.Context) error {
	ss, err := w.Store.LockTLSWorker(ctx)
	if err != nil {
		return err
	}
	defer ss.Close(ctx)
	for {
		d, err := w.step(ctx, ss)
		if errors.Is(err, store.ErrTLSConflict) {
			// An import or another configuration won; look again.
			continue
		}
		if err != nil {
			return err
		}
		if d > 0 {
			if err := w.wait(ctx, min(d, workerIdle)); err != nil {
				return err
			}
		}
	}
}

// budgetTLS is the earliest time of the next order for the configured names.
func budgetTLS(p *store.TLSProfile) time.Time {
	if p.LastIssuedAt == nil || !slices.Equal(p.LastIssuedNames, p.Names) {
		return time.Time{}
	}
	return p.LastIssuedAt.Add(issueDistance)
}

// dueTLS says when a certificate is due. The zero time is at once: none is
// active or it has expired, its names are not the configured ones, or the mode
// has just become acme.
func dueTLS(s store.TLSState, now time.Time) time.Time {
	if a := s.Certificate; a == nil || !now.Before(a.NotAfter) || !slices.Equal(a.Names, s.Profile.Names) || s.Profile.NextDue == nil {
		return time.Time{}
	}
	return *s.Profile.NextDue
}

// nextDue leaves a third of the lifetime, half of a short one, and up to a
// thirtieth more at random.
func nextDue(notBefore, notAfter time.Time, random float64) time.Time {
	life := notAfter.Sub(notBefore)
	left := life / 3
	if life < 10*day {
		left = life / 2
	}
	return notAfter.Add(-left - time.Duration(random*float64(life/30)))
}

// backoff is the wait after so many earlier failures in a row.
func backoff(failures int) time.Duration {
	switch failures {
	case 0:
		return time.Minute
	case 1:
		return 10 * time.Minute
	case 2:
		return 100 * time.Minute
	}
	return day
}

// poll is the wait before the next question about the same order.
func (w *TLSWorker) poll() time.Duration {
	w.polls++
	return min(time.Second<<min(w.polls-1, 10), workerIdle)
}

// step does the next thing there is to do and says how long nothing else is.
// Its error is one of the database or of this process, never of the issuer.
func (w *TLSWorker) step(ctx context.Context, ss *store.TLSWorkerSession) (time.Duration, error) {
	s, err := ss.State(ctx)
	if err != nil {
		return 0, err
	}
	p := s.Profile
	if p == nil || p.Mode != "acme" || s.Account == nil {
		return workerIdle, nil
	}
	// An edge that is ahead takes no challenge, and every try would raise T: an old
	// copy of control would get past the edges by itself. Only the operator ends
	// this. A report that comes during a step lets that one step through; the next
	// one that could raise T waits for the edges first.
	ahead, err := ss.Ahead(ctx, s)
	if err != nil {
		return 0, err
	}
	if ahead.ID != 0 {
		if !w.rests {
			w.Log.Warn("public certificate not renewed until this is solved", "err", tlsBehind(ahead))
		}
		w.rests = true
		return workerIdle, nil
	}
	w.rests = false
	now := w.now()
	if p.LastIssuedAt != nil && p.LastIssuedAt.After(now) {
		return 0, ss.IssuedNow(ctx, s, now)
	}
	if p.RetryAt != nil && now.Before(*p.RetryAt) {
		return p.RetryAt.Sub(now), nil
	}
	o, err := s.OpenOrder()
	if err != nil {
		return 0, err
	}
	if o == nil || o.Status == "staged" {
		if until := budgetTLS(p); now.Before(until) {
			return until.Sub(now), nil
		}
	}
	if o == nil {
		if due := dueTLS(s, now); now.Before(due) {
			return due.Sub(now), nil
		}
		if len(s.Edges) == 0 {
			return workerIdle, nil
		}
		return 0, w.stage(ctx, ss, s)
	}
	key, err := w.key(ctx, ss, NameACMEAccount, s.Account.KeyVersion)
	if err != nil {
		return 0, err
	}
	a := acmeclient.Account{URL: s.Account.URL, Key: key}
	if o.URL != w.url {
		w.url, w.asked, w.told, w.polls = o.URL, false, false, 0
	}
	switch o.Status {
	case "staged":
		r, terms, err := w.Issuer.NewOrder(ctx, a, p.Names)
		if err != nil {
			return 0, w.fail(ctx, ss, s, err, store.TLSKeepOrder)
		}
		return 0, ss.Ordered(ctx, s, r.URL, p.TermsURL == nil || terms != *p.TermsURL)
	case "pending":
		return w.authorize(ctx, ss, s, o, a)
	case "processing":
		return w.finalize(ctx, ss, s, o, a)
	case "valid":
		return w.collect(ctx, ss, s, o, a)
	}
	return 0, publictls.ErrInvalid
}

func (w *TLSWorker) key(ctx context.Context, ss *store.TLSWorkerSession, name OptionalSecretName, version int) (*ecdsa.PrivateKey, error) {
	r, err := ss.Secret(ctx, string(name), version)
	if err != nil {
		return nil, err
	}
	return openP256(w.Keyring.sealer, r)
}

func (w *TLSWorker) stage(ctx context.Context, ss *store.TLSWorkerSession, s store.TLSState) error {
	version := s.NextVersion
	var leaf *ecdsa.PrivateKey
	if s.UnusedVersion > 0 {
		var err error
		version = s.UnusedVersion
		if leaf, err = w.key(ctx, ss, NameEdgeTLS, version); err != nil {
			return err
		}
	}
	o, err := stageTLS(w.Keyring.sealer, version, s.Profile.Names, leaf)
	if err != nil {
		return err
	}
	return ss.Stage(ctx, s, o)
}

// authorize delivers the challenge, waits for the edges, tells the issuer and
// follows the order until it no longer waits for a proof.
func (w *TLSWorker) authorize(ctx context.Context, ss *store.TLSWorkerSession, s store.TLSState, o *store.TLSOrder, a acmeclient.Account) (time.Duration, error) {
	now := w.now()
	// A deadline too far ahead was made by a clock that was ahead.
	open := len(o.Challenges) > 0 && now.Before(o.Deadline) && !o.Deadline.After(now.Add(challengeLife))
	if open && w.asked && !w.told {
		return w.tell(ctx, ss, s, o, a)
	}
	if !open && !w.told {
		// Without an edge that would answer, a challenge only raises T, and a copy of
		// control that the edges do not reach must not count up in the meantime. It is
		// no failure: after a start the edges need a moment to report.
		silent, err := ss.Silent(ctx, now.Add(-edgeWait))
		if err != nil {
			return 0, err
		}
		if silent && !w.silent {
			w.Log.Warn("public certificate not renewed until an edge reports again")
		}
		if w.silent = silent; silent {
			return workerIdle, nil
		}
	}
	r, err := w.Issuer.Order(ctx, a, o.URL)
	if err != nil {
		return 0, w.fail(ctx, ss, s, err, restartGone(err))
	}
	w.asked = true
	switch {
	case r.Status == "invalid":
		return 0, w.fail(ctx, ss, s, w.Issuer.Refusal(ctx, a, r), store.TLSRestartOrder)
	case r.Status != "pending":
		return 0, ss.Authorized(ctx, s)
	case w.told && open:
		return w.poll(), nil
	case w.told:
		return 0, w.fail(ctx, ss, s, &acmeclient.Error{Code: acmeclient.CodeAuthorization}, store.TLSRestartOrder)
	case open:
		return w.tell(ctx, ss, s, o, a)
	}
	key, err := w.key(ctx, ss, NameACMEChallenge, o.ChallengeVersion)
	if err != nil {
		return 0, err
	}
	certs, err := w.Issuer.Challenges(ctx, a, r, key)
	if err != nil {
		return 0, w.fail(ctx, ss, s, err, restartGone(err))
	}
	if len(certs) == 0 {
		return w.poll(), nil
	}
	out := make([]publictls.ChallengeCertificate, len(certs))
	for i, c := range certs {
		digest := sha256.Sum256(c.DER)
		out[i] = publictls.ChallengeCertificate{Name: c.Name, DER: base64.StdEncoding.EncodeToString(c.DER), Digest: hex.EncodeToString(digest[:])}
	}
	slices.SortFunc(out, func(a, b publictls.ChallengeCertificate) int {
		if a.Name < b.Name {
			return -1
		}
		return 1
	})
	// A report can have come during the requests; the next step rests then.
	if ahead, err := ss.Ahead(ctx, s); err != nil || ahead.ID != 0 {
		return 0, err
	}
	return 0, ss.Challenge(ctx, s, out, now.Add(challengeLife))
}

// tell waits for the edges and then asks the issuer to validate. The issuer may
// ask any edge, so all must be ready. When it is urgent the ready ones are
// enough, once a day.
func (w *TLSWorker) tell(ctx context.Context, ss *store.TLSWorkerSession, s store.TLSState, o *store.TLSOrder, a acmeclient.Account) (time.Duration, error) {
	c, err := s.Challenge()
	if err != nil {
		return 0, err
	}
	ready, err := ss.ReadyEdges(ctx, &c.Challenge)
	if err != nil {
		return 0, err
	}
	now := w.now()
	all := len(s.Edges) > 0 && !slices.ContainsFunc(s.Edges, func(id int64) bool { return !slices.Contains(ready, id) })
	if !all {
		if now.Before(o.Deadline.Add(edgeWait - challengeLife)) {
			return edgePoll, nil
		}
		last := s.Profile.AttemptedAt
		if len(ready) == 0 || !urgentTLS(s, now) || last != nil && !last.After(now) && now.Sub(*last) < day {
			return 0, w.fail(ctx, ss, s, &acmeclient.Error{Code: "challenge_not_ready"}, store.TLSRestartOrder)
		}
	}
	if err := ss.Attempted(ctx, s, now); err != nil {
		return 0, err
	}
	r, err := w.Issuer.Order(ctx, a, o.URL)
	if err == nil {
		err = w.Issuer.Accept(ctx, a, r)
	}
	if err != nil {
		return 0, w.fail(ctx, ss, s, err, restartGone(err))
	}
	w.told = true
	return w.poll(), nil
}

func gone(err error) bool {
	var e *acmeclient.Error
	return errors.As(err, &e) && e.Gone
}

// restartGone starts an order again that the issuer has lost. It is only for the
// time before the first request for the certificate: after that the issuer may
// have issued, and only the issuance distance allows another order.
func restartGone(err error) int {
	if gone(err) {
		return store.TLSRestartOrder
	}
	return store.TLSKeepOrder
}

// finalize sends the stored request, as often as the issuer still waits for it,
// until the certificate is issued. An order that the issuer does not find may
// be issued too: it counts as that, and collect looks for it.
func (w *TLSWorker) finalize(ctx context.Context, ss *store.TLSWorkerSession, s store.TLSState, o *store.TLSOrder, a acmeclient.Account) (time.Duration, error) {
	r, err := w.Issuer.Order(ctx, a, o.URL)
	if gone(err) {
		return 0, ss.Issued(ctx, s, w.now())
	}
	if err != nil {
		return 0, w.fail(ctx, ss, s, err, store.TLSKeepOrder)
	}
	switch r.Status {
	case "valid":
		return 0, ss.Issued(ctx, s, w.now())
	case "invalid":
		return 0, w.fail(ctx, ss, s, w.Issuer.Refusal(ctx, a, r), store.TLSRestartOrder)
	case "ready":
		if err := w.Issuer.Finalize(ctx, a, r, o.CSR); err != nil {
			return 0, w.fail(ctx, ss, s, err, store.TLSKeepOrder)
		}
	}
	return w.poll(), nil
}

// collect downloads, checks and selects the issued certificate. Nothing here
// goes back to a new order within the issuance distance. After it, a chain that
// is refused and an order or a certificate that the issuer does not find do.
func (w *TLSWorker) collect(ctx context.Context, ss *store.TLSWorkerSession, s store.TLSState, o *store.TLSOrder, a acmeclient.Account) (time.Duration, error) {
	if len(o.Chain) == 0 {
		r, err := w.Issuer.Order(ctx, a, o.URL)
		if err != nil {
			return 0, w.missing(ctx, ss, s, err)
		}
		if r.Status != "valid" {
			// It was not found before and is not issued after all.
			return 0, ss.Authorized(ctx, s)
		}
		chain, err := w.Issuer.Certificate(ctx, a, r)
		var refused *acmeclient.Error
		if err == nil && len(chain) > publictls.MaxChain || errors.As(err, &refused) && refused.Code == acmeclient.CodeCertificate {
			return 0, w.refuse(ctx, ss, s)
		}
		if err != nil {
			return 0, w.missing(ctx, ss, s, err)
		}
		return 0, ss.Downloaded(ctx, s, chain)
	}
	r, err := ss.Secret(ctx, string(NameEdgeTLS), o.LeafVersion)
	if err != nil {
		return 0, err
	}
	der, err := openOptional(w.Keyring.sealer, r)
	if err != nil {
		return 0, err
	}
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), o.Chain...)
	m, err := publictls.ParseBundle(bundle, s.Profile.Names, w.now())
	var early *publictls.NotYetValidError
	if errors.As(err, &early) {
		return 0, w.failed(ctx, ss, s, &acmeclient.Error{Code: acmeclient.CodeCertificate}, early.From, store.TLSKeepOrder)
	}
	if err != nil {
		return 0, w.refuse(ctx, ss, s)
	}
	c, err := candidateTLS(s, "acme", m, o.LeafVersion)
	if err != nil {
		return 0, w.refuse(ctx, ss, s)
	}
	due := nextDue(m.Leaf.NotBefore, m.Leaf.NotAfter, w.random())
	if err := ss.Select(ctx, s, c, due, w.now); err != nil {
		return 0, err
	}
	w.Log.Info("public certificate issued", "version", o.LeafVersion, "expires", m.Leaf.NotAfter.UTC().Format(time.RFC3339), "next_due", due.UTC().Format(time.RFC3339))
	return 0, nil
}

// refuse drops a chain that no clock repairs. It is downloaded again, once an
// hour; after the issuance distance a new order is allowed.
func (w *TLSWorker) refuse(ctx context.Context, ss *store.TLSWorkerSession, s store.TLSState) error {
	now, order := w.now(), store.TLSDropChain
	if distant(s, now) {
		order = store.TLSRestartOrder
	}
	return w.failed(ctx, ss, s, &acmeclient.Error{Code: acmeclient.CodeCertificate}, now.Add(chainRetry), order)
}

// missing records that an issued certificate could not be fetched. The order
// stays; one that the issuer has really lost ends after the issuance distance.
func (w *TLSWorker) missing(ctx context.Context, ss *store.TLSWorkerSession, s store.TLSState, err error) error {
	order := store.TLSKeepOrder
	if gone(err) && distant(s, w.now()) {
		order = store.TLSRestartOrder
	}
	return w.fail(ctx, ss, s, err, order)
}

// distant says that the issuance distance since the last issue is over.
func distant(s store.TLSState, now time.Time) bool {
	at := s.Profile.LastIssuedAt
	return at == nil || !now.Before(at.Add(issueDistance))
}

// fail records a failed try and when the next one is.
func (w *TLSWorker) fail(ctx context.Context, ss *store.TLSWorkerSession, s store.TLSState, err error, order int) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var e *acmeclient.Error
	if !errors.As(err, &e) {
		e = &acmeclient.Error{Code: acmeclient.CodeIssuer, Err: err}
	}
	d := max(backoff(s.Profile.Failures), e.RetryAfter)
	d += time.Duration(w.random() * float64(d/10))
	return w.failed(ctx, ss, s, e, w.now().Add(d), order)
}

func (w *TLSWorker) failed(ctx context.Context, ss *store.TLSWorkerSession, s store.TLSState, e *acmeclient.Error, retry time.Time, order int) error {
	f := store.TLSFailure{Code: e.Code, RetryAt: retry, Order: order}
	// The issuer names what it likes; only a configured name is stored.
	if slices.Contains(s.Profile.Names, e.Name) {
		f.Name = &e.Name
	}
	if e.Problem != "" {
		f.Problem = &e.Problem
	}
	if err := ss.Failed(ctx, s, f); err != nil {
		return err
	}
	level, now := slog.LevelWarn, w.now()
	if urgentTLS(s, now) && now.Sub(w.loud) >= day {
		level, w.loud = slog.LevelError, now
	}
	args := []any{"code", e.Code, "failures", s.Profile.Failures + 1, "retry_at", retry.UTC().Format(time.RFC3339)}
	if f.Name != nil {
		args = append(args, "name", *f.Name)
	}
	if f.Problem != nil {
		args = append(args, "problem", *f.Problem)
	}
	if e.Err != nil {
		args = append(args, "err", e.Err)
	}
	w.Log.Log(ctx, level, "public certificate not renewed", args...)
	return nil
}
