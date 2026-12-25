package join_test

import (
	"context"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// A rejoin (pklnx/nuntius#12): a joined server gets new keys with a token from
// `server token --rejoin`, and every earlier certificate is revoked.

// joined adds the server name, joins it a minute later and returns its first
// token and agent certificate.
func (e *env) joined(t *testing.T, name string, roles ...string) (join.Token, *x509.Certificate) {
	t.Helper()
	tok := e.add(t, name, roles...)
	resp, err := e.redeem(context.Background(), t, tok, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	return tok, leafOf(t, resp.AgentCert)
}

func leafOf(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (e *env) rejoinToken(t *testing.T, name string, at time.Time) join.Token {
	t.Helper()
	tok, err := join.NewRejoinToken(context.Background(), e.st, e.service(), name, join.DefaultTTL, at)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (e *env) issue(t *testing.T, server string, p pki.Purpose, role string, at time.Time) *x509.Certificate {
	t.Helper()
	_, key := pkitest.CSR(t)
	c, err := pki.IssueForServer(context.Background(), e.st, e.keys, server, p, role, &key.PublicKey, at)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// revoked tells whether the list der of the anchor names the serial.
func (e *env) revoked(t *testing.T, anchor pki.AnchorName, der []byte, serial *big.Int, at time.Time) bool {
	t.Helper()
	l, err := pki.VerifyCRL(der, e.keys.Anchor(anchor).Cert, nil, at)
	if err != nil {
		t.Fatal(err)
	}
	return l.IsRevoked(serial)
}

// unchanged checks what a refused or failed redeem must leave as it is.
func (e *env) unchanged(t *testing.T, what string, certificates int64) {
	t.Helper()
	if n := e.scalar(t, "SELECT count(*) FROM certificates"); n != certificates {
		t.Errorf("%s: %d certificates, want %d", what, n, certificates)
	}
	if n := e.scalar(t, "SELECT count(*) FROM certificates WHERE revoked_at IS NOT NULL"); n != 0 {
		t.Errorf("%s: %d certificates revoked", what, n)
	}
}

// Every certificate of the server that is not revoked yet gets revoked: those
// of the agent, also one from before a renewal, of the store gate and of the
// edge Dovecot. The lists in the answer and in the database name them.
func TestRejoinRevokesEveryCertificate(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	_, first := e.joined(t, "s1", "edge", "store")
	_, other := e.joined(t, "s2", "store")
	day12 := now.Add(12 * 24 * time.Hour)
	old := map[string]struct {
		cert   *x509.Certificate
		anchor pki.AnchorName
	}{
		"agent before the renewal": {first, pki.AnchorAgent},
		"agent":                    {e.issue(t, "s1", pki.PurposeAgent, "", day12), pki.AnchorAgent},
		"store gate":               {e.issue(t, "s1", pki.PurposeGate, pki.RoleStore, day12), pki.AnchorService},
		"edge Dovecot":             {e.issue(t, "s1", pki.PurposeEdgeDovecot, "", day12), pki.AnchorStoreClient},
	}
	joinedAt := e.scalar(t, "SELECT extract(epoch FROM joined_at)::bigint FROM servers WHERE name = 's1'")

	at := day12.Add(time.Hour)
	tok := e.rejoinToken(t, "s1", at)
	resp, err := e.redeem(ctx, t, tok, at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Minute)
	fresh := leafOf(t, resp.AgentCert)
	if len(fresh.URIs) != 1 || fresh.URIs[0].String() != first.URIs[0].String() {
		t.Errorf("the new certificate is for %v, want %v", fresh.URIs, first.URIs)
	}
	lists, err := pki.CurrentLists(ctx, e.st)
	if err != nil {
		t.Fatal(err)
	}
	answer := map[pki.AnchorName][]byte{pki.AnchorAgent: resp.AgentCRL, pki.AnchorService: resp.ServiceCRL}
	for name, o := range old {
		if !e.revoked(t, o.anchor, lists[o.anchor].DER, o.cert.SerialNumber, at) {
			t.Errorf("%s: not revoked", name)
		}
		if der := answer[o.anchor]; der != nil && !e.revoked(t, o.anchor, der, o.cert.SerialNumber, at) {
			t.Errorf("%s: not in the answer's list", name)
		}
	}
	for name, c := range map[string]*x509.Certificate{"the new certificate": fresh, "another server's certificate": other} {
		if e.revoked(t, pki.AnchorAgent, lists[pki.AnchorAgent].DER, c.SerialNumber, at) {
			t.Errorf("%s is revoked", name)
		}
	}
	if n := e.scalar(t, "SELECT count(*) FROM certificates WHERE revocation_reason = 4"); n != 4 {
		t.Errorf("%d certificates revoked as superseded, want 4", n)
	}
	if got := e.scalar(t, "SELECT extract(epoch FROM joined_at)::bigint FROM servers WHERE name = 's1'"); got != joinedAt {
		t.Error("joined_at changed")
	}
	serial := fresh.SerialNumber.Text(16)
	if r := resp.Rejoin; r == nil || r.Server != "s1" || r.Serial != serial || r.Revoked != 4 {
		t.Errorf("for control's log: %+v", resp.Rejoin)
	}
	if n := e.scalar(t, `SELECT count(*) FROM audit_log WHERE object = 's1' AND (action = 'server.token' AND details->'rejoin' = 'true'
		OR action = 'server.join' AND details->'rejoin' = 'true' AND details->'revoked_certificates' = '4' AND details->>'serial' = $1)`, serial); n != 2 {
		t.Errorf("%d audit rows about the rejoin, want 2", n)
	}
	_, err = e.redeem(ctx, t, tok, at)
	refusedFor(t, "the rejoin token again", err, join.ErrTokenUsed)
}

// Only --rejoin gives a joined server a token, and a token from before the
// join does not work as one.
func TestRejoinNeedsItsOwnToken(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	old, _ := e.joined(t, "s1", "store")
	at := now.Add(2 * time.Minute)
	if _, err := join.NewToken(ctx, e.st, e.service(), "s1", time.Hour, at); !errors.Is(err, join.ErrAlreadyJoined) || !strings.Contains(err.Error(), "--rejoin") {
		t.Errorf("a normal token for a joined server: %v", err)
	}
	if _, err := e.obs.Exec(ctx, "UPDATE join_tokens SET used_at = NULL"); err != nil {
		t.Fatal(err)
	}
	_, err := e.redeem(ctx, t, old, at)
	refusedFor(t, "the token of the first join", err, join.ErrAlreadyJoined)
	e.unchanged(t, "after the refusals", 1)
}

// --rejoin is refused for a server that has not joined, for a removed one, and
// while the clock is before the join.
func TestRejoinTokenRefusals(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.add(t, "new", "store")
	e.joined(t, "gone", "store")
	e.joined(t, "s1", "store")
	if _, err := pki.RevokeServer(ctx, e.st, e.keys, "gone", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		at   time.Time
		want error
		text string
	}{
		{"new", now.Add(time.Hour), join.ErrNotJoined, "has not joined"},
		{"gone", now.Add(time.Hour), join.ErrRemoved, "was removed"},
		{"s1", now.Add(59 * time.Second), join.ErrClock, "clock is before"},
		{"nope", now.Add(time.Hour), store.ErrNotFound, "nope"},
	} {
		if _, err := join.NewRejoinToken(ctx, e.st, e.service(), c.name, time.Hour, c.at); !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if n := e.scalar(t, "SELECT count(*) FROM join_tokens"); n != 3 {
		t.Errorf("%d tokens, want the 3 of server add", n)
	}
	e.rejoinToken(t, "s1", now.Add(time.Minute)) // the very moment of the join
}

// A removal between the token and its redeem wins; a second token makes the
// first one unusable.
func TestRejoinTokenIsOvertaken(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	at := now.Add(time.Hour)
	e.joined(t, "s1", "store")
	first := e.rejoinToken(t, "s1", at)
	second := e.rejoinToken(t, "s1", at)
	_, err := e.redeem(ctx, t, first, at)
	refusedFor(t, "the first of two tokens", err, join.ErrTokenInvalidated)
	e.unchanged(t, "the first of two tokens", 1)

	if _, err := pki.RevokeServer(ctx, e.st, e.keys, "s1", at); err != nil {
		t.Fatal(err)
	}
	_, err = e.redeem(ctx, t, second, at)
	refusedFor(t, "after the removal", err, join.ErrTokenInvalidated)
	// removed_at alone refuses too.
	if _, err := e.obs.Exec(ctx, "UPDATE join_tokens SET invalidated_at = NULL"); err != nil {
		t.Fatal(err)
	}
	_, err = e.redeem(ctx, t, second, at)
	refusedFor(t, "after the removal, with a valid token", err, join.ErrRemoved)
	if n := e.scalar(t, "SELECT count(*) FROM certificates"); n != 1 {
		t.Errorf("%d certificates, want 1: a removed server got one", n)
	}
}

// Two redeems of one rejoin token at the same time: one wins.
func TestConcurrentRejoins(t *testing.T) {
	e := newEnv(t)
	at := now.Add(time.Hour)
	e.joined(t, "s1", "store")
	tok := e.rejoinToken(t, "s1", at)
	g := newGate(t, 2)
	ctx := join.WithHooks(context.Background(), join.Hooks{AfterLock: g.hook})
	done := make(chan error, 2)
	for range 2 {
		go func() { _, err := e.redeem(ctx, t, tok, at); done <- err }()
	}
	g.wait(t, "a redeem")
	storetest.WaitFor(t, e.obs, nil, "the second redeem", storetest.AdvisoryWaitQuery, store.LockClassDesiredState)
	g.open()
	errs := []error{<-done, <-done}
	if errs[0] != nil {
		slices.Reverse(errs)
	}
	if errs[0] != nil {
		t.Errorf("no redeem succeeded: %v", errs)
	}
	refusedFor(t, "the other redeem", errs[1], join.ErrTokenUsed)
	if n := e.scalar(t, "SELECT count(*) FROM certificates"); n != 2 {
		t.Errorf("%d certificates, want the first and one new", n)
	}
}

// brokenKeys has no anchor for the last list, so the reissue fails.
type brokenKeys struct{ pkitest.Keys }

func (k brokenKeys) Anchor(name pki.AnchorName) *pki.Anchor {
	if name == pki.Anchors[len(pki.Anchors)-1] {
		return nil
	}
	return k.Keys.Anchor(name)
}

// A wrong secret, a failing reissue and a redeem after the token's lifetime
// change nothing, and the token still works within it.
func TestFailedRejoinChangesNothing(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	at := now.Add(time.Hour)
	e.joined(t, "s1", "store")
	tok := e.rejoinToken(t, "s1", at)
	numbers := "SELECT sum(number)::bigint FROM anchor_crls"
	before := e.scalar(t, numbers)

	wrong := tok
	wrong.Secret[0] ^= 1
	_, err := e.redeem(ctx, t, wrong, at)
	refusedFor(t, "wrong secret", err, join.ErrUnknownToken)
	e.unchanged(t, "wrong secret", 1)

	csr, _ := pkitest.CSR(t)
	if _, err := join.Redeem(ctx, e.st, brokenKeys{e.keys}, tok, csr, at); err == nil || errors.Is(err, join.ErrRefused) {
		t.Errorf("without an anchor: %v, want the reissue's error", err)
	}
	e.unchanged(t, "failing reissue", 1)
	if got := e.scalar(t, numbers); got != before {
		t.Errorf("list numbers %d, want %d", got, before)
	}
	_, err = e.redeem(ctx, t, tok, at.Add(join.DefaultTTL))
	refusedFor(t, "after its lifetime", err, join.ErrTokenExpired)
	e.unchanged(t, "after its lifetime", 1)
	if _, err := e.redeem(ctx, t, tok, at); err != nil {
		t.Errorf("the token afterwards: %v", err)
	}
}
