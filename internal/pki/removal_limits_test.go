package pki_test

import (
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/store"
)

// A removal whose lists no server could get fails and changes nothing; only a
// forced one goes on, and it says so.
func TestRemovalThatCannotBePublished(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.addServer(t, "small", pki.RoleStore)
	e.addServer(t, "full", pki.RoleStore)
	e.issue(t, "small", pki.PurposeAgent, "")
	if err := pki.Reissue(ctx, e.st, e.keys, dbNow); err != nil {
		t.Fatal(err)
	}
	pkitest.Fill(t, e.st, e.keys, "full", 700, dbNow)
	before := numbers(e.lists(t, dbNow))
	unchanged := func(what string) {
		t.Helper()
		if n := e.scalar(t, "SELECT count(*) FROM certificates WHERE revoked_at IS NOT NULL"); n != 0 {
			t.Errorf("%s: %d certificates revoked", what, n)
		}
		if n := e.scalar(t, "SELECT count(*) FROM servers WHERE removed_at IS NOT NULL"); n != 0 {
			t.Errorf("%s: removed_at set", what)
		}
		if got := numbers(e.lists(t, dbNow)); !mapsEqual(got, before) {
			t.Errorf("%s: numbers %v, want %v", what, got, before)
		}
	}
	if err := pki.CheckRevocable(ctx, e.st, e.keys, "small", dbNow); err != nil {
		t.Fatalf("a check of a normal server: %v", err)
	}
	if err := pki.CheckRevocable(ctx, e.st, e.keys, "full", dbNow); !errors.Is(err, pki.ErrListsTooLarge) {
		t.Fatalf("a check of the full server: %v", err)
	}
	unchanged("the checks")
	if n, err := pki.RevokeServer(ctx, e.st, e.keys, "full", dbNow); !errors.Is(err, pki.ErrListsTooLarge) || n != 0 {
		t.Fatalf("remove: %d, %v", n, err)
	}
	unchanged("the refused removal")

	// Force is only for lists that are too large.
	boom := errors.New("reissue failed")
	hctx := pki.WithHooks(ctx, pki.Hooks{FailReissue: func() error { return boom }})
	if _, _, err := pki.ForceRevokeServer(hctx, e.st, e.keys, "full", dbNow); !errors.Is(err, boom) {
		t.Fatalf("forced with another error: %v", err)
	}
	unchanged("the forced removal with another error")

	n, unpublished, err := pki.ForceRevokeServer(ctx, e.st, e.keys, "full", dbNow)
	if err != nil || !errors.Is(unpublished, pki.ErrListsTooLarge) || n != 700 {
		t.Fatalf("forced: %d, %v, %v", n, unpublished, err)
	}
	if n := e.scalar(t, "SELECT count(*) FROM certificates c JOIN servers s ON s.id=c.server_id WHERE s.name='full' AND s.removed_at IS NOT NULL AND c.revoked_at IS NOT NULL"); n != 700 {
		t.Errorf("%d certificates of the removed server revoked, want 700", n)
	}
	// It ends by itself when the certificates have expired.
	if _, unpublished, err = pki.ForceRevokeServer(ctx, e.st, e.keys, "small", dbNow.Add(pki.LeafLifetime)); err != nil || unpublished != nil {
		t.Fatalf("after the lifetime: %v, %v", unpublished, err)
	}
}

// The role filter taken away revokes the filter's certificates and no other, in the
// same transaction. Lists that no server could get refuse it.
func TestRemoveFilterRole(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.addServer(t, "all", pki.RoleEdge, pki.RoleStore, pki.RoleFilter)
	e.addServer(t, "other", pki.RoleFilter, pki.RoleStore)
	gate := e.issue(t, "all", pki.PurposeGate, pki.RoleFilter)
	kept := []*x509.Certificate{
		e.issue(t, "all", pki.PurposeGate, pki.RoleStore), e.issue(t, "all", pki.PurposeEdge, ""), e.issue(t, "all", pki.PurposeAgent, ""),
		e.issue(t, "other", pki.PurposeGate, pki.RoleFilter),
	}
	if err := pki.Reissue(ctx, e.st, e.keys, dbNow); err != nil {
		t.Fatal(err)
	}
	before := numbers(e.lists(t, dbNow))
	boom := errors.New("reissue failed")
	if _, _, err := pki.RemoveFilterRole(pki.WithHooks(ctx, pki.Hooks{FailReissue: func() error { return boom }}), e.st, e.keys, "all", dbNow); !errors.Is(err, boom) {
		t.Fatalf("without new lists: %v", err)
	}
	const withRole = "SELECT count(*) FROM servers WHERE name = $1 AND 'filter' = ANY(roles)"
	if e.scalar(t, withRole, "all") != 1 || e.scalar(t, "SELECT count(*) FROM certificates WHERE revoked_at IS NOT NULL") != 0 || !mapsEqual(numbers(e.lists(t, dbNow)), before) {
		t.Fatal("a failed removal changed something")
	}
	roles, revoked, err := pki.RemoveFilterRole(ctx, e.st, e.keys, "all", dbNow)
	if err != nil || strings.Join(roles, ",") != "edge,store" || revoked != 1 {
		t.Fatalf("roles %v, %d revoked, %v", roles, revoked, err)
	}
	lists := e.lists(t, dbNow)
	if !lists[pki.AnchorService].IsRevoked(gate.SerialNumber) {
		t.Error("the filter gate's certificate is not on the list")
	}
	for _, c := range kept {
		if lists[pki.AnchorService].IsRevoked(c.SerialNumber) || lists[pki.AnchorAgent].IsRevoked(c.SerialNumber) {
			t.Errorf("%s is on a list", c.Subject.CommonName)
		}
	}
	if _, revoked, err = pki.RemoveFilterRole(ctx, e.st, e.keys, "all", dbNow); err != nil || revoked != 0 || !mapsEqual(numbers(e.lists(t, dbNow)), numbers(lists)) {
		t.Errorf("a second removal: %d revoked, %v", revoked, err)
	}
	if _, err := pki.IssueForServer(ctx, e.st, e.keys, "all", pki.PurposeGate, pki.RoleFilter, gate.PublicKey, dbNow); !errors.Is(err, pki.ErrPolicy) {
		t.Errorf("a certificate for the filter gate without the role: %v", err)
	}

	pkitest.Fill(t, e.st, e.keys, "all", 700, dbNow)
	if _, _, err := pki.ForceRevokeServer(ctx, e.st, e.keys, "all", dbNow); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pki.RemoveFilterRole(ctx, e.st, e.keys, "other", dbNow); !errors.Is(err, pki.ErrListsTooLarge) {
		t.Fatalf("with lists that are too large: %v", err)
	}
	if e.scalar(t, withRole, "other") != 1 {
		t.Error("the refused removal took the role")
	}
}

// Two lists that are each small enough can still be too much for one gate.
func TestCheckPublishableCountsBothListsOfAGate(t *testing.T) {
	keys := pkitest.NewKeys(t, dbNow)
	list := func(name pki.AnchorName, n int) store.CRLRow {
		return store.CRLRow{Anchor: string(name), DER: pkitest.List(t, keys, name, n, dbNow)}
	}
	for _, c := range []struct {
		name                        string
		service, agent, storeClient int
		effect                      string // "" for lists that fit
	}{
		{"small", 10, 10, 10, ""},
		{"both of the control gate", 500, 500, 0, "the control gate keeps its old lists"},
		{"both of a store gate", 500, 0, 500, "no server gets a change while there is a store server"},
		{"lists of different gates", 0, 500, 500, ""},
		{"one list", 0, 0, 700, "no server gets a change"},
		{"both kinds of gate", 500, 500, 500, "no server gets a change while there is a store server"},
	} {
		err := pki.CheckPublishable([]store.CRLRow{list(pki.AnchorService, c.service), list(pki.AnchorAgent, c.agent), list(pki.AnchorStoreClient, c.storeClient)})
		if (err == nil) != (c.effect == "") || err != nil && (!errors.Is(err, pki.ErrListsTooLarge) || !strings.HasSuffix(err.Error(), c.effect)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
