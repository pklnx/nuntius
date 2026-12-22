package desiredstate

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

func TestEdgeIdentityFreezesOnlyWhenItsPublicationCommits(t *testing.T) {
	ctx := context.Background()
	st := storetest.New(t)
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	keys, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	prefixes := []netip.Prefix{netip.MustParsePrefix("172.20.0.0/24")}
	p := &Publisher{Store: st, Keyring: keys.Keyring, EdgePrivate: prefixes, Now: func() time.Time { return now }}
	if wrote, err := p.Publish(ctx, now); err != nil || !wrote {
		t.Fatalf("initial unrelated publication: wrote=%v err=%v", wrote, err)
	}
	if _, err := st.CreateServer(ctx, "new-edge", []string{"edge"}); err != nil {
		t.Fatal(err)
	}
	configure := func(address string) error {
		return st.ConfigureServer(ctx, "new-edge", store.DesiredConfig{EdgeIPv4: netip.MustParseAddr(address), EdgePrivate: prefixes})
	}
	for _, address := range []string{"172.20.0.2", "172.20.0.3"} {
		if err := configure(address); err != nil {
			t.Fatalf("unpublished identity must remain configurable: %v", err)
		}
	}
	p.EdgePrivate = nil
	if wrote, err := p.Publish(ctx, now); !errors.Is(err, ErrInvalid) || wrote {
		t.Fatalf("invalid allocation published: wrote=%v err=%v", wrote, err)
	}
	if err := configure("172.20.0.4"); err != nil {
		t.Fatalf("failed publication froze an uncommitted identity: %v", err)
	}
	p.EdgePrivate = prefixes
	if wrote, err := p.Publish(ctx, now); err != nil || !wrote {
		t.Fatalf("publish this edge: wrote=%v err=%v", wrote, err)
	}
	if err := configure("172.20.0.5"); !errors.Is(err, store.ErrRefused) {
		t.Fatalf("published edge identity changed: %v", err)
	}
	if err := configure("172.20.0.4"); err != nil {
		t.Fatalf("published same-value retry refused: %v", err)
	}
	current, err := p.Current(ctx)
	if err != nil || current.Generation != 2 {
		t.Fatalf("refusal or retry dirtied publication: current=%v err=%v", current, err)
	}
}
