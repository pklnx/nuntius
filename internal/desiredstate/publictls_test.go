package desiredstate

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
)

func TestPublicTLSKeepsRealBasePublication(t *testing.T) {
	ctx := t.Context()
	st := storetest.New(t)
	now := publictlsfixture.Now
	cfg := secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: func() time.Time { return now }}
	keys, e := secrets.Bootstrap(ctx, st, cfg)
	if e != nil {
		t.Fatal(e)
	}
	p := &Publisher{Store: st, Keyring: keys.Keyring, Now: cfg.Now, EdgePrivate: []netip.Prefix{netip.MustParsePrefix("172.20.0.0/24")}}
	sv, e := st.CreateServer(ctx, "tls-edge", []string{"edge"})
	if e != nil {
		t.Fatal(e)
	}
	if e := st.ConfigureServer(ctx, sv.Name, store.DesiredConfig{EdgeIPv4: netip.MustParseAddr("172.20.0.2"), EdgePrivate: p.EdgePrivate}); e != nil {
		t.Fatal(e)
	}
	if e := st.PKIWrite(ctx, "fixture.join", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		return sv.Name, nil, tx.SetServerJoined(ctx, sv.ID, now)
	}); e != nil {
		t.Fatal(e)
	}
	if _, e := p.Publish(ctx, now); e != nil {
		t.Fatal(e)
	}
	first, e := p.Current(ctx)
	if e != nil {
		t.Fatal(e)
	}
	before, e := json.Marshal(first.material)
	if e != nil {
		t.Fatal(e)
	}
	if e := secrets.ConfigureTLS(ctx, st, cfg, secrets.TLSConfiguration{Mode: "imported", Names: []string{"mail.example.org"}, Edges: []int64{sv.ID}}); e != nil {
		t.Fatal(e)
	}
	for range 2 {
		b := publictlsfixture.Bundle(t, publictlsfixture.Key(t), []string{"mail.example.org"}, 0)
		if e := secrets.ImportTLS(ctx, st, cfg, b); e != nil {
			t.Fatal(e)
		}
	}
	for range 2 {
		if _, e := secrets.TLSStatus(ctx, st, cfg); e != nil {
			t.Fatal(e)
		}
		if wrote, e := p.Publish(ctx, now); e != nil || wrote {
			t.Fatal("TLS dirtied G/reissued CRLs", e)
		}
	}
	current, e := p.Current(ctx)
	if e != nil {
		t.Fatal(e)
	}
	after, e := json.Marshal(current.material)
	if e != nil || !bytes.Equal(before, after) || first.Generation != current.Generation {
		t.Fatal("TLS changed base material", e)
	}
	// Force the real SQL producer to read a fresh source with optional keys.
	if _, e := st.CreateGroup(ctx, "tls-publication"); e != nil {
		t.Fatal(e)
	}
	reloaded, e := secrets.Read(ctx, st, cfg)
	if e != nil {
		t.Fatal(e)
	}
	p.Keyring = reloaded
	if len(reloaded.Versions()) != 6 {
		t.Fatal("base keyring versions contaminated")
	}
	if wrote, e := p.Publish(ctx, now); e != nil || !wrote {
		t.Fatal("optional keys broke actual publication", e)
	}
	current, e = p.Current(ctx)
	if e != nil || len(current.source.Versions) != 6 {
		t.Fatal("source versions contaminated", e)
	}
}
