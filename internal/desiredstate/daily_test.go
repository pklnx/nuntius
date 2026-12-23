package desiredstate

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

func TestDailyPublicationReadinessAndStableSource(t *testing.T) {
	ctx := context.Background()
	st := storetest.New(t)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	keys, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	p := &Publisher{Store: st, Keyring: keys.Keyring, Now: func() time.Time { return now }}
	if wrote, err := p.Publish(ctx, now); err != nil || !wrote {
		t.Fatalf("initial: wrote=%v err=%v", wrote, err)
	}
	first, err := st.DesiredPublication(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(pki.ReissueAge - time.Nanosecond)
	if _, err := p.Current(ctx); err != nil {
		t.Fatalf("not yet due: %v", err)
	}
	if wrote, err := p.Publish(ctx, now); err != nil || wrote {
		t.Fatalf("duplicate wake created G: wrote=%v err=%v", wrote, err)
	}
	now = now.Add(time.Nanosecond)
	restarted := &Publisher{Store: st, Keyring: keys.Keyring, Now: p.Now}
	if _, err := restarted.Current(ctx); !errors.Is(err, store.ErrDesiredStateUnavailable) {
		t.Fatalf("due publication served after restart: %v", err)
	}
	if wrote, err := restarted.Publish(ctx, now); err != nil || !wrote {
		t.Fatalf("daily renewal: wrote=%v err=%v", wrote, err)
	}
	if _, err := restarted.Current(ctx); err != nil {
		t.Fatalf("committed renewal not ready: %v", err)
	}
	second, err := st.DesiredPublication(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second.Generation != 2 || first.Revision != second.Revision || !bytes.Equal(first.Source, second.Source) || bytes.Equal(first.Material, second.Material) {
		t.Fatal("daily renewal changed source/hash or reused generation/material")
	}
	if wrote, err := restarted.Publish(ctx, now); err != nil || wrote {
		t.Fatalf("post-renewal wake created G: wrote=%v err=%v", wrote, err)
	}
}

func TestPublicationValidatesTrustWithoutRecipients(t *testing.T) {
	ctx := context.Background()
	st := storetest.New(t)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	keys, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	p := &Publisher{Store: st, Keyring: keys.Keyring, Now: func() time.Time { return now }}
	if _, err := p.Publish(ctx, now); err != nil {
		t.Fatal(err)
	}
	now = keys.Keyring.Anchor(pki.AnchorService).Cert.NotAfter.Add(time.Second)
	if wrote, err := p.Publish(ctx, now); !errors.Is(err, ErrInvalid) || wrote {
		t.Fatalf("expired trust published without recipients: wrote=%v err=%v", wrote, err)
	}
	restarted := &Publisher{Store: st, Keyring: keys.Keyring, Now: p.Now}
	if _, err := restarted.Current(ctx); !errors.Is(err, store.ErrDesiredStateUnavailable) {
		t.Fatalf("failed clean renewal served old G after restart: %v", err)
	}
	last, err := st.DesiredPublication(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if last.Generation != 1 {
		t.Fatalf("failed renewal changed durable G: %d", last.Generation)
	}
}
