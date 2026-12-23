package desiredstate

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

func TestPublicationCounterOverflowPreservesCommittedState(t *testing.T) {
	cases := []string{"generation"}
	for _, anchor := range pki.Anchors {
		cases = append(cases, string(anchor))
	}
	for _, exhausted := range cases {
		t.Run(exhausted, func(t *testing.T) {
			ctx := context.Background()
			st := storetest.New(t)
			now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
			keys, err := secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			p := &Publisher{Store: st, Keyring: keys.Keyring, Now: func() time.Time { return now }}
			if wrote, err := p.Publish(ctx, now); err != nil || !wrote {
				t.Fatalf("initial publication: wrote=%v err=%v", wrote, err)
			}
			// Seed only this disposable database at a real counter boundary.
			err = st.PublicationTransaction(ctx, func(ctx context.Context, tx *store.PublicationTx) error {
				if exhausted == "generation" {
					if _, err := tx.Tx.Exec(ctx, `UPDATE desired_state_head SET generation=$1 WHERE id`, int64(math.MaxInt64)); err != nil {
						return err
					}
					_, err := tx.Tx.Exec(ctx, `UPDATE desired_state_publication SET generation=$1 WHERE id`, int64(math.MaxInt64))
					return err
				}
				_, err := tx.Tx.Exec(ctx, `UPDATE anchor_crls SET number=$1 WHERE anchor=$2`, int64(math.MaxInt64), exhausted)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			snapshot := func() string {
				t.Helper()
				var result string
				err := st.PublicationTransaction(ctx, func(ctx context.Context, tx *store.PublicationTx) error {
					return tx.Tx.QueryRow(ctx, `SELECT jsonb_build_object(
						'head',(SELECT to_jsonb(h) FROM desired_state_head h),
						'publication',(SELECT to_jsonb(p) FROM desired_state_publication p),
						'crls',(SELECT jsonb_agg(to_jsonb(c) ORDER BY anchor) FROM anchor_crls c))::text`).Scan(&result)
				})
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			before := snapshot()
			now = now.Add(pki.ReissueAge)
			wrote, err := p.Publish(ctx, now)
			if wrote || err == nil {
				t.Fatalf("exhausted %s published: wrote=%v err=%v", exhausted, wrote, err)
			}
			if exhausted == "generation" && !errors.Is(err, store.ErrDesiredStateOverflow) {
				t.Fatalf("generation exhaustion returned %v", err)
			}
			if exhausted != "generation" && !strings.Contains(err.Error(), "CRL counter exhausted") {
				t.Fatalf("CRL exhaustion returned %v", err)
			}
			if after := snapshot(); after != before {
				t.Fatal("counter exhaustion changed the committed head, source or signed lists")
			}
			restarted := &Publisher{Store: st, Keyring: keys.Keyring, Now: p.Now}
			if _, err := restarted.Current(ctx); !errors.Is(err, store.ErrDesiredStateUnavailable) {
				t.Fatalf("restart served an overdue publication after failed renewal: %v", err)
			}
		})
	}
}
