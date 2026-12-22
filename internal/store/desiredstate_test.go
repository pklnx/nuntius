package store_test

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/pklnx/nuntius/internal/store"
)

func TestDesiredRevisionOverflowRollsBackWriters(t *testing.T) {
	for _, kind := range []string{"ordinary", "pki-audited", "pki-transaction"} {
		t.Run(kind, func(t *testing.T) {
			d := newTestDB(t)
			ctx := context.Background()
			_, err := d.conn.Exec(ctx, `UPDATE desired_state_head SET data_revision=$1 WHERE id`, int64(math.MaxInt64-1))
			must(t, err)
			write := func(name string) error {
				insert := func(ctx context.Context, tx *store.PKITx) error {
					_, err := tx.InsertServer(ctx, name, []string{"edge"})
					return err
				}
				switch kind {
				case "ordinary":
					_, err := d.st.CreateServer(ctx, name, []string{"edge"})
					return err
				case "pki-audited":
					return d.st.PKIWrite(ctx, "fixture.server", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
						return name, nil, insert(ctx, tx)
					})
				default:
					return d.st.PKITransaction(ctx, insert)
				}
			}
			must(t, write("last-valid"))
			before := configurationState(t, d)
			if before[0] != math.MaxInt64 {
				t.Fatalf("last valid revision not committed: %d", before[0])
			}
			if err := write("overflow"); !errors.Is(err, store.ErrDesiredStateOverflow) {
				t.Fatalf("exhausted revision: %v", err)
			}
			if after := configurationState(t, d); after != before {
				t.Fatalf("overflow changed durable state: %v -> %v", before, after)
			}
			var names []string
			must(t, d.conn.QueryRow(ctx, `SELECT array_agg(name ORDER BY name) FROM servers`).Scan(&names))
			if len(names) != 1 || names[0] != "last-valid" {
				t.Fatalf("overflow committed business rows: %v", names)
			}
		})
	}
}

func TestDesiredRevisionOverflowRollsBackBootstrap(t *testing.T) {
	d := newTestDB(t)
	ctx := context.Background()
	ss, err := d.st.LockSecrets(ctx, true, shortTimeout)
	must(t, err)
	defer ss.Close(ctx)
	// Synthetic identifiers; no key material or user credentials are involved.
	k := store.KeyringRow{KEKID: make([]byte, 16), DeploymentID: make([]byte, 16)}
	_, err = d.conn.Exec(ctx, `UPDATE desired_state_head SET data_revision=$1 WHERE id`, int64(math.MaxInt64))
	must(t, err)
	before := configurationState(t, d)
	if err := ss.CreateSecrets(ctx, k, nil, nil); !errors.Is(err, store.ErrDesiredStateOverflow) {
		t.Fatalf("exhausted bootstrap revision: %v", err)
	}
	keyring, err := ss.Keyring(ctx)
	must(t, err)
	if keyring != nil || configurationState(t, d) != before {
		t.Fatal("failed bootstrap committed keyring or revision")
	}
	_, err = d.conn.Exec(ctx, `UPDATE desired_state_head SET data_revision=$1 WHERE id`, int64(math.MaxInt64-1))
	must(t, err)
	must(t, ss.CreateSecrets(ctx, k, nil, nil))
	keyring, err = ss.Keyring(ctx)
	must(t, err)
	if keyring == nil || configurationState(t, d)[0] != math.MaxInt64 {
		t.Fatal("last valid bootstrap revision did not commit")
	}
}
