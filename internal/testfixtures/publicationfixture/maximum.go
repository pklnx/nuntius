// Package publicationfixture builds isolated synthetic data for resource tests.
// It does not import the publication renderer or change production behavior.
package publicationfixture

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// Fixture keeps database/key ownership with the caller's testing.TB cleanup.
type Fixture struct {
	Store             *store.Store
	Keyring           *secrets.Keyring
	URL               string
	DBBytes           int64
	Now               time.Time
	Domain            string
	Mesh, EdgePrivate []netip.Prefix
}

// Mailboxes is the number of mailboxes, and of aliases with three targets each,
// that NUNTIUS_RESOURCE_SIZE names (scripts/resource-sizes.sh, pklnx/nuntius#119):
//
//	target   500 and 500: the target size of 50 active mailboxes, ten times
//	         over; its runs must pass
//	maximum  20,000 and 19,960: the bound of a replica; reported only. Also
//	         the size when the variable is unset
func Mailboxes(tb testing.TB) (mailboxes, aliases int) {
	tb.Helper()
	switch size := os.Getenv("NUNTIUS_RESOURCE_SIZE"); size {
	case "target":
		return 500, 500
	case "", "maximum":
		return 20000, 19960
	default:
		tb.Fatalf("NUNTIUS_RESOURCE_SIZE must be target or maximum, not %q", size)
		return 0, 0
	}
}

// HoldPublication keeps the next publication of the fixture open, with its
// source lock and its candidate, at its first write until release is called. At
// the target size it would otherwise end before the operations that a test
// needs beside it. The trigger waits without PostgreSQL's lock timeout; the
// publication's own deadline stays.
func (f Fixture) HoldPublication(ctx context.Context, tb testing.TB) (release func()) {
	tb.Helper()
	conn, err := pgx.Connect(ctx, f.URL)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = conn.Close(context.Background()) })
	if _, err := conn.Exec(ctx, `CREATE FUNCTION fixture_hold() RETURNS trigger LANGUAGE plpgsql SET lock_timeout=0 AS $$ BEGIN PERFORM pg_advisory_xact_lock(119,0); RETURN NEW; END $$;
		CREATE TRIGGER fixture_hold BEFORE INSERT ON desired_state_publication FOR EACH ROW EXECUTE FUNCTION fixture_hold();
		SELECT pg_advisory_lock(119,0)`); err != nil {
		tb.Fatal(err)
	}
	return func() {
		if _, err := conn.Exec(ctx, `SELECT pg_advisory_unlock_all()`); err != nil {
			tb.Fatal(err)
		}
	}
}

// Maximum owns the bounded database and generated keys. It creates the exact
// source, sized by Mailboxes, shared by publication and real HTTP resource fixtures.
func Maximum(tb testing.TB, edges int) Fixture { return maximum(tb, edges, false, "", time.Time{}) }

// MaximumLong preserves the row counts while using long canonical names
// to exercise agent wire/staging memory, at the maximum near the byte bounds.
func MaximumLong(tb testing.TB, edges int) Fixture { return maximum(tb, edges, true, "", time.Time{}) }

// MaximumLongInDatabase seeds a caller-owned empty disposable database. The
// caller must create and drop it, including after an abnormal native-process exit.
func MaximumLongInDatabase(tb testing.TB, edges int, databaseURL string, issuedAt time.Time) Fixture {
	return maximum(tb, edges, true, databaseURL, issuedAt)
}

func maximum(tb testing.TB, edges int, longNames bool, databaseURL string, issuedAt time.Time) Fixture {
	tb.Helper()
	ctx := context.Background()
	url := databaseURL
	if url == "" {
		url = storetest.NewUnmigrated(tb)
	}
	st, err := store.Open(ctx, url)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(st.Close)
	if _, err := st.Migrate(ctx); err != nil {
		tb.Fatal(err)
	}
	now := issuedAt
	if now.IsZero() {
		now = time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	}
	cfg := secrets.Config{KEKFile: filepath.Join(tb.TempDir(), "kek"), Now: func() time.Time { return now }}
	keys, err := secrets.Bootstrap(ctx, st, cfg)
	if err != nil {
		tb.Fatal(err)
	}
	p := Fixture{Store: st, Keyring: keys.Keyring, Now: now, URL: url, Mesh: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}, EdgePrivate: []netip.Prefix{netip.MustParsePrefix("172.20.0.0/24")}}
	for i := 0; i <= edges; i++ {
		role, name := "edge", fmt.Sprintf("edge-%d", i)
		c := store.DesiredConfig{Mesh: p.Mesh, EdgePrivate: p.EdgePrivate}
		if i == 0 {
			role, name = "store", "store-one"
			c.StoreIPv4 = netip.MustParseAddr("10.20.0.2")
		} else {
			c.EdgeIPv4 = netip.MustParseAddr(fmt.Sprintf("172.20.0.%d", i))
		}
		roles := []string{role}
		if i == 0 {
			roles = append(roles, "filter")
		}
		sv, err := st.CreateServer(ctx, name, roles)
		if err != nil {
			tb.Fatal(err)
		}
		if err := st.ConfigureServer(ctx, name, c); err != nil {
			tb.Fatal(err)
		}
		if err := st.PKIWrite(ctx, "fixture.join", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
			return name, nil, tx.SetServerJoined(ctx, sv.ID, now)
		}); err != nil {
			tb.Fatal(err)
		}
		_, key := pkitest.CSR(tb)
		if _, err := pki.IssueForServer(ctx, st, keys.Keyring, name, pki.PurposeAgent, "", key.Public(), now); err != nil {
			tb.Fatal(err)
		}
		purpose, gateRole := pki.PurposeEdgeDovecot, ""
		if role == "store" {
			purpose, gateRole = pki.PurposeGate, "store"
		}
		if _, err := pki.IssueForServer(ctx, st, keys.Keyring, name, purpose, gateRole, key.Public(), now); err != nil {
			tb.Fatal(err)
		}
	}
	if err := st.SetStoreState(ctx, "store-one.store.nuntius.internal", store.StoreActive); err != nil {
		tb.Fatal(err)
	}
	if _, err := st.CreateGroup(ctx, "customer"); err != nil {
		tb.Fatal(err)
	}
	p.Domain = "example.test"
	if longNames {
		p.Domain = strings.Repeat("a", 59) + "." + strings.Repeat("b", 59) + "." + strings.Repeat("c", 59) + ".test"
	}
	if _, err := st.CreateDomain(ctx, p.Domain, "customer"); err != nil {
		tb.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = conn.Close(ctx) })
	if _, err := secrets.AddDKIMKey(ctx, st, cfg, p.Domain, "one"); err != nil {
		tb.Fatal(err)
	}
	if _, err := st.ActivateDKIMKey(ctx, p.Domain, "one", now); err != nil {
		tb.Fatal(err)
	}
	if _, err := st.SetSending(ctx, p.Domain, true); err != nil {
		tb.Fatal(err)
	}
	if err := secrets.WithSRSKey(ctx, st, cfg, func(seal store.SealSRSKey) error {
		r := seal()
		_, err := conn.Exec(ctx, `INSERT INTO control_secrets(name,version,kek_id,sealed) VALUES($1,$2,$3,$4)`, r.Name, r.Version, r.KEKID, r.Sealed)
		return err
	}); err != nil {
		tb.Fatal(err)
	}
	mailboxes, aliases := Mailboxes(tb)
	// Up to half of the aliases, and at most as many as control allows, have an
	// outside target in place of their third mailbox. So the number of rows stays.
	outside := min(aliases/2, store.MaxExternalTargets)
	hash := "{SSHA256}" + base64.StdEncoding.EncodeToString(make([]byte, 36))
	// Direct SQL seeds only this disposable fixture, before its first G.
	// Schema triggers take per-address advisory locks. Bound fixture-only
	// seed transactions rather than changing PostgreSQL's shared limits.
	for first := 1; first <= mailboxes; first += 250 {
		if _, err := conn.Exec(ctx, `INSERT INTO mailboxes(domain_id,local_part,password_hash,quota_bytes,limit_hour,limit_day,store_id) SELECT d.id,CASE WHEN $4::boolean THEN 'u'||repeat('x',55)||lpad(n::text,5,'0') ELSE 'user'||n END,$1,1024,100,1000,s.id FROM domains d CROSS JOIN stores s CROSS JOIN generate_series($2::integer,$3::integer) n`, hash, first, min(first+249, mailboxes), longNames); err != nil {
			tb.Fatal(err)
		}
	}
	for first := 1; first <= aliases; first += 250 {
		err := func() error {
			tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, `INSERT INTO aliases(domain_id,local_part) SELECT d.id,CASE WHEN $3::boolean THEN 'a'||repeat('x',55)||lpad(n::text,5,'0') ELSE 'alias'||n END FROM domains d CROSS JOIN generate_series($1::integer,$2::integer) n`, first, min(first+249, aliases), longNames); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO alias_targets(alias_id,mailbox_id) SELECT a.id,m.id FROM aliases a CROSS JOIN (SELECT id,row_number() OVER (ORDER BY id) AS n FROM mailboxes ORDER BY id LIMIT 3) m WHERE a.id BETWEEN $1 AND $2 AND (m.n<3 OR a.id>$3)`, first, min(first+249, aliases), outside); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO alias_external_targets(alias_id,address) SELECT id,'outside'||id||'@'||CASE WHEN $3::boolean THEN repeat('d',59)||'.' ELSE '' END||'outside.test' FROM aliases WHERE id BETWEEN $1 AND $2`, first, min(first+249, outside), longNames); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}()
		if err != nil {
			tb.Fatal(err)
		}
	}
	var size int64
	if err := conn.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&size); err != nil || size > 200<<20 {
		tb.Fatalf("fixture size: bytes=%d err=%v", size, err)
	}
	p.DBBytes = size
	return p
}
