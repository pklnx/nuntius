package desiredstate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

func desiredRaceObserver(t *testing.T, p *Publisher) *pgx.Conn {
	t.Helper()
	var name string
	if err := p.Store.PublicationTransaction(context.Background(), func(ctx context.Context, tx *store.PublicationTx) error {
		return tx.Tx.QueryRow(ctx, "SELECT current_database()").Scan(&name)
	}); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(os.Getenv(storetest.EnvURL))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	conn, err := pgx.Connect(context.Background(), u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func desiredRaceResult(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(testwait.Limit(t)):
		t.Fatal("publication/writer did not terminate")
		return nil
	}
}

func desiredRaceSnapshot(t *testing.T, obs *pgx.Conn) string {
	t.Helper()
	var result string
	if err := obs.QueryRow(context.Background(), `SELECT jsonb_build_object('head',(SELECT to_jsonb(h) FROM desired_state_head h),'publication',(SELECT to_jsonb(p) FROM desired_state_publication p),'crls',(SELECT jsonb_agg(to_jsonb(c) ORDER BY anchor) FROM anchor_crls c))::text`).Scan(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

// The candidate is paused after its table reads and same-transaction CRL writes.
// Real public writer APIs must queue before touching business rows or CRLs; their
// later commit must remain dirty and must be incorporated in the next G.
func TestDesiredPublicationWriterRaceKeepsDirty(t *testing.T) {
	for _, kind := range []string{"group", "standalone-reissue", "certificate-issue", "server-remove"} {
		t.Run(kind, func(t *testing.T) {
			p, sv, now := newEdgePublisher(t)
			obs := desiredRaceObserver(t, p)
			ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
			defer cancel()
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pki.IssueForServer(ctx, p.Store, p.Keyring, sv.Name, pki.PurposeAgent, "", key.Public(), now); err != nil {
				t.Fatal(err)
			}
			if wrote, err := p.Publish(ctx, now); err != nil || !wrote {
				t.Fatalf("initial: %v %v", wrote, err)
			}
			if _, err := p.Store.CreateGroup(ctx, "before-snapshot"); err != nil {
				t.Fatal(err)
			}
			reached, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			var pause sync.Once
			p.project = func(pub *Publication, kind string, server int64, kr *secrets.Keyring, at time.Time) ([]byte, error) {
				pause.Do(func() {
					close(reached)
					select {
					case <-release:
					case <-ctx.Done():
					}
				})
				return pub.Bundle(kind, server, kr, at)
			}
			published := make(chan error, 1)
			go func() {
				wrote, err := p.Publish(ctx, now)
				if err == nil && !wrote {
					err = errors.New("candidate was not published")
				}
				published <- err
			}()
			select {
			case <-reached:
			case err := <-published:
				t.Fatalf("candidate did not pause: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			writer := make(chan error, 1)
			var issuedDER string
			go func() {
				var err error
				switch kind {
				case "group":
					_, err = p.Store.CreateGroup(ctx, "after-snapshot")
				case "standalone-reissue":
					err = pki.Reissue(ctx, p.Store, p.Keyring, now)
				case "certificate-issue":
					var cert *x509.Certificate
					cert, err = pki.IssueForServer(ctx, p.Store, p.Keyring, sv.Name, pki.PurposeAgent, "", key.Public(), now.Add(time.Second))
					if err == nil {
						issuedDER = base64.StdEncoding.EncodeToString(cert.Raw)
					}
				case "server-remove":
					_, err = pki.RevokeServer(ctx, p.Store, p.Keyring, sv.Name, now)
				}
				writer <- err
			}()
			storetest.WaitFor(t, obs, writer, "racing writer waiting for source snapshot", storetest.AdvisoryWaitQuery, int64(store.LockClassDesiredState))
			unblock()
			if err := desiredRaceResult(t, published); err != nil {
				t.Fatal(err)
			}
			if err := desiredRaceResult(t, writer); err != nil {
				t.Fatal(err)
			}
			p.project = nil
			var rev, pubrev, g int64
			if err := obs.QueryRow(ctx, `SELECT data_revision,published_revision,generation FROM desired_state_head WHERE id`).Scan(&rev, &pubrev, &g); err != nil {
				t.Fatal(err)
			}
			if g != 2 || rev != pubrev+1 {
				t.Fatalf("racing dirtiness lost: G=%d data=%d published=%d", g, rev, pubrev)
			}
			if _, err := p.Current(ctx); !errors.Is(err, store.ErrDesiredStateUnavailable) {
				t.Fatalf("dirty head served: %v", err)
			}
			var previousSource []byte
			if err := obs.QueryRow(ctx, `SELECT source FROM desired_state_publication WHERE id`).Scan(&previousSource); err != nil {
				t.Fatal(err)
			}
			var previous source
			if err := json.Unmarshal(previousSource, &previous); err != nil {
				t.Fatal(err)
			}
			if len(previous.Groups) != 1 || previous.Groups[0].Name != "before-snapshot" {
				t.Fatal("committed candidate mixed pre/post-snapshot rows")
			}
			for _, server := range previous.Servers {
				if server.ID == sv.ID && server.Removed {
					t.Fatal("candidate incorporated removal after its source snapshot")
				}
			}
			var captured []byte
			if err := obs.QueryRow(ctx, `SELECT public_material FROM desired_state_publication WHERE id`).Scan(&captured); err != nil {
				t.Fatal(err)
			}
			intermediate, err := pki.CurrentLists(ctx, p.Store)
			if err != nil {
				t.Fatal(err)
			}
			if wrote, err := p.Publish(ctx, now); err != nil || !wrote {
				t.Fatalf("catchup: %v %v", wrote, err)
			}
			current, err := p.Current(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if current.Generation != 3 {
				t.Fatalf("catchup G=%d", current.Generation)
			}
			for _, anchor := range pki.Anchors {
				raw, err := base64.StdEncoding.DecodeString(current.trust(string(anchor)).CRLDER)
				if err != nil {
					t.Fatal(err)
				}
				list, err := x509.ParseRevocationList(raw)
				if err != nil {
					t.Fatal(err)
				}
				if list.Number.Int64() <= intermediate[anchor].Number {
					t.Fatalf("%s did not advance past intervening issuance", anchor)
				}
			}
			if kind == "group" {
				found := false
				for _, group := range current.source.Groups {
					found = found || group.Name == "after-snapshot"
				}
				if !found {
					t.Fatal("next G omitted racing group")
				}
			}
			if kind == "server-remove" {
				found := false
				for _, server := range current.source.Servers {
					found = found || (server.ID == sv.ID && server.Removed)
				}
				if !found {
					t.Fatal("next G omitted racing removal")
				}
			}
			if kind == "certificate-issue" && (len(current.material.Certificates) != 1 || current.material.Certificates[0].Certificate.LeafDER != issuedDER) {
				t.Fatal("next G omitted newest issued certificate")
			}
			// Keep the exact old bytes independently: Current's new material must not be
			// the old publication with a different integer attached.
			if string(captured) == string(mustRaceMaterial(t, obs)) {
				t.Fatal("catchup reused old signed material")
			}
		})
	}
}

func mustRaceMaterial(t *testing.T, obs *pgx.Conn) []byte {
	t.Helper()
	var raw []byte
	if err := obs.QueryRow(context.Background(), `SELECT public_material FROM desired_state_publication WHERE id`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

// Kill the actual backend after CRL writes, before publication commit. A new
// Publisher must see the prior exact bytes and recover with the next G only.
func TestDesiredPublicationBackendCrashPreservesGeneration(t *testing.T) {
	p, _, now := newEdgePublisher(t)
	obs := desiredRaceObserver(t, p)
	ctx := context.Background()
	if _, err := p.Publish(ctx, now); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Store.CreateGroup(ctx, "pending"); err != nil {
		t.Fatal(err)
	}
	before := desiredRaceSnapshot(t, obs)
	crashed := false
	p.project = func(pub *Publication, kind string, server int64, kr *secrets.Keyring, at time.Time) ([]byte, error) {
		if !crashed {
			var pid int
			if err := obs.QueryRow(ctx, `SELECT pid FROM pg_locks WHERE locktype='advisory' AND classid=9801 AND objid=0 AND objsubid=2 AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`).Scan(&pid); err != nil {
				return nil, err
			}
			var killed bool
			if err := obs.QueryRow(ctx, `SELECT pg_terminate_backend($1)`, pid).Scan(&killed); err != nil {
				return nil, err
			}
			if !killed {
				return nil, errors.New("backend not terminated")
			}
			crashed = true
		}
		return pub.Bundle(kind, server, kr, at)
	}
	if wrote, err := p.Publish(ctx, now); !crashed || wrote || err == nil {
		t.Fatalf("crash: injected=%v wrote=%v err=%v", crashed, wrote, err)
	}
	if desiredRaceSnapshot(t, obs) != before {
		t.Fatal("backend death partially committed head/publication/CRLs")
	}
	restarted := &Publisher{Store: p.Store, Keyring: p.Keyring, EdgePrivate: p.EdgePrivate, Now: p.Now}
	if wrote, err := restarted.Publish(ctx, now); !wrote || err != nil {
		t.Fatalf("restart recovery: %v %v", wrote, err)
	}
	recovered, err := restarted.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Generation != 2 {
		t.Fatalf("failed candidate consumed G: %d", recovered.Generation)
	}
	committed := desiredRaceSnapshot(t, obs)
	restarted = &Publisher{Store: p.Store, Keyring: p.Keyring, EdgePrivate: p.EdgePrivate, Now: p.Now}
	if wrote, err := restarted.Publish(ctx, now); wrote || err != nil {
		t.Fatalf("clean restart reissued G: %v %v", wrote, err)
	}
	if desiredRaceSnapshot(t, obs) != committed {
		t.Fatal("clean restart changed committed G/source/DER")
	}
}

func TestDesiredWorkerReconnectAndDurableCatchup(t *testing.T) {
	p, _, now := newEdgePublisher(t)
	obs := desiredRaceObserver(t, p)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx, ticks, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	defer func() {
		cancel()
		if err := desiredRaceResult(t, done); err != nil {
			t.Error(err)
		}
	}()
	wait := func(what, query string, args ...any) {
		t.Helper()
		storetest.WaitFor(t, obs, nil, what, query, args...)
	}
	listenerQuery := `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND query='LISTEN nuntius_desired_state' AND state='idle' AND pid<>$1)`
	wait("initial listener", listenerQuery, 0)
	tick := func() {
		t.Helper()
		select {
		case ticks <- now:
		case <-time.After(testwait.Limit(t)):
			t.Fatal("worker did not accept tick")
		}
	}
	tick()
	wait("startup publication", `SELECT generation=1 AND data_revision=published_revision FROM desired_state_head WHERE id`)
	var pid int
	if err := obs.QueryRow(ctx, `SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND query='LISTEN nuntius_desired_state' AND state='idle'`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	var killed bool
	if err := obs.QueryRow(ctx, `SELECT pg_terminate_backend($1)`, pid).Scan(&killed); err != nil || !killed {
		t.Fatalf("disconnect listener: %v %v", killed, err)
	}
	// Deliberately omit NOTIFY in this isolated fixture transaction: model a
	// committed source change whose notification was lost during disconnection.
	if err := p.Store.PublicationTransaction(ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		if _, err := tx.Tx.Exec(ctx, `INSERT INTO customer_groups(name) VALUES('lost-notification')`); err != nil {
			return err
		}
		_, err := tx.Tx.Exec(ctx, `UPDATE desired_state_head SET data_revision=data_revision+1 WHERE id`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	wait("replacement listener", listenerQuery, pid)
	tick()
	wait("durable catchup", `SELECT generation=2 AND data_revision=published_revision FROM desired_state_head WHERE id`)
	current, err := p.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(current.source.Groups) != 1 || current.source.Groups[0].Name != "lost-notification" {
		t.Fatal("reconnect failed to publish durable source")
	}
}
