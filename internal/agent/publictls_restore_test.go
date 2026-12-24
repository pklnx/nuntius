package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
)

// everyTable runs do for each table of control's database in one transaction,
// without foreign keys and triggers, as a restore loads it.
func (f *producerFixture) everyTable(do string) {
	f.t.Helper()
	must(f.t, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		_, e := tx.Tx.Exec(ctx, `DO $$ DECLARE r record; BEGIN
 SET LOCAL session_replication_role=replica; CREATE SCHEMA IF NOT EXISTS backup;
 FOR r IN SELECT tablename AS name FROM pg_tables WHERE schemaname='public' AND tablename<>'goose_db_version' LOOP `+do+` END LOOP; END $$`)
		return e
	}))
}

func (f *producerFixture) backup() {
	f.t.Helper()
	f.everyTable(`EXECUTE format('CREATE TABLE backup.%I AS TABLE public.%I',r.name,r.name);`)
}

func (f *producerFixture) restore() {
	f.t.Helper()
	f.everyTable(`EXECUTE format('DELETE FROM public.%I',r.name); EXECUTE format('INSERT INTO public.%I OVERRIDING SYSTEM VALUE SELECT * FROM backup.%I',r.name,r.name);`)
}

// Control gets a complete older database, and the edge has seen a newer T. The
// edge refuses it, also when G has long moved on, until the operator says that
// this database counts. An edge that lost its certificate in the backup but got
// it back afterwards keeps it. After an import before that word, the certificate of
// the backup never reaches the edge.
func TestPublicTLSAfterRestore(t *testing.T) {
	for _, name := range []string{"assigned", "old drop", "import before the raise"} {
		t.Run(name, func(t *testing.T) {
			dropped, first := name == "old drop", name == "import before the raise"
			f := newProducerFixture(t)
			f.cfg.Volumes[EdgeACME] = ownDir(t)
			f.provision()
			sid := f.a.id.state.ServerID
			must(t, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
				_, e := tx.Tx.Exec(ctx, `INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(900,'edge-other','{edge}',now())`)
				return e
			}))
			configure := func(edges, drop []int64) {
				t.Helper()
				must(t, secrets.ConfigureTLS(f.ctx, f.st, f.sec, secrets.TLSConfiguration{Mode: "imported", Names: tlsTestNames, Edges: edges, DropEdges: drop}))
			}
			imported := func() {
				t.Helper()
				must(t, secrets.ImportTLS(f.ctx, f.st, f.sec, publictlsfixture.BundleAt(t, publictlsfixture.Key(t), tlsTestNames, 0, f.clock.Now())))
			}
			// pass runs one pass of the agent; its process ends with
			// ErrControlRollback while G is behind, and starts again.
			pass := func(state, conflict string, version int) {
				t.Helper()
				if e := f.a.Reconcile(f.ctx); e != nil && !errors.Is(e, ErrNotReady) && !errors.Is(e, errTransport) && !errors.Is(e, ErrControlRollback) {
					t.Fatal(e)
				}
				held := 0
				if c := f.a.tls.record.Certificate; c != nil {
					held = c.CertificateVersion
				}
				if !strings.Contains(string(f.a.tls.report), `"state":"`+state+`","conflict":"`+conflict+`"`) || held != version {
					t.Fatalf("certificate %d, reported %s; want %d, state %q, conflict %q", held, f.a.tls.report, version, state, conflict)
				}
			}
			day := func() {
				t.Helper()
				f.clock.seconds.Add(int64(24 * time.Hour / time.Second))
				_, e := f.p.Publish(f.ctx, f.clock.Now())
				must(t, e)
			}
			configure([]int64{sid, 900}, nil)
			imported()
			pass("certificate", "", 1)
			if dropped {
				configure([]int64{900}, []int64{sid})
			}
			f.backup()
			if dropped {
				configure([]int64{sid, 900}, nil)
			}
			imported()
			imported()
			f.clock.seconds.Add(int64(24 * time.Hour / time.Second))
			f.publish()
			pass("certificate", "", 3)
			g, last := f.a.journal.State().HighestGeneration, f.a.tls.record.Sequence

			f.restore()
			for range 5 {
				pass("unknown", "control_rollback", 3)
				day()
			}
			pass("unknown", "control_rollback", 3)
			if f.a.journal.State().HighestGeneration <= g {
				t.Fatal("fixture: G has not passed the edge's")
			}
			want := 1
			if first { // the way past a leaked key in the backup
				imported()
				want = 2
				pass("unknown", "control_rollback", 3)
			}
			r, e := secrets.RaiseTLSAfterRestore(f.ctx, f.st, f.sec)
			must(t, e)
			if r.From >= last || r.To != last+1 || r.Edge != sid {
				t.Fatalf("raised %+v, the edge had seen %d", r, last)
			}
			if dropped {
				pass("dropped", "certificate_kept", 3)
				configure([]int64{900}, []int64{sid})
				pass("dropped", "", 0)
			} else {
				pass("certificate", "", want)
			}
			if again, e := secrets.RaiseTLSAfterRestore(f.ctx, f.st, f.sec); e != nil || again.From != again.To {
				t.Fatalf("a second time: %+v, %v", again, e)
			}
		})
	}
}
