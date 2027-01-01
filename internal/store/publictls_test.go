package store_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testwait"
)

// tlsStoreFixture is a profile over the edges 11 and 12, with certificate 1 and
// its sealed row. The bytes are placeholders: nothing here opens them.
func tlsStoreFixture(t *testing.T) (*testDB, *store.SecretsSession) {
	t.Helper()
	d := newTestDB(t)
	exec(t, d.conn, `INSERT INTO secret_keyring(kek_id,deployment_id) VALUES(decode(repeat('00',16),'hex'),decode(repeat('00',16),'hex'))`)
	exec(t, d.conn, tlsSchemaSecrets+tlsSchemaCertificate+tlsSchemaProfile+tlsSchemaEdge+
		`INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(12,'tls-second','{edge}',now()); INSERT INTO public_tls_edge(server_id) VALUES(12);
		 UPDATE public_tls_profile SET active_version=1`)
	must(t, d.st.AlignTLSContent(context.Background()))
	ss, err := d.st.LockSecrets(context.Background(), false, shortTimeout)
	must(t, err)
	t.Cleanup(func() { ss.Close(context.Background()) })
	return d, ss
}

type tlsMark struct {
	t       int64
	id      string
	g, data int64
}

func readTLSMark(t *testing.T, d *testDB, ss *store.SecretsSession) tlsMark {
	t.Helper()
	s, err := ss.TLSState(context.Background())
	must(t, err)
	id, err := s.ContentID()
	must(t, err)
	m := tlsMark{t: s.Profile.Sequence, id: id}
	must(t, d.conn.QueryRow(context.Background(), `SELECT generation,data_revision FROM desired_state_head`).Scan(&m.g, &m.data))
	return m
}

// Every write whose content differs raises T by one, and no other write does.
// The callers never touch T, and G stays.
func TestTLSWriteRaisesT(t *testing.T) {
	d, ss := tlsStoreFixture(t)
	ctx := context.Background()
	challenges := `[{"dns_name":"mail.example.org","certificate_der_b64":"AA==","sha256":"` + strings.Repeat("a", 64) + `"}]`
	for _, step := range []struct {
		name, sql string
		raises    bool
	}{
		{"staged order without a challenge", tlsSchemaOrder, false},
		{"challenge added", `UPDATE acme_order SET challenges='` + challenges + `'`, true},
		{"order status only", `UPDATE acme_order SET status='pending',retry_at=now(),lease_until=now()`, false},
		{"deadline moved", `UPDATE acme_order SET deadline=deadline+interval '1 minute'`, true},
		{"challenge removed after a failed try", `UPDATE acme_order SET challenges='[]',status='staged'`, true},
		{"chain stored", `UPDATE acme_order SET chain_pem='\x01',status='valid'`, false},
		{"challenge back", `UPDATE acme_order SET challenges='` + challenges + `'`, true},
		{"order deleted with its challenge", `DELETE FROM acme_order`, true},
		{"schedule only", `UPDATE public_tls_profile SET next_due=now(),failures=1,last_error='expired',revision=revision+1`, false},
		{"names", `UPDATE public_tls_profile SET names='{new.example.org}'`, true},
		{"mode", `UPDATE public_tls_profile SET mode='acme',terms_url='https://terms.example.org/',agreed_at=now()`, true},
		{"edge dropped", `UPDATE public_tls_edge SET dropped_at=now(),dropped_sequence=1 WHERE server_id=12`, true},
		{"dropped edge forgotten", `DELETE FROM public_tls_edge WHERE server_id=12`, true},
		{"certificate", `INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES('tls/edge',2,'\x01',decode(repeat('00',16),'hex'),decode(repeat('00',29),'hex'));` +
			strings.Replace(tlsSchemaCertificate, "VALUES(1,", "VALUES(2,", 1) + `UPDATE public_tls_profile SET active_version=2`, true},
	} {
		before := readTLSMark(t, d, ss)
		state, err := ss.TLSState(ctx)
		must(t, err)
		if err := ss.TLSWrite(ctx, state, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, step.sql); return err }); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		after := readTLSMark(t, d, ss)
		if raised := after.t == before.t+1; raised != step.raises || !raised && after.t != before.t {
			t.Errorf("%s: T %d -> %d, want raised=%t", step.name, before.t, after.t, step.raises)
		}
		if (after.id != before.id) != step.raises {
			t.Errorf("%s: content ID changed=%t, want %t", step.name, after.id != before.id, step.raises)
		}
		if after.g != before.g || after.data != before.data {
			t.Errorf("%s: public TLS touched the core generation", step.name)
		}
	}
}

// An order that cannot be read does not keep out the write that removes it.
func TestTLSWriteReplacesUnreadableOrder(t *testing.T) {
	d, ss := tlsStoreFixture(t)
	ctx := context.Background()
	exec(t, d.conn, tlsSchemaOrder+`UPDATE acme_order SET challenges='[1]'`)
	state, err := ss.TLSState(ctx)
	must(t, err)
	if _, err := state.ContentID(); !errors.Is(err, publictls.ErrInvalid) {
		t.Fatalf("unreadable order: %v, want a refusal", err)
	}
	must(t, ss.TLSWrite(ctx, state, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, `DELETE FROM acme_order`); return err }))
	if got := readTLSMark(t, d, ss); got.t != state.Profile.Sequence+1 {
		t.Fatalf("T is %d, want %d", got.t, state.Profile.Sequence+1)
	}
}

// `server remove` of an edge raises T in its own transaction; of any other
// server it does not. The other edge would otherwise see its T with another ID.
func TestServerRemovedRaisesT(t *testing.T) {
	d, ss := tlsStoreFixture(t)
	ctx := context.Background()
	exec(t, d.conn, `INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(13,'tls-stranger','{edge}',now())`)
	remove := func(id int64, fail error) {
		t.Helper()
		err := d.st.PKIWrite(ctx, "server.remove", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
			if err := tx.SetServerRemoved(ctx, id, time.Now()); err != nil {
				return "", nil, err
			}
			return "fixture", nil, fail
		})
		if !errors.Is(err, fail) {
			t.Fatal(err)
		}
	}
	start := readTLSMark(t, d, ss)
	remove(13, nil)
	if got := readTLSMark(t, d, ss); got.t != start.t || got.id != start.id {
		t.Fatalf("removal of a server that is no edge of the profile: T %d -> %d", start.t, got.t)
	}
	remove(12, errors.New("synthetic failure after the removal"))
	if got := readTLSMark(t, d, ss); got.t != start.t || got.id != start.id {
		t.Fatal("a removal that failed changed T or the content")
	}
	remove(12, nil)
	got := readTLSMark(t, d, ss)
	if got.t != start.t+1 || got.id == start.id {
		t.Fatalf("removal of an assigned edge: T %d -> %d, ID changed=%t", start.t, got.t, got.id != start.id)
	}
	// A dropped edge is part of the content too.
	exec(t, d.conn, `UPDATE public_tls_edge SET dropped_at=now(),dropped_sequence=1 WHERE server_id=11`)
	before := readTLSMark(t, d, ss)
	remove(11, nil)
	if got := readTLSMark(t, d, ss); got.t != before.t+1 || got.id == before.id {
		t.Fatal("removal of a dropped edge did not raise T")
	}
	// An exhausted T never holds back a removal.
	exec(t, d.conn, `INSERT INTO public_tls_edge(server_id) VALUES(13); UPDATE servers SET removed_at=NULL WHERE id=13; UPDATE public_tls_profile SET tls_sequence=9223372036854775807`)
	remove(13, nil)
}

// A release with another formula raises T exactly once, at its first start.
func TestAlignTLSContentRaisesOnce(t *testing.T) {
	d, ss := tlsStoreFixture(t)
	ctx := context.Background()
	start := readTLSMark(t, d, ss)
	must(t, d.st.AlignTLSContent(ctx))
	if got := readTLSMark(t, d, ss); got != start {
		t.Fatal("the same formula raised T")
	}
	for _, other := range []int{publictls.ContentVersion - 1, publictls.ContentVersion + 1} {
		before := readTLSMark(t, d, ss)
		exec(t, d.conn, `UPDATE public_tls_profile SET content_version=$1`, other)
		for range 2 {
			must(t, d.st.AlignTLSContent(ctx))
		}
		if got := readTLSMark(t, d, ss); got.t != before.t+1 || got.g != before.g || got.data != before.data {
			t.Fatalf("formula version %d: T %d -> %d, want one raise and no change of G", other, before.t, got.t)
		}
	}
	// A write by a command before that start raises it as well, also when the
	// write itself changes nothing an edge is told.
	before := readTLSMark(t, d, ss)
	exec(t, d.conn, `UPDATE public_tls_profile SET content_version=0`)
	state, err := ss.TLSState(ctx)
	must(t, err)
	must(t, ss.TLSWrite(ctx, state, func(pgx.Tx) error { return nil }))
	must(t, d.st.AlignTLSContent(ctx))
	if got := readTLSMark(t, d, ss); got.t != before.t+1 {
		t.Fatalf("command before the first start: T %d -> %d, want one raise", before.t, got.t)
	}
	exec(t, d.conn, `UPDATE public_tls_profile SET content_version=0,tls_sequence=9223372036854775807`)
	must(t, d.st.AlignTLSContent(ctx))
}

func TestAlignTLSContentWithoutProfile(t *testing.T) {
	d := newTestDB(t)
	must(t, d.st.AlignTLSContent(context.Background()))
}

// A drop from before 00009 gets the profile's T; down gives 00008 back.
func TestPublicTLSDropMigration(t *testing.T) {
	d := newTestDB(t)
	ctx := context.Background()
	must(t, d.st.MigrateDownTo(ctx, 8))
	exec(t, d.conn, tlsSchemaProfile+tlsSchemaEdge+`UPDATE public_tls_profile SET tls_sequence=7; UPDATE public_tls_edge SET dropped_at=now() WHERE server_id=11`)
	_, err := d.st.Migrate(ctx)
	must(t, err)
	var sequence int64
	must(t, d.conn.QueryRow(ctx, `SELECT dropped_sequence FROM public_tls_edge WHERE server_id=11`).Scan(&sequence))
	if sequence != 7 {
		t.Fatalf("the older drop has T %d, want 7", sequence)
	}
	must(t, d.st.MigrateDownTo(ctx, 8))
	var columns, dropped int
	must(t, d.conn.QueryRow(ctx, `SELECT (SELECT count(*) FROM information_schema.columns WHERE table_name='public_tls_edge' AND column_name='dropped_sequence'),(SELECT count(*) FROM public_tls_edge WHERE dropped_at IS NOT NULL)`).Scan(&columns, &dropped))
	if columns != 0 || dropped != 1 {
		t.Fatalf("down left %d columns and %d drops, want 0 and 1", columns, dropped)
	}
}

// A profile from migration 00007 survives 00008 and gets a new T at the first
// start. Down refuses while there is state, and gives 00007's schema back.
func TestPublicTLSDeliveryMigration(t *testing.T) {
	d := newTestDB(t)
	ctx := context.Background()
	columns := func() []string {
		t.Helper()
		rows, err := d.conn.Query(ctx, `SELECT table_name||'.'||column_name||' '||data_type||' '||is_nullable FROM information_schema.columns WHERE table_schema='public' AND (table_name LIKE 'public_tls%' OR table_name LIKE 'acme%')
 UNION ALL SELECT conrelid::regclass||' '||pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid::regclass::text LIKE 'public_tls%' OR conrelid::regclass::text LIKE 'acme%'`)
		must(t, err)
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		must(t, err)
		slices.Sort(got)
		return got
	}
	latest := columns()
	must(t, d.st.MigrateDownTo(ctx, 6))
	must(t, d.st.MigrateUpTo(ctx, 7))
	seven := columns()
	exec(t, d.conn, tlsSchemaProfile+tlsSchemaEdge)
	_, err := d.st.Migrate(ctx)
	must(t, err)
	if !slices.Equal(latest, columns()) {
		t.Fatal("up, down, up gave another schema")
	}
	exec(t, d.conn, `INSERT INTO secret_keyring(kek_id,deployment_id) VALUES(decode(repeat('00',16),'hex'),decode(repeat('00',16),'hex'))`)
	must(t, d.st.AlignTLSContent(ctx))
	var sequence int64
	must(t, d.conn.QueryRow(ctx, `SELECT tls_sequence FROM public_tls_profile`).Scan(&sequence))
	if sequence != 2 {
		t.Fatalf("T after the first start is %d, want 2", sequence)
	}
	if err := d.st.MigrateDownTo(ctx, 7); err == nil {
		t.Fatal("rollback discarded a configured profile")
	}
	exec(t, d.conn, `DELETE FROM public_tls_edge; DELETE FROM public_tls_profile`)
	exec(t, d.conn, `INSERT INTO public_tls_status(server_id,tls_sequence,state,conflict,challenge,observed_at) VALUES(11,0,'unknown','','none',now())`)
	must(t, d.st.MigrateDownTo(ctx, 7))
	if got := columns(); !slices.Equal(seven, got) {
		t.Fatalf("down does not give 00007 back:\n%s\n--\n%s", strings.Join(seven, "\n"), strings.Join(got, "\n"))
	}
}

// T and content come from one snapshot. Read one after the other, a write in
// between would give an edge its T with another content ID.
func TestTLSDeliveryReadsOneSnapshot(t *testing.T) {
	d, ss := tlsStoreFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	const writes = 150
	done := make(chan error, 1)
	go func() {
		done <- func() error {
			for i := range writes {
				state, err := ss.TLSState(ctx)
				if err != nil {
					return err
				}
				// The edges are read last, the profile first.
				sql := `UPDATE public_tls_edge SET dropped_at=now(),dropped_sequence=1 WHERE server_id=12`
				if i%2 == 1 {
					sql = `UPDATE public_tls_edge SET dropped_at=NULL,dropped_sequence=NULL WHERE server_id=12`
				}
				if err := ss.TLSWrite(ctx, state, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql); return err }); err != nil {
					return err
				}
			}
			return nil
		}()
	}()
	seen := map[int64]string{}
	for running := true; running; {
		select {
		case err := <-done:
			must(t, err)
			running = false
		default:
		}
		got, err := d.st.TLSDelivery(ctx, 11)
		must(t, err)
		id, err := got.State.ContentID()
		must(t, err)
		if other, ok := seen[got.State.Profile.Sequence]; ok && other != id {
			t.Fatalf("T %d read with two content IDs", got.State.Profile.Sequence)
		}
		seen[got.State.Profile.Sequence] = id
	}
	if len(seen) < 3 {
		t.Fatalf("only %d states read while %d were written", len(seen), writes)
	}
}

// Only a report that this database cannot explain raises T, once and above the
// highest; nothing else of the state changes. An impossible report is refused.
func TestRaiseTLSAfterRestore(t *testing.T) {
	d, _ := tlsStoreFixture(t)
	ctx := context.Background()
	anna, err := d.st.WithActor(store.AdminActor("anna"))
	must(t, err)
	ss, err := anna.LockSecrets(ctx, false, shortTimeout)
	must(t, err)
	defer ss.Close(ctx)
	exec(t, d.conn, `INSERT INTO servers(id,name,roles,joined_at,removed_at) OVERRIDING SYSTEM VALUE VALUES(13,'tls-removed','{edge}',now(),now());
		UPDATE public_tls_profile SET tls_sequence=20,failures=3,retry_at=now()+interval '1 day';
		UPDATE public_tls_edge SET dropped_at=now(),dropped_sequence=7 WHERE server_id=12;`+tlsSchemaOrder)
	report := func(id, sequence int64, content string) {
		t.Helper()
		exec(t, d.conn, `INSERT INTO public_tls_status(server_id,tls_sequence,content_id,state,conflict,challenge,observed_at) VALUES($1,$2,$3,'unknown','','none',now())
			ON CONFLICT(server_id) DO UPDATE SET tls_sequence=excluded.tls_sequence,content_id=excluded.content_id`, id, sequence, content)
	}
	rest := func() string {
		t.Helper()
		var s string
		must(t, d.conn.QueryRow(ctx, `SELECT (SELECT (to_jsonb(p)-'tls_sequence')::text FROM public_tls_profile p)||(SELECT jsonb_agg(e ORDER BY server_id)::text FROM public_tls_edge e)||(SELECT count(*) FROM control_secrets)||(SELECT to_jsonb(h)::text FROM desired_state_head h)||(SELECT to_jsonb(o)::text FROM acme_order o)`).Scan(&s))
		return s
	}
	own, other := readTLSMark(t, d, ss).id, strings.Repeat("a", 64)
	before, audited := rest(), 0
	for _, step := range []struct {
		name           string
		eleven, twelve int64
		content        string
		want, edge     int64
		err            error
	}{
		{"nobody is ahead", 20, 19, own, 0, 0, nil},
		{"the same T with other content", 20, 19, other, 21, 11, nil},
		{"two are ahead", 25, 30, other, 31, 12, nil},
		{"as far as possible", 21, 20 + 1_000_000, other, 1_000_021, 12, nil},
		{"an impossible T", 21, 20 + 1_000_001, other, 0, 0, store.ErrTLSReport},
	} {
		exec(t, d.conn, `UPDATE public_tls_profile SET tls_sequence=20`)
		report(11, step.eleven, step.content)
		report(12, step.twelve, other)
		report(13, 500, other)
		state, err := ss.TLSState(ctx)
		must(t, err)
		ahead, err := ss.TLSAhead(ctx, state)
		must(t, err)
		if wantAhead := step.edge != 0 || step.err != nil; (ahead.ID != 0) != wantAhead {
			t.Errorf("%s: ahead is %+v", step.name, ahead)
		}
		r, err := ss.RaiseTLSAfterRestore(ctx, state)
		if !errors.Is(err, step.err) {
			t.Fatalf("%s: %v, want %v", step.name, err, step.err)
		}
		want := step.want
		if want == 0 {
			want = 20
		} else {
			audited++
		}
		var audits int
		must(t, d.conn.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE actor='admin:anna' AND action='tls.after-restore' AND object='public-tls'`).Scan(&audits))
		if audits != audited {
			t.Errorf("%s: %d audit entries, want %d", step.name, audits, audited)
		}
		if got := readTLSMark(t, d, ss).t; got != want || err == nil && (r.To != want || r.From != 20 || r.Edge.ID != step.edge) {
			t.Errorf("%s: T %d, result %+v, want T %d above edge %d", step.name, got, r, want, step.edge)
		}
		if got := rest(); got != before {
			t.Errorf("%s: more than T changed:\n%s\n%s", step.name, before, got)
		}
	}
}

// What the caller read must still hold: a T that was raised meanwhile is never
// set back, and an edge that took it is not ahead of the state read before.
func TestRaiseTLSAfterRestoreWithAnOldState(t *testing.T) {
	d, ss := tlsStoreFixture(t)
	ctx := context.Background()
	old, err := ss.TLSState(ctx)
	must(t, err)
	exec(t, d.conn, `UPDATE public_tls_profile SET names='{"new.example.org"}',tls_sequence=tls_sequence+1`)
	now := readTLSMark(t, d, ss)
	exec(t, d.conn, `INSERT INTO public_tls_status(server_id,tls_sequence,content_id,state,conflict,challenge,observed_at) VALUES(11,$1,$2,'certificate','','none',now())`, now.t, now.id)
	if ahead, err := ss.TLSAhead(ctx, old); err != nil || ahead.ID != 0 {
		t.Fatalf("an edge with control's newest state is ahead: %+v, %v", ahead, err)
	}
	exec(t, d.conn, `UPDATE public_tls_status SET tls_sequence=tls_sequence+5`)
	if _, err := ss.RaiseTLSAfterRestore(ctx, old); !errors.Is(err, store.ErrTLSConflict) {
		t.Fatal("a stale state is taken", err)
	}
	if got := readTLSMark(t, d, ss); got != now {
		t.Fatalf("the refused raise changed %+v to %+v", now, got)
	}
}
