package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/acmeclient"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
	"github.com/pklnx/nuntius/internal/testwait"
)

// everyTable runs do for each table of control's database in one transaction,
// without foreign keys and triggers, as a restore loads it. r.columns leaves out
// generated columns, as a dump does.
func (f *producerFixture) everyTable(do string) {
	f.t.Helper()
	must(f.t, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		_, e := tx.Tx.Exec(ctx, `DO $$ DECLARE r record; BEGIN
 SET LOCAL session_replication_role=replica; CREATE SCHEMA IF NOT EXISTS backup;
 FOR r IN SELECT table_name AS name, string_agg(quote_ident(column_name),',') AS columns FROM information_schema.columns
  WHERE table_schema='public' AND table_name<>'goose_db_version' AND is_generated='NEVER' GROUP BY table_name LOOP `+do+` END LOOP; END $$`)
		return e
	}))
}

func (f *producerFixture) backup() {
	f.t.Helper()
	f.everyTable(`EXECUTE format('CREATE TABLE backup.%I AS TABLE public.%I',r.name,r.name);`)
}

func (f *producerFixture) restore() {
	f.t.Helper()
	f.everyTable(`EXECUTE format('DELETE FROM public.%I',r.name); EXECUTE format('INSERT INTO public.%1$I (%2$s) OVERRIDING SYSTEM VALUE SELECT %2$s FROM backup.%1$I',r.name,r.columns);`)
}

// Control gets a complete older database, and the edge has seen a newer T. The
// edge refuses it, also when G has long moved on, until the operator says that
// this database counts. An edge that lost its certificate in the backup but got
// it back afterwards keeps it. After an import before that word, the certificate of
// the backup never reaches the edge.
func TestPublicTLSAfterRestore(t *testing.T) {
	t.Parallel()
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
				imported()
				want = 3
				pass("unknown", "control_rollback", 3)
				// Control's 3 is not the 3 that the edge has.
				status, e := secrets.TLSStatus(f.ctx, f.st, f.sec)
				must(t, e)
				if !strings.Contains(status, "postfix_version 3 ") || !strings.Contains(status, "waiting: certificate_version 3 is not in use yet in: Postfix, Dovecot") {
					t.Fatalf("two certificates with one number are taken for one:\n%s", status)
				}
			}
			r, e := secrets.RaiseTLSAfterRestore(f.ctx, f.st, f.sec)
			must(t, e)
			if r.From > last || r.To != last+1 || r.Edge.ID != sid {
				t.Fatalf("raised %+v, the edge had seen %d", r, last)
			}
			if dropped {
				pass("dropped", "certificate_kept", 3)
				configure([]int64{900}, []int64{sid})
				pass("dropped", "", 0)
			} else {
				pass("certificate", "", want)
				d, e := f.st.TLSDelivery(f.ctx, sid)
				must(t, e)
				if f.a.tls.record.Certificate.Fingerprint != d.State.Certificate.Fingerprint {
					t.Fatal("the edge holds another certificate than control's")
				}
			}
			if again, e := secrets.RaiseTLSAfterRestore(f.ctx, f.st, f.sec); e != nil || again.From != again.To {
				t.Fatalf("a second time: %+v, %v", again, e)
			}
		})
	}
}

// The real order: the operator's word comes at once, while control's G is far
// behind the edge's. The services take the certificate all the same, and nothing
// else of the refused publication. The restored control gives the numbers 2 and 3
// again, and no report or status mixes them up with those from before.
func TestPublicTLSAfterRestoreWithGBehind(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.cfg.Volumes[EdgeACME] = ownDir(t)
	f.provision()
	sid := f.a.id.state.ServerID
	dc := f.dc[EdgeDovecot]
	dc.Start()
	imported := func() string {
		t.Helper()
		must(t, secrets.ImportTLS(f.ctx, f.st, f.sec, publictlsfixture.BundleAt(t, publictlsfixture.Key(t), tlsTestNames, 0, f.clock.Now())))
		d, e := f.st.TLSDelivery(f.ctx, sid)
		must(t, e)
		return d.State.Certificate.Fingerprint
	}
	// pass is one start of the agent: a refused publication ends it.
	pass := func(rollback bool) {
		t.Helper()
		must(t, f.a.Close())
		var e error
		f.a, e = Open(f.cfg, f.a.opt)
		must(t, e)
		f.clock.seconds.Add(120)
		e = f.a.Reconcile(f.ctx)
		if errors.Is(e, ErrControlRollback) != rollback || e != nil && !rollback && !errors.Is(e, ErrNotReady) {
			t.Fatalf("rollback=%t: %v", rollback, e)
		}
	}
	served := func(what, postfix, dovecot string) {
		t.Helper()
		set := strconv.FormatUint(f.a.journal.State().Dovecot[EdgeDovecot].Set, 10)
		for path, want := range map[string]string{
			filepath.Join(f.cfg.Volumes[Postfix], "tls.pem"):                     postfix,
			filepath.Join(f.cfg.Volumes[EdgeDovecot], "sets", set, "server.pem"): dovecot,
		} {
			raw, e := os.ReadFile(path)
			must(t, e)
			leaf, e := firstCertificate(raw)
			must(t, e)
			if sum(leaf.Raw) != want {
				t.Fatalf("%s: %s holds another certificate", what, path)
			}
		}
		if !bytes.Contains(dc.readConf(), []byte("/sets/"+set+"/server.pem")) {
			t.Fatalf("%s: nuntius.conf does not name set %s", what, set)
		}
	}
	status := func(what string, want ...string) {
		t.Helper()
		out, e := secrets.TLSStatus(f.ctx, f.st, f.sec)
		must(t, e)
		for _, w := range want {
			if no, found := strings.CutPrefix(w, "!"); strings.Contains(out, no) == found {
				t.Fatalf("%s: want %q in:\n%s", what, w, out)
			}
		}
	}
	change := func(name string, i int) {
		t.Helper()
		_, e := f.st.CreateGroup(f.ctx, name+"-"+strconv.Itoa(i))
		must(t, e)
	}
	publish := func() { // as publish, but the control gate takes no older list
		t.Helper()
		_, e := f.p.Publish(f.ctx, f.clock.Now())
		must(t, e)
	}
	must(t, secrets.ConfigureTLS(f.ctx, f.st, f.sec, secrets.TLSConfiguration{Mode: "imported", Names: tlsTestNames, Edges: []int64{sid}}))
	first := imported()
	pass(false)
	pass(false)
	served("before the backup", first, first)
	f.backup()
	imported()
	last := imported()
	for range 4 {
		f.clock.seconds.Add(int64(24 * time.Hour / time.Second))
		f.publish()
		pass(false)
	}
	for i := range 20 { // changes: G gets far ahead
		change("lost", i)
		f.publish()
	}
	pass(false)
	served("before the restore", last, last)
	status("before the restore", "postfix_version 3 dovecot_version 3 ", "!waiting", "!attention")

	f.restore()
	publish()
	before := f.a.journal.State()
	others := func() string {
		t.Helper()
		var all []byte
		for _, path := range []string{filepath.Join(f.cfg.Volumes[EdgeReplica], "replica.json"), filepath.Join(f.cfg.Volumes[EdgeGate], "egress.json"),
			filepath.Join(f.cfg.Volumes[StoreGate], "bundle.pem"), filepath.Join(f.cfg.Volumes[EdgeDovecot], "sets", strconv.FormatUint(f.a.journal.State().Dovecot[EdgeDovecot].Set, 10), "client.pem"),
			filepath.Join(f.cfg.Volumes[EdgeDovecot], "sets", strconv.FormatUint(f.a.journal.State().Dovecot[EdgeDovecot].Set, 10), "trust.pem")} {
			raw, e := os.ReadFile(path)
			must(t, e)
			all = append(all, raw...)
		}
		return sum(all)
	}
	kept := others()
	pass(true)
	served("refused", last, last)
	status("refused", "attention edge ", "conflict control_rollback", " waiting: certificate_version 1 is not in use yet in: Postfix, Dovecot; the edge has reported no publication since ")
	_, e := secrets.RaiseTLSAfterRestore(f.ctx, f.st, f.sec)
	must(t, e)
	pass(true)
	served("after the command", first, first)
	// The report of that pass went out before its steps.
	status("after the command", "postfix_version none dovecot_version none ", "waiting: certificate_version 1 is not in use yet in: Postfix, Dovecot; the edge has reported no publication since ", "!attention")
	pass(true)
	status("one start later", "certificate_version 1\n", "postfix_version 1 dovecot_version 1 ", "!waiting")

	// Some days later G is still behind. After a week the lists that the edge holds
	// run out, and it does not reach a restored control any more.
	for range 5 {
		f.clock.seconds.Add(int64(24 * time.Hour / time.Second))
		publish()
	}

	// One new import: number 2 again. An open session makes Dovecot wait.
	dc.Open("a@example.test", "192.0.2.1")
	second := imported()
	pass(true)
	pass(true)
	dc.Open("b@example.test", "192.0.2.1")
	third := imported()
	pass(true)
	pass(true)
	served("with an old session", third, second)
	status("with an old session", "certificate_version 3\n", "postfix_version 3 dovecot_version 2 ", "waiting: certificate_version 3 is not in use yet in: Dovecot; ")
	dc.CloseAll()
	pass(true)
	pass(true)
	served("without the session", third, third)
	status("without the session", "postfix_version 3 dovecot_version 3 ", "!waiting")
	after := f.a.journal.State()
	if others() != kept || after.HighestGeneration != before.HighestGeneration || after.PendingGeneration != 0 {
		t.Fatal("more than the certificate changed under a refused publication")
	}

	for i := range 30 {
		change("new", i)
		publish()
	}
	pass(false)
	served("G has passed", third, third)
	if f.a.journal.State().HighestGeneration <= before.HighestGeneration {
		t.Fatal("the edge does not go on with a higher G")
	}
}

// A number that comes again names only the new certificate.
func TestPublicTLSVersionNamesOneCertificate(t *testing.T) {
	f := newTLSFixture(t)
	version := func(c *publictls.Active) string {
		t.Helper()
		leaf, e := firstCertificate([]byte(c.Chain))
		must(t, e)
		if v := f.a.tls.record.version(leaf.Raw); v != nil {
			return strconv.FormatInt(*v, 10)
		}
		return "none"
	}
	one, two, three, again := tlsActive(t, 1), tlsActive(t, 2), tlsActive(t, 3), tlsActive(t, 2)
	for i, step := range []struct {
		c    *publictls.Active
		want string
	}{{one, "1"}, {two, "1 2"}, {three, "1 2 3"}, {again, "1 none none 2"}, {one, "1 none none none"}} {
		f.answer = f.certificate(int64(i+2), step.c)
		f.pass()
		must(t, f.reopen())
		got := []string{version(one), version(two), version(three), version(again)}[:len(strings.Fields(step.want))]
		if strings.Join(got, " ") != step.want {
			t.Fatalf("answer %d: versions %v, want %s", i+1, got, step.want)
		}
	}
}

// oldIssuer is the ACME issuer of a restored control. An order is a signal, and it
// gets no further.
type oldIssuer struct {
	secrets.TLSIssuer
	orders chan struct{}
}

func (oldIssuer) Terms(context.Context) (string, error) { return "https://terms.example.test/v1", nil }
func (oldIssuer) Register(context.Context, *ecdsa.PrivateKey, string, string) (string, error) {
	return "https://acme-v02.api.letsencrypt.org/acme/acct/1", nil
}
func (i oldIssuer) NewOrder(ctx context.Context, _ acmeclient.Account, _ []string) (*acmeclient.Order, string, error) {
	select {
	case i.orders <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return nil, "", ctx.Err()
}

// lineSignal gives each line that holds text to found.
type lineSignal struct {
	text  string
	found chan string
}

func (l lineSignal) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(l.text)) {
		select {
		case l.found <- string(p):
		default:
		}
	}
	return len(p), nil
}

// An old copy of control in the mode acme, with its worker running and a
// certificate that is due, which nobody gave a word: T stays, and the services keep
// the newer certificate. After the word the worker starts.
func TestPublicTLSOldCopyWithWorker(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.cfg.Volumes[EdgeACME] = ownDir(t)
	f.provision()
	issuer := oldIssuer{orders: make(chan struct{}, 1)}
	f.sec.Issuer = issuer
	configure := func(mode string) {
		t.Helper()
		c := secrets.TLSConfiguration{Mode: mode, Names: tlsTestNames, Edges: []int64{f.a.id.state.ServerID}}
		if mode == "acme" {
			c.AgreeTerms, _ = issuer.Terms(f.ctx)
		}
		must(t, secrets.ConfigureTLS(f.ctx, f.st, f.sec, c))
	}
	imported := func() {
		t.Helper()
		must(t, secrets.ImportTLS(f.ctx, f.st, f.sec, publictlsfixture.BundleAt(t, publictlsfixture.Key(t), tlsTestNames, 0, f.clock.Now())))
	}
	pass := func() {
		t.Helper()
		if e := f.a.Reconcile(f.ctx); e != nil && !errors.Is(e, ErrNotReady) && !errors.Is(e, ErrControlRollback) {
			t.Fatal(e)
		}
	}
	served := func() string {
		t.Helper()
		raw, e := os.ReadFile(filepath.Join(f.cfg.Volumes[Postfix], "tls.pem"))
		must(t, e)
		return sum(raw)
	}
	sequence := func() int64 {
		t.Helper()
		d, e := f.st.TLSDelivery(f.ctx, f.a.id.state.ServerID)
		must(t, e)
		return d.State.Profile.Sequence
	}
	// work runs the worker until one of its signals.
	work := func(found chan string) (line string, ordered bool) {
		t.Helper()
		ctx, cancel := context.WithCancel(f.ctx)
		done := make(chan struct{})
		w := &secrets.TLSWorker{Store: f.st, Keyring: f.kr, Issuer: issuer, Log: slog.New(slog.NewTextHandler(lineSignal{"not renewed until", found}, nil))}
		go func() { defer close(done); w.Run(ctx) }()
		defer func() { cancel(); <-done }()
		select {
		case line = <-found:
		case <-issuer.orders:
			ordered = true
		case <-time.After(testwait.Limit(t)):
			t.Fatal("the worker does nothing")
		}
		return line, ordered
	}
	configure("imported")
	imported()
	pass()
	configure("acme")
	pass()
	f.backup()
	imported()
	for i := range 3 {
		_, e := f.st.CreateGroup(f.ctx, "lost-"+strconv.Itoa(i))
		must(t, e)
		f.publish()
	}
	pass()
	newer := served()
	f.restore()
	_, e := f.p.Publish(f.ctx, f.clock.Now())
	must(t, e)
	before := sequence()
	pass() // the edge reports that it is ahead
	if line, ordered := work(make(chan string, 1)); ordered || !strings.Contains(line, "refuses this control") {
		t.Fatalf("the old copy orders a certificate: %q", line)
	}
	pass()
	if sequence() != before || served() != newer {
		t.Fatalf("T went from %d to %d, services changed: %t", before, sequence(), served() != newer)
	}
	_, e = secrets.RaiseTLSAfterRestore(f.ctx, f.st, f.sec)
	must(t, e)
	if line, ordered := work(make(chan string, 1)); !ordered {
		t.Fatalf("the worker does not go on after the operator's word: %q", line)
	}
	pass()
	if served() == newer {
		t.Fatal("the edge does not follow after the operator's word")
	}
}

// When the certificate may go to the services without a publication, and when not.
func TestHeldCertificateStepGuards(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.cfg.Volumes[EdgeACME] = ownDir(t)
	f.provision()
	f.dc[EdgeDovecot].Start()
	must(t, secrets.ConfigureTLS(f.ctx, f.st, f.sec, secrets.TLSConfiguration{Mode: "imported", Names: tlsTestNames, Edges: []int64{f.a.id.state.ServerID}}))
	imported := func() {
		t.Helper()
		must(t, secrets.ImportTLS(f.ctx, f.st, f.sec, publictlsfixture.BundleAt(t, publictlsfixture.Key(t), tlsTestNames, 0, f.clock.Now())))
	}
	// files are the certificates that Postfix and Dovecot read, "" for none.
	files := func() (out [2]string) {
		t.Helper()
		set := strconv.FormatUint(f.a.journal.State().Dovecot[EdgeDovecot].Set, 10)
		for i, path := range []string{filepath.Join(f.cfg.Volumes[Postfix], "tls.pem"), filepath.Join(f.cfg.Volumes[EdgeDovecot], "sets", set, "server.pem")} {
			if raw, e := os.ReadFile(path); e == nil {
				out[i] = sum(raw)
			} else if !errors.Is(e, os.ErrNotExist) {
				t.Fatal(e)
			}
		}
		return out
	}
	imported()
	for range 3 {
		if e := f.a.Reconcile(f.ctx); e != nil && !errors.Is(e, ErrNotReady) {
			t.Fatal(e)
		}
		f.clock.seconds.Add(120)
	}
	old := files()
	imported()
	must(t, f.a.publicTLSPass(f.ctx)) // the edge holds the new one, the services do not
	want := sum((&candidate{public: f.a.tls.record.Certificate}).serverPEM())
	if old[0] == "" || old[0] != old[1] || old[0] == want {
		t.Fatalf("fixture: services have %v, the edge holds %s", old, want)
	}
	a, step := f.a, func() error { return f.a.heldCertificateStep(f.ctx) }
	pass := func() error { return a.Reconcile(f.ctx) }
	record, state, roles, trust, dial := a.tls.record, a.journal.state, a.cfg.Roles, a.id.state.Trust, a.transport.dial
	for _, c := range []struct {
		name string
		set  func()
		run  func() error
		want error
	}{
		{"no answer yet", func() { a.tls.record = tlsRecord{} }, step, nil},
		{"open publication", func() { a.journal.state.PendingGeneration = state.HighestGeneration + 1 }, step, nil},
		{"no publication yet", func() { a.journal.state.HighestGeneration = 0 }, step, nil},
		{"control not reached", func() {
			a.transport.dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("down") }
		}, pass, errTransport},
		{"another recovery error", func() { a.id.state.Trust = []heldTrust{{Name: "service"}} }, pass, ErrRecovery},
		{"not an edge", func() { a.cfg.Roles = []string{"store"} }, step, nil},
	} {
		c.set()
		e := c.run()
		a.tls.record, a.journal.state, a.cfg.Roles, a.id.state.Trust, a.transport.dial = record, state, roles, trust, dial
		if !errors.Is(e, c.want) || errors.Is(e, ErrControlRollback) {
			t.Errorf("%s: %v, want %v", c.name, e, c.want)
		}
		if got := files(); got != old {
			t.Fatalf("%s: the services have %v, want %v", c.name, got, old)
		}
	}
	// Nothing in the way but a foreign file in Postfix's volume: Dovecot takes it.
	a.journal.state.HighestGeneration += 100
	foreign := filepath.Join(f.cfg.Volumes[Postfix], "foreign")
	must(t, os.WriteFile(foreign, nil, 0o400))
	if e := pass(); !errors.Is(e, ErrControlRollback) || files() != [2]string{old[0], want} {
		t.Fatalf("with a foreign file: %v, services have %v", e, files())
	}
	must(t, os.Remove(foreign))
	if e := pass(); !errors.Is(e, ErrControlRollback) || files() != [2]string{want, want} {
		t.Fatalf("without: %v, services have %v", e, files())
	}
}
