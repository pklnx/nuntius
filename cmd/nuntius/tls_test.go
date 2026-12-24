package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/config"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
	"github.com/pklnx/nuntius/internal/testwait"
)

func TestTLSActualCLI(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	u := storetest.NewUnmigrated(t)
	st, e := store.Open(ctx, u)
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	if _, e = st.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	kek := filepath.Join(dir, "kek")
	if _, e = secrets.Bootstrap(ctx, st, secrets.Config{KEKFile: kek}); e != nil {
		t.Fatal(e)
	}
	db, e := pgx.Connect(ctx, u)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = db.Close(ctx) }()
	if _, e = db.Exec(ctx, `INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(101,'cli-edge','{edge}',now())`); e != nil {
		t.Fatal(e)
	}
	t.Setenv(config.EnvDatabaseURL, u)
	t.Setenv(config.EnvKEKFile, kek)
	var o options
	run := func(args ...string) (string, error) {
		cmd := newRootCmd(o)
		var b bytes.Buffer
		cmd.SetOut(&b)
		cmd.SetErr(&b)
		cmd.SetArgs(args)
		e := cmd.ExecuteContext(ctx)
		return b.String(), e
	}
	acme := []string{"tls", "configure", "--dns-name", "mail.example.org", "--edge", "101", "--agree-terms", cliIssuerTerms}
	if _, e := run(acme...); !errors.Is(e, secrets.ErrNoTLSIssuer) {
		t.Fatal("ACME without the resolver variable", e)
	}
	if _, e := run("tls", "terms"); !errors.Is(e, secrets.ErrNoTLSIssuer) {
		t.Fatal("terms without the resolver variable", e)
	}
	if _, e := run("tls", "status", "--check"); !errors.Is(e, secrets.ErrTLSUnhealthy) {
		t.Fatal("no certificate passes the check", e)
	}
	if _, e := run("tls", "after-restore"); e == nil || !strings.Contains(e.Error(), "run tls configure first") {
		t.Fatal("after-restore without a profile", e)
	}
	if _, e := run("tls", "configure", "--dns-name", "mail.example.org", "--edge", "101", "--mode", "imported"); e != nil {
		t.Fatal(e)
	}
	// Real CLI uses wall time, while pure tests inject a fixed clock.
	b := publictlsfixture.BundleAt(t, publictlsfixture.Key(t), []string{"mail.example.org"}, 0, time.Now())
	file := filepath.Join(dir, "bundle.pem")
	if e := os.WriteFile(file, b, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := run("tls", "import", "--bundle-file", file); e != nil {
		t.Fatal(e)
	}
	out, e := run("tls", "status")
	if e != nil || !strings.Contains(out, "mode imported") || !strings.Contains(out, "certificate_version 1") || strings.Contains(out, "PRIVATE KEY") {
		t.Fatal("CLI status", e, out)
	}
	if _, e := db.Exec(ctx, `INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(102,'cli-second','{edge}',now())`); e != nil {
		t.Fatal(e)
	}
	replace := []string{"tls", "configure", "--dns-name", "mail.example.org", "--mode", "imported", "--edge", "102"}
	if out, e := run(replace...); !errors.Is(e, store.ErrTLSDropEdge) || !strings.Contains(e.Error(), "--drop-edge: [101]") {
		t.Fatal("an assigned edge left out without a word", e, out)
	}
	if _, e := run(append(replace, "--drop-edge", "101")...); e != nil {
		t.Fatal(e)
	}
	if out, e := run("tls", "status", "--check"); e != nil || !strings.Contains(out, "\nedges [102]\ndropped_edges [101]\n") {
		t.Fatal("drop not in the status", e, out)
	}
	if out, e := run("tls", "after-restore"); e != nil || !strings.HasPrefix(out, "nothing changed: ") {
		t.Fatal("after-restore without a newer report", e, out)
	}
	if _, e := db.Exec(ctx, `INSERT INTO public_tls_status(server_id,tls_sequence,content_id,state,conflict,challenge,postfix_version,dovecot_version,observed_at) VALUES(102,40,repeat('a',64),'certificate','','none',1,1,now())`); e != nil {
		t.Fatal(e)
	}
	if out, e := run("tls", "status", "--check"); !errors.Is(e, secrets.ErrTLSBehind) || errors.Is(e, secrets.ErrTLSUnhealthy) || !strings.HasPrefix(out, "attention edge 102 (cli-second) refuses this control: ") || !strings.Contains(out, "`server remove cli-second`") || !strings.Contains(out, "edge 102 waiting: ") {
		t.Fatal("status does not say that an edge is ahead", e, out)
	}
	// Another writer is faster: the command reads again, and does not fail.
	obs, e := pgx.Connect(ctx, u)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = obs.Close(ctx) }()
	other, e := db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = other.Exec(ctx, `SELECT pg_advisory_xact_lock($1::int,0)`, store.LockClassDesiredState); e != nil {
		t.Fatal(e)
	}
	if _, e = other.Exec(ctx, `UPDATE public_tls_profile SET tls_sequence=tls_sequence+1`); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		out, e := run("tls", "after-restore")
		if e == nil && !strings.HasSuffix(out, " to 41, above the report of edge 102 (cli-second)\n") {
			e = errors.New(out)
		}
		done <- e
	}()
	storetest.WaitFor(t, obs, done, "after-restore to wait for the other writer", storetest.AdvisoryWaitQuery, store.LockClassDesiredState)
	if e := other.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-done:
		if e != nil {
			t.Fatal("after-restore", e)
		}
	case <-ctx.Done():
		t.Fatal("after-restore does not end")
	}
	if out, e := run("tls", "status", "--check"); e != nil || strings.Contains(out, "attention") || !strings.Contains(out, "\ntls_sequence 41\n") {
		t.Fatal("T after a restore", e, out)
	}
	if _, e := run("tls", "import", "--bundle-file", file, "extra"); e == nil {
		t.Fatal("extra CLI argument")
	}
	if _, e := run("tls", "configure", "--directory-url", "https://invalid.example.org"); e == nil {
		t.Fatal("arbitrary endpoint")
	}
	if _, e := run("tls", "renew"); !errors.Is(e, secrets.ErrTLSNotACME) {
		t.Fatal("renewal of an imported certificate", e)
	}
	o.tlsIssuer = cliIssuer{}
	if out, e := run("tls", "terms"); e != nil || out != cliIssuerTerms+"\n" {
		t.Fatal("terms", e, out)
	}
	acme[5] = "102"
	if _, e := run(acme[:6]...); !errors.Is(e, secrets.ErrTLSTerms) {
		t.Fatal("configured without agreement", e)
	}
	if _, e := run(append(acme, "--contact-email", "postmaster@example.test")...); e != nil {
		t.Fatal(e)
	}
	for _, args := range [][]string{{"tls", "renew"}, {"tls", "renew", "--new-key"}} {
		if _, e := run(args...); e != nil {
			t.Fatal(args, e)
		}
	}
	if out, e := run("tls", "status"); e != nil || !strings.Contains(out, "\norder staged\n") || !strings.Contains(out, "\nterms_url "+cliIssuerTerms+"\n") {
		t.Fatal("ACME status", e, out)
	}
}

const cliIssuerTerms = "https://terms.example.test/v1"

// cliIssuer is the part of the issuer that commands use.
type cliIssuer struct{ secrets.TLSIssuer }

func (cliIssuer) Terms(context.Context) (string, error) { return cliIssuerTerms, nil }
func (cliIssuer) Register(context.Context, *ecdsa.PrivateKey, string, string) (string, error) {
	return "https://acme-v02.api.letsencrypt.org/acme/acct/1", nil
}

// Without the resolver variable no ACME worker starts. A value that is no address stops serve instead of leaving ACME off.
func TestServeStartsTheACMEWorker(t *testing.T) {
	t.Setenv(config.EnvDatabaseURL, storetest.NewUnmigrated(t))
	t.Setenv(config.EnvKEKFile, filepath.Join(t.TempDir(), "kek"))
	for _, resolver := range []string{"", "192.0.2.53"} {
		t.Setenv(config.EnvACMEResolver, resolver)
		_, stop, log := startServeLog(t)
		if got := strings.Contains(log.String(), "ACME worker started"); got != (resolver != "") {
			t.Errorf("resolver %q: worker started: %t", resolver, got)
		}
		if e := stop(); e != nil {
			t.Fatal(e)
		}
	}
	t.Setenv(config.EnvACMEResolver, "control-unbound")
	cmd := newRootCmd(options{})
	cmd.SetArgs([]string{"serve"})
	cmd.SetErr(io.Discard)
	if e := cmd.ExecuteContext(t.Context()); e == nil || !strings.Contains(e.Error(), config.EnvACMEResolver) {
		t.Fatal("a name was taken as the resolver", e)
	}
}

// The template gives ACME a resolver, but only the operator agrees to the
// issuer's terms, which switches it on: no service may do it. That the running
// template has no profile and has asked no name server is test 26
// (scripts/compose-egress-test.sh). Nothing replaces the roots that the image
// trusts.
func TestTemplateLeavesACMEToTheOperator(t *testing.T) {
	for _, file := range []string{"../../docker-compose.yml", "../../.env.example"} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"agree-terms", "/etc/ssl", "SSL_CERT"} {
			if strings.Contains(string(b), forbidden) {
				t.Errorf("%s contains %s", file, forbidden)
			}
		}
	}
	b, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, resolver, _ := strings.Cut(string(b), "\n  control-unbound:\n")
	address := regexp.MustCompile(`(?m)^      control-private:\n        ipv4_address: (.+)$`).FindStringSubmatch(resolver)
	set := regexp.MustCompile(config.EnvACMEResolver+`.*`).FindAllString(string(b), -1)
	if address == nil || len(set) != 1 || set[0] != config.EnvACMEResolver+": "+address[1] {
		t.Errorf("the template sets %q, want only control-unbound's address on control-private %q", set, address)
	}
}

// serve raises T once for a new formula of the content ID, before any edge can
// ask: here the profile is one that migration 00008 found.
func TestServeAlignsTLSContent(t *testing.T) {
	dbURL := storetest.NewUnmigrated(t)
	t.Setenv(config.EnvDatabaseURL, dbURL)
	t.Setenv(config.EnvKEKFile, filepath.Join(t.TempDir(), "kek"))
	_, stop := startServe(t)
	if e := stop(); e != nil {
		t.Fatal(e)
	}
	db, e := pgx.Connect(t.Context(), dbURL)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = db.Close(context.Background()) }()
	if _, e := db.Exec(t.Context(), `INSERT INTO public_tls_profile(mode,revision,epoch,tls_sequence,names) VALUES('imported',1,1,5,'{mail.example.org}')`); e != nil {
		t.Fatal(e)
	}
	for range 2 {
		_, stop := startServe(t)
		var sequence int64
		if e := db.QueryRow(t.Context(), `SELECT tls_sequence FROM public_tls_profile`).Scan(&sequence); e != nil || sequence != 6 {
			t.Errorf("T is %d while serve listens, want 6: %v", sequence, e)
		}
		if e := stop(); e != nil {
			t.Fatal(e)
		}
	}
}
func TestTLSBundleFileBoundaries(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	if e := os.WriteFile(good, []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	if b, e := readTLSBundle(good); e != nil || string(b) != "synthetic" {
		t.Fatal("private regular", e)
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(good, link); e != nil {
		t.Fatal(e)
	}
	fifo := filepath.Join(dir, "fifo")
	if e := unix.Mkfifo(fifo, 0600); e != nil {
		t.Fatal(e)
	}
	large := filepath.Join(dir, "large")
	if e := os.WriteFile(large, make([]byte, 65537), 0600); e != nil {
		t.Fatal(e)
	}
	public := filepath.Join(dir, "public")
	if e := os.WriteFile(public, []byte("synthetic"), 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(public, 0644); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{link, fifo, large, public, dir, "/dev/null"} {
		done := make(chan error, 1)
		go func() { _, e := readTLSBundle(path); done <- e }()
		select {
		case e := <-done:
			if e == nil {
				t.Fatal("unsafe file accepted", filepath.Base(path))
			}
		case <-time.After(testwait.Limit(t)):
			t.Fatal("file read blocked")
		}
	}
	if e := os.WriteFile(good, make([]byte, 65536), 0600); e != nil {
		t.Fatal(e)
	}
	if b, e := readTLSBundle(good); e != nil || len(b) != 65536 {
		t.Fatal("exact input ceiling", e)
	}
}
