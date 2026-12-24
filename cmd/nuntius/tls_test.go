package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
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
	run := func(args ...string) (string, error) {
		cmd := newRootCmd(options{})
		var b bytes.Buffer
		cmd.SetOut(&b)
		cmd.SetErr(&b)
		cmd.SetArgs(args)
		e := cmd.ExecuteContext(ctx)
		return b.String(), e
	}
	if _, e := run("tls", "configure", "--dns-name", "mail.example.org", "--edge", "101", "--agree-terms"); !errors.Is(e, secrets.ErrTermsUnavailable) {
		t.Fatal("unavailable terms", e)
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
	if out, e := run("tls", "status"); e != nil || !strings.Contains(out, "\nedges [102]\ndropped_edges [101]\n") {
		t.Fatal("drop not in the status", e, out)
	}
	if _, e := run("tls", "import", "--bundle-file", file, "extra"); e == nil {
		t.Fatal("extra CLI argument")
	}
	if _, e := run("tls", "configure", "--directory-url", "https://invalid.example.org"); e == nil {
		t.Fatal("arbitrary endpoint")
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
