package agent

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
)

// reopen closes the fixture's agent and opens it again with its log.
func (f *producerFixture) reopen() (*logBuffer, error) {
	f.t.Helper()
	must(f.t, f.a.Close())
	logs := &logBuffer{}
	opt := f.a.opt
	opt.Log = slog.New(slog.NewTextHandler(logs, nil))
	a, e := Open(f.a.cfg, opt)
	if e == nil {
		f.a = a
	}
	return logs, e
}

// clearDir is a new, empty volume in the place of dir.
func clearDir(t *testing.T, dir string) {
	t.Helper()
	files, e := os.ReadDir(dir)
	must(t, e)
	for _, file := range files {
		must(t, os.RemoveAll(filepath.Join(dir, file.Name())))
	}
}

// The agent's four private volumes are new and those of the roles are not
// (pklnx/nuntius#12): the agent joins as the same server with new keys, writes
// every role again, and no gate counter goes back.
func TestAgentRejoinsWithEmptyPrivateVolumes(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	server, key := f.a.id.state.ServerID, sum(f.a.id.key("agent").Current)
	gates := []Volume{StoreGate, EdgeGate}
	before := map[Volume]uint64{}
	for _, v := range gates {
		n, e := gatebundle.ReadGeneration(f.cfg.Volumes[v])
		must(t, e)
		before[v] = n
	}

	for _, dir := range []string{f.cfg.IdentityDir, f.cfg.JournalDir, f.cfg.StagingDir, filepath.Dir(f.cfg.TokenFile)} {
		clearDir(t, dir)
	}
	logs, e := f.reopen()
	must(t, e)
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) || logs.count("nuntius agent token") != 1 {
		t.Fatalf("the agent does not wait for a token: %v\n%s", e, logs.b.String())
	}
	token, e := join.NewRejoinToken(f.ctx, f.st, f.kr.Anchor(pki.AnchorService).Cert, f.cfg.Name, join.DefaultTTL, f.clock.Now())
	must(t, e)
	must(t, StoreToken(strings.NewReader(token.String()), f.cfg.IdentityDir, f.cfg.TokenFile))
	f.provision()
	if f.a.id.state.ServerID != server || sum(f.a.id.key("agent").Current) == key {
		t.Fatal("not the same server with a new key")
	}
	for _, v := range gates {
		n, e := gatebundle.ReadGeneration(f.cfg.Volumes[v])
		must(t, e)
		if n <= before[v] {
			t.Errorf("%s: the gate's counter went from %d to %d", v, before[v], n)
		}
	}
}

// An expired certificate is named in the log, once, with the way out.
func TestExpiredCertificateIsNamed(t *testing.T) {
	t.Parallel()
	const line = `certificate expired at`
	f := newProducerFixture(t)
	f.provision()
	logs, e := f.reopen()
	must(t, e)
	leaf := f.a.id.key("agent").Certificate
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) || logs.count(line) != 0 {
		t.Fatalf("before the expiry: %v\n%s", e, logs.b.String())
	}
	f.clock.seconds.Add(int64(31 * 24 * time.Hour / time.Second))
	for range 2 {
		if e := f.a.Reconcile(f.ctx); e == nil || errors.Is(e, ErrRecovery) {
			t.Fatalf("after the expiry: %v", e)
		}
	}
	if logs.count(line) != 1 || logs.count("Rejoin a server") != 1 || logs.count("level=ERROR") != 1 {
		t.Fatalf("the log after the expiry:\n%s", logs.b.String())
	}
	if string(f.a.id.key("agent").Certificate) != string(leaf) {
		t.Fatal("the agent replaced its certificate")
	}
}
