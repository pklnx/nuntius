package agent

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/dovecotset"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/store"

	"golang.org/x/sys/unix"
)

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Counter-proof row: promoting the edge-dovecot key before the marker of a
// set holding it is observed fails this test. The identity file on disk
// keeps the key pending until then, also across an agent restart.
func TestApplyKeyPromotionAfterMarker(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	pending := f.a.id.key("edge-dovecot").Pending
	if pending == nil || f.a.id.key("edge-dovecot").Current != nil {
		t.Fatal("key promoted before Dovecot showed the marker")
	}
	restartAgent(t, f)
	if k := f.a.id.key("edge-dovecot"); !bytes.Equal(k.Pending, pending) || k.Current != nil {
		t.Fatal("the identity file promoted the key before the marker")
	}
	f.dc[EdgeDovecot].Start()
	f.dc[StoreDovecot].Start()
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	k := f.a.id.key("edge-dovecot")
	if k.Pending != nil || !bytes.Equal(k.Current, pending) {
		t.Fatal("key not promoted once the marker was observed")
	}
	if s := f.a.DovecotStatus(EdgeDovecot); s.Code != DovecotApplied {
		t.Fatalf("edge status %+v", s)
	}
	restartAgent(t, f)
	if k := f.a.id.key("edge-dovecot"); k.Pending != nil || !bytes.Equal(k.Current, pending) {
		t.Fatal("the promotion was not saved")
	}
}

// Counter-proof row: a data publication that waits for (or fails with) a
// Dovecot set fails this test. Both Dovecots refuse every configuration;
// users, master and the replica still follow G.
func TestApplyOrderDataIndependent(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		f.dc[v].refuse = true
		f.dc[v].Start()
	}
	f.provision()
	must(t, f.st.SetStoreState(f.ctx, f.cfg.Name+".store.nuntius.internal", "active"))
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		if s := f.a.DovecotStatus(v); s.Code != DovecotApplyFailed || s.Healthy {
			t.Fatalf("%s: %+v", v, s)
		}
	}
	_, e := f.st.CreateGroup(f.ctx, "order")
	must(t, e)
	_, e = f.st.CreateDomain(f.ctx, "order.test", "order")
	must(t, e)
	_, e = f.st.CreateMailbox(f.ctx, store.NewMailbox{Address: store.Address{LocalPart: "late", Domain: "order.test"}, PasswordHash: "{SHA512-CRYPT}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKc1y4WgYIqU6s5haTLZthB6TEgbfKcTIDnB1e2hpAiM1A1h5p4DiyB6sKx.", StoreID: f.storeID, IMAP: true, SMTP: true})
	must(t, e)
	f.publish()
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal("data waited for the Dovecot sets:", e)
	}
	state := f.a.journal.State()
	if state.PendingGeneration != 0 {
		t.Fatal("publication left pending")
	}
	users, e := os.ReadFile(filepath.Join(f.cfg.Volumes[StoreDovecot], "users"))
	must(t, e)
	replica, e := os.ReadFile(filepath.Join(f.cfg.Volumes[EdgeReplica], "replica.json"))
	must(t, e)
	var env edgereplica.Envelope
	var payload edgereplica.Payload
	must(t, json.Unmarshal(replica, &env))
	must(t, json.Unmarshal(env.Payload, &payload))
	found := false
	for _, m := range payload.Mailboxes {
		found = found || m.LocalPart == "late"
	}
	if !bytes.Contains(users, []byte("late@order.test::61143:61143::::")) || !found {
		t.Fatalf("data did not follow G while the sets were refused: users %q, replica %v", users, found)
	}
}

// Counter-proof row: re-POSTing a CSR whose leaf a validated publication
// already carried fails this test.
func TestEnsureCertificatesPendingNotReposted(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	if f.a.id.key("edge-dovecot").Pending == nil {
		t.Fatal("no pending key")
	}
	before := f.calls.Load()
	must(t, f.a.ensureCertificates(f.ctx))
	if f.calls.Load() != before {
		t.Fatal("pending CSR posted again")
	}
	// The measure sees a POST: after an agent restart the CSR goes again.
	restartAgent(t, f)
	before = f.calls.Load()
	must(t, f.a.ensureCertificates(f.ctx))
	if f.calls.Load() == before {
		t.Fatal("the dial counter does not see a CSR POST")
	}
}

// TestEdgeSetOnVolume reads the edge set the agent wrote: client.pem key
// first, then the leaf; trust.pem only the service anchor.
func TestEdgeSetOnVolume(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	rec := f.a.journal.State().Dovecot[EdgeDovecot]
	vol, e := dovecotset.Open(f.cfg.Volumes[EdgeDovecot], dovecotset.Edge)
	must(t, e)
	defer func() { _ = vol.Close() }()
	m, e := vol.ReadSet(rec.Set)
	must(t, e)
	if !bytes.HasPrefix(m.ClientPEM, []byte("-----BEGIN PRIVATE KEY-----")) || !bytes.Contains(m.ClientPEM, []byte("-----BEGIN CERTIFICATE-----")) {
		t.Fatal("client.pem is not key, then leaf")
	}
	service := f.kr.Anchor(pki.AnchorService).Cert
	if !bytes.Equal(bytes.TrimSpace(m.TrustPEM), bytes.TrimSpace(pemCert(service.Raw))) {
		t.Fatal("trust.pem is not the service anchor alone")
	}
}

func usersStat(t *testing.T, f *producerFixture) (uint64, time.Time) {
	t.Helper()
	var st unix.Stat_t
	must(t, unix.Stat(filepath.Join(f.cfg.Volumes[StoreDovecot], "users"), &st))
	return st.Ino, time.Unix(st.Mtim.Unix())
}

func addMailbox(t *testing.T, f *producerFixture, domain, local string) {
	t.Helper()
	group := strings.ReplaceAll(domain, ".", "-")
	if _, e := f.st.CreateGroup(f.ctx, group); e == nil {
		_, e = f.st.CreateDomain(f.ctx, domain, group)
		must(t, e)
	}
	if local == "" {
		return
	}
	_, e := f.st.CreateMailbox(f.ctx, store.NewMailbox{Address: store.Address{LocalPart: local, Domain: domain}, PasswordHash: "{SHA512-CRYPT}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKc1y4WgYIqU6s5haTLZthB6TEgbfKcTIDnB1e2hpAiM1A1h5p4DiyB6sKx.", StoreID: f.storeID, IMAP: true, SMTP: true})
	must(t, e)
}

func (f *producerFixture) nextG() {
	f.t.Helper()
	g := f.a.journal.State().HighestGeneration
	f.publish()
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		f.t.Fatal(e)
	}
	if f.a.journal.State().HighestGeneration <= g {
		f.t.Fatal("no new G")
	}
}

// Counter-proof row: rewriting unchanged users bytes fails this test.
func TestUsersUnchangedNotWritten(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	must(t, f.st.SetStoreState(f.ctx, f.cfg.Name+".store.nuntius.internal", "active"))
	addMailbox(t, f, "first.test", "a")
	f.nextG()
	ino, mtime := usersStat(t, f)
	f.clock.seconds.Add(5)
	addMailbox(t, f, "second.test", "") // a new G without a users change
	f.nextG()
	if gotIno, gotMtime := usersStat(t, f); gotIno != ino || !gotMtime.Equal(mtime) {
		t.Fatal("unchanged users bytes were rewritten")
	}
}

// Counter-proof row: a users rewrite whose mtime is not above the previous
// one (an equal-size rewrite in the same second is then missed by Dovecot's
// passwd-file cache) fails this test.
func TestUsersMtimeRaise(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	must(t, f.st.SetStoreState(f.ctx, f.cfg.Name+".store.nuntius.internal", "active"))
	addMailbox(t, f, "first.test", "a")
	f.nextG()
	path := filepath.Join(f.cfg.Volumes[StoreDovecot], "users")
	ahead := f.clock.Now().Add(time.Hour)
	must(t, os.Chtimes(path, ahead, ahead))
	addMailbox(t, f, "first.test", "b")
	f.nextG()
	if _, got := usersStat(t, f); !got.Equal(ahead.Add(time.Second)) {
		t.Fatalf("users mtime %v, want %v", got, ahead.Add(time.Second))
	}
	// now in (previous, previous + 1 s): previous + 1 s, not now.
	f.clock.seconds.Add(2 * 3600)
	recent := f.clock.Now().Add(-500 * time.Millisecond)
	must(t, os.Chtimes(path, recent, recent))
	addMailbox(t, f, "first.test", "b2")
	f.nextG()
	if _, got := usersStat(t, f); !got.Equal(recent.Add(time.Second)) {
		t.Fatalf("users mtime %v, want %v (max(now, previous + 1 s))", got, recent.Add(time.Second))
	}
	f.clock.seconds.Add(2 * 3600)
	addMailbox(t, f, "first.test", "c")
	f.nextG()
	if _, got := usersStat(t, f); !got.Equal(f.clock.Now()) {
		t.Fatalf("users mtime %v, want now %v", got, f.clock.Now())
	}
}

// TestFailedFirstGateWriteRetries: a reservation whose first write never
// reached the volume (a read-only edge gate, scripts/agent-resource-test.sh)
// retries once the volume is writable; a volume that had a publication and
// lost its counter is still a wiped volume (recovery).
// Both layers are checked: preflightOutputs on its own and the publication.
// Counter-proof rows: treating every reservation as published fails
// first-write; dropping wipe detection fails wiped; dropping it only in
// preflight fails wiped too.
func TestFailedFirstGateWriteRetries(t *testing.T) {
	t.Parallel()
	t.Run("first-write", func(t *testing.T) {
		f := newProducerFixture(t)
		must(t, f.a.transport.bootstrap(f.ctx))
		must(t, f.a.openJournal())
		must(t, f.a.ensureCertificates(f.ctx))
		// The state a failed first write leaves: the number reserved and
		// journaled, nothing on the volume.
		must(t, f.a.journal.Reserve(EdgeGate, 5))
		if e := f.a.preflightOutputs(); e != nil {
			t.Fatal("preflight took an unpublished reservation for a wiped volume:", e)
		}
		f.publish()
		if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
			t.Fatal("a reservation without a publication blocked the retry:", e)
		}
		s := f.a.journal.State()
		if p := s.Volumes[EdgeGate]; s.PendingGeneration != 0 || p.Reserved <= 5 || !p.Published {
			t.Fatalf("edge gate after the retry: %+v pending %d", p, s.PendingGeneration)
		}
	})
	t.Run("wiped", func(t *testing.T) {
		f := newProducerFixture(t)
		f.provision()
		dir := f.cfg.Volumes[EdgeGate]
		for _, name := range []string{"generation", "egress.json"} {
			must(t, os.Remove(filepath.Join(dir, name)))
		}
		if e := f.a.preflightOutputs(); !errors.Is(e, ErrRecovery) {
			t.Fatal("preflight missed a wiped edge gate:", e)
		}
		must(t, f.st.SetStoreState(f.ctx, f.cfg.Name+".store.nuntius.internal", "active"))
		addMailbox(t, f, "wiped.test", "w1")
		f.publish()
		if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrRecovery) {
			t.Fatal("a wiped edge gate after a publication did not stop the agent:", e)
		}
	})
}
