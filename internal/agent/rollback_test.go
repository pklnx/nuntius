package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/store"
)

func TestAgentControlRollbackDiagnostic(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"lower-g", "conflicting-g", "held-list", "conflicting-list", "journal-list", "recovery-list", "run-expired-recovery", "restart-history", "diagnostic-write-failure"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := newProducerFixture(t)
			f.provision()
			must(t, f.st.SetStoreState(f.ctx, f.cfg.Name+".store.nuntius.internal", store.StoreActive))
			_, e := f.st.CreateGroup(f.ctx, "rollback")
			must(t, e)
			_, e = f.st.CreateDomain(f.ctx, "example.test", "rollback")
			must(t, e)
			_, e = f.st.CreateMailbox(f.ctx, store.NewMailbox{Address: store.Address{LocalPart: "alice", Domain: "example.test"}, PasswordHash: "{SSHA256}" + base64.StdEncoding.EncodeToString(make([]byte, 36)), StoreID: f.storeID, IMAP: true, SMTP: true})
			must(t, e)
			f.publish()
			if e = f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
				t.Fatal(e)
			}
			old, _ := f.a.id.trust("service")
			f.clock.seconds.Add(int64(24 * time.Hour / time.Second))
			f.publish()
			if e = f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
				t.Fatal(e)
			}
			current, _ := f.a.id.trust("service")
			_, list, e := parseTrust(current, f.clock.Now())
			must(t, e)
			higher, e := pki.CreateCRL(f.kr.Anchor(pki.AnchorService), list.Number.Int64()+1, nil, f.clock.Now())
			must(t, e)
			if mode == "journal-list" || mode == "restart-history" || mode == "recovery-list" || mode == "run-expired-recovery" {
				if mode == "run-expired-recovery" {
					higher, e = pki.CreateCRL(f.kr.Anchor(pki.AnchorService), list.Number.Int64()+1, nil, f.clock.Now().Add(-8*24*time.Hour))
					must(t, e)
				}
				s := f.a.journal.State()
				for i := range s.Trust {
					if s.Trust[i].Anchor == "service" {
						s.Trust[i].Number++
						s.Trust[i].ListSHA256 = sum(higher)
					}
				}
				must(t, f.a.journal.Update(s))
				if mode == "recovery-list" || mode == "run-expired-recovery" {
					for i := range f.a.id.state.Trust {
						if f.a.id.state.Trust[i].Name == "service" {
							f.a.id.state.Trust[i].List = higher
						}
					}
					must(t, f.a.id.save())
				}
			}
			before := f.a.journal.State()
			if !before.NonemptyHistory {
				t.Fatal("nonempty fixture history missing")
			}
			identity, _ := json.Marshal(f.a.id.state)
			outputs := snapshotOutputs(t, f.cfg)
			loader, e := edgereplica.NewLoader(edgereplica.Identity{DeploymentID: before.DeploymentID, EdgeServerID: before.ServerID, EdgeGateIP: f.cfg.EdgeGateIP}, replicaClock{f.clock})
			must(t, e)
			defer loader.Close()
			must(t, loader.Reload(f.cfg.Volumes[EdgeReplica]))
			health := loader.Health()
			closed := false
			switch mode {
			case "lower-g", "conflicting-g", "diagnostic-write-failure":
				m := agentManifest(t, f)
				if mode == "conflicting-g" {
					m.Bundles[0].SHA256 = strings.Repeat("a", 64)
				} else {
					m.Generation--
				}
				if mode == "diagnostic-write-failure" {
					must(t, os.Symlink("/dev/null", filepath.Join(f.cfg.JournalDir, "journal.json.tmp")))
				}
				raw, _ := json.Marshal(m)
				_, e = f.a.validateManifest(raw)
			case "held-list", "conflicting-list", "journal-list":
				received := old
				if mode == "journal-list" {
					received = current
				}
				if mode == "conflicting-list" {
					received = current
					received.List, e = pki.CreateCRL(f.kr.Anchor(pki.AnchorService), list.Number.Int64(), nil, f.clock.Now().Add(time.Second))
					must(t, e)
				}
				c := &candidate{manifest: agentManifest(t, f)}
				e = f.a.acceptTrust(c, []desiredstate.Trust{{Anchor: "service", AnchorDER: base64.StdEncoding.EncodeToString(received.Anchor), CRLDER: base64.StdEncoding.EncodeToString(received.List), Generation: c.manifest.Generation}})
			case "recovery-list":
				e = f.a.transport.recoverLists(f.ctx, f.a.journal)
			case "run-expired-recovery":
				callbacks := 0
				f.a.opt.Result = func(err error) {
					callbacks++
					if !errors.Is(err, ErrControlRollback) {
						t.Errorf("rollback callback lost closed diagnostic: %v", err)
					}
				}
				f.a.opt.Wait = func(context.Context, time.Duration) error {
					t.Fatal("rollback retried instead of stopping")
					return nil
				}
				e = f.a.Run(f.ctx)
				if callbacks != 1 {
					t.Fatal("rollback outcome not reported exactly once")
				}
			case "restart-history":
				must(t, f.a.Close())
				closed = true
				var opened *Agent
				opened, e = Open(f.cfg, f.a.opt)
				if opened != nil {
					_ = opened.Close()
					t.Fatal("regressed identity history reopened")
				}
			}
			if !errors.Is(e, ErrControlRollback) || !errors.Is(e, ErrRecovery) || !strings.Contains(e.Error(), "control_rollback") {
				t.Fatalf("rollback diagnostic absent: %v", e)
			}
			if mode == "diagnostic-write-failure" {
				if !strings.Contains(e.Error(), "persistence failed") {
					t.Fatal("diagnostic write fault hidden")
				}
				must(t, os.Remove(filepath.Join(f.cfg.JournalDir, "journal.json.tmp")))
			}
			requireOutputs(t, f.cfg, outputs)
			afterIdentity, _ := json.Marshal(f.a.id.state)
			if !bytes.Equal(identity, afterIdentity) || loader.Health() != health {
				t.Fatal("rollback diagnostic changed identity or consumer state")
			}
			if !closed {
				must(t, f.a.Close())
			}
			durable, e := OpenJournal(f.cfg.JournalDir, before.DeploymentID, before.ServerID)
			must(t, e)
			defer func() { _ = durable.Close() }()
			after := durable.State()
			expectedCode := "control_rollback"
			if mode == "diagnostic-write-failure" {
				expectedCode = before.ErrorCode
			}
			if after.ErrorCode != expectedCode {
				t.Fatalf("durable rollback diagnostic absent: %q", after.ErrorCode)
			}
			after.ErrorCode = before.ErrorCode
			oldBytes, _ := json.Marshal(before)
			newBytes, _ := json.Marshal(after)
			if !bytes.Equal(oldBytes, newBytes) {
				t.Fatal("diagnostic changed durable floor/counter/nonempty/progress")
			}
			f.clock.seconds.Add(int64(8 * 24 * time.Hour / time.Second))
			if loader.Health().StoreReady {
				t.Fatal("rollback diagnostic extended consumer freshness")
			}
		})
	}
}
