package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/store"
)

func snapshotOutputs(t *testing.T, c Config) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, v := range c.requiredVolumes() {
		root := c.Volumes[v]
		must(t, filepath.WalkDir(root, func(path string, d os.DirEntry, e error) error {
			if e != nil || d.IsDir() {
				return e
			}
			raw, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			rel, _ := filepath.Rel(root, path)
			out[string(v)+"/"+rel] = sum(raw)
			return nil
		}))
	}
	return out
}
func requireOutputs(t *testing.T, c Config, expected map[string]string) {
	t.Helper()
	got := snapshotOutputs(t, c)
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(expected)
	if !bytes.Equal(a, b) {
		t.Fatal("refused candidate changed active files")
	}
}
func TestAgentCandidateValidationBeforePublication(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	old := snapshotOutputs(t, f.cfg)
	floor := f.a.journal.State().HighestGeneration
	f.clock.seconds.Add(int64(24 * time.Hour / time.Second))
	f.publish()
	m := agentManifest(t, f)
	if m.Generation <= floor {
		t.Fatal("new real publication missing")
	}
	original := map[string][]byte{}
	for _, b := range m.Bundles {
		must(t, f.a.transport.fetch(f.ctx, b, m.Generation, f.a.staging))
		raw, e := readStage(f.a.staging, b.Kind)
		must(t, e)
		original[b.Kind] = raw
	}
	for _, kind := range []string{"hash", "truncated", "schema", "duplicate", "identity", "generation", "route", "store-identity", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			must(t, f.a.clearStaging())
			for role, raw := range original {
				name, _ := stageName(role)
				must(t, f.a.staging.Write(name, raw, 0600))
			}
			manifest := m
			manifest.Bundles = append([]agentprotocol.Bundle(nil), m.Bundles...)
			target := "edge"
			raw := bytes.Clone(original[target])
			rehash := true
			switch kind {
			case "hash":
				raw = append(raw, ' ')
				for n := range manifest.Bundles {
					if manifest.Bundles[n].Kind == target {
						manifest.Bundles[n].Bytes = len(raw)
					}
				}
				rehash = false
			case "truncated":
				raw = raw[:len(raw)-1]
			case "schema":
				raw = bytes.Replace(raw, []byte(`{"version":2`), []byte(`{"version":99`), 1)
			case "duplicate":
				raw = append([]byte(`{"version":1,`), raw[1:]...)
			case "identity":
				raw = bytes.Replace(raw, []byte(f.a.id.state.DeploymentID), []byte(strings.Repeat("a", 32)), 1)
			case "generation":
				raw = bytes.Replace(raw, []byte(`"generation":`), []byte(`"generation":0,"extra":`), 1)
			case "route":
				var env edgereplica.Envelope
				var p edgereplica.Payload
				must(t, json.Unmarshal(raw, &env))
				must(t, json.Unmarshal(env.Payload, &p))
				p.Stores[0].State = "active"
				ip := "203.0.113.7"
				p.Stores[0].GateIPv4 = &ip
				env.Payload, _ = json.Marshal(p)
				env.PayloadBytes = len(env.Payload)
				env.PayloadSHA256 = sum(env.Payload)
				raw, _ = json.Marshal(env)
			case "store-identity":
				target = "store"
				raw = bytes.Replace(original[target], []byte(`"store_id":1`), []byte(`"store_id":2`), 1)
			case "oversized":
				for n := range manifest.Bundles {
					if manifest.Bundles[n].Kind == target {
						manifest.Bundles[n].Bytes = agentprotocol.MaxRoleResponse + 1
					}
				}
				encoded, _ := json.Marshal(manifest)
				if _, e := f.a.validateManifest(encoded); e == nil {
					t.Fatal("oversized manifest accepted")
				}
				requireOutputs(t, f.cfg, old)
				return
			}
			name, _ := stageName(target)
			must(t, f.a.staging.Write(name, raw, 0600))
			if rehash {
				for n := range manifest.Bundles {
					if manifest.Bundles[n].Kind == target {
						manifest.Bundles[n].SHA256 = sum(raw)
						manifest.Bundles[n].Bytes = len(raw)
					}
				}
			}
			if e := f.a.applyStaged(f.ctx, manifest); e == nil || errors.Is(e, ErrNotReady) {
				t.Fatalf("invalid %s candidate reached publication: %v", kind, e)
			}
			requireOutputs(t, f.cfg, old)
			if f.a.journal.State().HighestGeneration != floor {
				t.Fatal("invalid candidate changed durable G")
			}
			must(t, f.a.staging.Write(name, original[target], 0600))
		})
	}
	for role, raw := range original {
		name, _ := stageName(role)
		must(t, f.a.staging.Write(name, raw, 0600))
	}
	if e := f.a.applyStaged(f.ctx, m); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	if f.a.journal.State().HighestGeneration != m.Generation {
		t.Fatal("valid restored candidate did not publish")
	}
}
func TestAgentNonemptyAndListHistory(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	must(t, f.st.SetStoreState(f.ctx, f.cfg.Name+".store.nuntius.internal", "active"))
	_, e := f.st.CreateGroup(f.ctx, "test-group")
	must(t, e)
	_, e = f.st.CreateDomain(f.ctx, "example.test", "test-group")
	must(t, e)
	_, e = f.st.CreateMailbox(f.ctx, store.NewMailbox{Address: store.Address{LocalPart: "alice", Domain: "example.test"}, PasswordHash: "{SHA512-CRYPT}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKc1y4WgYIqU6s5haTLZthB6TEgbfKcTIDnB1e2hpAiM1A1h5p4DiyB6sKx.", StoreID: f.storeID, IMAP: true, SMTP: true})
	must(t, e)
	f.publish()
	if e = f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	if !f.a.journal.State().NonemptyHistory {
		t.Fatal("nonempty latch absent")
	}
	// Build an authenticated, otherwise valid higher-G edge object with no mailboxes.
	pub, e := f.p.Current(f.ctx)
	must(t, e)
	raw, e := pub.Bundle("edge", f.a.id.state.ServerID, f.kr, f.clock.Now())
	must(t, e)
	var env edgereplica.Envelope
	var p edgereplica.Payload
	must(t, json.Unmarshal(raw, &env))
	must(t, json.Unmarshal(env.Payload, &p))
	p.Mailboxes = []edgereplica.Mailbox{}
	p.Aliases = []edgereplica.Alias{}
	p.SendAs = []edgereplica.SendAs{}
	id := edgereplica.Identity{DeploymentID: pub.DeploymentID, EdgeServerID: f.a.id.state.ServerID, EdgeGateIP: f.cfg.EdgeGateIP}
	empty, e := edgereplica.Encode(id, uint64(pub.Generation), p, f.clock.Now())
	must(t, e)
	c := &candidate{manifest: agentprotocol.Manifest{Generation: pub.Generation}, certificates: map[string][]byte{}}
	desc := agentprotocol.Bundle{Kind: "edge", Bytes: len(empty), SHA256: sum(empty)}
	if e = f.a.validateRole(c, desc, empty); !errors.Is(e, ErrRecovery) {
		t.Fatal("empty regression accepted")
	}
	cfg, opt := f.a.cfg, f.a.opt
	held := f.a.id.state.Trust
	must(t, f.a.Close())
	f.a, e = Open(cfg, opt)
	must(t, e)
	if !f.a.journal.State().NonemptyHistory {
		t.Fatal("restart cleared nonempty latch")
	}
	f.clock.seconds.Add(int64(24 * time.Hour / time.Second))
	f.publish()
	must(t, f.a.transport.recoverLists(f.ctx, f.a.journal))
	a := f.a.id.state.Trust
	f.a.id.state.Trust = held
	receipts, err := trustReceipts(held)
	must(t, err)
	state := f.a.journal.State()
	state.Trust = receipts
	if e = f.a.journal.Update(state); e == nil {
		t.Fatal("old trust reset journal")
	}
	f.a.id.state.Trust = a
}
func TestAgentOutputRefusalsAndCounterRecovery(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	old := snapshotOutputs(t, f.cfg)
	m := agentManifest(t, f)
	for _, bad := range []string{"symlink", "mode", "unknown"} {
		t.Run(bad, func(t *testing.T) {
			path := filepath.Join(f.cfg.Volumes[EdgeReplica], "replica.json")
			raw, e := os.ReadFile(path)
			must(t, e)
			switch bad {
			case "symlink":
				must(t, os.Remove(path))
				must(t, os.Symlink("/dev/null", path))
			case "mode":
				must(t, os.Chmod(path, 0644))
			case "unknown":
				must(t, os.WriteFile(filepath.Join(f.cfg.Volumes[EdgeReplica], "unexpected"), nil, 0600))
			}
			if e = f.a.preflightOutputs(); e == nil {
				t.Fatal("unsafe output accepted")
			}
			switch bad {
			case "symlink":
				must(t, os.Remove(path))
				must(t, os.WriteFile(path, raw, 0400))
			case "mode":
				must(t, os.Chmod(path, 0400))
			case "unknown":
				must(t, os.Remove(filepath.Join(f.cfg.Volumes[EdgeReplica], "unexpected")))
			}
			requireOutputs(t, f.cfg, old)
		})
	}
	// A previously reserved gate counter must never restart from a missing file.
	path := filepath.Join(f.cfg.Volumes[EdgeGate], "generation")
	must(t, os.Remove(path))
	if _, e := gatebundle.PublishWithFloor(f.cfg.Volumes[EdgeGate], "egress.json", []byte(`{"version":1,"listeners":[]}`), f.a.journal.State().Volumes[EdgeGate].Reserved, m.Generation, func(n uint64) error { return f.a.journal.Reserve(EdgeGate, n) }); e == nil {
		t.Fatal("missing counter was reset")
	}
}

func TestAgentJournalFailureAndGateObservation(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	old := snapshotOutputs(t, f.cfg)
	floor := f.a.journal.State().HighestGeneration
	f.clock.seconds.Add(int64(24 * time.Hour / time.Second))
	f.publish()
	m := agentManifest(t, f)
	for _, b := range m.Bundles {
		must(t, f.a.transport.fetch(f.ctx, b, m.Generation, f.a.staging))
	}
	tmp := filepath.Join(f.cfg.JournalDir, "journal.json.tmp")
	must(t, os.Symlink("/dev/null", tmp))
	if e := f.a.applyStaged(f.ctx, m); !errors.Is(e, ErrRecovery) {
		t.Fatal("journal failure did not stop publication")
	}
	requireOutputs(t, f.cfg, old)
	must(t, os.Remove(tmp))
	cfg, opt := f.a.cfg, f.a.opt
	must(t, f.a.Close())
	var e error
	f.a, e = Open(cfg, opt)
	must(t, e)
	if f.a.journal.State().HighestGeneration != floor {
		t.Fatal("journal fault reset or advanced durable G")
	}
	// Restart reconstructs consumed stages from the authenticated publication.
	if e = f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	n := f.a.journal.State().Volumes[EdgeGate].Reserved
	good := f.gates[EdgeGate].Status()
	saved := f.a.opt.Observe
	for _, bad := range []string{"counter", "digest", "ready", "role", "missing"} {
		t.Run(bad, func(t *testing.T) {
			s := good
			switch bad {
			case "counter":
				v := n + 1
				s.AppliedGeneration = &v
			case "digest":
				s.RoutesSHA256 = strings.Repeat("a", 64)
			case "ready":
				s.Ready = false
			case "role":
				s.Role = gate.RoleStore
			case "missing":
				s.AppliedGeneration = nil
			}
			f.a.opt.Observe = func(context.Context, string) (gate.Status, error) { return s, nil }
			if e := f.a.observe(f.ctx, EdgeGate, gate.RoleEdge, n, good.RoutesSHA256); e == nil {
				t.Fatal("stale or unready gate acknowledged")
			}
		})
	}
	f.a.opt.Observe = saved
}
