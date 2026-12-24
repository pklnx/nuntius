package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
)

// These tests run whole passes of the reportWorld: the real write order, a real
// journal and real signed replicas, against fakes of the services.

const (
	baselineLost = "revocation baseline lost: ending every proxied session once"
	kickSetLost  = kickSetLostText
)

// revoke changes the password of mailbox i (0 is a) in the next G's rows.
func (w *reportWorld) revoke(i int) {
	w.rows.Mailboxes = slices.Clone(w.rows.Mailboxes)
	w.rows.Mailboxes[i].PasswordHash = testHash(int(w.g) + 1)
}

// kicks reads the set as the journal names it: "every" or the local part, then
// the G values. It fails if the two do not fit.
func (w *reportWorld) kicks() map[string][]int64 {
	w.t.Helper()
	r := w.record()
	out := map[string][]int64{}
	raw, e := os.ReadFile(filepath.Join(w.cfg.JournalDir, kickSetFile))
	if errors.Is(e, fs.ErrNotExist) {
		if r.KickSet != "" {
			w.t.Fatal("the journal names a kick set that is not there")
		}
		return out
	}
	must(w.t, e)
	if sum(raw) != r.KickSet {
		w.t.Fatalf("the kick set is not the journal's: %+v", r)
	}
	set, ok := decodeKicks(raw)
	if !ok {
		w.t.Fatal("the kick set does not decode")
	}
	names := map[edgereplica.UserKey]string{everyUser: "every"}
	for _, local := range []string{"a", "b", "c", "d", "e", "f"} {
		names[edgereplica.UserKeyOf(local+"@example.test")] = local
	}
	for _, k := range set {
		name, known := names[k.user()]
		if !known {
			w.t.Fatal("the kick set names an unknown user")
		}
		out[name] = append(out[name], k.generation())
	}
	return out
}

func (w *reportWorld) record() Revocation {
	w.t.Helper()
	r := w.a.journal.State().Revocation
	if r == nil {
		w.t.Fatal("no revocation record")
	}
	return *r
}

// setRecord changes the record as a kick pass does.
func (w *reportWorld) setRecord(change func(*Revocation)) {
	w.t.Helper()
	s := w.a.journal.State()
	change(s.Revocation)
	must(w.t, w.a.journal.Update(s))
}

func (w *reportWorld) wantKicks(what string, want map[string][]int64) {
	w.t.Helper()
	if got := w.kicks(); !reflect.DeepEqual(got, want) {
		w.t.Fatalf("%s: kicks %v, want %v\n%s", what, got, want, w.logs.b.String())
	}
}

// wantClosed: no write is open, and the record names the replica on the volume.
func (w *reportWorld) wantClosed(what string) {
	w.t.Helper()
	r := w.record()
	raw, _ := os.ReadFile(filepath.Join(w.cfg.Volumes[EdgeReplica], "replica.json"))
	if r.open() || r.Target != sum(raw) || r.Target != sum(w.replica()) || r.TargetGeneration != w.g || r.PreviousKickSet != "" {
		w.t.Fatalf("%s: %+v at G=%d", what, r, w.g)
	}
}

func (w *reportWorld) crash(at string) {
	w.t.Helper()
	w.crashAt = at
	w.pass0(errCrash)
	w.reopen()
}

// next is a complete pass of a new G; nuntius-edge has not loaded it yet.
func (w *reportWorld) next() {
	w.t.Helper()
	w.newG()
	w.pass0(ErrNotReady)
	w.wantClosed("a complete pass")
}

// revocationWorld is a world at G1 with a complete first run.
func revocationWorld(t *testing.T) *reportWorld {
	t.Helper()
	w := newReportWorld(t)
	w.pass0(ErrNotReady)
	return w
}

// TestKicksRecorded: G after G, the set gets the users a G changed or removed,
// with that G, and nobody else.
func TestKicksRecorded(t *testing.T) {
	w := revocationWorld(t)
	w.wantClosed("first run")
	w.wantKicks("first run", map[string][]int64{})
	w.next()
	w.wantKicks("nothing changed", map[string][]int64{})
	// G3: b gets a new password, c goes, e comes.
	w.revoke(1)
	boxes := w.rows.Mailboxes
	e := boxes[2]
	e.ID, e.LocalPart = 5, "e"
	w.rows.Mailboxes = []edgereplica.Mailbox{boxes[0], boxes[1], boxes[3], e}
	w.next()
	w.wantKicks("changed and removed", map[string][]int64{"b": {3}, "c": {3}})
	held := w.record().KickSet
	w.next()
	if w.record().KickSet != held {
		t.Fatal("a G without changed users wrote another set")
	}
	// G5: c is created again with its old password. G6 changes d and back.
	w.rows.Mailboxes = append(slices.Clone(w.rows.Mailboxes), boxes[2])
	w.rows.Mailboxes[4].ID = 6
	w.next()
	w.wantKicks("created again", map[string][]int64{"b": {3}, "c": {3}})
	w.revoke(2)
	w.next()
	w.rows.Mailboxes = slices.Clone(w.rows.Mailboxes)
	w.rows.Mailboxes[2] = boxes[3]
	w.next()
	w.wantKicks("changed and changed back", map[string][]int64{"b": {3}, "c": {3}, "d": {6, 7}})
	// A third change of d keeps the first entry, and replaces the newest.
	w.revoke(2)
	w.next()
	w.wantKicks("changed again", map[string][]int64{"b": {3}, "c": {3}, "d": {6, 8}})
	if w.logs.count("level=ERROR") != 0 {
		t.Fatal(w.logs.b.String())
	}
}

var replicaSteps = []string{"edge-replica/kicks-journaled", "edge-replica/kicks-written", "edge-replica/reserved", "edge-replica/renamed"}

// TestKickSetCrashWithPendingSet (N1): G2 has pending kicks and G3 stops at
// every point of the write. Every user of both is in the set, and no one else:
// when G3 is repeated, the set is byte for byte the one of a pass without a
// stop; when G4 comes instead, a user G3 changed may have G3 and G4.
func TestKickSetCrashWithPendingSet(t *testing.T) {
	for _, older := range []bool{true, false} {
		for _, at := range replicaSteps {
			for _, skip := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s older=%v next=%v", at, older, skip), func(t *testing.T) {
					w := revocationWorld(t)
					want := map[string][]int64{}
					if older {
						w.revoke(0)
						want["a"] = []int64{2}
					}
					w.next()
					w.revoke(1)
					w.newG()
					w.crash(at)
					r := w.record()
					if !r.open() || r.Target != sum(w.replica()) || r.Baseline != sum(w.signed[2]) {
						t.Fatalf("no open write: %+v", r)
					}
					// The set is durable before the replica changes.
					if at != replicaSteps[0] {
						if got := w.kicks()["b"]; !slices.Equal(got, []int64{3}) {
							t.Fatalf("b's entry at %s: %v", at, got)
						}
					}
					want["b"] = []int64{3}
					if skip {
						w.revoke(2)
						w.newG()
						want["c"] = []int64{4}
						if at != "edge-replica/renamed" && at != replicaSteps[0] {
							want["b"] = []int64{3, 4} // recorded at G3, never served
						} else if at == replicaSteps[0] {
							want["b"] = []int64{4} // G3's set was never written
						}
					}
					w.pass0(ErrNotReady)
					w.wantClosed("after the stop")
					w.wantKicks("after the stop", want)
					if w.logs.count("level=ERROR") != 0 {
						t.Fatal(w.logs.b.String())
					}
				})
			}
		}
	}
}

// TestTwoStops: G3 stops at one point and G4 at another. The second record
// takes the replica and the set of that moment as the previous ones, so nobody
// is lost and nobody is added.
func TestTwoStops(t *testing.T) {
	for i, first := range replicaSteps {
		for j, second := range replicaSteps {
			t.Run(first+" "+second, func(t *testing.T) {
				w := revocationWorld(t)
				w.revoke(3)
				w.next()
				w.revoke(0)
				w.newG()
				w.crash(first)
				raw, e := os.ReadFile(filepath.Join(w.cfg.JournalDir, kickSetFile))
				must(t, e)
				volume := replicaDigest(w)
				w.revoke(1)
				w.newG()
				w.crash(second)
				if r := w.record(); r.Baseline != volume || r.PreviousKickSet != sum(raw) {
					t.Fatalf("the second record names %+v, not volume %.8s and set %.8s", r, volume, sum(raw))
				}
				w.newG()
				w.pass0(ErrNotReady)
				w.wantClosed("after both")
				got := w.kicks()
				if len(got) != 3 || !slices.Equal(got["d"], []int64{2}) || len(got["a"]) == 0 || len(got["b"]) == 0 {
					t.Fatalf("kicks %v", got)
				}
				// The newest entry is not older than the G that brought the
				// change onto the volume.
				if a := got["a"]; i < 3 && a[len(a)-1] < 4 || j < 3 && got["b"][len(got["b"])-1] < 5 {
					t.Fatalf("kicks %v are too old", got)
				}
				if w.logs.count("level=ERROR") != 0 {
					t.Fatal(w.logs.b.String())
				}
			})
		}
	}
}

// TestFirstRunCrash: a first run that stops kicks nobody, also when the next G
// comes before it ended.
func TestFirstRunCrash(t *testing.T) {
	for _, at := range replicaSteps {
		for _, skip := range []bool{false, true} {
			w := newReportWorld(t)
			w.crash(at)
			if skip {
				w.newG()
			}
			w.pass0(ErrNotReady)
			w.wantClosed(at)
			w.wantKicks(at, map[string][]int64{})
			if w.logs.count("level=ERROR") != 0 {
				t.Fatal(w.logs.b.String())
			}
		}
	}
}

// TestBaselineAcrossReplicaRename (N4): before the rename the volume has the
// baseline, after it the target, and once the write ended both are the same.
// The end is in the update that marks the volume staged.
func TestBaselineAcrossReplicaRename(t *testing.T) {
	for at, state := range map[string]string{"edge-replica/reserved": "baseline", "edge-replica/renamed": "target", "postfix/reserved": "both"} {
		t.Run(state, func(t *testing.T) {
			w := revocationWorld(t)
			w.revoke(0)
			w.newG()
			w.files = "two" // the Postfix step comes after the replica
			w.crash(at)
			raw, e := os.ReadFile(filepath.Join(w.cfg.Volumes[EdgeReplica], "replica.json"))
			must(t, e)
			r := w.record()
			if r.Target != sum(w.replica()) || (sum(raw) == r.Baseline) != (state != "target") || (sum(raw) == r.Target) != (state != "baseline") {
				t.Fatalf("%s: volume %.8s, record %+v", at, sum(raw), r)
			}
			if w.a.journal.State().Volumes[EdgeReplica].Staged != !r.open() {
				t.Fatal("the end of the write and staged are not one update")
			}
			w.pass0(ErrNotReady)
			w.wantClosed(at)
			w.wantKicks(at, map[string][]int64{"a": {2}})
		})
	}
}

func (w *reportWorld) replicaPath() string {
	return filepath.Join(w.cfg.Volumes[EdgeReplica], "replica.json")
}

// TestRestoredOlderReplica (B2): G2 adds d. The volume goes back to G1's file,
// which does not have d, and G3 deletes d. Nobody can tell from the volume that
// d was served, so every session ends.
func TestRestoredOlderReplica(t *testing.T) {
	w := newReportWorld(t)
	all := w.rows.Mailboxes
	w.rows.Mailboxes = all[:3]
	w.newG() // G2 is this world's first G with a pass
	w.pass0(ErrNotReady)
	w.rows.Mailboxes = all
	w.next()
	replaceFile(t, w.cfg.Volumes[EdgeReplica], "replica.json", string(w.signed[2]), 0o400)
	w.rows.Mailboxes = all[:3]
	w.next()
	w.wantKicks("older file", map[string][]int64{"every": {4}})
	if w.logs.count(baselineLost) != 1 {
		t.Fatal(w.logs.b.String())
	}
}

// TestReplicaLostAfterFirstRun (B2): after the first run a missing file is a
// loss, not another first run. The loss survives a stop at every point.
func TestReplicaLostAfterFirstRun(t *testing.T) {
	for _, at := range append([]string{""}, replicaSteps...) {
		t.Run(at, func(t *testing.T) {
			w := revocationWorld(t)
			must(t, os.Remove(w.replicaPath()))
			w.newG()
			if at != "" {
				w.crash(at)
			}
			w.pass0(ErrNotReady)
			w.wantClosed(at)
			w.wantKicks(at, map[string][]int64{"every": {2}})
			if w.logs.count(baselineLost) == 0 {
				t.Fatal(w.logs.b.String())
			}
		})
	}
}

func reopenJournal(w *reportWorld) *Journal {
	w.t.Helper()
	j, e := OpenJournal(w.cfg.JournalDir, w.id.state.DeploymentID, 1)
	return must2(w.t, j, e)
}

func entries(t testing.TB, dir string) []os.DirEntry {
	t.Helper()
	out, e := os.ReadDir(dir)
	return must2(t, out, e)
}

func journalBytes(t testing.TB, s State) []byte {
	t.Helper()
	raw, e := json.Marshal(s)
	return must2(t, raw, e)
}

// TestBaselineTable: every row of the baseline table for a journal without a
// record, and files that do not decode.
func TestBaselineTable(t *testing.T) {
	strip := func(w *reportWorld) {
		// The journal as a build without the record left it.
		must(w.t, w.a.journal.Close())
		path := filepath.Join(w.cfg.JournalDir, "journal.json")
		raw, e := os.ReadFile(path)
		must(w.t, e)
		s, _, e := decodeJournal(raw)
		must(w.t, e)
		s.Revocation = nil
		must(w.t, os.WriteFile(path, journalBytes(w.t, s), 0o600))
		if e := os.Remove(filepath.Join(w.cfg.JournalDir, kickSetFile)); e != nil && !errors.Is(e, fs.ErrNotExist) {
			must(w.t, e)
		}
		w.a.journal, e = OpenJournal(w.cfg.JournalDir, w.id.state.DeploymentID, 1)
		must(w.t, e)
		if after, _ := os.ReadFile(path); !bytes.Equal(after, journalBytes(w.t, s)) {
			w.t.Fatal("the journal without a record was changed on open")
		}
	}
	change := func(w *reportWorld, edit func([]byte) []byte) {
		raw, e := os.ReadFile(w.replicaPath())
		must(w.t, e)
		replaceFile(w.t, w.cfg.Volumes[EdgeReplica], "replica.json", string(edit(raw)), 0o400)
	}
	for _, c := range []struct {
		name    string
		prepare func(w *reportWorld)
		want    map[string][]int64
		lost    int
	}{
		{"upgrade", strip, map[string][]int64{"a": {2}}, 0},
		{"upgrade with an expired replica", func(w *reportWorld) { strip(w); w.now = w.now.Add(20 * 24 * time.Hour); w.newEdgeSet() }, map[string][]int64{"a": {2}}, 0},
		{"no record, published, no replica", func(w *reportWorld) { strip(w); must(w.t, os.Remove(w.replicaPath())) }, map[string][]int64{"every": {2}}, 1},
		{"no record, another deployment's replica", func(w *reportWorld) {
			strip(w)
			change(w, func(raw []byte) []byte {
				return bytes.Replace(raw, []byte(w.id.state.DeploymentID), []byte(strings.Repeat("cd", 16)), 1)
			})
		}, map[string][]int64{"every": {2}}, 1},
		{"no record, a cut replica", func(w *reportWorld) { strip(w); change(w, func(raw []byte) []byte { return raw[:len(raw)-1] }) }, map[string][]int64{"every": {2}}, 1},
		{"no record, a replica above the size limit", func(w *reportWorld) {
			strip(w)
			change(w, func(raw []byte) []byte {
				return append(raw, bytes.Repeat([]byte{' '}, edgereplica.MaxBytes)...)
			})
		}, map[string][]int64{"every": {2}}, 1},
		{"a wiped journal beside a replica", func(w *reportWorld) {
			must(w.t, w.a.journal.Close())
			for _, entry := range entries(w.t, w.cfg.JournalDir) {
				must(w.t, os.Remove(filepath.Join(w.cfg.JournalDir, entry.Name())))
			}
			w.a.journal = reopenJournal(w)
		}, map[string][]int64{"every": {2}}, 1},
		{"record, another digest", func(w *reportWorld) { change(w, func(raw []byte) []byte { return append(raw, ' ') }) }, map[string][]int64{"every": {2}}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := revocationWorld(t)
			c.prepare(w)
			w.revoke(0)
			w.next()
			w.wantKicks(c.name, c.want)
			if n := w.logs.count(baselineLost); n != c.lost {
				t.Fatalf("%d lost baselines logged\n%s", n, w.logs.b.String())
			}
		})
	}
}

// TestLostBaselineAtServedGeneration (C1): G2 is written and served, and its
// passes ran, but G2 is still pending. Now the replica is lost, and the agent
// writes the same G2 again. The new entry must wait for both passes, so the
// three group values start again. Without that nobody would be kicked.
func TestLostBaselineAtServedGeneration(t *testing.T) {
	for name, passes := range map[string]func(r *Revocation, now int64){
		"pass 1 done":      func(r *Revocation, now int64) { r.Pass1Through, r.ClosingThrough, r.ClosingSince = 2, 2, now },
		"both passes done": func(r *Revocation, _ int64) { r.Pass1Through, r.ClosingThrough, r.DoneThrough = 2, 2, 2 },
	} {
		t.Run(name, func(t *testing.T) {
			w := revocationWorld(t)
			w.revoke(0)
			w.newG()
			w.files = "two"
			w.crash("postfix/reserved") // the replica's write ended, G2 did not
			w.setRecord(func(r *Revocation) { passes(r, w.now.Unix()) })
			must(t, os.Remove(w.replicaPath()))
			w.pass0(ErrNotReady)
			w.wantClosed(name)
			r := w.record()
			if r.Pass1Through != 0 || r.ClosingThrough != 0 || r.ClosingSince != 0 || r.DoneThrough != 0 {
				t.Fatalf("the group values were kept: %+v", r)
			}
			if got := w.kicks()["every"]; !slices.Equal(got, []int64{2}) {
				t.Fatalf("every user: %v", got)
			}
		})
	}
}

// TestNoEntryBelowPass1: the general rule behind C1. nuntius-edge may serve G2
// from the renamed file before the write ended, and pass 1 may run. If the
// volume then goes back to the baseline, G2 changes a again at the same G, and
// a's entry must wait for pass 1 again.
func TestNoEntryBelowPass1(t *testing.T) {
	w := revocationWorld(t)
	w.revoke(0)
	w.newG()
	w.crash("edge-replica/renamed")
	w.setRecord(func(r *Revocation) { r.Pass1Through, r.ClosingThrough, r.DoneThrough = 2, 2, 2 })
	replaceFile(t, w.cfg.Volumes[EdgeReplica], "replica.json", string(w.signed[1]), 0o400)
	w.pass0(ErrNotReady)
	w.wantKicks("baseline restored", map[string][]int64{"a": {2}})
	if r := w.record(); r.group(2) != kicksWaiting {
		t.Fatalf("a's entry does not wait: %+v", r)
	}
}

// TestKickSetLost: a set file that is missing or not the journal's ends every
// session, with the G up to which the lost entries can go, and starts the group
// values again. It is also lost when a stop follows.
func TestKickSetLost(t *testing.T) {
	path := func(w *reportWorld) string { return filepath.Join(w.cfg.JournalDir, kickSetFile) }
	for name, damage := range map[string]func(w *reportWorld, older []byte){
		"missing": func(w *reportWorld, _ []byte) { must(w.t, os.Remove(path(w))) },
		"changed": func(w *reportWorld, _ []byte) {
			raw, e := os.ReadFile(path(w))
			must(w.t, e)
			raw[len(raw)-1]++
			must(w.t, os.WriteFile(path(w), raw, 0o600))
		},
		"older":     func(w *reportWorld, older []byte) { must(w.t, os.WriteFile(path(w), older, 0o600)) },
		"empty":     func(w *reportWorld, _ []byte) { must(w.t, os.WriteFile(path(w), nil, 0o600)) },
		"too large": func(w *reportWorld, _ []byte) { must(w.t, os.WriteFile(path(w), make([]byte, maxKickSet+1), 0o600)) },
	} {
		for _, at := range append([]string{""}, replicaSteps...) {
			t.Run(name+" "+at, func(t *testing.T) {
				w := revocationWorld(t)
				w.revoke(0)
				w.next()
				older, e := os.ReadFile(path(w))
				must(t, e)
				w.revoke(1)
				w.next()
				w.setRecord(func(r *Revocation) { r.Pass1Through, r.ClosingThrough, r.ClosingSince = 2, 2, w.now.Unix() })
				damage(w, older)
				w.revoke(2)
				w.newG()
				if at != "" {
					w.crash(at)
				}
				w.pass0(ErrNotReady)
				w.wantClosed(name)
				got := w.kicks()
				// After a stop before the file was written, the entry has the
				// record's newer G.
				wantEvery := []int64{3}
				if at == replicaSteps[0] {
					wantEvery = []int64{4}
				}
				if !slices.Equal(got["every"], wantEvery) || at != replicaSteps[0] && !slices.Equal(got["c"], []int64{4}) {
					t.Fatalf("kicks %v", got)
				}
				if r := w.record(); r.group(1) != kicksWaiting || r.ClosingSince != 0 {
					t.Fatalf("the group values were kept: %+v", r)
				}
				if w.logs.count(kickSetLost) == 0 || w.logs.count(baselineLost) != 0 {
					t.Fatal(w.logs.b.String())
				}
			})
		}
	}
	t.Run("both", func(t *testing.T) {
		w := revocationWorld(t)
		w.revoke(0)
		w.next()
		must(t, os.Remove(path(w)))
		must(t, os.Remove(w.replicaPath()))
		w.next()
		w.wantKicks("both lost", map[string][]int64{"every": {2, 3}})
	})
	t.Run("foreign file", func(t *testing.T) {
		w := revocationWorld(t)
		w.revoke(0)
		w.next()
		must(t, os.Chmod(path(w), 0o644)) // #nosec G302 -- the wrong mode is the test.
		w.newG()
		if e := w.pass(); !errors.Is(e, ErrRecovery) {
			t.Fatalf("the pass returned %v", e)
		}
	})
}

// TestPreviousKickSetAfterRename: the previous set counts only while the old
// replica is on the volume. After the rename it is an older file, and lost.
func TestPreviousKickSetAfterRename(t *testing.T) {
	for at, want := range map[string]map[string][]int64{
		"edge-replica/reserved": {"a": {2}, "b": {3}},
		"edge-replica/renamed":  {"every": {3}},
	} {
		w := revocationWorld(t)
		w.revoke(0)
		w.next()
		path := filepath.Join(w.cfg.JournalDir, kickSetFile)
		older, e := os.ReadFile(path)
		must(t, e)
		w.revoke(1)
		w.newG()
		w.crash(at)
		must(t, os.WriteFile(path, older, 0o600))
		w.pass0(ErrNotReady)
		w.wantClosed(at)
		w.wantKicks(at, want)
	}
}

// TestDroppedKickSet: when both passes are done, the journal drops the set
// first. A file that a crash left is removed and is no loss.
func TestDroppedKickSet(t *testing.T) {
	w := revocationWorld(t)
	w.revoke(0)
	w.next()
	w.setRecord(func(r *Revocation) { r.Pass1Through, r.ClosingThrough, r.DoneThrough, r.KickSet = 2, 2, 2, "" })
	for _, at := range replicaSteps {
		w.newG()
		w.crash(at)
		w.pass0(ErrNotReady)
		w.wantKicks("dropped", map[string][]int64{})
	}
	w.revoke(1)
	w.next()
	w.wantKicks("the next change", map[string][]int64{"b": {7}})
	// Entries that are done leave with the next G that writes the file.
	w.setRecord(func(r *Revocation) { r.Pass1Through, r.ClosingThrough, r.DoneThrough = 7, 7, 7 })
	w.next()
	w.wantKicks("done entries", map[string][]int64{})
	if w.logs.count("level=ERROR") != 0 {
		t.Fatal(w.logs.b.String())
	}
}

// TestKicksKeepGroups: a new G adds waiting entries and moves neither the
// closing group nor its time, nor the time since which pass 1 is blocked.
func TestKicksKeepGroups(t *testing.T) {
	w := revocationWorld(t)
	for i := range 3 {
		w.revoke(i)
		w.next()
	}
	w.setRecord(func(r *Revocation) {
		r.Pass1Through, r.ClosingThrough, r.ClosingSince, r.WaitingSince = 3, 2, w.now.Unix(), w.now.Unix()
	})
	before := w.record()
	for range 3 {
		w.revoke(0)
		w.next()
	}
	w.wantKicks("three groups", map[string][]int64{"a": {2, 5, 7}, "b": {3}, "c": {4}})
	r := w.record()
	for g, want := range map[int64]kickGroup{2: kicksClosing, 3: kicksNext, 4: kicksWaiting, 7: kicksWaiting} {
		if r.group(g) != want {
			t.Errorf("G%d is in %s, want %s", g, r.group(g), want)
		}
	}
	if r.Pass1Through != 3 || r.ClosingThrough != 2 || r.DoneThrough != 0 || r.ClosingSince != before.ClosingSince || r.WaitingSince != before.WaitingSince {
		t.Fatalf("a new G moved a group: %+v, before %+v", r, before)
	}
}

func must2[T any](t testing.TB, v T, e error) T { t.Helper(); must(t, e); return v }

func testUser(i int) edgereplica.UserKey {
	return edgereplica.UserKeyOf(fmt.Sprintf("user-%d@example.test", i))
}

// TestBoundKicks: the bound of each group, and what the set keeps.
func TestBoundKicks(t *testing.T) {
	r := Revocation{TargetGeneration: 9, Pass1Through: 4, ClosingThrough: 2, ClosingSince: 1, DoneThrough: 1}
	users := func(from, n int, gs ...int64) []kick {
		var out []kick
		for i := range n {
			for _, g := range gs {
				out = append(out, newKick(testUser(from+i), g))
			}
		}
		return out
	}
	every := func(gs ...int64) []kick {
		var out []kick
		for _, g := range gs {
			out = append(out, newKick(everyUser, g))
		}
		return out
	}
	for _, c := range []struct {
		name string
		in   []kick
		want []kick
		full []kickGroup
	}{
		{"nothing", nil, nil, nil},
		{"done entries go", users(0, 2, 1), nil, nil},
		{"the oldest and the newest wait", users(0, 2, 5, 6, 7, 7), users(0, 2, 5, 7), nil},
		{"one entry per user in the others", users(0, 2, 2, 3, 4, 5, 6), users(0, 2, 2, 4, 5, 6), nil},
		{"every user covers its own G only", slices.Concat(every(6), users(0, 2, 5, 6, 7)), slices.Concat(every(6), users(0, 2, 5, 7)), nil},
		{"every user covers all outside waiting", slices.Concat(every(3), users(0, 2, 3, 4, 5)), slices.Concat(every(3), users(0, 2, 5)), nil},
		{"at the bound", slices.Concat(users(0, maxKickUsers, 2, 3, 5, 6)), users(0, maxKickUsers, 2, 3, 5, 6), nil},
		{"waiting is full", slices.Concat(users(0, maxKickUsers, 2, 3, 6), users(maxKickUsers, 1, 5, 8)), slices.Concat(users(0, maxKickUsers, 2, 3), every(5, 8)), []kickGroup{kicksWaiting}},
		{"waiting is full at one G", users(0, maxKickUsers+1, 5), every(5), []kickGroup{kicksWaiting}},
		{"waiting is full again", slices.Concat(every(5, 6), users(0, maxKickUsers, 7)), every(5, 7), nil},
		{"next is full", slices.Concat(users(0, 1, 2), users(0, maxKickUsers+1, 3), users(0, 1, 5)), slices.Concat(users(0, 1, 2), every(3), users(0, 1, 5)), []kickGroup{kicksNext}},
		{"closing is full", slices.Concat(users(0, maxKickUsers+1, 2), users(0, 1, 5)), slices.Concat(every(2), users(0, 1, 5)), []kickGroup{kicksClosing}},
	} {
		t.Run(c.name, func(t *testing.T) {
			slices.SortFunc(c.want, compareKicks)
			got, full := boundKicks(r, slices.Clone(c.in))
			if !slices.Equal(got, c.want) || !slices.Equal(full, c.full) {
				t.Fatalf("%d entries, full %v; want %d, %v", len(got), full, len(c.want), c.full)
			}
			again, full := boundKicks(r, slices.Clone(got))
			if !slices.Equal(again, got) || full != nil {
				t.Fatal("the bound changes its own result")
			}
			if len(got) == 0 {
				return
			}
			raw := encodeKicks(got)
			if len(raw) > maxKickSet {
				t.Fatalf("a file of %d bytes, limit %d", len(raw), maxKickSet)
			}
			if back, ok := decodeKicks(raw); !ok || !slices.Equal(back, got) {
				t.Fatal("the file does not decode to the set")
			}
		})
	}
}

// TestFullGroupLogged: more than 20,000 waiting users become "every user" with
// one ERROR; the closing group keeps its users and its time.
func TestFullGroupLogged(t *testing.T) {
	w := revocationWorld(t)
	w.revoke(0)
	w.next()
	set := []kick{newKick(edgereplica.UserKeyOf("a@example.test"), 1)}
	for i := range maxKickUsers {
		set = append(set, newKick(testUser(i), 2))
	}
	slices.SortFunc(set, compareKicks)
	raw := encodeKicks(set)
	must(t, w.a.journal.dir.Write(kickSetFile, raw, 0o600))
	since := w.now.Unix()
	w.setRecord(func(r *Revocation) {
		r.KickSet, r.Pass1Through, r.ClosingThrough, r.ClosingSince = sum(raw), 1, 1, since
	})
	for range 2 {
		w.revoke(1)
		w.next()
	}
	w.wantKicks("full", map[string][]int64{"a": {1}, "every": {2, 3}, "b": {4}})
	if r := w.record(); r.ClosingThrough != 1 || r.ClosingSince != since {
		t.Fatalf("the closing group moved: %+v", r)
	}
	if w.logs.count("level=ERROR") != 1 || w.logs.count("group=waiting") != 1 {
		t.Fatal(w.logs.b.String())
	}
}

func TestDecodeKicksRefuses(t *testing.T) {
	good := encodeKicks([]kick{newKick(everyUser, 1), newKick(testUser(1), 2)})
	if _, ok := decodeKicks(good); !ok {
		t.Fatal("a good set was refused")
	}
	entry := func(g uint64) []byte {
		return binary.BigEndian.AppendUint64(bytes.Repeat([]byte{0xff}, 16), g)
	}
	many := make([]kick, maxKicks+1)
	for i := range many {
		binary.BigEndian.PutUint64(many[i][8:], uint64(i)) // #nosec G115 -- a test's small number.
		many[i][23] = 1
	}
	for name, raw := range map[string][]byte{
		"empty": nil, "header only": []byte(kickSetHeader), "other version": bytes.Replace(good, []byte("v1"), []byte("v2"), 1),
		"cut": good[:len(good)-1], "longer": append(slices.Clone(good), 0),
		"G zero": append(slices.Clone(good), entry(0)...), "G too large": append(slices.Clone(good), entry(1<<63)...),
		"twice": append(slices.Clone(good), good[len(good)-24:]...), "not sorted": append(slices.Clone(good), good[len(kickSetHeader):len(kickSetHeader)+24]...),
		"too many": encodeKicks(many),
	} {
		if _, ok := decodeKicks(raw); ok {
			t.Errorf("%s was accepted", name)
		}
	}
}

// replicaDigest names the volume's file; "" if there is none.
func replicaDigest(w *reportWorld) string {
	raw, e := os.ReadFile(w.replicaPath())
	if errors.Is(e, fs.ErrNotExist) {
		return ""
	}
	return sum(must2(w.t, raw, e))
}
