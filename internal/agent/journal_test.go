package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/gatebundle"
)

func journalDir(t *testing.T) string {
	t.Helper()
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestJournalDurableFloorsAndRollback(t *testing.T) {
	p := journalDir(t)
	j, e := OpenJournal(p, strings.Repeat("ab", 16), 2)
	if e != nil {
		t.Fatal(e)
	}
	if e = j.Reserve(StoreGate, 11); e != nil {
		t.Fatal(e)
	}
	s := j.State()
	s.HighestGeneration = 7
	s.PendingGeneration = 7
	s.NonemptyHistory = true
	s.Digests = []Receipt{{Kind: "store", SHA256: strings.Repeat("a", 64)}}
	s.Trust = []TrustReceipt{{Anchor: "service", AnchorSHA256: strings.Repeat("b", 64), ListSHA256: strings.Repeat("c", 64), Number: 9}}
	if e = j.Update(s); e != nil {
		t.Fatal(e)
	}
	_ = j.Close()
	j, e = OpenJournal(p, strings.Repeat("ab", 16), 2)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	if got := j.State(); got.Volumes[StoreGate].Reserved != 11 || got.HighestGeneration != 7 || !got.NonemptyHistory {
		t.Fatal("lost high-water")
	}
	for _, kind := range []string{"generation", "digest", "nonempty", "counter", "trust-missing", "trust-number", "trust-conflict", "anchor-change", "identity", "code", "secret-field", "volume", "watcher-applied"} {
		t.Run(kind, func(t *testing.T) {
			s := j.State()
			switch kind {
			case "generation":
				s.HighestGeneration = 6
			case "digest":
				s.Digests[0].SHA256 = strings.Repeat("d", 64)
			case "nonempty":
				s.NonemptyHistory = false
			case "counter":
				s.Volumes[StoreGate] = Progress{Reserved: 10}
			case "trust-missing":
				s.Trust = []TrustReceipt{}
			case "trust-number":
				s.Trust[0].Number = 8
			case "trust-conflict":
				s.Trust[0].ListSHA256 = strings.Repeat("d", 64)
			case "anchor-change":
				s.Trust[0].AnchorSHA256 = strings.Repeat("d", 64)
			case "identity":
				s.ServerID = 3
			case "code":
				s.ErrorCode = "private material"
			case "secret-field":
				s.Certificates = []Receipt{{Kind: "agent", SHA256: "plaintext"}}
			case "watcher-applied":
				s.Volumes[Postfix] = Progress{Reserved: 1, Staged: true, Applied: true}
			case "volume":
				s.Volumes["arbitrary-path"] = Progress{Reserved: 1}
			}
			if e := j.Update(s); !errors.Is(e, ErrRecovery) {
				t.Fatalf("rollback accepted: %v", e)
			}
		})
	}
	if e = j.Reserve(StoreGate, 11); e == nil {
		t.Fatal("reused reservation")
	}
	if e = j.Reserve(StoreGate, gatebundle.MaxGeneration); e != nil {
		t.Fatal(e)
	}
	if e = j.Reserve(StoreGate, gatebundle.MaxGeneration+1); e == nil {
		t.Fatal("overflow accepted")
	}
}
func TestJournalMissingCorruptAndLockedRefuse(t *testing.T) {
	for _, kind := range []string{"missing", "corrupt", "unknown", "duplicate", "null", "identity", "locked", "unexpected-file", "oversize", "missing-marker"} {
		t.Run(kind, func(t *testing.T) {
			p := journalDir(t)
			j, e := OpenJournal(p, strings.Repeat("ab", 16), 2)
			if e != nil {
				t.Fatal(e)
			}
			if kind == "locked" {
				defer j.Close()
				if _, e := OpenJournal(p, strings.Repeat("ab", 16), 2); e == nil {
					t.Fatal("second agent accepted")
				}
				return
			}
			_ = j.Close()
			path := filepath.Join(p, "journal.json")
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "unexpected-file":
				if e := os.WriteFile(filepath.Join(p, "unexpected"), nil, 0600); e != nil {
					t.Fatal(e)
				}
			case "oversize":
				raw = []byte(strings.Repeat("x", MaxJournal+1))
			case "missing-marker":
				if e := os.Remove(filepath.Join(p, "initialized")); e != nil {
					t.Fatal(e)
				}
			case "missing":
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
			case "corrupt":
				raw = []byte("{")
			case "unknown":
				raw = append([]byte(`{"password":"fixture",`), raw[1:]...)
			case "duplicate":
				raw = append([]byte(`{"version":1,`), raw[1:]...)
			case "null":
				raw = []byte(strings.Replace(string(raw), `"digests":[]`, `"digests":null`, 1))
			}
			if kind != "missing" {
				if e := os.WriteFile(path, raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
			server := int64(2)
			if kind == "identity" {
				server = 3
			}
			if _, e := OpenJournal(p, strings.Repeat("ab", 16), server); e == nil {
				t.Fatal("damaged state accepted")
			}
		})
	}
}
func TestReservedPublicationRestart(t *testing.T) {
	p := journalDir(t)
	out := journalDir(t)
	j, e := OpenJournal(p, strings.Repeat("ab", 16), 2)
	if e != nil {
		t.Fatal(e)
	}
	// Complete the first publication. Subsequent restarts skip every reserved N.
	publish := func(j *Journal, g int64) (uint64, error) {
		return gatebundle.PublishWithFloor(out, "egress.json", []byte(`{"version":1,"listeners":[]}`), j.State().Volumes[EdgeGate].Reserved, g, func(n uint64) error { return j.Reserve(EdgeGate, n) })
	}
	n, e := publish(j, 7)
	if e != nil || n != 7 {
		t.Fatalf("first: %d %v", n, e)
	}
	if e = j.Reserve(EdgeGate, 8); e != nil {
		t.Fatal(e)
	}
	_ = j.Close()
	j, e = OpenJournal(p, strings.Repeat("ab", 16), 2)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	n, e = publish(j, 7)
	if e != nil || n != 9 {
		t.Fatalf("retry reused reservation: %d %v", n, e)
	}
}

// writeV1 replaces the journal with the canonical bytes of a version 1 state,
// as an image before pklnx/nuntius#39 wrote it.
func writeV1(t *testing.T, dir string, s stateV1) []byte {
	t.Helper()
	raw, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "journal.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	return raw
}

func v1Fixture() stateV1 {
	return stateV1{Version: 1, DeploymentID: strings.Repeat("ab", 16), ServerID: 2, HighestGeneration: 7, Digests: []Receipt{{Kind: "edge", SHA256: strings.Repeat("a", 64)}}, NonemptyHistory: true, Volumes: map[Volume]Progress{EdgeReplica: {Reserved: 9, Staged: true}}, Trust: []TrustReceipt{{Anchor: "store-client", AnchorSHA256: strings.Repeat("b", 64), ListSHA256: strings.Repeat("c", 64), Number: 3}}, Certificates: []Receipt{}, ErrorCode: "waiting"}
}

// Counter-proof row: dropping the upgrade (refusing version 1, or not
// writing version 2) fails this test.
func TestJournalUpgradesV1Once(t *testing.T) {
	p := journalDir(t)
	j, e := OpenJournal(p, strings.Repeat("ab", 16), 2)
	if e != nil {
		t.Fatal(e)
	}
	_ = j.Close()
	old := v1Fixture()
	writeV1(t, p, old)
	j, e = OpenJournal(p, strings.Repeat("ab", 16), 2)
	if e != nil {
		t.Fatalf("version 1 refused: %v", e)
	}
	s := j.State()
	_ = j.Close()
	if s.Version != JournalVersion || s.HighestGeneration != 7 || !s.NonemptyHistory || s.Volumes[EdgeReplica].Reserved != 9 || s.Trust[0].Number != 3 || s.ErrorCode != "waiting" || len(s.Dovecot) != 0 || len(s.Floors) != 0 || s.Revocation != nil {
		t.Fatalf("upgrade lost state: %+v", s)
	}
	raw, e := os.ReadFile(filepath.Join(p, "journal.json"))
	if e != nil {
		t.Fatal(e)
	}
	canonical, _ := json.Marshal(s)
	if !bytes.Equal(raw, canonical) || !bytes.Contains(raw, []byte(`"version":2,`)) {
		t.Fatalf("upgrade not durable: %s", raw)
	}
	// Once: a second open reads version 2 and writes nothing.
	st, _ := os.Stat(filepath.Join(p, "journal.json"))
	j, e = OpenJournal(p, strings.Repeat("ab", 16), 2)
	if e != nil {
		t.Fatal(e)
	}
	_ = j.Close()
	again, _ := os.Stat(filepath.Join(p, "journal.json"))
	if raw2, _ := os.ReadFile(filepath.Join(p, "journal.json")); !bytes.Equal(raw, raw2) || !again.ModTime().Equal(st.ModTime()) || !os.SameFile(st, again) {
		t.Fatal("version 2 rewritten on open")
	}
	if len(raw) > MaxJournal {
		t.Fatal("upgraded journal above its bound")
	}
}

func TestJournalRefusesUnknownVersionsFieldsAndNames(t *testing.T) {
	for _, kind := range []string{"v1-unknown-field", "v1-v2-field", "v1-invalid", "v2-unknown-field", "v2-null-floors", "v3", "v0", "unknown-name", "session-snapshot-name", "index-name", "known-names"} {
		t.Run(kind, func(t *testing.T) {
			p := journalDir(t)
			j, e := OpenJournal(p, strings.Repeat("ab", 16), 2)
			if e != nil {
				t.Fatal(e)
			}
			_ = j.Close()
			path := filepath.Join(p, "journal.json")
			raw, _ := os.ReadFile(path)
			switch kind {
			case "v1-unknown-field":
				raw = writeV1(t, p, v1Fixture())
				raw = append([]byte(`{"floors":{},`), raw[1:]...)
			case "v1-v2-field":
				raw = writeV1(t, p, v1Fixture())
				// A version 1 journal carrying a version 2 member: insert it
				// before the final brace only, so the JSON stays valid and only
				// the unknown member can refuse it.
				raw = bytes.TrimRight(raw, "\n")
				raw = append(bytes.TrimSuffix(raw, []byte("}")), []byte(`,"dovecot":{}}`)...)
			case "v1-invalid":
				s := v1Fixture()
				s.ErrorCode = "configuration_incomplete"
				raw = writeV1(t, p, s)
			case "v2-unknown-field":
				raw = append([]byte(`{"password":"fixture",`), raw[1:]...)
			case "v2-null-floors":
				raw = bytes.Replace(raw, []byte(`"floors":{}`), []byte(`"floors":null`), 1)
			case "v3":
				raw = bytes.Replace(raw, []byte(`"version":2`), []byte(`"version":3`), 1)
			case "v0":
				raw = bytes.Replace(raw, []byte(`"version":2`), []byte(`"version":0`), 1)
			case "unknown-name":
				must(t, os.WriteFile(filepath.Join(p, "revocation.idx"), nil, 0600))
			case "session-snapshot-name": // #39's names left the closed set in #40
				must(t, os.WriteFile(filepath.Join(p, "dovecot-sessions-edge.bin"), nil, 0600))
			case "index-name": // the index files of #39's design were never written
				must(t, os.WriteFile(filepath.Join(p, "revocation-applied.idx"), nil, 0600))
			case "known-names":
				for _, n := range []string{"revocation-kicks.set", "revocation-kicks.set.tmp"} {
					must(t, os.WriteFile(filepath.Join(p, n), nil, 0600))
				}
			}
			if !json.Valid(raw) {
				t.Fatalf("%s: fixture is not valid JSON", kind)
			}
			must(t, os.WriteFile(path, raw, 0600))
			j, e = OpenJournal(p, strings.Repeat("ab", 16), 2)
			if kind == "known-names" {
				if e != nil {
					t.Fatalf("closed name set refused its own names: %v", e)
				}
				_ = j.Close()
				return
			}
			if e == nil {
				_ = j.Close()
				t.Fatal("damaged journal accepted")
			}
		})
	}
}

func TestJournalV2MembersMonotone(t *testing.T) {
	p := journalDir(t)
	j, e := OpenJournal(p, strings.Repeat("ab", 16), 2)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	s := j.State()
	s.HighestGeneration = 8
	s.Dovecot[EdgeDovecot] = DovecotProgress{Target: 8, Set: 2, SetSHA256: strings.Repeat("d", 64), Marker: strings.Repeat("1", 32), Start: strings.Repeat("2", 32), Previous: 1, PreviousMarker: strings.Repeat("3", 32), AnvilPID: 6, ReloadPIDs: []int{41, 42}, CloseLog: CloseLog{CloseAt: 1765800000, CloseCount: 2, CloseStart: strings.Repeat("4", 32), CloseOpen: true}, Phase: PhaseReloadSent}
	s.Floors["edge-dovecot/dovecot"] = Floor{Written: 8, Applied: 7, Counter: 4, SHA256: strings.Repeat("e", 64)}
	s.Floors["edge/postfix"] = Floor{Written: 8, Counter: 2, SHA256: strings.Repeat("e", 64)}
	s.Revocation = &Revocation{Baseline: strings.Repeat("f", 64), Target: strings.Repeat("b", 64), TargetGeneration: 8, KickSet: strings.Repeat("a", 64), PreviousKickSet: strings.Repeat("9", 64), Pass1Through: 6, ClosingThrough: 5, ClosingSince: 1766500000, DoneThrough: 3, WaitingSince: 1766500100}
	if e := j.Update(s); e != nil {
		t.Fatal(e)
	}
	_ = j.Close()
	j, e = OpenJournal(p, strings.Repeat("ab", 16), 2)
	if e != nil {
		t.Fatal(e)
	}
	got := j.State()
	if !reflect.DeepEqual(got.Dovecot[EdgeDovecot], s.Dovecot[EdgeDovecot]) || got.Floors["edge-dovecot/dovecot"] != s.Floors["edge-dovecot/dovecot"] || *got.Revocation != *s.Revocation {
		t.Fatalf("v2 members lost: %+v", got)
	}
	for _, kind := range []string{"floor-written", "floor-applied", "floor-counter", "floor-same-counter-digest", "floor-removed", "floor-name", "floor-watcher-applied", "floor-non-watcher-null", "floor-above-highest", "dovecot-volume", "dovecot-phase", "dovecot-marker", "dovecot-start", "dovecot-previous", "dovecot-failed-is-target", "dovecot-failed-marker", "dovecot-anvil", "dovecot-reload-pids", "dovecot-reload-pid-zero", "dovecot-close-at", "dovecot-close-without-time", "dovecot-close-count", "dovecot-close-count-without-time", "dovecot-close-start", "dovecot-close-not-open", "dovecot-close-need-not-open", "dovecot-close-without-previous", "dovecot-target", "revocation-digest", "revocation-unknown-target", "revocation-target-generation-zero", "revocation-target-generation-above-highest", "revocation-target-generation-lower", "revocation-previous-set-when-closed", "revocation-pass1-above-target", "revocation-closing-above-pass1", "revocation-done-above-closing", "revocation-done-negative", "revocation-closing-without-time", "revocation-time-without-closing", "revocation-waiting-negative"} {
		t.Run(kind, func(t *testing.T) {
			s := j.State()
			f := s.Floors["edge-dovecot/dovecot"]
			d := s.Dovecot[EdgeDovecot]
			r := *s.Revocation
			switch kind {
			case "floor-written":
				f.Written = 7
			case "floor-applied":
				f.Applied = 6
			case "floor-counter":
				f.Counter = 3
			case "floor-same-counter-digest":
				f.SHA256 = strings.Repeat("9", 64)
			case "floor-removed":
				delete(s.Floors, "edge-dovecot/dovecot")
			case "floor-name":
				s.Floors["edge/dovecot"] = f
			case "floor-watcher-applied":
				s.Floors["edge/postfix"] = Floor{Written: 8, Applied: 8, Counter: 2, SHA256: strings.Repeat("e", 64)}
			case "floor-non-watcher-null":
				s.Floors["store/dovecot"] = Floor{Written: 8, Counter: 2, SHA256: strings.Repeat("e", 64)}
			case "floor-above-highest":
				f.Written, f.Counter = 9, 5
			case "dovecot-volume":
				s.Dovecot[StoreGate] = d
			case "dovecot-phase":
				d.Phase = "applied"
			case "dovecot-marker":
				d.Marker = "secret"
			case "dovecot-start":
				d.Start = strings.Repeat("Z", 32)
			case "dovecot-previous":
				d.PreviousMarker = ""
			case "dovecot-failed-is-target":
				d.FailedSet, d.FailedMarker = d.Set, strings.Repeat("4", 32)
			case "dovecot-failed-marker":
				d.FailedSet = 3
			case "dovecot-anvil":
				d.AnvilPID = -1
			case "dovecot-reload-pids":
				d.ReloadPIDs = make([]int, MaxReloadPIDs+1)
				for i := range d.ReloadPIDs {
					d.ReloadPIDs[i] = i + 1
				}
			case "dovecot-reload-pid-zero":
				d.ReloadPIDs = []int{0}
			case "dovecot-close-at":
				d.CloseAt = -1
			case "dovecot-close-without-time":
				d.Phase, d.CloseAt = PhaseCloseSent, 0
			case "dovecot-close-count":
				d.CloseCount = -1
			case "dovecot-close-count-without-time":
				d.CloseLog = CloseLog{CloseCount: 1}
			case "dovecot-close-start":
				d.CloseStart = "x"
			case "dovecot-close-not-open":
				d.Phase, d.CloseOpen = PhaseCloseSent, false
			case "dovecot-close-need-not-open":
				d.CloseNeed, d.CloseOpen = true, false
			case "dovecot-close-without-previous":
				d.Phase, d.Previous, d.PreviousMarker = PhaseCloseSent, 0, ""
			case "dovecot-target":
				d.Target = 9
			case "revocation-digest":
				r.KickSet = "x"
			case "revocation-unknown-target":
				r.Target = ""
			case "revocation-target-generation-zero":
				r.TargetGeneration = 0
			case "revocation-target-generation-above-highest":
				r.TargetGeneration = 9
			case "revocation-target-generation-lower":
				r.TargetGeneration = 7
			case "revocation-previous-set-when-closed":
				r.Baseline = r.Target
			case "revocation-pass1-above-target":
				r.Pass1Through = 9
			case "revocation-closing-above-pass1":
				r.ClosingThrough = 7
			case "revocation-done-above-closing":
				r.DoneThrough = 6
			case "revocation-done-negative":
				r.DoneThrough = -1
			case "revocation-closing-without-time":
				r.ClosingSince = 0
			case "revocation-time-without-closing":
				r.ClosingThrough = r.DoneThrough
			case "revocation-waiting-negative":
				r.WaitingSince = -1
			}
			if kind != "floor-removed" && kind != "floor-name" && kind != "floor-watcher-applied" && kind != "floor-non-watcher-null" {
				s.Floors["edge-dovecot/dovecot"] = f
			}
			if kind != "dovecot-volume" {
				s.Dovecot[EdgeDovecot] = d
			}
			s.Revocation = &r
			if e := j.Update(s); !errors.Is(e, ErrRecovery) {
				t.Fatalf("accepted: %v", e)
			}
		})
	}
	s = j.State()
	s.Revocation = nil
	if e := j.Update(s); !errors.Is(e, ErrRecovery) {
		t.Fatalf("revocation record dropped: %v", e)
	}
	s = j.State()
	delete(s.Dovecot, EdgeDovecot)
	if e := j.Update(s); !errors.Is(e, ErrRecovery) {
		t.Fatalf("Dovecot apply record dropped: %v", e)
	}
}

// TestJournalPublished: `published` is never cleared by an update, and a v2
// journal written before the field existed opens with its staged volumes
// published (saved once). Counter-proof rows: dropping the Update rule
// fails cleared; no default on decode fails pre-field.
func TestJournalPublished(t *testing.T) {
	p := journalDir(t)
	j, e := OpenJournal(p, strings.Repeat("ab", 16), 2)
	if e != nil {
		t.Fatal(e)
	}
	s := j.State()
	s.HighestGeneration = 5
	s.Volumes[EdgeGate] = Progress{Reserved: 5, Staged: true, Published: true}
	s.Volumes[StoreGate] = Progress{Reserved: 3}
	if e := j.Update(s); e != nil {
		t.Fatal(e)
	}
	t.Run("cleared", func(t *testing.T) {
		s := j.State()
		s.Volumes[EdgeGate] = Progress{Reserved: 6}
		if e := j.Update(s); !errors.Is(e, ErrRecovery) {
			t.Fatalf("published cleared: %v", e)
		}
	})
	_ = j.Close()
	t.Run("pre-field", func(t *testing.T) {
		path := filepath.Join(p, "journal.json")
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		old := bytes.ReplaceAll(raw, []byte(`,"published":true`), nil)
		if bytes.Equal(old, raw) {
			t.Fatal("no published field to strip")
		}
		if e := os.WriteFile(path, old, 0o600); e != nil {
			t.Fatal(e)
		}
		j, e := OpenJournal(p, strings.Repeat("ab", 16), 2)
		if e != nil {
			t.Fatalf("a v2 journal before published refused: %v", e)
		}
		got := j.State()
		_ = j.Close()
		if !got.Volumes[EdgeGate].Published || got.Volumes[StoreGate].Published {
			t.Fatalf("published defaults: %+v", got.Volumes)
		}
		if saved, _ := os.ReadFile(path); !bytes.Equal(saved, raw) {
			t.Fatalf("the default was not saved: %s", saved)
		}
	})
}

// TestJournalBeforeCloseCount: a journal without the fields of the bound opens.
// An open forced close in it counts as the first one. Counter-proof row: no
// default on decode fails close_sent.
func TestJournalBeforeCloseCount(t *testing.T) {
	for _, phase := range []string{PhaseObserved, PhaseCloseSent} {
		t.Run(phase, func(t *testing.T) {
			p := journalDir(t)
			j, e := OpenJournal(p, strings.Repeat("ab", 16), 2)
			must(t, e)
			s := j.State()
			s.HighestGeneration = 8
			held := DovecotProgress{Target: 8, Set: 2, SetSHA256: strings.Repeat("d", 64), Marker: strings.Repeat("1", 32), Previous: 1, PreviousMarker: strings.Repeat("3", 32), CloseLog: CloseLog{CloseAt: 1765800000, CloseCount: 1, CloseOpen: true}, Phase: phase}
			s.Dovecot[EdgeDovecot] = held
			must(t, j.Update(s))
			_ = j.Close()
			path := filepath.Join(p, "journal.json")
			raw, e := os.ReadFile(path)
			must(t, e)
			old := bytes.ReplaceAll(raw, []byte(`,"close_count":1,"close_open":true`), nil)
			if bytes.Equal(old, raw) {
				t.Fatal("no fields to strip")
			}
			must(t, os.WriteFile(path, old, 0o600))
			j, e = OpenJournal(p, strings.Repeat("ab", 16), 2)
			must(t, e)
			defer j.Close()
			if phase == PhaseObserved {
				held.CloseLog = CloseLog{CloseAt: held.CloseAt}
			}
			if got := j.State().Dovecot[EdgeDovecot]; !reflect.DeepEqual(got, held) {
				t.Fatalf("got %+v, want %+v", got, held)
			}
		})
	}
}

// TestFloorNext: the row after an evidence row never goes down and never
// gives a counter a second digest; the journal takes it, also after a
// restart. Counter-proof row: keeping an equal counter with another digest
// fails equal-counter.
func TestFloorNext(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	held := Floor{Written: 5, Applied: 4, Counter: 7, SHA256: a}
	for _, c := range []struct {
		name            string
		f, row, want    Floor
		journalAsItself bool
	}{
		{"first", Floor{}, held, held, false},
		{"same", held, held, held, true},
		{"higher", held, Floor{6, 6, 9, b}, Floor{6, 6, 9, b}, true},
		{"data-only", held, Floor{6, 5, 7, a}, Floor{6, 5, 7, a}, true},
		{"equal-counter", held, Floor{6, 5, 7, b}, Floor{6, 5, 8, b}, false},
		{"lower-counter-other-digest", held, Floor{6, 5, 3, b}, Floor{6, 5, 8, b}, false},
		{"lower-counter-same-digest", held, Floor{6, 5, 3, a}, Floor{6, 5, 7, a}, false},
		{"lower-generations", held, Floor{4, 3, 8, a}, Floor{5, 4, 8, a}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := c.f.next(c.row); got != c.want || got.next(got) != got {
				t.Fatalf("%+v, want %+v", got, c.want)
			}
			if c.f == (Floor{}) {
				return
			}
			p := journalDir(t)
			j, e := OpenJournal(p, strings.Repeat("ab", 16), 2)
			if e != nil {
				t.Fatal(e)
			}
			s := j.State()
			s.HighestGeneration = 9
			s.Floors["edge/edge"] = c.f
			if e := j.Update(s); e != nil {
				t.Fatal(e)
			}
			s.Floors["edge/edge"] = c.row
			if e := j.Update(s); (e == nil) != c.journalAsItself {
				t.Fatalf("the evidence row itself: %v", e)
			}
			s.Floors["edge/edge"] = c.want
			if e := j.Update(s); e != nil {
				t.Fatalf("the next row was refused: %v", e)
			}
			_ = j.Close()
			j, e = OpenJournal(p, strings.Repeat("ab", 16), 2)
			if e != nil {
				t.Fatal(e)
			}
			defer j.Close()
			if got := j.State().Floors["edge/edge"]; got != c.want || j.Update(j.State()) != nil {
				t.Fatalf("after a restart: %+v", got)
			}
		})
	}
}
