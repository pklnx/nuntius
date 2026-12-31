package agent

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/store"
)

// postfixFixture runs the Postfix step against a real volume and journal with
// a fixture file list. reopen is an agent restart.
type postfixFixture struct {
	t      *testing.T
	jdir   string
	dir    string
	a      *Agent
	g      int64
	files  map[string]string
	names  []string
	logs   *logBuffer
	onStep func(step string) error
}

func newPostfixFixture(t *testing.T, names ...string) *postfixFixture {
	t.Helper()
	f := &postfixFixture{t: t, jdir: ownDir(t), dir: ownDir(t), g: 1, files: map[string]string{}, names: names, logs: &logBuffer{}}
	for _, n := range names {
		f.files[n] = n + " one"
	}
	f.reopen()
	return f
}

func (f *postfixFixture) list() []postfixFile {
	var list []postfixFile
	for _, n := range f.names {
		list = append(list, postfixFile{n, func(*candidate) ([]byte, error) { return []byte(f.files[n]), nil }})
	}
	return list
}

func (f *postfixFixture) reopen() {
	f.t.Helper()
	if f.a != nil {
		must(f.t, f.a.journal.Close())
	}
	j, e := OpenJournal(f.jdir, strings.Repeat("ab", 16), 1)
	must(f.t, e)
	f.t.Cleanup(func() { _ = j.Close() })
	f.a = &Agent{cfg: Config{Volumes: map[Volume]string{Postfix: f.dir}}, journal: j, postfixFiles: f.list(), opt: Options{Log: slog.New(slog.NewTextHandler(f.logs, nil))}}
	f.a.hook = func(v Volume, step string) error {
		if v == Postfix && f.onStep != nil {
			return f.onStep(step)
		}
		return nil
	}
}

// pass is what one pass does with the volume: a new G resets the staged state,
// then the preflight and the step run.
func (f *postfixFixture) pass() error {
	f.t.Helper()
	s := f.a.journal.State()
	if s.HighestGeneration != f.g {
		s.HighestGeneration = f.g
		for v, p := range s.Volumes {
			p.Staged = false
			s.Volumes[v] = p
		}
		must(f.t, f.a.journal.Update(s))
	}
	c := &candidate{manifest: agentprotocol.Manifest{Generation: f.g}, routes: []byte("{}")}
	must(f.t, f.a.buildPostfixSet(c))
	if e := f.a.preflightPostfix(); e != nil {
		return e
	}
	return f.a.postfixStep(c)
}

func (f *postfixFixture) path(name string) string { return filepath.Join(f.dir, name) }

// value is the generation on the volume, 0 without the file.
func (f *postfixFixture) value() uint64 {
	f.t.Helper()
	raw, e := os.ReadFile(f.path("generation"))
	if errors.Is(e, fs.ErrNotExist) {
		return 0
	}
	must(f.t, e)
	n, e := strconv.ParseUint(strings.TrimSuffix(string(raw), "\n"), 10, 64)
	must(f.t, e)
	return n
}

func (f *postfixFixture) inode(name string) uint64 {
	f.t.Helper()
	var st unix.Stat_t
	must(f.t, unix.Lstat(f.path(name), &st))
	return st.Ino
}

// requireComplete checks the volume and the journal after a finished pass.
func (f *postfixFixture) requireComplete(what string) {
	f.t.Helper()
	s := f.a.journal.State()
	p, floor := s.Volumes[Postfix], s.Floors[postfixFloor]
	if p.Reserved == 0 || p.Reserved != f.value() || !p.Staged || !p.Published || p.Applied {
		f.t.Fatalf("%s: progress %+v, value %d", what, p, f.value())
	}
	var set []postfixContent
	for _, n := range f.names {
		raw, e := os.ReadFile(f.path(n))
		must(f.t, e)
		if string(raw) != f.files[n] {
			f.t.Fatalf("%s: %s holds %q", what, n, raw)
		}
		set = append(set, postfixContent{n, raw})
	}
	if want := (Floor{Written: f.g, Counter: p.Reserved, SHA256: postfixSetDigest(set)}); floor != want {
		f.t.Fatalf("%s: row %+v, want %+v", what, floor, want)
	}
	for _, n := range append([]string{"generation"}, f.names...) {
		mode := fs.FileMode(0o400)
		if n == "generation" {
			mode = 0o444
		}
		st, e := os.Lstat(f.path(n))
		must(f.t, e)
		if st.Mode() != mode {
			f.t.Fatalf("%s: %s has mode %v", what, n, st.Mode())
		}
	}
	entries, e := os.ReadDir(f.dir)
	must(f.t, e)
	if len(entries) != len(f.names)+1 {
		f.t.Fatalf("%s: left-over files: %v", what, entries)
	}
}

func (f *postfixFixture) warnings() int { return f.logs.count("level=WARN") }

// Without files, and with unchanged ones, the first pass writes `generation` once, and a
// new G alone writes nothing, so Postfix is not reloaded.
func TestPostfixDataOnlyGeneration(t *testing.T) {
	for _, names := range [][]string{nil, {"a.cf", "tls.pem"}} {
		f := newPostfixFixture(t, names...)
		f.g = 7
		must(t, f.pass())
		f.requireComplete("first pass")
		if f.value() != 7 {
			t.Fatalf("first value %d", f.value())
		}
		ino := f.inode("generation")
		for f.g = 8; f.g < 11; f.g++ {
			must(t, f.pass())
			f.requireComplete("data-only G")
		}
		f.g = 10
		f.reopen()
		must(t, f.pass())
		if f.value() != 7 || f.inode("generation") != ino {
			t.Fatal("a data-only G wrote generation")
		}
		if f.warnings() != 0 {
			t.Fatal(f.logs.b.String())
		}
	}
	if len(postfixFiles) != 1 || postfixFiles[0].name != "tls.pem" {
		t.Fatal("the compiled list changed: update the docs and this test")
	}
}

// Counter-proof row: writing `generation` before the files fails this test.
func TestPostfixGenerationLast(t *testing.T) {
	f := newPostfixFixture(t, "a.cf", "tls.pem")
	must(t, f.pass())
	f.files = map[string]string{"a.cf": "a.cf two", "tls.pem": "tls.pem two"}
	f.g = 2
	var steps []string
	f.onStep = func(step string) error {
		steps = append(steps, step)
		current := 0
		for _, n := range f.names {
			raw, e := os.ReadFile(f.path(n))
			must(t, e)
			if string(raw) == f.files[n] {
				current++
			}
		}
		want := uint64(1)
		if step == "generation-written" {
			want = 2
		}
		if f.value() != want || current != min(len(steps)-1, 2) {
			t.Fatalf("at %v: generation %d, %d new files", steps, f.value(), current)
		}
		if p := f.a.journal.State().Volumes[Postfix]; p.Reserved != 2 || p.Staged {
			t.Fatalf("at %s: not reserved first: %+v", step, p)
		}
		return nil
	}
	must(t, f.pass())
	if !slices.Equal(steps, []string{"reserved", "file-written", "file-written", "generation-written"}) {
		t.Fatal(steps)
	}
	f.requireComplete("changed set")
}

// Counter-proof row: a predicate that does not compare the files on disk
// fails this test. A crash at every step leaves a volume the next start
// completes: above every earlier number, without a repair line, and without a
// second write once `generation` was renamed.
func TestPostfixCrash(t *testing.T) {
	points := []string{"reserved", "file-written", "file-written", "generation-written"}
	for at, point := range points {
		for _, first := range []bool{true, false} {
			for _, changed := range []bool{true, false} {
				t.Run(strconv.Itoa(at)+point+" first="+strconv.FormatBool(first)+" changed="+strconv.FormatBool(changed), func(t *testing.T) {
					f := newPostfixFixture(t, "a.cf", "tls.pem")
					if !first {
						must(t, f.pass())
						f.g++
						f.files = map[string]string{"a.cf": "a.cf two", "tls.pem": "tls.pem two"}
					}
					before, n := f.value(), 0
					f.onStep = func(string) error {
						if n++; n == at+1 {
							return errCrash
						}
						return nil
					}
					if e := f.pass(); !errors.Is(e, errCrash) {
						t.Fatal("no crash:", e)
					}
					f.onStep = nil
					reserved := f.a.journal.State().Volumes[Postfix].Reserved
					if done := f.value() != before; done != (point == "generation-written") {
						t.Fatalf("value %d after the crash", f.value())
					}
					if changed { // the next start already wants other files
						f.files = map[string]string{"a.cf": "a.cf three", "tls.pem": "tls.pem three"}
						f.g++
					}
					f.reopen()
					must(t, f.pass())
					f.requireComplete("after the crash")
					again := point != "generation-written" || changed
					if (f.value() > reserved) != again || f.value() < reserved {
						t.Fatalf("value %d after reservation %d", f.value(), reserved)
					}
					if f.warnings() != 0 {
						t.Fatal("an interrupted write was logged as a repair:", f.logs.b.String())
					}
				})
			}
		}
	}
}

// Counter-proof row: a silent repair fails this test, and so does one that
// waits for a new G or reuses a number.
func TestPostfixRepair(t *testing.T) {
	write := func(f *postfixFixture, name, content string, mode fs.FileMode) {
		must(f.t, os.Remove(f.path(name)))
		must(f.t, os.WriteFile(f.path(name), []byte(content), mode))
	}
	for _, c := range []struct {
		name, cause string
		damage      func(*postfixFixture)
	}{
		{"wiped", postfixMissing, func(f *postfixFixture) {
			for _, n := range append([]string{"generation"}, f.names...) {
				must(f.t, os.Remove(f.path(n)))
			}
		}},
		{"generation-missing", postfixMissing, func(f *postfixFixture) { must(f.t, os.Remove(f.path("generation"))) }},
		{"generation-below", postfixBelow, func(f *postfixFixture) { write(f, "generation", "3\n", 0o444) }},
		{"generation-above", postfixAbove, func(f *postfixFixture) { write(f, "generation", "90\n", 0o444) }},
		{"file-missing", postfixFilesOther, func(f *postfixFixture) { must(f.t, os.Remove(f.path("a.cf"))) }},
		{"file-changed", postfixFilesOther, func(f *postfixFixture) { write(f, "tls.pem", "foreign", 0o400) }},
	} {
		for _, restart := range []bool{false, true} {
			t.Run(c.name+" restart="+strconv.FormatBool(restart), func(t *testing.T) {
				f := newPostfixFixture(t, "a.cf", "tls.pem")
				f.g = 8
				must(t, f.pass())
				c.damage(f)
				highest := max(f.value(), 8)
				if restart {
					f.reopen()
				}
				// The first write of the repair fails: still one line.
				f.onStep = func(step string) error {
					if step == "reserved" {
						must(t, os.Mkdir(f.path("generation.tmp"), 0o700))
					}
					return nil
				}
				must(t, f.pass())
				must(t, os.Remove(f.path("generation.tmp")))
				f.onStep = nil
				must(t, f.pass())
				f.requireComplete("repair")
				if f.value() <= highest {
					t.Fatalf("value %d reused, highest %d", f.value(), highest)
				}
				ino := f.inode("generation")
				must(t, f.pass())
				if f.inode("generation") != ino {
					t.Fatal("the repaired volume was written again")
				}
				if n := f.logs.count(`cause="` + c.cause + `"`); n != 1 || f.logs.count("it is written again") != 1 {
					t.Fatalf("%d lines for %q:\n%s", n, c.cause, f.logs.b.String())
				}
				if f.logs.count("foreign") != 0 {
					t.Fatal("file content in the log")
				}
				// A second, separate repair is logged again.
				must(t, os.Remove(f.path("generation")))
				must(t, f.pass())
				if f.logs.count("it is written again") != 2 {
					t.Fatal("the second repair was silent")
				}
			})
		}
	}
	// A volume with a number, but a journal that never reserved one.
	f := newPostfixFixture(t)
	must(t, os.WriteFile(f.path("generation"), []byte("41\n"), 0o444))
	must(t, f.pass())
	f.requireComplete("new journal")
	if f.value() != 42 || f.logs.count(postfixAbove) != 1 {
		t.Fatalf("value %d:\n%s", f.value(), f.logs.b.String())
	}
}

// An unsafe volume is ErrRecovery in the preflight and in the step, and
// nothing is overwritten or reserved.
func TestPostfixUnsafeVolume(t *testing.T) {
	replace := func(f *postfixFixture, name string, make func(path string) error) {
		if e := os.Remove(f.path(name)); e != nil && !errors.Is(e, fs.ErrNotExist) {
			f.t.Fatal(e)
		}
		must(f.t, make(f.path(name)))
	}
	link := func(p string) error { return os.Symlink("/dev/null", p) }
	file := func(content string, mode fs.FileMode) func(string) error {
		return func(p string) error {
			if e := os.WriteFile(p, []byte(content), 0o600); e != nil {
				return e
			}
			return os.Chmod(p, mode)
		}
	}
	for name, damage := range map[string]func(*postfixFixture){
		"foreign-name":        func(f *postfixFixture) { replace(f, "main.cf", file("x", 0o400)) },
		"generation-link":     func(f *postfixFixture) { replace(f, "generation", link) },
		"generation-mode":     func(f *postfixFixture) { replace(f, "generation", file("1\n", 0o644)) },
		"generation-text":     func(f *postfixFixture) { replace(f, "generation", file("one\n", 0o444)) },
		"generation-zero":     func(f *postfixFixture) { replace(f, "generation", file("0\n", 0o444)) },
		"generation-tmp-link": func(f *postfixFixture) { replace(f, "generation.tmp", link) },
		"file-link":           func(f *postfixFixture) { replace(f, "tls.pem", link) },
		"file-mode":           func(f *postfixFixture) { replace(f, "tls.pem", file("tls.pem one", 0o444)) },
		"file-fifo":           func(f *postfixFixture) { replace(f, "tls.pem", func(p string) error { return unix.Mkfifo(p, 0o400) }) },
		"file-tmp-link":       func(f *postfixFixture) { replace(f, "tls.pem.tmp", link) },
		"directory-mode":      func(f *postfixFixture) { must(f.t, os.Chmod(f.dir, 0o750)) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newPostfixFixture(t, "tls.pem")
			must(t, f.pass())
			damage(f)
			f.files["tls.pem"] = "tls.pem two"
			list := func() (out []string) {
				entries, e := os.ReadDir(f.dir)
				must(t, e)
				for _, n := range entries {
					out = append(out, n.Name()+" "+strconv.FormatUint(f.inode(n.Name()), 10))
				}
				return out
			}
			before, state := list(), f.a.journal.State().Volumes[Postfix]
			c := &candidate{manifest: agentprotocol.Manifest{Generation: 1}, routes: []byte("{}")}
			must(t, f.a.buildPostfixSet(c))
			if e := f.a.preflightPostfix(); !errors.Is(e, ErrRecovery) {
				t.Fatal("preflight:", e)
			}
			if e := f.a.postfixStep(c); !errors.Is(e, ErrRecovery) {
				t.Fatal("step:", e)
			}
			if !slices.Equal(list(), before) || f.a.journal.State().Volumes[Postfix] != state {
				t.Fatal("an unsafe volume was changed")
			}
		})
	}
	// A temporary file with the mode a crash left is not foreign.
	f := newPostfixFixture(t, "tls.pem")
	must(t, os.WriteFile(f.path("generation.tmp"), []byte("9"), 0o400))
	must(t, os.WriteFile(f.path("tls.pem.tmp"), []byte("t"), 0o600))
	must(t, f.pass())
	f.requireComplete("left-over temporary files")
}

// Counter-proof row: a failed write that stops the pass fails this test. The
// step returns nil, so the pass goes on to its report; the row keeps the last
// complete write until the retry succeeds.
func TestPostfixFailedWriteRetries(t *testing.T) {
	for _, blocked := range []string{"tls.pem.tmp", "generation.tmp"} {
		t.Run(blocked, func(t *testing.T) {
			f := newPostfixFixture(t, "a.cf", "tls.pem")
			must(t, f.pass())
			row := f.a.journal.State().Floors[postfixFloor]
			f.files["tls.pem"] = "tls.pem two"
			f.g = 2
			f.onStep = func(step string) error {
				if step == "reserved" {
					must(t, os.Mkdir(f.path(blocked), 0o700))
				}
				return nil
			}
			for range 3 {
				must(t, f.pass())
				must(t, os.Remove(f.path(blocked)))
				if s := f.a.journal.State(); s.Volumes[Postfix].Staged || s.Floors[postfixFloor] != row || f.value() != 1 {
					t.Fatalf("a failed write was journaled as complete: %+v", s.Volumes[Postfix])
				}
			}
			f.onStep = nil
			must(t, f.pass())
			f.requireComplete("retry")
			if f.logs.count("could not be written") != 1 || f.warnings() != 1 {
				t.Fatal(f.logs.b.String())
			}
		})
	}
}

// Counter-proof row: a predicate that ignores the journaled digest fails this
// test. A release that computes the digest differently finds the same files
// under a counter journaled with another digest: it takes a new number, and
// the journal accepts the row on this and every later pass.
func TestPostfixDigestRuleChange(t *testing.T) {
	f := newPostfixFixture(t, "tls.pem")
	must(t, os.WriteFile(f.path("tls.pem"), []byte(f.files["tls.pem"]), 0o400))
	must(t, os.WriteFile(f.path("generation"), []byte("5\n"), 0o444))
	s := f.a.journal.State()
	s.HighestGeneration = 1
	s.Volumes[Postfix] = Progress{Reserved: 5, Staged: true, Published: true}
	s.Floors[postfixFloor] = Floor{Written: 1, Counter: 5, SHA256: strings.Repeat("e", 64)}
	must(t, f.a.journal.Update(s))
	for range 3 {
		f.reopen()
		must(t, f.pass())
		f.requireComplete("new digest rule")
	}
	if f.value() != 6 {
		t.Fatalf("value %d, want one new number", f.value())
	}
}

// The digest is fixed: a changed rule must be a decision (it costs a reload).
func TestPostfixSetDigest(t *testing.T) {
	if got := postfixSetDigest(nil); got != sum([]byte("nuntius-postfix-files-v1\n")) {
		t.Fatal(got)
	}
	seen := map[string]bool{}
	for _, set := range [][]postfixContent{nil, {{"a", nil}}, {{"a", []byte("x")}}, {{"b", []byte("x")}}, {{"a", []byte("x")}, {"b", nil}}, {{"b", nil}, {"a", []byte("x")}}} {
		d := postfixSetDigest(set)
		if !digest(d) || seen[d] {
			t.Fatalf("digest %q of %v", d, set)
		}
		seen[d] = true
	}
}

// A file the candidate cannot give refuses it before any volume changes.
func TestPostfixSetRefused(t *testing.T) {
	c := &candidate{routes: []byte("{}")}
	for _, content := range []func(*candidate) ([]byte, error){
		func(*candidate) ([]byte, error) { return nil, errors.New("no certificate") },
		func(*candidate) ([]byte, error) { return make([]byte, postfixFileLimit+1), nil },
	} {
		a := &Agent{postfixFiles: []postfixFile{{"tls.pem", content}}}
		if e := a.buildPostfixSet(c); !errors.Is(e, ErrPublication) {
			t.Fatal(e)
		}
	}
	if e := (&Agent{postfixFiles: []postfixFile{{"tls.pem", nil}}}).buildPostfixSet(&candidate{}); e != nil {
		t.Fatal("a server without the edge role rendered Postfix files:", e)
	}
}

// Whole passes against the real control API: a failed Postfix write leaves G
// complete and reported, a same-G pass repeats it and repairs the volume, and
// neither it nor a retry of a pending G touches the replica.
// Counter-proof rows: no Postfix step on a same-G pass fails same-G; an
// error out of a failed write fails reported; a replica written on every retry
// fails pending.
func TestPostfixPassReportedAndReplicaKept(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	logs := &logBuffer{}
	f.a.opt.Log = slog.New(slog.NewTextHandler(logs, nil))
	dir := f.cfg.Volumes[Postfix]
	block := func(v Volume, step string) error {
		if v == Postfix && step == "reserved" {
			return os.Mkdir(filepath.Join(dir, "generation.tmp"), 0o700)
		}
		return nil
	}
	replica := func() (uint64, Progress) {
		var st unix.Stat_t
		must(t, unix.Stat(filepath.Join(f.cfg.Volumes[EdgeReplica], "replica.json"), &st))
		return st.Ino, f.a.journal.State().Volumes[EdgeReplica]
	}
	reported := func() (g int64) {
		must(t, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			return tx.Tx.QueryRow(ctx, `SELECT min(generation) FROM agent_status WHERE role IN ('agent','edge','store')`).Scan(&g)
		}))
		return g
	}
	// reported
	f.a.hook = block
	f.provision() // checks that G is not left pending
	must(t, os.Remove(filepath.Join(dir, "generation.tmp")))
	g := f.a.journal.State().HighestGeneration
	if got := reported(); got != g {
		t.Fatalf("control has a report for %d, want %d", got, g)
	}
	if s := f.a.journal.State(); s.Volumes[Postfix].Published || s.Floors[postfixFloor] != (Floor{}) || logs.count("could not be written") != 1 {
		t.Fatalf("failed write: %+v\n%s", s.Volumes[Postfix], logs.b.String())
	}
	// same-G: the retry, then a repair
	ino, progress := replica()
	f.a.hook = nil
	for _, wiped := range []bool{false, true} {
		if wiped {
			must(t, os.Remove(filepath.Join(dir, "generation")))
		}
		if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
			t.Fatal(e)
		}
		s := f.a.journal.State()
		raw, e := os.ReadFile(filepath.Join(dir, "generation"))
		must(t, e)
		if want := (Floor{Written: g, Counter: s.Volumes[Postfix].Reserved, SHA256: postfixSetDigest(nil)}); s.HighestGeneration != g || s.Floors[postfixFloor] != want || string(raw) != strconv.FormatUint(want.Counter, 10)+"\n" {
			t.Fatalf("wiped=%v: row %+v, value %q", wiped, s.Floors[postfixFloor], raw)
		}
	}
	if logs.count(postfixMissing) != 1 {
		t.Fatal(logs.b.String())
	}
	if i, p := replica(); i != ino || p != progress {
		t.Fatal("a Postfix retry touched the replica")
	}
	// pending: the agent stops in the Postfix step of a new G, again and again.
	must(t, f.st.SetStoreState(f.ctx, f.cfg.Name+".store.nuntius.internal", "active"))
	addMailbox(t, f, "postfix.test", "a")
	f.publish()
	must(t, os.Remove(filepath.Join(dir, "generation")))
	f.a.hook = func(v Volume, step string) error {
		if v == Postfix && step == "reserved" {
			return errCrash
		}
		return nil
	}
	hook, opt := f.a.hook, f.a.opt
	for i := range 3 {
		if e := f.a.Reconcile(f.ctx); !errors.Is(e, errCrash) {
			t.Fatal(e)
		}
		if f.a.journal.State().PendingGeneration == 0 {
			t.Fatal("G is not pending")
		}
		n, p := replica()
		if i == 0 {
			if n == ino || p.Reserved <= progress.Reserved {
				t.Fatal("the new G did not write its replica")
			}
			ino, progress = n, p
		}
		if n != ino || p != progress {
			t.Fatalf("retry %d wrote the identical replica again: %+v, before %+v", i, p, progress)
		}
		must(t, f.a.Close())
		var e error
		f.a, e = Open(f.cfg, opt)
		must(t, e)
		f.a.hook = hook
	}
	f.a.hook = nil
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	if n, p := replica(); n != ino || p != progress || f.a.journal.State().PendingGeneration != 0 {
		t.Fatal("the last retry wrote the replica again or left G pending")
	}
	// A replica that is not G's staged bytes is written again.
	s := f.a.journal.State()
	s.PendingGeneration = s.HighestGeneration
	must(t, f.a.journal.Update(s))
	path := filepath.Join(f.cfg.Volumes[EdgeReplica], "replica.json")
	must(t, os.Remove(path))
	must(t, os.WriteFile(path, []byte("{}"), 0o400))
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, ErrNotReady) {
		t.Fatal(e)
	}
	if _, p := replica(); p.Reserved <= progress.Reserved {
		t.Fatal("a changed replica was kept")
	}
}

func TestPostfixFlag(t *testing.T) {
	base := []string{"--name", "mail-one", "--roles", "edge", "--gates", "edge=172.29.2.20", "--private-net", "172.29.2.0/24", "--mesh-net", "172.29.8.0/24", "--edge-gate-ipv4", "172.29.2.20"}
	c, e := ParseFlags(base, "dev")
	must(t, e)
	if c.Volumes[Postfix] != "/var/lib/nuntius/postfix" || !slices.Contains(c.requiredVolumes(), Postfix) {
		t.Fatal(c.Volumes, c.requiredVolumes())
	}
	c, e = ParseFlags(append(base, "--postfix-dir", "/srv/postfix"), "dev")
	must(t, e)
	if c.Volumes[Postfix] != "/srv/postfix" {
		t.Fatal(c.Volumes)
	}
	for _, bad := range []string{"relative", "/", "/var/lib/nuntius/edge-replica", "/var/lib/nuntius/agent-journal/x"} {
		if _, e := ParseFlags(append(base, "--postfix-dir", bad), "dev"); !errors.Is(e, ErrConfig) {
			t.Fatalf("%s: %v", bad, e)
		}
	}
	c.Roles = []string{"store"}
	if slices.Contains(c.requiredVolumes(), Postfix) {
		t.Fatal("a store needs the Postfix volume")
	}
}
