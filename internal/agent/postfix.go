package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"slices"
	"strconv"

	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/privatefile"
)

// The Postfix writer (pklnx/nuntius#41, design 1). The image's watcher runs
// NUNTIUS_RELOAD_COMMAND once per new value of `generation`
// (images/common/nuntius-watch-reload): `postfix reload` by default, nothing in
// the template, where each connection gets a new smtpd that reads the files
// again (pklnx/nuntius#5). So the agent writes every other file first and
// `generation` last, and writes nothing while the volume is complete.
// The volume is 65532:65532 0700; Postfix's master reads it as root.

// postfixFloor names the journaled report row of the Postfix volume.
const postfixFloor = "edge/postfix"

// postfixFileLimit bounds one file of the set.
const postfixFileLimit = 256 << 10

// Causes of a repair: something other than the agent changed the volume, or
// the journal is older than the volume. Fixed text, logged once per repair.
const (
	postfixMissing    = "generation is missing"
	postfixAbove      = "generation is above the journal"
	postfixBelow      = "generation is below the journal"
	postfixFilesOther = "the files are not the journaled ones"
)

// postfixTLSFile holds the public mail certificate for smtpd_tls_chain_files: the
// key, then the chain, in one file, so that the two are always one pair.
const postfixTLSFile = "tls.pem"

// postfixFile is one file of the compiled list. Its content comes from the
// validated candidate, its name never does. Without content there is no file.
type postfixFile struct {
	name    string
	content func(*candidate) ([]byte, error)
}

// postfixFiles is the compiled list, in write and digest order. A file that needs
// more than the public certificate also needs a place in heldCertificateStep.
var postfixFiles = []postfixFile{{postfixTLSFile, func(c *candidate) ([]byte, error) { return c.serverPEM(), nil }}}

type postfixContent struct {
	name string
	data []byte
}

// postfixMemory keeps a repeated failure from being logged on every pass.
// complete: this pass's step left the volume complete.
type postfixMemory struct {
	repair   string
	failed   bool
	complete bool
}

// postfixVolume is what the volume holds. generation 0 is a missing file; names
// are the files of the list that are there, and digest is theirs.
type postfixVolume struct {
	generation uint64
	names      []string
	digest     string
}

// postfixDigest is the digest of a file set: a version prefix, then name and
// content hash of every file in list order. The empty list has a digest too.
func postfixDigest(names []string, hashes [][32]byte) string {
	h := sha256.New()
	h.Write([]byte("nuntius-postfix-files-v1\n"))
	for i, name := range names {
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write(hashes[i][:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func postfixSetDigest(set []postfixContent) string {
	names := make([]string, len(set))
	hashes := make([][32]byte, len(set))
	for i, f := range set {
		names[i], hashes[i] = f.name, sha256.Sum256(f.data)
	}
	return postfixDigest(names, hashes)
}

// buildPostfixSet renders the file set before any active volume changes.
func (a *Agent) buildPostfixSet(c *candidate) error {
	if c.routes == nil {
		return nil
	}
	for _, f := range a.postfixFiles {
		data, e := f.content(c)
		if e != nil || len(data) > postfixFileLimit {
			return ErrPublication
		}
		if len(data) > 0 {
			c.postfixSet = append(c.postfixSet, postfixContent{f.name, data})
		}
	}
	return nil
}

// inspectPostfix reads the volume. A foreign name, a wrong owner, mode or type
// and an unreadable generation are ErrRecovery; nothing is changed.
func (a *Agent) inspectPostfix(d *privatefile.Dir) (postfixVolume, error) {
	var v postfixVolume
	files, temps := []string{gatebundle.GenerationFile}, []string{gatebundle.GenerationFile + ".tmp"}
	for _, f := range a.postfixFiles {
		files, temps = append(files, f.name), append(temps, f.name+".tmp")
	}
	if d.CheckNames(append(files, temps...)) != nil {
		return v, ErrRecovery
	}
	for _, name := range temps {
		if e := d.CheckTemp(name); e != nil && !errors.Is(e, fs.ErrNotExist) {
			return v, ErrRecovery
		}
	}
	n, e := gatebundle.ReadCounter(d)
	if e != nil && !errors.Is(e, fs.ErrNotExist) {
		return v, ErrRecovery
	}
	v.generation = n
	hashes := [][32]byte{}
	for _, f := range a.postfixFiles {
		hash, _, e := d.Digest(f.name, postfixFileLimit, 0o400)
		if errors.Is(e, fs.ErrNotExist) {
			continue
		}
		if e != nil {
			return v, ErrRecovery
		}
		v.names, hashes = append(v.names, f.name), append(hashes, hash)
	}
	v.digest = postfixDigest(v.names, hashes)
	return v, nil
}

// preflightPostfix refuses an unsafe volume before any output changes.
func (a *Agent) preflightPostfix() error {
	d, e := privatefile.Open(a.cfg.Volumes[Postfix])
	if e != nil {
		return ErrRecovery
	}
	defer func() { _ = d.Close() }()
	_, e = a.inspectPostfix(d)
	return e
}

// postfixComplete is the one predicate of the writer: the volume holds the
// reserved number and the wanted files. A row already journaled for this
// number with another digest (a later release computes it differently) needs a
// new number, because a counter never changes its digest.
func postfixComplete(v postfixVolume, p Progress, floor Floor, want string) bool {
	return p.Reserved > 0 && v.generation == p.Reserved && v.digest == want &&
		(floor.Counter != p.Reserved || floor.SHA256 == want)
}

// postfixRepair names what the agent itself cannot have left behind; "" if
// nothing. The journaled row describes the last complete write. A reservation
// above it is an open write, which may leave any number between the two and
// any mix of files.
func postfixRepair(v postfixVolume, p Progress, floor Floor) string {
	switch {
	case v.generation == 0:
		if p.Published {
			return postfixMissing
		}
	case v.generation > p.Reserved:
		return postfixAbove
	case v.generation < floor.Counter:
		return postfixBelow
	case floor.Counter == p.Reserved && v.digest != floor.SHA256:
		return postfixFilesOther
	}
	return ""
}

// postfixStep brings the Postfix volume to G. It runs on every pass, so a
// wiped or changed volume is repaired at the same G too. A failed write does
// not stop the pass: the report still goes out, and the next pass writes again
// under a higher number without touching any other volume. Only an unsafe
// volume or the journal gives ErrRecovery.
func (a *Agent) postfixStep(c *candidate) error {
	a.postfix.complete = false
	if c.routes == nil {
		return nil // no edge role
	}
	d, e := privatefile.Open(a.cfg.Volumes[Postfix])
	if e != nil {
		return ErrRecovery
	}
	defer func() { _ = d.Close() }()
	v, e := a.inspectPostfix(d)
	if e != nil {
		return e
	}
	s := a.journal.State()
	p, floor, want := s.Volumes[Postfix], s.Floors[postfixFloor], postfixSetDigest(c.postfixSet)
	if postfixComplete(v, p, floor, want) {
		return a.finishPostfix(c.manifest.Generation, want)
	}
	if cause := postfixRepair(v, p, floor); cause != "" && cause != a.postfix.repair {
		a.postfix.repair = cause
		a.log().Warn("postfix: the volume is not as the agent left it; it is written again", "volume", Postfix, "cause", cause)
	}
	n, e := gatebundle.NextGeneration(v.generation, p.Reserved, c.manifest.Generation)
	if e != nil || a.journal.Reserve(Postfix, n) != nil {
		return ErrRecovery
	}
	if e := a.step(Postfix, "reserved"); e != nil {
		return e
	}
	failed := d.Lock()
	for _, f := range c.postfixSet {
		if failed != nil {
			break
		}
		if failed = d.Write(f.name, f.data, 0o400); failed == nil {
			if e := a.step(Postfix, "file-written"); e != nil {
				return e
			}
		}
	}
	for _, name := range v.names {
		if failed != nil || slices.ContainsFunc(c.postfixSet, func(f postfixContent) bool { return f.name == name }) {
			continue
		}
		if failed = d.Remove(name, 0o400); failed == nil {
			if e := a.step(Postfix, "file-removed"); e != nil {
				return e
			}
		}
	}
	if failed == nil {
		failed = d.Write(gatebundle.GenerationFile, []byte(strconv.FormatUint(n, 10)+"\n"), 0o444)
	}
	if failed != nil {
		if !a.postfix.failed {
			a.postfix.failed = true
			a.log().Warn("postfix: the volume could not be written; every pass tries again", "volume", Postfix)
		}
		return nil
	}
	if e := a.step(Postfix, "generation-written"); e != nil {
		return e
	}
	return a.finishPostfix(c.manifest.Generation, want)
}

// finishPostfix journals the complete volume and its report row in one write,
// and nothing when both are already there.
func (a *Agent) finishPostfix(generation int64, digest string) error {
	a.postfix = postfixMemory{complete: true}
	s := a.journal.State()
	p, floor := s.Volumes[Postfix], s.Floors[postfixFloor]
	next := floor.next(Floor{Written: generation, Counter: p.Reserved, SHA256: digest})
	if p.Staged && p.Published && next == floor {
		return nil
	}
	p.Staged, p.Published = true, true
	s.Volumes[Postfix], s.Floors[postfixFloor] = p, next
	return a.journal.Update(s)
}
