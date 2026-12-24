package agent

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"math"
	"slices"
	"strings"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/privatefile"
)

// Revocations on the edge (pklnx/nuntius#42). Right before a new replica
// replaces the one on the volume, the agent compares the two and adds every
// changed or removed user to the kick set: users whose proxied sessions must
// end once nuntius-edge serves the change. The journal names the set by digest
// and is written first, so a crash at any point loses no user
// (docs/development/agent.md, "Revocations").

const (
	kickSetFile   = "revocation-kicks.set"
	kickSetHeader = "nuntius-kicks-v1\n"
	// maxKickUsers bounds the users of one group: a full replica. The waiting
	// group has up to two entries per user, the two others one.
	maxKickUsers = edgereplica.MaxMailboxes
	maxKicks     = 4 * maxKickUsers
	maxKickSet   = len(kickSetHeader) + maxKicks*len(kick{})
)

const kickSetLostText = "revocation kick set lost: ending every proxied session once"

// unknownDigest stands in the record for a file that was lost. No file has it,
// so a pass after a crash finds the same loss again and ends every session,
// instead of taking what it finds for the start of a first run.
var unknownDigest = strings.Repeat("0", 64)

// kick is one entry of the kick set: the user key, then the big-endian G of the
// change. So the byte order is by user, then by G.
type kick [24]byte

// everyUser is the key that stands for every user.
var everyUser edgereplica.UserKey

func newKick(user edgereplica.UserKey, g int64) kick {
	var k kick
	copy(k[:16], user[:])
	binary.BigEndian.PutUint64(k[16:], uint64(g)) // #nosec G115 -- G is positive.
	return k
}
func (k kick) user() edgereplica.UserKey { return edgereplica.UserKey(k[:16]) }
func (k kick) generation() int64 {
	return int64(binary.BigEndian.Uint64(k[16:])) // #nosec G115 -- decodeKicks refuses more than MaxInt64.
}
func compareKicks(a, b kick) int { return bytes.Compare(a[:], b[:]) }

func encodeKicks(set []kick) []byte {
	if len(set) == 0 {
		return nil
	}
	raw := make([]byte, 0, len(kickSetHeader)+len(set)*len(kick{}))
	raw = append(raw, kickSetHeader...)
	for _, k := range set {
		raw = append(raw, k[:]...)
	}
	return raw
}

func decodeKicks(raw []byte) ([]kick, bool) {
	body, ok := bytes.CutPrefix(raw, []byte(kickSetHeader))
	n := len(body) / len(kick{})
	if !ok || n == 0 || n > maxKicks || len(body)%len(kick{}) != 0 {
		return nil, false
	}
	set := make([]kick, n)
	for i := range set {
		copy(set[i][:], body[i*len(kick{}):])
		if g := binary.BigEndian.Uint64(set[i][16:]); g == 0 || g > math.MaxInt64 || i > 0 && compareKicks(set[i-1], set[i]) >= 0 {
			return nil, false
		}
	}
	return set, true
}

// kickGroup is where an entry stands. The three G values of the record divide
// the entries; no list of a group is stored.
type kickGroup int

const (
	kicksDone    kickGroup = iota
	kicksClosing           // pass 1 done, waits for pass 2 at a fixed time
	kicksNext              // pass 1 done, waits for the closing group's end
	kicksWaiting           // waits for pass 1
)

func (g kickGroup) String() string {
	return [...]string{"done", "closing", "next", "waiting"}[g]
}

func (r Revocation) group(g int64) kickGroup {
	switch {
	case g <= r.DoneThrough:
		return kicksDone
	case g <= r.ClosingThrough:
		return kicksClosing
	case g <= r.Pass1Through:
		return kicksNext
	}
	return kicksWaiting
}

// reset makes every entry wait for both passes again.
func (r *Revocation) reset() {
	r.Pass1Through, r.ClosingThrough, r.ClosingSince, r.DoneThrough = 0, 0, 0, 0
}

// boundKicks brings the set into the form the file has, in place: sorted, no
// done entries, at most the oldest and the newest entry of a user in the
// waiting group and the newest in the others. The oldest stays, so a newer
// change of the same user cannot postpone the first kick. A group with more
// than maxKickUsers users becomes "every user" with its oldest and newest G;
// full names each group that this happened to for the first time. The function
// does not change its own result.
func boundKicks(r Revocation, set []kick) (out []kick, full []kickGroup) {
	slices.SortFunc(set, compareKicks)
	type groupState struct {
		users          int
		oldest, newest int64
		every          []int64 // the G values of its "every user" entries
	}
	var groups [kicksWaiting + 1]groupState
	out = set[:0]
	for i := 0; i < len(set); {
		user, group := set[i].user(), r.group(set[i].generation())
		end := i + 1
		for end < len(set) && set[end].user() == user && r.group(set[end].generation()) == group {
			end++
		}
		run := set[i:end]
		i = end
		if group == kicksDone {
			continue
		}
		s := &groups[group]
		if user != everyUser {
			// "Every user" with the same G covers the entry; outside the
			// waiting group the G no longer matters.
			run = slices.DeleteFunc(run, func(k kick) bool {
				return len(s.every) > 0 && (group != kicksWaiting || slices.Contains(s.every, k.generation()))
			})
			if len(run) == 0 {
				continue
			}
		}
		first, last := run[0], run[len(run)-1]
		if s.users == 0 {
			s.oldest, s.newest = first.generation(), last.generation()
		}
		s.users++
		s.oldest, s.newest = min(s.oldest, first.generation()), max(s.newest, last.generation())
		if group == kicksWaiting && first != last {
			out = append(out, first)
			if user == everyUser {
				s.every = append(s.every, first.generation())
			}
		}
		out = append(out, last)
		if user == everyUser {
			s.every = append(s.every, last.generation())
		}
	}
	for group := kicksClosing; group <= kicksWaiting; group++ {
		s := groups[group]
		if s.users <= maxKickUsers {
			continue
		}
		if len(s.every) == 0 {
			full = append(full, group)
		}
		out = slices.DeleteFunc(out, func(k kick) bool { return r.group(k.generation()) == group })
		if group == kicksWaiting && s.oldest != s.newest {
			out = append(out, newKick(everyUser, s.oldest))
		}
		out = append(out, newKick(everyUser, s.newest))
	}
	slices.SortFunc(out, compareKicks)
	return out, full
}

// readOwn reads a file this agent wrote. A missing file is not present. A file
// that is ours but cannot be read (it is too large) comes back without bytes:
// its content is lost. Anything else on that name is ErrRecovery.
func readOwn(d *privatefile.Dir, name string, limit int, mode fs.FileMode) (raw []byte, present bool, err error) {
	raw, e := d.Read(name, limit, mode)
	switch {
	case e == nil:
		return raw, true, nil
	case errors.Is(e, fs.ErrNotExist):
		return nil, false, nil
	case d.Check(name, mode) == nil:
		return nil, true, nil
	}
	return nil, false, ErrRecovery
}

// revokedUsers compares the replica on the volume with the candidate, whose
// digest is want. disk is the volume's digest, "" without a file. ok is false
// if the volume does not hold what the journal says, or it cannot be decoded:
// nobody knows then what nuntius-edge served.
func (a *Agent) revokedUsers(d *privatefile.Dir, c *candidate, s State, want string) (disk string, users []edgereplica.UserKey, ok bool, err error) {
	raw, present, e := readOwn(d, "replica.json", edgereplica.MaxBytes, 0o400)
	if e != nil {
		return "", nil, false, e
	}
	if present {
		disk = sum(raw)
	}
	if r := s.Revocation; r != nil {
		// While a write is open, the volume has the old or the new replica.
		// After it only the new one counts: an older file is lost history.
		ok = disk == r.Target || r.open() && disk == r.Baseline
	} else {
		// A first run, or a journal from before the record existed.
		// Exactly a volume that was written has a replica: one without that
		// note in the journal means that the journal was wiped.
		ok = present == s.Volumes[EdgeReplica].Published
	}
	if !ok || !present || disk == want {
		return disk, nil, ok, nil
	}
	old, e := edgereplica.Baseline(raw, edgereplica.Identity{DeploymentID: a.id.state.DeploymentID, EdgeServerID: a.id.state.ServerID, EdgeGateIP: a.cfg.EdgeGateIP})
	if e != nil {
		return disk, nil, false, nil //nolint:nilerr // a baseline that does not decode is a lost one.
	}
	return disk, old.Revoked(c.users), true, nil
}

// heldKicks reads the set the journal names. disk is the digest of the file on
// disk, "" without one. ok is false if the set is lost.
func (a *Agent) heldKicks(r *Revocation, volume string) (disk string, set []kick, ok bool, err error) {
	raw, present, e := readOwn(a.journal.dir, kickSetFile, maxKickSet, 0o600)
	if e != nil {
		return "", nil, false, e
	}
	if r == nil || r.KickSet == "" {
		// Nothing is pending. A file is what a crash left after the journal
		// dropped the set.
		if present && a.journal.dir.Remove(kickSetFile, 0o600) != nil {
			return "", nil, false, ErrRecovery
		}
		return "", nil, true, nil
	}
	if present {
		disk = sum(raw)
	}
	// The previous set counts only until the new replica is on the volume: the
	// new set is durable before that.
	if disk != r.KickSet && (!r.open() || volume == r.Target || disk != r.PreviousKickSet) {
		return disk, nil, false, nil
	}
	if !present {
		return "", nil, true, nil
	}
	set, ok = decodeKicks(raw)
	return disk, set, ok, nil
}

// recordRevocations makes G's revocations durable before its replica is
// written: first the journal, with the digests of both replicas and both sets,
// then the set file. It repeats without harm after a crash at any point.
func (a *Agent) recordRevocations(d *privatefile.Dir, c *candidate, want string) error {
	s, g := a.journal.State(), c.manifest.Generation
	volume, users, known, e := a.revokedUsers(d, c, s, want)
	if e != nil {
		return e
	}
	disk, set, held, e := a.heldKicks(s.Revocation, volume)
	if e != nil {
		return e
	}
	var r Revocation
	if s.Revocation != nil {
		r = *s.Revocation
	}
	if known && held && volume == want && r.Target == want {
		return nil // Both are on disk; only the end of the write is missing.
	}
	added := make([]kick, 0, len(users)+2)
	for _, u := range users {
		added = append(added, newKick(u, g))
	}
	previous := disk
	r.Baseline = volume
	if !held {
		a.log().Error(kickSetLostText)
		added = append(added, newKick(everyUser, r.TargetGeneration))
		previous = unknownDigest
	}
	if !known {
		a.log().Error("revocation baseline lost: ending every proxied session once")
		added = append(added, newKick(everyUser, g))
		r.Baseline = unknownDigest
	}
	// A new entry must wait for both passes, also at a G whose passes ran.
	if !held || !known || len(added) > 0 && g <= r.Pass1Through {
		set = slices.DeleteFunc(set, func(k kick) bool { return r.group(k.generation()) == kicksDone })
		r.reset()
	}
	set, full := boundKicks(r, append(slices.Grow(set, len(added)), added...))
	for _, group := range full {
		a.log().Error("too many revoked users at once: ending every proxied session instead", "group", group.String(), "limit", maxKickUsers)
	}
	raw := encodeKicks(set)
	r.Target, r.TargetGeneration, r.KickSet, r.PreviousKickSet = want, g, "", ""
	if len(raw) > 0 {
		r.KickSet = sum(raw)
	}
	if r.open() {
		r.PreviousKickSet = previous
	}
	s.Revocation = &r
	return a.saveKicks(s, raw, disk)
}

// saveKicks makes a state and its kick set durable: first the journal, then the
// file, or its removal without a set. disk is the digest of the file there.
func (a *Agent) saveKicks(s State, raw []byte, disk string) error {
	if a.journal.Update(s) != nil {
		return ErrRecovery
	}
	if e := a.step(EdgeReplica, "kicks-journaled"); e != nil {
		return e
	}
	switch {
	case s.Revocation.KickSet == disk:
	case s.Revocation.KickSet != "":
		if a.journal.dir.Write(kickSetFile, raw, 0o600) != nil {
			return ErrRecovery
		}
	default:
		if e := a.journal.dir.Remove(kickSetFile, 0o600); e != nil && !errors.Is(e, fs.ErrNotExist) {
			return ErrRecovery
		}
	}
	return a.step(EdgeReplica, "kicks-written")
}
