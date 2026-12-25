package dovecotset

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"

	"github.com/pklnx/nuntius/internal/privatefile"
	"github.com/pklnx/nuntius/internal/vmail"
)

// ErrRefused is an unsafe or unexpected volume state, or a failed write. The
// cause stays wrapped (errors.Is works on both); no error carries the key.
var ErrRefused = errors.New("dovecot volume refused")

func refused(what string, err error) error {
	if err == nil {
		return fmt.Errorf("%w: %s", ErrRefused, what)
	}
	return fmt.Errorf("%w: %s: %w", ErrRefused, what, err)
}

// MaxSets is the most set directories a volume holds: the current set, the
// previous set and at most one in progress (plan, design 2).
const MaxSets = 3

// fileMode is the mode of every file Dovecot reads (owner agent, group vmail).
const fileMode fs.FileMode = 0o440

// Volume is one role's Dovecot output volume, opened by the agent (owner
// 65532, group vmail, directory 0750).
type Volume struct {
	dir  *privatefile.Dir
	role Role
}

// rootNames is the closed name set of the volume root: the pointer, the sets
// directory and, on the store, the data files of design 3 (written by part 4).
func rootNames(r Role) []string {
	n := []string{"nuntius.conf", "nuntius.conf.tmp", "sets"}
	if r == Store {
		n = append(n, "users", "users.tmp", "master", "master.tmp")
	}
	return n
}

func setEntries(r Role) []string {
	var n []string
	for _, f := range setNames(r) {
		n = append(n, f, f+".tmp")
	}
	return n
}

// Open opens the role's volume with the production group, vmail.
func Open(path string, r Role) (*Volume, error) { return open(path, r, vmail.ID) }

func open(path string, r Role, group int) (*Volume, error) {
	if r != Edge && r != Store {
		return nil, refused("role "+string(r), nil)
	}
	d, err := privatefile.OpenGroup(path, group)
	if err != nil {
		return nil, refused("open volume", err)
	}
	if err := d.CheckNames(rootNames(r)); err != nil {
		_ = d.Close()
		return nil, refused("volume entries", err)
	}
	return &Volume{dir: d, role: r}, nil
}

// Close releases the volume.
func (v *Volume) Close() error { return v.dir.Close() }

func parseSet(name string) (uint64, bool) {
	n, err := strconv.ParseUint(name, 10, 64)
	return n, err == nil && n >= 1 && n <= MaxSet && setName(n) == name
}

// sets opens sets/, creating it if create is set and it is missing. A sets/
// left unfinished by a crash inside Mkdir (empty, wrong group or mode) is
// finished first.
func (v *Volume) sets(create bool) (*privatefile.Dir, error) {
	if err := v.dir.Finish("sets"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, refused("sets", err)
	}
	d, err := v.dir.Sub("sets")
	if errors.Is(err, fs.ErrNotExist) && create {
		if err := v.dir.Mkdir("sets"); err != nil {
			return nil, refused("create sets", err)
		}
		d, err = v.dir.Sub("sets")
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, refused("sets", err)
	}
	return d, nil
}

// Sets lists the set numbers on the volume, ascending. A name that is not a
// set number, an entry that is not an owned 0750 directory, or more than
// MaxSets sets, is refused.
func (v *Volume) Sets() ([]uint64, error) {
	d, err := v.sets(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	names, err := d.List(MaxSets)
	if err != nil {
		return nil, refused("list sets", err)
	}
	out := make([]uint64, 0, len(names))
	for _, n := range names {
		s, ok := parseSet(n)
		if !ok {
			return nil, refused("set name", nil)
		}
		// A set directory left unfinished by a crash inside Mkdir is finished
		// (it is empty, so WriteSet replaces it). Then each entry must be an
		// owned 0750 directory, never a link.
		if err := d.Finish(n); err != nil {
			return nil, refused("set "+n, err)
		}
		sub, err := d.Sub(n)
		if err != nil {
			return nil, refused("set "+n, err)
		}
		_ = sub.Close()
		out = append(out, s)
	}
	slices.Sort(out)
	return out, nil
}

// WriteSet validates m and only then writes its canonical form as set seq:
// each file by temporary file, fsync and rename, then the directory fsync. Set
// numbers only grow: a number at or below the pointer's set is refused, so
// neither the current nor the previous (rollback) set is ever rewritten. An
// unreferenced set of the same number above it (an earlier attempt) is
// replaced. A fourth set is refused; Prune first.
func (v *Volume) WriteSet(seq uint64, m Material, t Trust) error {
	if m.Role != v.role || seq < 1 || seq > MaxSet {
		return ErrInvalid
	}
	m, err := m.Canonical(t)
	if err != nil {
		return err
	}
	if p, err := v.ReadPointer(); err == nil && seq <= p.Set {
		return refused("set "+setName(seq)+" not above the pointer's set "+setName(p.Set), nil)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	have, err := v.Sets()
	if err != nil {
		return err
	}
	if !slices.Contains(have, seq) && len(have) >= MaxSets {
		return refused("a fourth set", nil)
	}
	d, err := v.sets(true)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	name := setName(seq)
	if slices.Contains(have, seq) {
		if err := d.RemoveDir(name, setEntries(v.role), fileMode); err != nil {
			return refused("replace set "+name, err)
		}
	}
	if err := d.Mkdir(name); err != nil {
		return refused("create set "+name, err)
	}
	s, err := d.Sub(name)
	if err != nil {
		return refused("set "+name, err)
	}
	defer func() { _ = s.Close() }()
	for _, f := range m.files() {
		if err := s.Write(f.name, f.data, fileMode); err != nil {
			return refused("write "+name+"/"+f.name, err)
		}
	}
	return nil
}

// checkSet requires set seq to be complete: exactly its role's files, owned,
// mode 0440, no temporary file. It tells whether the optional server.pem is there.
func (v *Volume) checkSet(seq uint64) (server bool, _ error) {
	d, err := v.sets(false)
	if err != nil {
		return false, refused("sets", err)
	}
	defer func() { _ = d.Close() }()
	s, err := d.Sub(setName(seq))
	if err != nil {
		return false, refused("set "+setName(seq), err)
	}
	defer func() { _ = s.Close() }()
	names := setNames(v.role)
	if err := s.CheckNames(names); err != nil {
		return false, refused("set "+setName(seq)+" entries", err)
	}
	for _, n := range names {
		err := s.Check(n, fileMode)
		if n == serverName && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, refused("set "+setName(seq)+"/"+n, err)
		}
		server = server || n == serverName
	}
	return server, nil
}

// ReadSet returns the material of a complete set, for the digest of a set
// already on the volume (rollback, restart).
func (v *Volume) ReadSet(seq uint64) (Material, error) {
	server, err := v.checkSet(seq)
	if err != nil {
		return Material{}, err
	}
	d, err := v.sets(false)
	if err != nil {
		return Material{}, refused("sets", err)
	}
	defer func() { _ = d.Close() }()
	s, err := d.Sub(setName(seq))
	if err != nil {
		return Material{}, refused("set "+setName(seq), err)
	}
	defer func() { _ = s.Close() }()
	m := Material{Role: v.role}
	out := m.fields()
	for i, n := range setNames(v.role) {
		if n == serverName && !server {
			continue
		}
		b, err := s.Read(n, fileLimit(n), fileMode)
		if err != nil {
			return Material{}, refused("read "+setName(seq)+"/"+n, err)
		}
		*out[i] = b
	}
	return m, nil
}

// WritePointer writes nuntius.conf last (temporary file, fsync, rename,
// directory fsync), only for a complete set, and names server.pem if the set has
// it. The rename is the commit point.
func (v *Volume) WritePointer(p Pointer) error {
	if p.Role != v.role {
		return ErrInvalid
	}
	if !p.valid() {
		return ErrInvalid
	}
	var err error
	if p.server, err = v.checkSet(p.Set); err != nil {
		return err
	}
	raw, err := p.Render()
	if err != nil {
		return err
	}
	if err := v.dir.Write("nuntius.conf", raw, fileMode); err != nil {
		return refused("write nuntius.conf", err)
	}
	return nil
}

// ReadPointer reads back nuntius.conf; fs.ErrNotExist if there is none.
func (v *Volume) ReadPointer() (Pointer, error) {
	raw, err := v.dir.Read("nuntius.conf", maxPointer, fileMode)
	if errors.Is(err, fs.ErrNotExist) {
		return Pointer{}, fs.ErrNotExist
	}
	if err != nil {
		return Pointer{}, refused("read nuntius.conf", err)
	}
	p, err := ParsePointer(v.role, raw)
	if err != nil {
		return Pointer{}, refused("nuntius.conf", err)
	}
	return p, nil
}

// Prune removes every set except keep and the set the pointer names. Running
// processes hold the contents they read at parse time, so a removed set does
// not affect an old generation (plan, design 2).
func (v *Volume) Prune(keep ...uint64) error {
	p, err := v.ReadPointer()
	if err == nil {
		keep = append(keep, p.Set)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	have, err := v.Sets()
	if err != nil || len(have) == 0 {
		return err
	}
	d, err := v.sets(false)
	if err != nil {
		return refused("sets", err)
	}
	defer func() { _ = d.Close() }()
	for _, s := range have {
		if slices.Contains(keep, s) {
			continue
		}
		if err := d.RemoveDir(setName(s), setEntries(v.role), fileMode); err != nil {
			return refused("remove set "+setName(s), err)
		}
	}
	return nil
}
