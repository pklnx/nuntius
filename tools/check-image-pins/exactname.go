package main

import (
	"os"
	"path/filepath"
)

// entryNames returns the names in directory dir, or nil if it cannot be listed.
// It is not cached: tests and the checked tree change between calls.
func entryNames(dir string) map[string]bool {
	es, err := os.ReadDir(dir) //nolint:gosec // a directory on the path of a word the check resolves
	if err != nil {
		return nil
	}
	m := make(map[string]bool, len(es))
	for _, e := range es {
		m[e.Name()] = true
	}
	return m
}

// statExact is os.Stat for a path that must exist with exactly this
// spelling. On a case-insensitive filesystem os.Stat("Nuntius") finds the
// file nuntius; here every component of the cleaned path must also be an
// entry of its directory under exactly that name, so the result matches a
// case-sensitive filesystem. A directory that cannot be listed (no read
// permission) does not veto: the plain os.Stat result stands there, as before.
// Symlinks are followed as os.Stat follows them; their own names are checked
// like any other.
func statExact(p string) (os.FileInfo, error) {
	st, err := os.Stat(p) //nolint:gosec // under the root, or a system path, as the callers check
	if err != nil {
		return nil, err
	}
	p = filepath.Clean(p)
	vol := filepath.VolumeName(p)
	rest := p[len(vol):]
	dir := vol
	if filepath.IsAbs(p) {
		dir = vol + string(filepath.Separator)
		rest = rest[1:]
	} else {
		dir = "."
	}
	for rest != "" {
		name := rest
		next := ""
		for i := 0; i < len(rest); i++ {
			if os.IsPathSeparator(rest[i]) {
				name, next = rest[:i], rest[i+1:]
				break
			}
		}
		if name != ".." && name != "." {
			if names := entryNames(dir); names != nil && !names[name] {
				return nil, os.ErrNotExist
			}
		}
		if dir == "." {
			dir = name
		} else {
			dir = filepath.Join(dir, name)
		}
		rest = next
	}
	return st, nil
}
