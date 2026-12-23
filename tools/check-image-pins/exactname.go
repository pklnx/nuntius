package main

import (
	"os"
	"path/filepath"
	"strings"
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
// file nuntius; here every component must also be an entry of its directory
// under exactly that name, so the result matches a case-sensitive
// filesystem. A directory that cannot be listed (no read permission) does
// not veto: the plain os.Stat result stands there, as before.
//
// The path is walked as written, never cleaned: the system resolves
// "link/../f" next to the link's target, filepath.Clean next to the link.
func statExact(p string) (os.FileInfo, error) {
	st, err := os.Stat(p) //nolint:gosec // under the root, or a system path, as the callers check
	if err != nil {
		return nil, err
	}
	const sep = string(filepath.Separator)
	dir := "."
	if filepath.IsAbs(p) {
		dir = sep
	}
	for name := range strings.SplitSeq(p, sep) {
		if name == "" || name == "." {
			continue
		}
		if name != ".." {
			if names := entryNames(dir); names != nil && !names[name] {
				return nil, os.ErrNotExist
			}
		}
		dir += sep + name
	}
	return st, nil
}
