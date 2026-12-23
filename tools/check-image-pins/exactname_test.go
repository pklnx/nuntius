package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestStatExact: the exact name is found; a name that differs in case is
// not, whatever the filesystem does; the same holds for a directory
// component in the middle of the path. Works on both kinds of filesystem.
func TestStatExact(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "Dir", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Dir", "sub", "File.sh"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Dir", "Beside.sh"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"Link": "Dir", "Deep": "Dir/sub"} {
		if err := os.Symlink(filepath.FromSlash(target), filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		rel  string
		want bool
	}{
		{"Dir/sub/File.sh", true},
		{"Dir/sub/file.sh", false},
		{"Dir/SUB/File.sh", false},
		{"dir/sub/File.sh", false},
		{"Dir/sub/../sub/File.sh", true},
		{"Dir/./sub/File.sh", true},
		{"Dir/sub/../SUB/File.sh", false},
		{"Link/sub/File.sh", true},
		{"link/sub/File.sh", false},
		{"Link/sub/file.sh", false},
		{"Dir/missing", false},
		// ".." after a symlink: next to the target, not next to the link.
		{"Deep/../Beside.sh", true},
		{"Deep/../beside.sh", false},
		{"Deep/../Deep", false},
		{"Dir//sub/", true},
	} {
		// Not filepath.Join: it would clean the path before statExact sees it.
		_, err := statExact(root + string(filepath.Separator) + filepath.FromSlash(c.rel))
		if (err == nil) != c.want {
			t.Errorf("statExact(%q): found = %v, want %v (%v)", c.rel, err == nil, c.want, err)
		}
	}
	// A relative path resolves against the working directory.
	t.Chdir(root)
	if _, err := statExact("Dir/sub/File.sh"); err != nil {
		t.Errorf("relative exact name: %v", err)
	}
	if _, err := statExact("Dir/sub/FILE.sh"); err == nil {
		t.Error("relative wrong-case name found")
	}
}
