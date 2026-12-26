package privatefile

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func noSourceDescriptor(t *testing.T, path string) {
	t.Helper()
	var source unix.Stat_t
	if e := unix.Stat(path, &source); e != nil {
		t.Fatal(e)
	}
	entries, e := os.ReadDir("/proc/self/fd")
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		fd, e := strconv.Atoi(entry.Name())
		if e != nil {
			t.Fatal(e)
		}
		var held unix.Stat_t
		if unix.Fstat(fd, &held) == nil && source.Dev == held.Dev && source.Ino == held.Ino {
			t.Fatal("source descriptor leaked")
		}
	}
}

func TestPrivateCopyFrom(t *testing.T) {
	sourcePath, destinationPath := privateDir(t), privateDir(t)
	source, destination := openTest(t, sourcePath), openTest(t, destinationPath)
	path := filepath.Join(sourcePath, "source")
	raw := bytes.Repeat([]byte("maximum exact bytes\n"), (8<<20)/20)
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	e := destination.CopyFrom("target", source, "source", 8<<20, 0600, 0400)
	runtime.ReadMemStats(&after)
	if e != nil {
		t.Fatal(e)
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	if allocated > 128<<10 {
		t.Fatal("copy retained a full source buffer", allocated)
	}
	file, e := os.Open(filepath.Join(destinationPath, "target"))
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.New()
	n, e := io.Copy(h, file)
	_ = file.Close()
	if e != nil {
		t.Fatal(e)
	}
	want := sha256.Sum256(raw)
	if n != int64(len(raw)) || !bytes.Equal(h.Sum(nil), want[:]) {
		t.Fatal("copy changed exact transfer bytes")
	}
	noSourceDescriptor(t, path)
	t.Logf("copied_bytes=%d allocated=%d", n, allocated)
	for _, mode := range []string{"grow", "truncate", "read-error", "source-mode", "source-owner", "source-bound", "short-write", "write-error", "file-fsync", "dir-fsync", "rename"} {
		t.Run(mode, func(t *testing.T) {
			src, dst := openTest(t, privateDir(t)), openTest(t, privateDir(t))
			sourceFile := filepath.Join(src.f.Name(), "source")
			targetFile := filepath.Join(dst.f.Name(), "target")
			old, next := []byte("old complete"), []byte("new complete transfer")
			if e := os.WriteFile(sourceFile, next, 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(targetFile, old, 0400); e != nil {
				t.Fatal(e)
			}
			limit := 64
			switch mode {
			case "grow", "truncate", "read-error":
				src.after = func(step string) error {
					if step != "read-sized" {
						return nil
					}
					if mode == "read-error" {
						return errors.New("injected read failure")
					}
					changed := append(bytes.Clone(next), 'x')
					if mode == "truncate" {
						changed = next[:1]
					}
					return os.WriteFile(sourceFile, changed, 0600)
				}
			case "source-mode":
				if e := os.Chmod(sourceFile, 0644); e != nil {
					t.Fatal(e)
				}
			case "source-owner":
				src.uid++
			case "source-bound":
				limit = len(next) - 1
			case "short-write":
				dst.write = func(_ *os.File, p []byte) (int, error) { return len(p) - 1, nil }
			case "write-error":
				dst.write = func(_ *os.File, _ []byte) (int, error) { return 0, errors.New("injected write failure") }
			case "file-fsync", "dir-fsync":
				dst.sync = func(f *os.File) error {
					if (f == dst.f) == (mode == "dir-fsync") {
						return errors.New("injected fsync failure")
					}
					return f.Sync()
				}
			case "rename":
				dst.rename = func(int, string, int, string) error { return errors.New("injected rename failure") }
			}
			if e := dst.CopyFrom("target", src, "source", limit, 0600, 0400); !errors.Is(e, ErrRefused) {
				t.Fatal("copy failure accepted", e)
			}
			got, e := os.ReadFile(targetFile)
			if e != nil {
				t.Fatal(e)
			}
			expected := old
			if mode == "dir-fsync" {
				expected = next
			}
			if !bytes.Equal(got, expected) {
				t.Fatal("copy fault lost atomic destination contents")
			}
			noSourceDescriptor(t, sourceFile)
		})
	}
}

// TestPrivateCopyFromAtAndDigest: the mtime is set on the temporary file
// before the rename (pklnx/nuntius#40, design 10), and Digest streams the
// checked file's SHA-256 with that mtime.
func TestPrivateCopyFromAtAndDigest(t *testing.T) {
	sourcePath, destinationPath := privateDir(t), privateDir(t)
	source, destination := openTest(t, sourcePath), openTest(t, destinationPath)
	raw := []byte("a@example.test::61143:61143::::userdb_quota_storage_size=1\n")
	if e := os.WriteFile(filepath.Join(sourcePath, "source"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	if e := destination.CopyFromAt("target", source, "source", 1<<20, 0600, 0400, at); e != nil {
		t.Fatal(e)
	}
	sum, mtime, e := destination.Digest("target", 1<<20, 0400)
	if e != nil || sum != sha256.Sum256(raw) || !mtime.Equal(at) {
		t.Fatalf("digest %x mtime %v: %v", sum, mtime, e)
	}
	if _, _, e := destination.Digest("target", 1<<20, 0600); e == nil {
		t.Fatal("Digest ignored the mode")
	}
	if _, _, e := destination.Digest("target", len(raw)-1, 0400); e == nil {
		t.Fatal("Digest ignored the limit")
	}
	if _, _, e := destination.Digest("missing", 1<<20, 0400); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("missing file:", e)
	}
	noSourceDescriptor(t, filepath.Join(sourcePath, "source"))
}
