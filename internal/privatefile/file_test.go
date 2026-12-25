package privatefile

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
	"github.com/pklnx/nuntius/internal/vmail"

	"golang.org/x/sys/unix"
)

func privateDir(t *testing.T) string {
	t.Helper()
	p := t.TempDir()
	if err := os.Chmod(p, 0700); err != nil {
		t.Fatal(err)
	}
	return p
}
func openTest(t *testing.T, p string) *Dir {
	t.Helper()
	d, e := Open(p)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}
func TestPrivateFilePublicationFaults(t *testing.T) {
	for _, stage := range []string{"created", "written", "file-synced", "renamed", "directory-synced", "short-write", "disk-full", "file-fsync", "dir-fsync", "rename"} {
		t.Run(stage, func(t *testing.T) {
			p := privateDir(t)
			d := openTest(t, p)
			old := []byte("old complete")
			next := []byte("new complete")
			if e := d.Write("replica.json", old, 0400); e != nil {
				t.Fatal(e)
			}
			injected := errors.New("interrupted")
			d.after = func(at string) error {
				if at == stage {
					return injected
				}
				return nil
			}
			switch stage {
			case "short-write":
				d.write = func(f *os.File, b []byte) (int, error) { return f.Write(b[:1]) }
			case "disk-full":
				d.write = func(*os.File, []byte) (int, error) { return 0, unix.ENOSPC }
			case "file-fsync", "dir-fsync":
				d.sync = func(f *os.File) error {
					if (f == d.f) == (stage == "dir-fsync") {
						return unix.EIO
					}
					return f.Sync()
				}
			case "rename":
				d.rename = func(int, string, int, string) error { return unix.EIO }
			}
			if e := d.Write("replica.json", next, 0400); e == nil {
				t.Fatal("fault ignored")
			}
			raw, e := d.Read("replica.json", 64, 0400)
			if e != nil || (!bytes.Equal(raw, old) && !bytes.Equal(raw, next)) {
				t.Fatalf("partial active file: %q %v", raw, e)
			}
			_ = d.Close()
			fresh := openTest(t, p)
			if e := fresh.Write("replica.json", next, 0400); e != nil {
				t.Fatal(e)
			}
			raw, e = fresh.Read("replica.json", 64, 0400)
			if e != nil || !bytes.Equal(raw, next) {
				t.Fatalf("restart: %q %v", raw, e)
			}
			if _, e = os.Stat(filepath.Join(p, "replica.json.tmp")); !errors.Is(e, fs.ErrNotExist) {
				t.Fatal("temporary remains")
			}
		})
	}
}
func TestPrivateFileRefusesUnsafeObjects(t *testing.T) {
	for _, kind := range []string{"symlink", "fifo", "directory", "mode", "owner", "hardlink", "oversize", "temp-symlink", "device"} {
		t.Run(kind, func(t *testing.T) {
			p := privateDir(t)
			d := openTest(t, p)
			name := "journal.json"
			path := filepath.Join(p, name)
			switch kind {
			case "symlink":
				if e := os.Symlink("/dev/null", path); e != nil {
					t.Fatal(e)
				}
			case "fifo":
				if e := unix.Mkfifo(path, 0600); e != nil {
					t.Fatal(e)
				}
			case "directory":
				if e := os.Mkdir(path, 0600); e != nil {
					t.Fatal(e)
				}
			case "temp-symlink":
				if e := os.Symlink("/dev/null", path+".tmp"); e != nil {
					t.Fatal(e)
				}
			case "device":
				f, e := os.Open("/dev")
				if e != nil {
					t.Fatal(e)
				}
				defer f.Close()
				deviceDir := &Dir{f: f, uid: os.Geteuid(), group: -1}
				if _, e := deviceDir.Read("null", 64, 0666); e == nil {
					t.Fatal("device read accepted")
				}
				return

			default:
				mode := os.FileMode(0600)
				if kind == "mode" {
					mode = 0644
				}
				if e := os.WriteFile(path, []byte("bounded"), mode); e != nil {
					t.Fatal(e)
				}
				if e := os.Chmod(path, mode); e != nil {
					t.Fatal(e)
				}
				if kind == "owner" {
					d.uid = os.Geteuid() + 1
				} // mismatched expected owner, no chown privilege

				if kind == "hardlink" {
					if e := os.Link(path, filepath.Join(p, "other")); e != nil {
						t.Fatal(e)
					}
				}
			}
			if kind != "temp-symlink" {
				limit := 64
				if kind == "oversize" {
					limit = 1
				}
				done := make(chan error, 1)
				go func() { _, e := d.Read(name, limit, 0600); done <- e }()
				select {
				case e := <-done:
					if e == nil {
						t.Fatal("unsafe read accepted")
					}
				case <-time.After(testwait.Limit(t)):
					t.Fatal("unsafe file read blocked")
				}

			}
			if kind != "oversize" {
				if e := d.Write(name, []byte("replacement"), 0600); e == nil {
					t.Fatal("unsafe write accepted")
				}
			}
		})
	}
}
func TestPrivateDirectoryPinAndLock(t *testing.T) {
	p := privateDir(t)
	d := openTest(t, p)
	if e := d.Lock(); e != nil {
		t.Fatal(e)
	}
	second := openTest(t, p)
	if e := second.Lock(); e == nil {
		t.Fatal("second writer accepted")
	}
	renamed := p + "-moved"
	t.Cleanup(func() { _ = os.RemoveAll(renamed) })
	if e := os.Rename(p, renamed); e != nil {
		t.Fatal(e)
	}
	other := privateDir(t)
	if e := os.Symlink(other, p); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(p); e == nil {
		t.Fatal("symlink parent accepted")
	}
	if e := d.Write("generation", []byte("9\n"), 0444); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(other, "generation")); !errors.Is(e, fs.ErrNotExist) {
		t.Fatal("followed swapped parent")
	}
	if raw, e := os.ReadFile(filepath.Join(renamed, "generation")); e != nil || string(raw) != "9\n" {
		t.Fatal("pinned write absent")
	}
	unsafe := privateDir(t)
	if e := os.Chmod(unsafe, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(unsafe); e == nil {
		t.Fatal("public parent accepted")
	}
}

func TestDovecotOutputPermissions(t *testing.T) {
	p := privateDir(t)
	if e := os.Chmod(p, 0750); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(p); e == nil {
		t.Fatal("private opener accepted service-readable directory")
	}
	// Exercise the shared writer with a group the test process owns. Hosted
	// runners need not belong to production group 61143. The native image probe
	// separately exercises OpenDovecot and exact 65532:61143 ownership.
	group := os.Getegid()
	if e := os.Chown(p, -1, group); e != nil {
		t.Fatal(e)
	}
	typed, e := OpenDovecot(p)
	if group == vmail.ID {
		if e != nil {
			t.Fatal(e)
		}
		if e := typed.Close(); e != nil {
			t.Fatal(e)
		}
	} else if !errors.Is(e, ErrRefused) {
		if typed != nil {
			_ = typed.Close()
		}
		t.Fatalf("Dovecot opener accepted non-service group: %v", e)
	}
	d, e := open(p, 0750, group)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	if e := d.Write("users", []byte("synthetic user"), 0440); e != nil {
		t.Fatal(e)
	}
	if raw, e := d.Read("users", 64, 0440); e != nil || string(raw) != "synthetic user" {
		t.Fatalf("Dovecot file: %q %v", raw, e)
	}
	for _, mode := range []os.FileMode{0400, 0600, 0444, 0640, 0666} {
		if e := d.Write("wrong-mode", nil, mode); e == nil {
			t.Fatalf("Dovecot accepted mode %o", mode)
		}
	}
	d.group = group + 1
	if _, e := d.Read("users", 64, 0440); e == nil {
		t.Fatal("wrong service group accepted")
	}
}
