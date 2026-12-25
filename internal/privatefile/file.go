// Package privatefile provides bounded, descriptor-relative publication into
// private, single-writer volumes. Names come from compiled callers, never wire
// data. A directory handle pins the parent across renames of its pathname.
package privatefile

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/vmail"
)

// ErrRefused is a sanitized file, permission or durability failure.
var ErrRefused = errors.New("private file refused")

// Dir owns a verified directory descriptor. Close it after the operation.
type Dir struct {
	f     *os.File
	uid   int
	group int
	mode  uint32
	// Fault seams are instance-local; production always uses the OS operations.
	after  func(string) error
	write  func(*os.File, []byte) (int, error)
	sync   func(*os.File) error
	rename func(int, string, int, string) error
}

// Open refuses symlinks in every path component. The final directory must be
// owned by this process's uid (65532 in the image) with exactly mode 0700.
func Open(path string) (*Dir, error) { return open(path, 0o700, -1) }

// OpenDovecot pins the separately approved Dovecot output directory: owner uid,
// group vmail and exactly 0750. It never relaxes private journal/gate directories.
func OpenDovecot(path string) (*Dir, error) { return open(path, 0o750, vmail.ID) }

// OpenGroup is OpenDovecot with an explicit service group. Production callers
// pass vmail.ID; tests pass a group the test process owns. The mode stays 0750.
func OpenGroup(path string, group int) (*Dir, error) {
	if group < 0 {
		return nil, ErrRefused
	}
	return open(path, 0o750, group)
}

func open(path string, mode uint32, group int) (*Dir, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, ErrRefused
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrRefused
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(fd)
		if e != nil {
			return nil, ErrRefused
		}
		fd = next
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || int(st.Uid) != os.Geteuid() || st.Mode&0o7777 != mode || (group >= 0 && int(st.Gid) != group) {
		_ = unix.Close(fd)
		return nil, ErrRefused
	}
	return &Dir{f: os.NewFile(uintptr(fd), path), uid: os.Geteuid(), group: group, mode: mode}, nil
}

// Close releases the pinned directory and any writer lock.
func (d *Dir) Close() error { return d.f.Close() }

// FD is the pinned directory descriptor for local socket operations.
func (d *Dir) FD() int { return int(d.f.Fd()) }

// Lock refuses a second writer rather than waiting without a deadline.
func (d *Dir) Lock() error {
	if unix.Flock(d.FD(), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return ErrRefused
	}
	return nil
}

func validName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\x00") && len(name) <= 128
}

func (d *Dir) stat(name string, mode fs.FileMode) error {
	if !validName(name) || (d.group >= 0 && mode != 0o440) {
		return ErrRefused
	}
	var st unix.Stat_t
	if err := unix.Fstatat(d.FD(), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fs.ErrNotExist
		}
		return ErrRefused
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != d.uid || (d.group >= 0 && int(st.Gid) != d.group) || st.Mode&0o7777 != uint32(mode) || st.Nlink != 1 {
		return ErrRefused
	}
	return nil
}

// Check permits only a regular owned file with the specified exact mode.
func (d *Dir) Check(name string, mode fs.FileMode) error { return d.stat(name, mode) }

// CheckNames refuses unexpected entries without opening them. Enumeration is
// bounded by the compiled allowlist, including fixed crash-recovery temp names.
func (d *Dir) CheckNames(allowed []string) error {
	fd, err := unix.Openat(d.FD(), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrRefused
	}
	f := os.NewFile(uintptr(fd), "directory")
	defer func() { _ = f.Close() }()
	names, err := f.Readdirnames(len(allowed) + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || len(names) > len(allowed) {
		return ErrRefused
	}
	for _, name := range names {
		found := false
		for _, a := range allowed {
			if a == name {
				found = true
				break
			}
		}
		if !found {
			return ErrRefused
		}
	}
	return nil
}

func (d *Dir) openRead(name string, limit int, mode fs.FileMode) (*os.File, int, error) {
	if !validName(name) || limit < 0 || (d.group >= 0 && mode != 0o440) {
		return nil, 0, ErrRefused
	}
	fd, err := unix.Openat(d.FD(), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, 0, fs.ErrNotExist
	}
	if err != nil {
		return nil, 0, ErrRefused
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != d.uid || (d.group >= 0 && int(st.Gid) != d.group) || st.Mode&0o7777 != uint32(mode) || st.Nlink != 1 || st.Size < 0 || st.Size > int64(limit) {
		_ = f.Close()
		return nil, 0, ErrRefused
	}
	if d.step("read-sized") != nil {
		_ = f.Close()
		return nil, 0, ErrRefused
	}
	return f, int(st.Size), nil
}

// Read returns one owned copy after verifying the pinned file and exact size.
func (d *Dir) Read(name string, limit int, mode fs.FileMode) ([]byte, error) {
	f, size, err := d.openRead(name, limit, mode)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	// The pinned regular file has a bounded known size. Avoid ReadAll's growing
	// sequence of full-file copies; refuse a concurrent shrink or growth instead.
	b := make([]byte, size)
	if _, err := io.ReadFull(f, b); err != nil {
		return nil, ErrRefused
	}
	var extra [1]byte
	if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
		return nil, ErrRefused
	}
	return b, nil
}

// CopyFrom publishes a verified source without retaining another full-file copy.
// Both names are compiled caller names; source and destination checks remain the
// same as Read and WriteFrom, including exact length and durable publication.
func (d *Dir) CopyFrom(name string, source *Dir, sourceName string, limit int, sourceMode, mode fs.FileMode) error {
	f, size, err := source.openRead(sourceName, limit, sourceMode)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return d.WriteFrom(name, f, size, mode)
}

// CopyFromAt is CopyFrom with the published file's modification time set to
// mtime on the temporary file before the rename. A reader that rereads the file
// when its mtime changes (Dovecot's passwd-file) then sees every replacement,
// also one of the same size within the same second.
func (d *Dir) CopyFromAt(name string, source *Dir, sourceName string, limit int, sourceMode, mode fs.FileMode, mtime time.Time) error {
	f, size, err := source.openRead(sourceName, limit, sourceMode)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return d.writeFrom(name, f, size, mode, &mtime)
}

// Digest returns the SHA-256 of a verified file, streamed through a fixed
// buffer, and its modification time.
func (d *Dir) Digest(name string, limit int, mode fs.FileMode) ([32]byte, time.Time, error) {
	var sum [32]byte
	f, size, err := d.openRead(name, limit, mode)
	if err != nil {
		return sum, time.Time{}, err
	}
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil {
		return sum, time.Time{}, ErrRefused
	}
	h := sha256.New()
	if n, err := io.CopyBuffer(h, io.LimitReader(f, int64(size)+1), make([]byte, 32<<10)); err != nil || n != int64(size) {
		return sum, time.Time{}, ErrRefused
	}
	copy(sum[:], h.Sum(nil))
	return sum, time.Unix(st.Mtim.Unix()), nil
}

func (d *Dir) step(name string) error {
	if d.after != nil {
		return d.after(name)
	}
	return nil
}

func (d *Dir) fsync(f *os.File) error {
	if d.sync != nil {
		return d.sync(f)
	}
	return f.Sync()
}

// Sync makes preceding renames/removals durable.
func (d *Dir) Sync() error {
	if err := d.fsync(d.f); err != nil {
		return ErrRefused
	}
	return d.step("directory-synced")
}

// Remove removes only this caller's known regular file. It never recursively
// cleans a volume, follows a link or opens a FIFO/device.
func (d *Dir) Remove(name string, mode fs.FileMode) error {
	if err := d.stat(name, mode); err != nil {
		return err
	}
	if unix.Unlinkat(d.FD(), name, 0) != nil {
		return ErrRefused
	}
	return d.Sync()
}

// Write publishes one complete file using an exclusive same-directory temp,
// exact permissions, checked short writes, file fsync, rename and directory
// fsync. Errors may leave an old or new complete file, never an applied claim.
func (d *Dir) Write(name string, data []byte, mode fs.FileMode) error {
	return d.WriteFrom(name, bytes.NewReader(data), len(data), mode)
}

// WriteFrom streams exactly size bytes into a private temporary file. The caller
// bounds the reader with a deadline; short/long streams never replace the target.
func (d *Dir) WriteFrom(name string, reader io.Reader, size int, mode fs.FileMode) error {
	return d.writeFrom(name, reader, size, mode, nil)
}

func (d *Dir) writeFrom(name string, reader io.Reader, size int, mode fs.FileMode, mtime *time.Time) error {
	if !validName(name) || (d.group >= 0 && mode != 0o440) || size < 0 || size > 8<<20 || (mode != 0o600 && mode != 0o400 && mode != 0o440 && mode != 0o444) {
		return ErrRefused
	}
	if err := d.stat(name, mode); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp := name + ".tmp"
	if err := d.removeTemp(tmp); err != nil {
		return err
	}
	fd, err := unix.Openat(d.FD(), tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode))
	if err != nil {
		return ErrRefused
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer func() { _ = f.Close() }()
	if d.group >= 0 && f.Chown(-1, d.group) != nil {
		return ErrRefused
	}
	if f.Chmod(mode) != nil {
		return ErrRefused
	}
	if err := d.step("created"); err != nil {
		return err
	}
	write := d.write
	if write == nil {
		write = (*os.File).Write
	}
	// A fixed chunk buffer: its size never depends on size.
	buf := make([]byte, 32<<10)
	remaining := size
	for remaining > 0 {
		chunk := buf[:min(remaining, len(buf))]
		if _, err := io.ReadFull(reader, chunk); err != nil {
			return ErrRefused
		}
		n, err := write(f, chunk)
		if err != nil || n != len(chunk) {
			return ErrRefused
		}
		remaining -= n
	}
	if n, err := reader.Read(buf[:1]); n != 0 || err != io.EOF {
		return ErrRefused
	}
	if err := d.step("written"); err != nil {
		return err
	}
	if mtime != nil {
		ts := unix.NsecToTimespec(mtime.UnixNano())
		if unix.UtimesNanoAt(d.FD(), tmp, []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return ErrRefused
		}
	}
	if d.fsync(f) != nil {
		return ErrRefused
	}
	if err := d.step("file-synced"); err != nil {
		return err
	}
	if f.Close() != nil {
		return ErrRefused
	}
	rename := d.rename
	if rename == nil {
		rename = unix.Renameat
	}
	if rename(d.FD(), tmp, d.FD(), name) != nil {
		return ErrRefused
	}
	if err := d.step("renamed"); err != nil {
		return err
	}
	return d.Sync()
}

// statTemp accepts a leftover temporary file of this writer: a regular file
// owned by this uid with one link. Its group and mode may still be the ones
// of the creation, since a crash can come between create and fchown/fchmod.
func (d *Dir) statTemp(name string) error {
	if !validName(name) || !strings.HasSuffix(name, ".tmp") {
		return ErrRefused
	}
	var st unix.Stat_t
	if err := unix.Fstatat(d.FD(), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fs.ErrNotExist
		}
		return ErrRefused
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != d.uid || st.Nlink != 1 {
		return ErrRefused
	}
	return nil
}

// CheckTemp permits only a leftover temporary file of this writer; its mode and
// group may still be the ones a crash left. Write replaces such a file.
func (d *Dir) CheckTemp(name string) error { return d.statTemp(name) }

// removeTemp removes a leftover temporary file of an interrupted write, also
// one that a crash left with the wrong group or mode; none is fine.
func (d *Dir) removeTemp(tmp string) error {
	if err := d.statTemp(tmp); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if unix.Unlinkat(d.FD(), tmp, 0) != nil {
		return ErrRefused
	}
	return d.Sync()
}

// Mkdir creates one subdirectory with this directory's owner, group and mode
// (0700 private, 0750 service group), then makes it durable in the parent. An
// existing entry of that name is refused, never reused.
func (d *Dir) Mkdir(name string) error {
	if !validName(name) {
		return ErrRefused
	}
	if unix.Mkdirat(d.FD(), name, d.mode) != nil {
		return ErrRefused
	}
	sub, err := d.openSub(name, false)
	if err != nil {
		return ErrRefused
	}
	defer func() { _ = sub.Close() }()
	if d.group >= 0 && sub.f.Chown(-1, d.group) != nil {
		return ErrRefused
	}
	if sub.f.Chmod(fs.FileMode(d.mode)) != nil {
		return ErrRefused
	}
	if err := sub.Sync(); err != nil {
		return err
	}
	return d.Sync()
}

// Finish completes a subdirectory that a crash left inside Mkdir, between
// mkdirat and fchown/fchmod: owned by this uid, empty, with the wrong group or
// mode. It sets group and mode and makes both durable. A complete
// subdirectory is left alone, a missing one is fs.ErrNotExist, and anything
// else (a link, another owner, a non-empty directory with the wrong group or
// mode) is refused.
func (d *Dir) Finish(name string) error {
	sub, err := d.openSub(name, false)
	if err != nil {
		return err
	}
	defer func() { _ = sub.Close() }()
	var st unix.Stat_t
	if unix.Fstat(sub.FD(), &st) != nil {
		return ErrRefused
	}
	if st.Mode&0o7777 == d.mode && (d.group < 0 || int(st.Gid) == d.group) {
		return nil
	}
	if names, err := sub.List(0); err != nil || len(names) != 0 {
		return ErrRefused
	}
	if d.group >= 0 && sub.f.Chown(-1, d.group) != nil {
		return ErrRefused
	}
	if sub.f.Chmod(fs.FileMode(d.mode)) != nil {
		return ErrRefused
	}
	if err := sub.Sync(); err != nil {
		return err
	}
	return d.Sync()
}

// Sub opens an existing subdirectory without following links and applies the
// same owner, group and mode checks as the parent's opener.
func (d *Dir) Sub(name string) (*Dir, error) { return d.openSub(name, true) }

func (d *Dir) openSub(name string, check bool) (*Dir, error) {
	if !validName(name) {
		return nil, ErrRefused
	}
	fd, err := unix.Openat(d.FD(), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, ErrRefused
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || int(st.Uid) != d.uid || (check && (st.Mode&0o7777 != d.mode || (d.group >= 0 && int(st.Gid) != d.group))) {
		_ = unix.Close(fd)
		return nil, ErrRefused
	}
	return &Dir{f: os.NewFile(uintptr(fd), name), uid: d.uid, group: d.group, mode: d.mode, after: d.after, write: d.write, sync: d.sync, rename: d.rename}, nil
}

// List returns the directory's entry names, refusing more than limit.
func (d *Dir) List(limit int) ([]string, error) {
	if limit < 0 {
		return nil, ErrRefused
	}
	fd, err := unix.Openat(d.FD(), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrRefused
	}
	f := os.NewFile(uintptr(fd), "directory")
	defer func() { _ = f.Close() }()
	names, err := f.Readdirnames(limit + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || len(names) > limit {
		return nil, ErrRefused
	}
	return names, nil
}

// RemoveDir removes one subdirectory whose entries are all named in allowed
// and are owned regular files of the given mode (an allowed ".tmp" name may
// keep the group and mode a crash left it with), then the directory itself,
// and makes the removal durable. Anything else refuses before any unlink.
func (d *Dir) RemoveDir(name string, allowed []string, mode fs.FileMode) error {
	sub, err := d.Sub(name)
	if err != nil {
		return err
	}
	defer func() { _ = sub.Close() }()
	names, err := sub.List(len(allowed))
	if err != nil {
		return err
	}
	for _, n := range names {
		found := false
		for _, a := range allowed {
			found = found || a == n
		}
		if !found {
			return ErrRefused
		}
		check := sub.stat(n, mode)
		if check != nil && strings.HasSuffix(n, ".tmp") {
			check = sub.statTemp(n)
		}
		if check != nil {
			return ErrRefused
		}
	}
	for _, n := range names {
		if unix.Unlinkat(sub.FD(), n, 0) != nil {
			return ErrRefused
		}
	}
	if err := sub.Sync(); err != nil {
		return err
	}
	if unix.Unlinkat(d.FD(), name, unix.AT_REMOVEDIR) != nil {
		return ErrRefused
	}
	return d.Sync()
}
