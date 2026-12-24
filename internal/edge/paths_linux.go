//go:build linux

package edge

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

var errPrivatePath = errors.New("private edge path unavailable")

// errIdentityAbsent is a missing identity file in a valid private directory:
// the agent has not provisioned this edge yet ("waiting", not "refused").
var errIdentityAbsent = errors.New("edge identity absent")

func openDirectory(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, errPrivatePath
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, errPrivatePath
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			continue
		}
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, errPrivatePath
		}
		fd = next
	}
	return fd, nil
}

func readIdentityFile(path string) ([]byte, error) {
	dir, err := openDirectory(filepath.Dir(path))
	if err != nil {
		return nil, errPrivatePath
	}
	defer func() { _ = unix.Close(dir) }()
	var st unix.Stat_t
	if unix.Fstat(dir, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		return nil, errPrivatePath
	} // #nosec G115 -- OS uid
	fd, err := unix.Openat(dir, filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, errIdentityAbsent
	}
	if err != nil {
		return nil, errPrivatePath
	}
	f := os.NewFile(uintptr(fd), "edge identity") // #nosec G115 -- owned descriptor
	defer func() { _ = f.Close() }()
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0400 || st.Uid != uint32(os.Geteuid()) || st.Size <= 0 || st.Size > 1024 {
		return nil, errPrivatePath
	} // #nosec G115 -- OS uid
	b, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || int64(len(b)) != st.Size {
		return nil, errPrivatePath
	}
	return b, nil
}

// ownedListener retains the checked directory descriptor, not a path that can
// be swapped after validation. Cleanup removes only the inode we actually bound.
type ownedListener struct {
	*net.UnixListener
	fd     int
	name   string
	inode  uint64
	policy socketPolicy
	once   sync.Once
}

func (l *ownedListener) Close() error {
	err := l.UnixListener.Close()
	l.once.Do(func() {
		var st unix.Stat_t
		if unix.Fstatat(l.fd, l.name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Ino == l.inode && st.Mode&unix.S_IFMT == unix.S_IFSOCK {
			_ = unix.Unlinkat(l.fd, l.name, 0)
		}
		_ = unix.Close(l.fd)
	})
	return err
}

// privateListener binds a Unix socket in a parent owned by this uid with
// exactly p.dirMode (and group p.gid when p.gid >= 0), then sets the socket to
// p.sockMode (and group p.gid). Every step is relative to the checked parent.
func privateListener(path string, p socketPolicy) (net.Listener, error) {
	fd, err := openDirectory(filepath.Dir(path))
	if err != nil {
		return nil, errPrivatePath
	}
	keep := false
	defer func() {
		if !keep {
			_ = unix.Close(fd)
		}
	}()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || (p.gid >= 0 && st.Gid != uint32(p.gid)) || st.Mode&0o7777 != p.dirMode {
		return nil, errPrivatePath
	} // #nosec G115 -- fixed configured gids and OS uid
	// flock serializes the check/probe/unlink/bind sequence between edge daemons.
	// A lifetime lock also prevents a second daemon unlinking a live listener.
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, errPrivatePath
	}
	l, err := bindPrivate(fd, filepath.Base(path), p)
	if err != nil {
		return nil, err
	}
	keep = true
	return l, nil
}

// siblingListener binds a second socket in the directory of first, with the
// same policy. The copied descriptor shares first's lock on the directory.
func siblingListener(first net.Listener, name string) (net.Listener, error) {
	o, ok := first.(*ownedListener)
	if !ok {
		return nil, errPrivatePath
	}
	fd, err := unix.FcntlInt(uintptr(o.fd), unix.F_DUPFD_CLOEXEC, 0) // #nosec G115 -- owned descriptor
	if err != nil {
		return nil, errPrivatePath
	}
	l, err := bindPrivate(fd, name, o.policy)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return l, nil
}

// bindPrivate binds name in the checked and locked directory fd, which belongs
// to the listener when it succeeds.
func bindPrivate(fd int, name string, p socketPolicy) (net.Listener, error) {
	var st unix.Stat_t
	address := fmt.Sprintf("/proc/self/fd/%d/%s", fd, name)
	if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		// The owner check has no test: a socket of another uid needs a second
		// uid, and the tests run unprivileged. A foreign socket is never probed
		// or removed.
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != uint32(os.Geteuid()) {
			return nil, errPrivatePath
		} // #nosec G115 -- OS uid
		c, dialErr := net.DialTimeout("unix", address, ioTimeout)
		if dialErr == nil {
			_ = c.Close()
			return nil, errPrivatePath
		}
		if !errors.Is(dialErr, unix.ECONNREFUSED) {
			return nil, errPrivatePath
		}
		if unix.Unlinkat(fd, name, 0) != nil {
			return nil, errPrivatePath
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, errPrivatePath
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: address, Net: "unix"})
	if err != nil {
		return nil, errPrivatePath
	}
	l.SetUnlinkOnClose(false)
	// Record the inode we bound before anything else can touch the name, so
	// cleanup and the checks below refer to our socket only.
	if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		_ = l.Close()
		return nil, errPrivatePath
	}
	inode := st.Ino
	// A negative gid keeps the creating process's group (owner-only sockets).
	// After chown and chmod the name must still be the inode we bound.
	if unix.Fchownat(fd, name, os.Geteuid(), p.gid, unix.AT_SYMLINK_NOFOLLOW) != nil || unix.Fchmodat(fd, name, p.sockMode, 0) != nil || unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Ino != inode {
		_ = l.Close()
		if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Ino == inode {
			_ = unix.Unlinkat(fd, name, 0)
		}
		return nil, errPrivatePath
	}
	return &ownedListener{UnixListener: l, fd: fd, name: name, inode: inode, policy: p}, nil
}
