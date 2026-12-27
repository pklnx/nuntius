package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// edgeSocket is one of nuntius-edge's private sockets with the owner, group
// and modes the service binds it with (edge-service.md, "Startup and private
// paths") and the template's mount points.
type edgeSocket struct {
	name, path       string
	gid              uint32
	dirMode, sockMod os.FileMode
}

var edgeSockets = []edgeSocket{
	{"auth", "/run/nuntius-edge-auth/auth.sock", 2526, 0o750, 0o660},
	{"maps", "/run/nuntius-edge-maps/maps.sock", 2525, 0o750, 0o660},
	{"sasl", "/run/nuntius-edge-maps/sasl.sock", 2525, 0o750, 0o660},
	{"policy", "/run/nuntius-edge-maps/policy.sock", 2525, 0o750, 0o660},
	{"status", "/run/nuntius-edge-status/status.sock", 65532, 0o700, 0o600},
}

// boundaryReach is which sockets each service of the template reaches with
// its own credentials. Every other caller (-service other) reaches none.
// In edge Dovecot the probe runs as the container's root, which has neither
// group 2526 nor DAC_OVERRIDE: only the auth workers reach the auth socket
// (pklnx/nuntius#49; -mode identities replays them).
var boundaryReach = map[string][]string{
	"nuntius-edge": {"auth", "maps", "sasl", "policy", "status"},
	"edge-dovecot": {},
	"edge-postfix": {"maps", "sasl", "policy"},
	"other":        {},
}

// boundary runs inside a real container of the Compose template (mounted by
// scripts/compose-edge-test.sh) with that container's uid, groups,
// capabilities and mounts. It connects to each of nuntius-edge's sockets: the
// intended ones must accept and have exactly their owner, group and modes;
// every other must be refused with ENOENT (not mounted) or EACCES (no
// permission). A consumer's socket directory must be read-only. In
// nuntius-edge the replica directory is read-only and there is no network
// interface but loopback; in edge Dovecot only the auth workers have the
// auth group 2526 (processTable).
func boundary(s settings) error {
	reach, ok := boundaryReach[s.service]
	if !ok {
		return errors.New("unknown boundary service")
	}
	var report []string
	for _, sock := range edgeSockets {
		c, err := net.DialTimeout("unix", sock.path, 2*time.Second)
		if c != nil {
			_ = c.Close()
		}
		if !slices.Contains(reach, sock.name) {
			if err == nil {
				return fmt.Errorf("%s reaches the %s socket", s.service, sock.name)
			}
			if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.EACCES) {
				return fmt.Errorf("%s: the %s socket is refused for another reason: %w", s.service, sock.name, err)
			}
			report = append(report, sock.name+"="+errnoName(err))
			continue
		}
		if err != nil {
			return fmt.Errorf("%s cannot reach its %s socket: %w", s.service, sock.name, err)
		}
		if err = owned(sock.path, sock.gid, sock.sockMod, true); err != nil {
			return err
		}
		if err = owned(filepath.Dir(sock.path), sock.gid, sock.dirMode, false); err != nil {
			return err
		}
		if s.service != "nuntius-edge" {
			if err = readOnly(filepath.Dir(sock.path)); err != nil {
				return err
			}
		}
		report = append(report, sock.name+"=connected")
	}
	switch s.service {
	case "nuntius-edge":
		if err := nuntiusEdgeBoundary(); err != nil {
			return err
		}
		report = append(report, "replica=read-only", "interfaces=lo")
	case "edge-dovecot":
		procs, err := readProcs()
		if err != nil {
			return err
		}
		table, err := processTable(procs)
		if err != nil {
			return err
		}
		report = append(report, table)
	}
	groups, _ := os.Getgroups()
	fmt.Printf("edge boundary service=%s uid=%d gid=%d groups=%v %s\n", s.service, os.Geteuid(), os.Getegid(), groups, strings.Join(report, " "))
	return nil
}

func errnoName(err error) string {
	if errors.Is(err, syscall.EACCES) {
		return "EACCES"
	}
	return "ENOENT"
}

// owned checks owner 65532, the group and the permission bits of a socket
// or directory, without following a symlink.
func owned(path string, gid uint32, perm os.FileMode, socket bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 65532 || st.Gid != gid || info.Mode().Perm() != perm || info.Mode()&os.ModeSymlink != 0 ||
		(socket && info.Mode()&os.ModeSocket == 0) || (!socket && !info.IsDir()) {
		return fmt.Errorf("%s: %v %d:%d, want %v 65532:%d", path, info.Mode(), st.Uid, st.Gid, perm, gid)
	}
	return nil
}

// readOnly requires that creating a file in dir fails with EROFS.
func readOnly(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile(".edge-boundary-probe", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if f != nil {
		_ = f.Close()
		_ = root.Remove(".edge-boundary-probe")
		return fmt.Errorf("%s is writable", dir)
	}
	if !errors.Is(err, syscall.EROFS) {
		return fmt.Errorf("%s is not a read-only mount: %w", dir, err)
	}
	return nil
}

// nuntiusEdgeBoundary: the replica directory is a read-only mount with the
// identity and replica (owner-only), and the container has no network
// interface but loopback (network_mode: none).
func nuntiusEdgeBoundary() error {
	if err := readOnly("/var/lib/nuntius-edge"); err != nil {
		return err
	}
	for _, name := range []string{"identity.json", "replica.json"} {
		info, err := os.Lstat(filepath.Join("/var/lib/nuntius-edge", name))
		if err != nil {
			return err
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 || st.Uid != 65532 {
			return fmt.Errorf("%s: %v", name, info.Mode())
		}
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, i := range interfaces {
		if i.Name != "lo" {
			return fmt.Errorf("nuntius-edge has the network interface %s", i.Name)
		}
	}
	return nil
}
