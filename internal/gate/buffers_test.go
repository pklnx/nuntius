//go:build linux

package gate

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/testwait"
)

// openPipes counts this process's pipes: splice keeps one per direction, with
// up to 1 MiB in it.
func openPipes(t *testing.T) int {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, fd := range fds {
		if to, err := os.Readlink(filepath.Join("/proc/self/fd", fd.Name())); err == nil && strings.HasPrefix(to, "pipe:") {
			n++
		}
	}
	return n
}

// checkBuffers: the socket of c has the gate's buffer sizes, doubled by Linux.
func checkBuffers(t *testing.T, side string, c net.Conn) {
	t.Helper()
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]struct{ opt, want int }{
		"receive": {unix.SO_RCVBUF, 2 * recvBuffer}, "send": {unix.SO_SNDBUF, 2 * sendBuffer},
	} {
		var got int
		if cerr := rc.Control(func(fd uintptr) { got, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, o.opt) }); cerr != nil || err != nil {
			t.Fatal(cerr, err)
		}
		if got != o.want {
			t.Errorf("the %s buffer of the %s's side has %d bytes, want %d", name, side, got, o.want)
		}
	}
}

// The gate's own way to connect gives the same buffers. The harness replaces
// Options.Dial, so only this test runs the one of the real program.
func TestDefaultDialIsBounded(t *testing.T) {
	h := newHarness(t, RoleStore)
	g, err := New(h.cfg, Options{ReadGeneration: readGeneration, LoadBundle: h.load})
	if err != nil {
		t.Fatal(err)
	}
	remote, err := net.Listen("tcp", net.JoinHostPort(h.tgtIP.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	c, err := g.opt.Dial(t.Context(), "tcp", remote.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	checkBuffers(t, "target", c)
}

// What one connection can hold in the gate is fixed (pklnx/nuntius#143): the
// socket buffers of both sides have the gate's size and did not grow while
// 8 MiB went each way, and there is no pipe. Linux grows the buffers of a
// socket without a fixed size, and io.Copy between two TCP connections would
// use splice.
func TestConnectionMemoryIsBounded(t *testing.T) {
	const size = 8 << 20
	for _, mode := range []Mode{Ingress, Egress} {
		t.Run(map[Mode]string{Ingress: "ingress", Egress: "egress"}[mode], func(t *testing.T) {
			h := newHarness(t, RoleStore)
			remote, err := net.Listen("tcp", net.JoinHostPort(h.tgtIP.String(), "0"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = remote.Close() })
			go func() {
				c, err := remote.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				go func() { _, _ = c.Write(make([]byte, size)) }()
				_, _ = io.Copy(io.Discard, c)
			}()
			h.dialHook = func(ctx context.Context, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", remote.Addr().String())
			}
			h.startWith()
			before := openPipes(t)
			var c net.Conn
			groups := h.g.static
			if mode == Ingress {
				groups = h.g.ingress
				c, err = h.dialTLS(h.addr(h.mesh, PortIMAP), h.clientConfig(h.f.edgeDovecot(7, h.fc.Now()).tlsCert()))
			} else {
				c, err = net.Dial("tcp", h.addr(h.priv, PortAgentAPI))
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(testwait.Limit(t)))
			sent := make(chan error, 1)
			go func() { _, err := c.Write(make([]byte, size)); sent <- err }()
			if _, err := io.CopyN(io.Discard, c, size); err != nil {
				t.Fatal(err)
			}
			if err := <-sent; err != nil {
				t.Fatal(err)
			}

			var p *proxied
			h.g.mu.Lock()
			for _, grp := range groups {
				for q := range grp.conns {
					p = q
				}
			}
			h.g.mu.Unlock()
			if p == nil {
				t.Fatal("the gate has no connection")
			}
			p.mu.Lock()
			target := p.target
			p.mu.Unlock()
			for side, conn := range map[string]net.Conn{"client": p.raw, "target": target} {
				checkBuffers(t, side, conn)
			}
			if n := openPipes(t); n > before {
				t.Errorf("the connection opened %d pipes, want none", n-before)
			}
		})
	}
}
