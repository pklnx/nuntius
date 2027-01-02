//go:build linux

package acmeresponder

import (
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func openPipes(t *testing.T) (n int) {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if to, err := os.Readlink(filepath.Join("/proc/self/fd", fd.Name())); err == nil && strings.HasPrefix(to, "pipe:") {
			n++
		}
	}
	return n
}

// What a passed-on connection can hold is fixed: the socket buffers of both sides
// keep their size while 8 MiB go through, and there is no pipe. mem_limit counts on
// it (internal/limits, TestGateMemory).
func TestPassedOnMemoryIsBounded(t *testing.T) {
	const size = 8 << 20
	b := startBehind(t, func(c net.Conn) {
		_, _ = io.Copy(struct{ io.Writer }{c}, struct{ io.Reader }{c}) // without splice of its own
	})
	r := front(t, b.next)
	l, err := r.opt.Listen(t.Context(), "127.0.0.1:0") // the program's own
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := r.places.enter(conn)
	before := openPipes(t)
	ended := make(chan struct{})
	go func() { defer close(ended); r.serve(t.Context(), p); r.places.leave(p) }()
	first := firstMessage(t, &tls.Config{ServerName: web})
	go func() { _, _ = c.Write(append(first, make([]byte, size)...)) }()
	if _, err := io.CopyN(io.Discard, c, size); err != nil {
		t.Fatal(err)
	}
	for side, s := range map[string]*net.TCPConn{"client": conn.(*net.TCPConn), "next hop": b.passed()[0].TCPConn} {
		rc, err := s.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		for name, o := range map[string]struct{ opt, want int }{"receive": {unix.SO_RCVBUF, 2 * recvBuffer}, "send": {unix.SO_SNDBUF, 2 * sendBuffer}} {
			var got int
			if cerr := rc.Control(func(fd uintptr) { got, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, o.opt) }); cerr != nil || err != nil {
				t.Fatal(cerr, err)
			}
			if got != o.want {
				t.Errorf("the %s buffer of the %s's side has %d bytes, want %d", name, side, got, o.want)
			}
		}
	}
	if n := openPipes(t); n > before {
		t.Errorf("the connection opened %d pipes, want none", n-before)
	}
	_ = c.Close()
	<-ended
}
