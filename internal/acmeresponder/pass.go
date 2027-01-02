package acmeresponder

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// idleTimeout ends a passed-on connection on which nothing moves in either
	// direction, also because a side does not read.
	idleTimeout = 30 * time.Second
	// nextTimeout bounds the connect to the next hop.
	nextTimeout = 5 * time.Second
	// drainPoll is how often the kernel is asked whether the other sides have taken
	// the last bytes of a connection that has ended.
	drainPoll = 50 * time.Millisecond
	// copyBuffer is the buffer of each direction.
	copyBuffer = 4 << 10
	// recvBuffer and sendBuffer are the socket buffers, as the gates have them
	// (internal/gate/buffers.go). Linux doubles them. mem_limit in
	// docker-compose.yml follows from them and the places (architecture.md,
	// section 9).
	recvBuffer = 32 << 10
	sendBuffer = 32 << 10
)

// boundBuffers sets them on a listener, and so on every connection it accepts.
func boundBuffers(_, _ string, rc syscall.RawConn) error {
	var err error
	if cerr := rc.Control(func(fd uintptr) {
		err = errors.Join(
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, recvBuffer),
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, sendBuffer))
	}); cerr != nil {
		return cerr
	}
	return err
}

// pass connects conn to the next hop and moves the bytes of both, first included,
// until both directions have ended, one fails or nothing moves. It knows nothing
// of what they say. It is false if the next hop does not answer.
//
// It returns only when the kernel holds nothing more of the connection, because its
// place is free then and mem_limit counts on the places. Either both sides have taken
// everything, or the connection is reset.
func (r *Responder) pass(ctx context.Context, conn net.Conn, first []byte) bool {
	var client netip.AddrPort
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		client = a.AddrPort()
	}
	dial, cancel := context.WithTimeout(ctx, nextTimeout)
	next, err := r.opt.Next(dial, client)
	cancel()
	if err != nil {
		return false
	}
	setLinger(next, 0)
	defer func() { _ = next.Close() }()
	if s, ok := next.(interface {
		SetReadBuffer(bytes int) error
		SetWriteBuffer(bytes int) error
	}); ok && errors.Join(s.SetReadBuffer(recvBuffer), s.SetWriteBuffer(sendBuffer)) != nil {
		return false
	}
	_ = conn.SetDeadline(time.Time{}) // idle takes over
	r.passed.Add(1)

	end := func() { _ = conn.Close(); _ = next.Close() }
	defer context.AfterFunc(ctx, end)()
	idle := time.AfterFunc(r.idle, end)
	defer idle.Stop()
	moved := func() { idle.Reset(r.idle) }
	var back sync.WaitGroup
	back.Go(func() { move(conn, next, nil, moved, end) })
	move(next, conn, first, moved, end)
	back.Wait()
	for !drained(conn) || !drained(next) {
		time.Sleep(drainPoll) // at most until idle or ctx ends both
	}
	return true
}

// setLinger with 0 makes the next Close drop what the other side has not taken, and
// reset the connection. Otherwise the kernel keeps it for up to two minutes, for
// clients that never read, and no place counts it. With -1 a Close is the usual one.
func setLinger(conn net.Conn, seconds int) {
	if c, ok := conn.(interface{ SetLinger(seconds int) error }); ok {
		_ = c.SetLinger(seconds)
	}
}

// drained says whether the other side has taken everything, the end included, or is
// gone.
func drained(conn net.Conn) bool {
	c, ok := conn.(syscall.Conn)
	if !ok {
		return true
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return true
	}
	left := false
	err = rc.Control(func(fd uintptr) {
		i, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		left = err == nil && i.State != unix.BPF_TCP_CLOSE && (i.Unacked != 0 || i.Notsent_bytes != 0)
	})
	return err != nil || !left
}

// move sends first and then everything from src to dst. At src's end only dst's
// sending side is closed, so the other direction goes on; on an error both end.
// The loop is written out: io.Copy between two sockets would use splice, whose pipe
// holds up to 1 MiB more (pklnx/nuntius#143).
func move(dst, src net.Conn, first []byte, moved, end func()) {
	if len(first) != 0 {
		if _, err := dst.Write(first); err != nil {
			end()
			return
		}
		moved()
	}
	buf := make([]byte, copyBuffer)
	for {
		n, err := src.Read(buf)
		if n != 0 {
			moved()
			if _, err := dst.Write(buf[:n]); err != nil {
				end()
				return
			}
			moved()
		}
		if err == nil {
			continue
		}
		if half, ok := dst.(interface{ CloseWrite() error }); !errors.Is(err, io.EOF) || !ok || half.CloseWrite() != nil {
			end()
		}
		return
	}
}
