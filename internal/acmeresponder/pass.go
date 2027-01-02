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
	return true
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
