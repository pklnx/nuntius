package gate

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// recvBuffer and sendBuffer are the socket buffers of both sides of every
// connection. Linux doubles the number it is given for its own bookkeeping, so
// a direction whose reader is slow holds about 64 KiB before the gate and
// 64 KiB behind it, and a connection about 256 KiB in both directions. Linux
// may finish a segment above the send buffer's size: 476 full connections held
// 268 KiB on average and 378 KiB at most. Without a fixed size Linux lets them grow to several MiB, all of it charged to the
// gate's container: 200 programs reading 1 MB at once ended the edge gate
// (pklnx/nuntius#143). mem_limit in docker-compose.yml follows from these two
// and DefaultMaxConns (docs/development/architecture.md, section 9).
const (
	recvBuffer = 32 << 10
	sendBuffer = 32 << 10
)

// boundBuffers sets them before listen or connect: an accepted connection has
// its listener's, and the first window already fits.
func boundBuffers(_, _ string, rc syscall.RawConn) error {
	var err error
	if cerr := rc.Control(func(fd uintptr) {
		if err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, recvBuffer); err == nil {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, sendBuffer)
		}
	}); cerr != nil {
		return cerr
	}
	return err
}

// dialer and listener make every socket that carries mail.
var (
	dialer   = net.Dialer{Control: boundBuffers}
	listener = net.ListenConfig{Control: boundBuffers}
)
