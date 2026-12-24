package dovecotapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net"
	"time"
)

// GreetingTimeout bounds one marker probe.
const GreetingTimeout = 5 * time.Second

// maxGreeting bounds the greeting line.
const maxGreeting = 1024

// Greeting is the marker T and the per-start token S of a new LMTP connection
// on the role's private listener: "220 <host> Nuntius ready <T> <S>". LMTP and
// not IMAP: a compromised login process holds the IMAP listener and could
// answer any T and S there, but the LMTP listener belongs to the lmtp service,
// which runs under another uid on the edge (pklnx/nuntius#44).
type Greeting struct {
	Marker string
	Start  string
}

// ProbeGreeting dials one new LMTP connection, reads its bounded greeting
// line, sends QUIT and closes it. A greeting without the marker (Dovecot
// without nuntius.conf) is ErrProtocol; the caller compares T with the pointer.
func ProbeGreeting(ctx context.Context, dial func(context.Context) (net.Conn, error)) (Greeting, error) {
	ctx, cancel := context.WithTimeout(ctx, GreetingTimeout)
	defer cancel()
	conn, err := dial(ctx)
	if err != nil {
		return Greeting{}, ErrUnavailable
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	line, err := bufio.NewReaderSize(io.LimitReader(conn, maxGreeting), maxGreeting).ReadSlice('\n')
	if err != nil {
		return Greeting{}, ErrUnavailable
	}
	g, err := parseGreeting(line)
	_, _ = conn.Write([]byte("QUIT\r\n"))
	return g, err
}

// parseGreeting reads "220 <host> Nuntius ready <T> <S>\r\n" and nothing else.
func parseGreeting(line []byte) (Greeting, error) {
	text, ok := bytes.CutSuffix(line, []byte("\r\n"))
	if !ok {
		return Greeting{}, ErrProtocol
	}
	fields := bytes.Split(text, []byte(" "))
	if len(fields) != 6 || string(fields[0]) != "220" || len(fields[1]) == 0 || string(fields[2]) != "Nuntius" ||
		string(fields[3]) != "ready" || !hex16(fields[4]) || !hex16(fields[5]) {
		return Greeting{}, ErrProtocol
	}
	return Greeting{Marker: string(fields[4]), Start: string(fields[5])}, nil
}

func hex16(b []byte) bool {
	d, err := hex.DecodeString(string(b))
	return err == nil && len(d) == 16 && hex.EncodeToString(d) == string(b)
}
