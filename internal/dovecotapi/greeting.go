package dovecotapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"time"
)

// GreetingTimeout bounds one marker probe.
const GreetingTimeout = 5 * time.Second

// maxGreeting bounds the greeting line, capability list included.
const maxGreeting = 1024

// ErrNotYet is a greeting that does not carry the marker yet: Dovecot's
// "Waiting for authentication process" greeting (plan, design 1).
var ErrNotYet = errors.New("dovecot greeting not ready")

// Greeting is the marker T and the per-start token S of a new IMAP connection
// on the role's private plain listener: "Nuntius ready <T> <S>".
type Greeting struct {
	Marker string
	Start  string
}

// ProbeGreeting dials one new IMAP connection, reads its bounded greeting
// line, sends LOGOUT and closes it. A greeting other than the marker or the
// waiting text is ErrProtocol; the caller compares T with the pointer.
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
	_, _ = conn.Write([]byte("k LOGOUT\r\n"))
	return g, err
}

// parseGreeting reads "* OK [CAPABILITY …] Nuntius ready <T> <S>\r\n"; the
// capability code is optional.
func parseGreeting(line []byte) (Greeting, error) {
	text, ok := bytes.CutSuffix(line, []byte("\r\n"))
	if !ok {
		return Greeting{}, ErrProtocol
	}
	text, ok = bytes.CutPrefix(text, []byte("* OK "))
	if !ok {
		return Greeting{}, ErrProtocol
	}
	if rest, ok := bytes.CutPrefix(text, []byte("[")); ok {
		i := bytes.IndexByte(rest, ']')
		if i < 0 || !bytes.HasPrefix(rest, []byte("CAPABILITY ")) {
			return Greeting{}, ErrProtocol
		}
		text = bytes.TrimPrefix(rest[i+1:], []byte(" "))
	}
	if bytes.HasPrefix(text, []byte("Waiting for authentication process")) {
		return Greeting{}, ErrNotYet
	}
	fields := bytes.Split(text, []byte(" "))
	if len(fields) != 4 || string(fields[0]) != "Nuntius" || string(fields[1]) != "ready" || !hex16(fields[2]) || !hex16(fields[3]) {
		return Greeting{}, ErrProtocol
	}
	return Greeting{Marker: string(fields[2]), Start: string(fields[3])}, nil
}

func hex16(b []byte) bool {
	d, err := hex.DecodeString(string(b))
	return err == nil && len(d) == 16 && hex.EncodeToString(d) == string(b)
}
