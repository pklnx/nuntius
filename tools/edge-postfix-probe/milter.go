package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
)

// milter stands in for the filter: it takes every mail and adds the mark of
// doubtful mail at its end (Sendmail's milter protocol, version 6: a length of
// four bytes, a letter for the command, its data).
func milter(ctx context.Context, address string) error {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		return err
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer func() { _ = c.Close() }()
			milterSession(c)
		}()
	}
}

func milterSession(c io.ReadWriter) {
	r := bufio.NewReader(c)
	say := func(command byte, data string) {
		out := binary.BigEndian.AppendUint32(nil, uint32(len(data)+1)) // #nosec G115 -- a few bytes
		_, _ = c.Write(append(append(out, command), data...))
	}
	for {
		var size uint32
		if binary.Read(r, binary.BigEndian, &size) != nil || size == 0 || size > 1<<20 {
			return
		}
		packet := make([]byte, size)
		if _, err := io.ReadFull(r, packet); err != nil {
			return
		}
		switch packet[0] {
		case 'O': // options: version 6, may add header fields, wants every step
			say('O', "\x00\x00\x00\x06\x00\x00\x00\x01\x00\x00\x00\x00")
		case 'D', 'A': // macros and an abort have no answer
		case 'Q':
			return
		case 'E': // the end of the mail
			say('h', "X-Nuntius-Junk\x00yes\x00")
			say('c', "")
		default:
			say('c', "")
		}
	}
}
