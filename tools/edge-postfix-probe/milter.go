package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
)

func there(file string) bool {
	_, err := os.Stat(file)
	return err == nil
}

// milter stands in for the edge gate and the filter behind it (Sendmail's milter
// protocol, version 6: a length of four bytes, a letter for the command, its data).
// It takes every mail and prints "mail" for it. With /tmp/mark it adds the mark of
// doubtful mail, with /tmp/stay the one of mail that may not be forwarded, with /tmp/virus it refuses the mail, and with /tmp/silent it never
// answers, as the edge gate while it looks for a filter gate.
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
		if there("/tmp/silent") {
			_, _ = io.Copy(io.Discard, r)
			return
		}
		switch packet[0] {
		case 'O': // options: version 6, may add header fields, wants every step
			say('O', "\x00\x00\x00\x06\x00\x00\x00\x01\x00\x00\x00\x00")
		case 'D', 'A': // macros and an abort have no answer
		case 'Q':
			return
		case 'E': // the end of the mail
			fmt.Println("mail")
			if there("/tmp/virus") {
				say('y', "554 5.7.1 this mail contains a virus\x00")
				continue
			}
			if there("/tmp/mark") {
				say('h', "X-Nuntius-Junk\x00yes\x00")
			}
			if there("/tmp/stay") {
				say('h', "X-Nuntius-Stay\x00own address not confirmed\x00")
			}
			say('c', "")
		default:
			say('c', "")
		}
	}
}
