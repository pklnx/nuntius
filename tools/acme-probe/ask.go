package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// ask sends one question to the resolver and prints its verdict and addresses:
// Go's own resolver does not tell REFUSED from SERVFAIL.
func ask(ctx context.Context, w io.Writer, resolver, name string, v6 bool) error {
	c, err := (&net.Dialer{}).DialContext(ctx, "udp", net.JoinHostPort(resolver, "53"))
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	kind := byte(typeA)
	if v6 {
		kind = typeAAAA
	}
	// One question, recursion desired.
	q := []byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for label := range strings.SplitSeq(strings.TrimSuffix(name, "."), ".") {
		if label == "" || len(label) > 63 {
			return errors.New("not a DNS name: " + name)
		}
		q = append(append(q, byte(len(label))), label...) //nolint:gosec // at most 63
	}
	q = append(q, 0, 0, kind, 0, 1)
	if _, err := c.Write(q); err != nil {
		return err
	}
	if err := c.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	buf := make([]byte, 65536)
	n, err := c.Read(buf)
	if err != nil {
		return err
	}
	verdict, err := answer(buf[:n], q)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, verdict)
	return err
}

const (
	typeA    = 1
	typeAAAA = 28
)

// answer reads the answer to the question q: the code, then every address.
func answer(m, q []byte) (string, error) {
	bad := errors.New("unreadable answer")
	// Unbound refuses a client that is not in its list with the header alone.
	if len(m) == 12 && bytes.Equal(m[:2], q[:2]) && m[2]&0x80 != 0 && m[3]&15 == 5 && bytes.Equal(m[4:], make([]byte, 8)) {
		return "REFUSED", nil
	}
	if len(m) < len(q) || !bytes.Equal(m[:2], q[:2]) || m[2]&0x80 == 0 || !bytes.Equal(m[12:len(q)], q[12:]) {
		return "", bad
	}
	out := fmt.Sprintf("RCODE%d", m[3]&15)
	if name, ok := map[byte]string{0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}[m[3]&15]; ok {
		out = name
	}
	records, m := binary.BigEndian.Uint16(m[6:]), m[len(q):]
	for range records {
		// The owner's name: labels up to the root or a pointer.
		for len(m) > 0 && m[0] != 0 && m[0] < 0xc0 {
			if len(m) <= int(m[0]) {
				return "", bad
			}
			m = m[int(m[0])+1:]
		}
		skip := 1
		if len(m) > 0 && m[0] >= 0xc0 {
			skip = 2
		}
		if len(m) < skip+10 {
			return "", bad
		}
		m = m[skip:]
		kind, size := binary.BigEndian.Uint16(m), int(binary.BigEndian.Uint16(m[8:]))
		if len(m) < 10+size {
			return "", bad
		}
		if kind == typeA || kind == typeAAAA {
			a, ok := netip.AddrFromSlice(m[10 : 10+size])
			if !ok {
				return "", bad
			}
			out += " " + a.String()
		}
		m = m[10+size:]
	}
	return out, nil
}
