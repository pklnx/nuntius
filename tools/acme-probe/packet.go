package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// describe says where an outgoing IP packet goes, "" for what no record needs:
// the later packets of a TCP connection, and the neighbour messages of IPv6. For
// a DNS question it adds the name.
func describe(p []byte) []string {
	var dst netip.Addr
	var proto byte
	var body []byte
	switch {
	case len(p) >= 20 && p[0]>>4 == 4 && len(p) >= int(p[0]&15)*4:
		dst, proto, body = netip.AddrFrom4([4]byte(p[16:20])), p[9], p[int(p[0]&15)*4:]
	case len(p) >= 40 && p[0]>>4 == 6:
		dst, proto, body = netip.AddrFrom16([16]byte(p[24:40])), p[6], p[40:]
		if proto == 0 && len(body) >= 8 && len(body) >= 8+int(body[1])*8 {
			// Hop-by-hop options, as in multicast listener reports.
			proto, body = body[0], body[8+int(body[1])*8:]
		}
	default:
		return []string{"OUT unreadable"}
	}
	switch {
	case proto == 6 && len(body) >= 20:
		const syn, ack = 2, 16
		if body[13]&(syn|ack) != syn {
			return nil
		}
		return []string{fmt.Sprintf("OUT tcp %s %d", dst, binary.BigEndian.Uint16(body[2:]))}
	case proto == 17 && len(body) >= 8:
		from, to := binary.BigEndian.Uint16(body), binary.BigEndian.Uint16(body[2:])
		if from == 53 {
			return []string{fmt.Sprintf("OUT dns-answer %s", dst)}
		}
		out := []string{fmt.Sprintf("OUT udp %s %d", dst, to)}
		if to == 53 {
			out = append(out, "DNS "+question(body[8:]))
		}
		return out
	case proto == 58 && len(body) >= 1 && body[0] >= 130 && body[0] <= 143:
		return nil
	case proto == 1 && len(body) >= 1 && (body[0] == 3 || body[0] == 11 || body[0] == 12), proto == 58 && len(body) >= 1 && body[0] >= 1 && body[0] <= 4:
		// The kernel's answer to a packet that nobody takes, as a DNS answer after
		// the socket is closed. It goes to the sender of that packet.
		return []string{fmt.Sprintf("OUT icmp-error %s", dst)}
	}
	return []string{fmt.Sprintf("OUT protocol %d %s", proto, dst)}
}

// describeFrom is describe for packets of more than one sender, as on a bridge:
// each line begins with the source address instead of OUT.
func describeFrom(p []byte) []string {
	lines := describe(p)
	src := "unreadable"
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		src = netip.AddrFrom4([4]byte(p[12:16])).String()
	case len(p) >= 40 && p[0]>>4 == 6:
		src = netip.AddrFrom16([16]byte(p[8:24])).String()
	}
	for i, line := range lines {
		lines[i] = src + " " + strings.TrimPrefix(line, "OUT ")
	}
	return lines
}

// question is the lower-case name of the first question of a DNS message.
func question(m []byte) string {
	if len(m) < 13 {
		return "unreadable"
	}
	var b strings.Builder
	for m = m[12:]; ; {
		n := int(m[0])
		if n == 0 {
			break
		}
		if n > 63 || len(m) < n+2 {
			return "unreadable"
		}
		b.Write(m[1 : n+1])
		b.WriteByte('.')
		m = m[n+1:]
	}
	if b.Len() == 0 {
		return "."
	}
	return fmt.Sprintf("%q", strings.ToLower(b.String()))[1 : b.Len()+1]
}
