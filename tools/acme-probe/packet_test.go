package main

import (
	"slices"
	"testing"
)

func TestDescribe(t *testing.T) {
	v4 := func(proto byte, body ...byte) []byte {
		h := make([]byte, 20)
		h[0], h[9] = 0x45, proto
		copy(h[16:], []byte{192, 0, 2, 7})
		return append(h, body...)
	}
	v6 := func(next byte, body ...byte) []byte {
		h := make([]byte, 40)
		h[0], h[6], h[24], h[25], h[39] = 0x60, next, 0x20, 0x01, 9
		return append(h, body...)
	}
	tcp := func(flags byte) []byte { b := make([]byte, 20); b[2], b[3], b[13] = 1, 187, flags; return b }
	udp := func(from, to byte, body ...byte) []byte { return append([]byte{0, from, 0, to, 0, 0, 0, 0}, body...) }
	name := append(make([]byte, 12), 2, 'M', 'x', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1)
	for _, c := range []struct {
		what   string
		packet []byte
		want   []string
	}{
		{"a new connection", v4(6, tcp(2)...), []string{"OUT tcp 192.0.2.7 443"}},
		{"its answer", v4(6, tcp(18)...), nil},
		{"its data", v4(6, tcp(16)...), nil},
		{"IPv6", v6(6, tcp(2)...), []string{"OUT tcp 2001::9 443"}},
		{"a DNS question", v4(17, udp(99, 53, name...)...), []string{"OUT udp 192.0.2.7 53", "DNS mx.test."}},
		{"the root", v4(17, udp(99, 53, append(make([]byte, 12), 0, 0, 2, 0, 1)...)...), []string{"OUT udp 192.0.2.7 53", "DNS ."}},
		{"a damaged question", v4(17, udp(99, 53, append(make([]byte, 12), 9, 1)...)...), []string{"OUT udp 192.0.2.7 53", "DNS unreadable"}},
		{"a DNS answer", v4(17, udp(53, 99)...), []string{"OUT dns-answer 192.0.2.7"}},
		{"ping", v4(1, 8), []string{"OUT protocol 1 192.0.2.7"}},
		{"a closed port", v4(1, 3), []string{"OUT icmp-error 192.0.2.7"}},
		{"a closed port over IPv6", v6(58, 1), []string{"OUT icmp-error 2001::9"}},
		{"a redirect", v4(1, 5), []string{"OUT protocol 1 192.0.2.7"}},
		{"a neighbour message", v6(58, 135), nil},
		{"a listener report", v6(0, append([]byte{58, 0, 0, 0, 0, 0, 0, 0}, 143)...), nil},
		{"ping over IPv6", v6(58, 128), []string{"OUT protocol 58 2001::9"}},
		{"nothing readable", []byte{1}, []string{"OUT unreadable"}},
	} {
		if got := describe(c.packet); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

func TestDescribeFrom(t *testing.T) {
	v4 := make([]byte, 28)
	v4[0], v4[9], v4[23] = 0x45, 17, 53
	copy(v4[12:], []byte{192, 0, 2, 1, 192, 0, 2, 7})
	v4 = append(append(v4, make([]byte, 12)...), 1, 'M', 0, 0, 1, 0, 1)
	v6 := make([]byte, 60)
	v6[0], v6[6], v6[8], v6[23], v6[24], v6[39], v6[43], v6[53] = 0x60, 6, 0x20, 1, 0x20, 9, 25, 2
	for _, c := range []struct {
		packet []byte
		want   []string
	}{
		{v4, []string{"192.0.2.1 udp 192.0.2.7 53", "192.0.2.1 DNS m."}},
		{v6, []string{"2000::1 tcp 2000::9 25"}},
		{[]byte{1}, []string{"unreadable unreadable"}},
	} {
		if got := describeFrom(c.packet); !slices.Equal(got, c.want) {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
}
