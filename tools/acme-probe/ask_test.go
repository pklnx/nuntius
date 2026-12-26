package main

import (
	"bytes"
	"testing"
)

func TestAsk(t *testing.T) {
	question := append([]byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, "\x02mx\x04test\x00\x00\x01\x00\x01"...)
	reply := func(code byte, answers byte, records ...byte) []byte {
		m := bytes.Clone(question)
		m[2], m[3], m[7] = 0x81, 0x80|code, answers
		return append(m, records...)
	}
	cname := append([]byte{0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 3}, "\x01a\x00"...)
	a := append([]byte("\x01a\x00"), 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 192, 0, 2, 7)
	for _, c := range []struct {
		what   string
		packet []byte
		want   string
	}{
		{"an address behind an alias", reply(0, 2, append(cname, a...)...), "NOERROR 192.0.2.7"},
		{"no address", reply(0, 0), "NOERROR"},
		{"refused", reply(5, 0), "REFUSED"},
		{"refused with the header alone", []byte{1, 2, 0x81, 5, 0, 0, 0, 0, 0, 0, 0, 0}, "REFUSED"},
		{"the header alone, not refused", []byte{1, 2, 0x81, 2, 0, 0, 0, 0, 0, 0, 0, 0}, ""},
		{"the header alone, to another question", []byte{1, 3, 0x81, 5, 0, 0, 0, 0, 0, 0, 0, 0}, ""},
		{"failed", reply(2, 0), "SERVFAIL"},
		{"another code", reply(9, 0), "RCODE9"},
		{"cut", reply(0, 1, a[:9]...), ""},
		{"a cut name", reply(0, 1, 40, 'a'), ""},
		{"a question", question, ""},
		{"another question", append(reply(0, 0)[:12], "\x02my\x04test\x00\x00\x01\x00\x01"...), ""},
	} {
		got, err := answer(c.packet, question)
		if got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%s: %q, %v, want %q", c.what, got, err, c.want)
		}
	}
	if err := ask(t.Context(), &bytes.Buffer{}, "127.0.0.1", "a..b", false); err == nil {
		t.Error("a name with an empty label was asked")
	}
}
