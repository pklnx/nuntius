package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// dns stands in for edge-unbound. zone is a JSON object: "name TYPE" with the types MX,
// NS, A, AAAA and TXT, and a list of names, addresses or short texts for each. A name with "fail" gets no
// useful answer (SERVFAIL), and one that is not there does not exist. It prints
// "asked <name>" for each question.
func dns(ctx context.Context, address, zone string) error {
	records := map[string][]string{}
	if err := json.Unmarshal([]byte(zone), &records); err != nil {
		return err
	}
	c, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", address)
	if err != nil {
		return err
	}
	packet := make([]byte, 1500)
	for {
		n, client, err := c.ReadFrom(packet)
		if err != nil {
			return err
		}
		if answer := dnsAnswer(packet[:n], records); answer != nil {
			_, _ = c.WriteTo(answer, client)
		}
	}
}

func dnsName(name string) (out []byte) {
	for label := range strings.SplitSeq(name, ".") {
		out = append(append(out, byte(len(label))), label...) // #nosec G115 -- the test's own names
	}
	return append(out, 0)
}

func dnsAnswer(q []byte, records map[string][]string) []byte {
	// The question: labels with their lengths, a type and a class.
	var labels []string
	i := 12
	for i < len(q) && q[i] != 0 && i+1+int(q[i]) < len(q) {
		labels = append(labels, string(q[i+1:i+1+int(q[i])]))
		i += 1 + int(q[i])
	}
	if len(q) < i+5 {
		return nil
	}
	name := strings.ToLower(strings.Join(labels, "."))
	number := binary.BigEndian.Uint16(q[i+1:])
	fmt.Println("asked", name)

	const noError, serverFailure, noSuchName = 0, 2, 3
	result, answers, count := noSuchName, []byte(nil), uint16(0)
	for key, values := range records {
		of, kind, _ := strings.Cut(key, " ")
		if of != name {
			continue
		}
		if kind == "fail" {
			result = serverFailure
			break
		}
		result = noError
		if map[string]uint16{"A": 1, "NS": 2, "MX": 15, "TXT": 16, "AAAA": 28}[kind] != number {
			continue
		}
		for _, value := range values {
			var data []byte
			switch kind {
			case "MX":
				data = append([]byte{0, 10}, dnsName(value)...)
			case "NS":
				data = dnsName(value)
			case "TXT":
				data = append([]byte{byte(len(value))}, value...) // #nosec G115 -- the test's own texts
			default:
				data = netip.MustParseAddr(value).AsSlice()
			}
			answers = append(answers, 0xc0, 12) // the name of the question
			answers = binary.BigEndian.AppendUint16(answers, number)
			answers = append(answers, 0, 1, 0, 0, 0, 1)                         // class IN, for one second
			answers = binary.BigEndian.AppendUint16(answers, uint16(len(data))) // #nosec G115 -- a name or an address
			answers = append(answers, data...)
			count++
		}
	}
	out := append([]byte{q[0], q[1], 0x81, 0x80 | byte(result), 0, 1}, byte(count>>8), byte(count), 0, 0, 0, 0)
	return append(append(out, q[12:i+5]...), answers...)
}
