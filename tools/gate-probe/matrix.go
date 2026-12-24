package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

type endpoint struct{ Network, Protocol, Address string }

func parseMatrix(raw []byte) ([]endpoint, error) {
	var rows []endpoint
	if e := json.Unmarshal(raw, &rows); e != nil {
		return nil, e
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("empty matrix")
	}
	for _, r := range rows {
		h, _, e := net.SplitHostPort(r.Address)
		if e != nil || net.ParseIP(h) == nil || (r.Protocol != "tcp" && r.Protocol != "udp") || r.Network == "" {
			return nil, fmt.Errorf("invalid matrix endpoint")
		}
	}
	return rows, nil
}

// matrixTimeout bounds one check. The kernel repeats a lost ARP request or SYN
// after 1 s, so an endpoint that must answer gets the time for a second and a
// third packet. One that must not answer has the 1 s of every other check.
func matrixTimeout(want bool) time.Duration {
	if want {
		return 5 * time.Second
	}
	return time.Second
}

func reachable(ctx context.Context, r endpoint, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	c, e := d.DialContext(ctx, r.Protocol, r.Address)
	if e != nil {
		return false
	}
	defer c.Close()
	if r.Protocol == "tcp" {
		return true
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	// A real DNS reply, not UDP's connectionless Dial success.
	query := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 6, 'h', 'e', 'a', 'l', 't', 'h', 7, 'n', 'u', 'n', 't', 'i', 'u', 's', 7, 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0, 0, 1, 0, 1}
	if _, e = c.Write(query); e != nil {
		return false
	}
	var b [512]byte
	n, e := c.Read(b[:])
	return e == nil && n >= 12 && b[0] == 0x12 && b[1] == 0x34 && b[2]&0x80 != 0
}
func networkMatrix(ctx context.Context, s settings) error {
	raw, e := os.ReadFile(s.matrix)
	if e != nil {
		return e
	}
	rows, e := parseMatrix(raw)
	if e != nil {
		return e
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 12)
	results := make(chan error, len(rows))
	for _, r := range rows {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			want := r.Network == s.network
			got := reachable(ctx, r, matrixTimeout(want))
			fmt.Printf("network=%s listener=%s/%s owner=%s reachable=%t want=%t\n", s.network, r.Protocol, r.Address, r.Network, got, want)
			if got != want {
				results <- fmt.Errorf("%s reaches %s/%s: %t, want %t", s.network, r.Protocol, r.Address, got, want)
			}
		})
	}
	wg.Wait()
	close(results)
	for e := range results {
		return e
	}
	return nil
}
