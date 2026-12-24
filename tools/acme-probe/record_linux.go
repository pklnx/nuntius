package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

const dummy = "recorder0"

// The markers go to an address that nothing else uses.
var marker = netip.MustParseAddrPort("198.51.100.99:9")

// record adds a dummy interface with the default routes, so that a packet to any
// address leaves the process instead of failing for want of a route, and prints
// each different destination and DNS name once, from every interface. It sends a
// marker packet at the start and at the end. Both must come back through the
// same recording, else it fails.
func record(ctx context.Context, w io.Writer) error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("packet socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100000}); err != nil {
		return err
	}
	if err := addDummy(); err != nil {
		return fmt.Errorf("dummy interface: %w", err)
	}
	seen := map[string]bool{}
	buf := make([]byte, 65536)
	// next records one packet and reports whether it was the marker text.
	next := func(text string) (bool, error) {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		ll, ok := from.(*unix.SockaddrLinklayer)
		if !ok || ll.Pkttype != unix.PACKET_OUTGOING || ll.Protocol != htons(unix.ETH_P_IP) && ll.Protocol != htons(unix.ETH_P_IPV6) {
			return false, nil
		}
		for _, line := range describe(buf[:n]) {
			if line == fmt.Sprintf("OUT udp %s %d", marker.Addr(), marker.Port()) {
				return n > 28 && string(buf[28:n]) == text, nil
			}
			if !seen[line] {
				seen[line] = true
				_, _ = fmt.Fprintln(w, line)
			}
		}
		return false, nil
	}
	mark := func(text string) error {
		c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(marker))
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		if _, err := c.Write([]byte(text)); err != nil {
			return err
		}
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
			if ok, err := next(text); err != nil {
				return err
			} else if ok {
				_, _ = fmt.Fprintln(w, "MARK", text)
				return nil
			}
		}
		return errors.New("the marker " + text + " is not in the recording")
	}
	if err := mark("start"); err != nil {
		return err
	}
	for ctx.Err() == nil {
		if _, err := next(""); err != nil {
			return err
		}
	}
	if err := mark("end"); err != nil {
		return err
	}
	stats, err := unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return err
	}
	if stats.Drops != 0 {
		return fmt.Errorf("%d packets are missing in the recording", stats.Drops)
	}
	_, _ = fmt.Fprintln(w, "COMPLETE")
	return nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// netlink attribute with its padding.
func attr(kind uint16, value []byte) []byte {
	b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(value))) //nolint:gosec // short values
	b = append(binary.NativeEndian.AppendUint16(b, kind), value...)
	return append(b, make([]byte, (4-len(b)%4)%4)...)
}

func addDummy() error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	send := func(what string, kind uint16, body ...byte) error {
		m := binary.NativeEndian.AppendUint32(nil, uint32(16+len(body))) //nolint:gosec // short messages
		m = binary.NativeEndian.AppendUint16(m, kind)
		m = binary.NativeEndian.AppendUint16(m, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL)
		m = append(append(m, make([]byte, 8)...), body...)
		if err := unix.Sendto(fd, m, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		answer := make([]byte, 4096)
		n, _, err := unix.Recvfrom(fd, answer, 0)
		if err != nil || n < 20 {
			return fmt.Errorf("%s: no answer: %w", what, err)
		}
		// A namespace that outlived the previous recorder still has all of it.
		errno := unix.Errno(-int32(binary.NativeEndian.Uint32(answer[16:]))) //nolint:gosec // a negative errno
		if errno != 0 && errno != unix.EEXIST {
			return fmt.Errorf("%s: %w", what, errno)
		}
		return nil
	}
	up := binary.NativeEndian.AppendUint32(make([]byte, 8), unix.IFF_UP)
	up = binary.NativeEndian.AppendUint32(up, unix.IFF_UP)
	link := append(up, attr(unix.IFLA_IFNAME, append([]byte(dummy), 0))...)
	link = append(link, attr(unix.IFLA_LINKINFO, attr(unix.IFLA_INFO_KIND, []byte("dummy")))...)
	if err := send("create", unix.RTM_NEWLINK, link...); err != nil {
		return err
	}
	ifi, err := net.InterfaceByName(dummy)
	if err != nil {
		return err
	}
	index := binary.NativeEndian.AppendUint32(nil, uint32(ifi.Index)) //nolint:gosec // an interface index
	for _, a := range []struct {
		family, bits byte
		address      string
	}{{unix.AF_INET, 32, "198.51.100.1"}, {unix.AF_INET6, 128, "2001:db8:98::1"}} {
		ip := netip.MustParseAddr(a.address).AsSlice()
		body := append([]byte{a.family, a.bits, unix.IFA_F_NODAD, unix.RT_SCOPE_UNIVERSE}, index...)
		body = append(body, attr(unix.IFA_LOCAL, ip)...)
		body = append(body, attr(unix.IFA_ADDRESS, ip)...)
		if err := send("address "+a.address, unix.RTM_NEWADDR, body...); err != nil {
			return err
		}
		scope := byte(unix.RT_SCOPE_LINK)
		if a.family == unix.AF_INET6 {
			scope = unix.RT_SCOPE_UNIVERSE
		}
		route := append([]byte{a.family, 0, 0, 0, unix.RT_TABLE_MAIN, unix.RTPROT_STATIC, scope, unix.RTN_UNICAST, 0, 0, 0, 0}, attr(unix.RTA_OIF, index)...)
		if err := send("default route of "+a.address, unix.RTM_NEWROUTE, route...); err != nil {
			return err
		}
	}
	return nil
}
