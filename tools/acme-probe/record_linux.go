package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const dummy = "recorder0"

// The markers go to an address that nothing else uses.
var marker = netip.MustParseAddrPort("198.51.100.99:9")

// recorder is a packet socket that prints each different line once.
type recorder struct {
	fd   int
	w    io.Writer
	seen map[string]bool
	buf  []byte
}

func newRecorder(w io.Writer) (*recorder, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100000}); err != nil {
		return nil, errors.Join(err, unix.Close(fd))
	}
	return &recorder{fd: fd, w: w, seen: map[string]bool{}, buf: make([]byte, 65536)}, nil
}

func (r *recorder) close() { _ = unix.Close(r.fd) }

// packet waits a moment for the next IP packet, one that leaves this namespace
// or one that comes in; nil if there was none.
func (r *recorder) packet(leaving bool) ([]byte, error) {
	n, from, err := unix.Recvfrom(r.fd, r.buf, 0)
	if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ll, ok := from.(*unix.SockaddrLinklayer)
	if !ok || (ll.Pkttype == unix.PACKET_OUTGOING) != leaving || ll.Protocol != htons(unix.ETH_P_IP) && ll.Protocol != htons(unix.ETH_P_IPV6) {
		return nil, nil
	}
	return r.buf[:n], nil
}

func (r *recorder) print(line string) {
	if !r.seen[line] {
		r.seen[line] = true
		_, _ = fmt.Fprintln(r.w, line)
	}
}

// complete fails if the kernel had to drop packets.
func (r *recorder) complete() error {
	stats, err := unix.GetsockoptTpacketStats(r.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return err
	}
	if stats.Drops != 0 {
		return fmt.Errorf("%d packets are missing in the recording", stats.Drops)
	}
	_, _ = fmt.Fprintln(r.w, "COMPLETE")
	return nil
}

// isMarker reports whether a described packet went to the marker address, and
// markerText what it says.
func isMarker(line string) bool {
	return strings.HasSuffix(line, fmt.Sprintf(" udp %s %d", marker.Addr(), marker.Port()))
}

func markerText(p []byte) string { return string(p[min(28, len(p)):]) }

// record prints each different destination and DNS name once, from every
// interface of its network namespace. With routes it first adds a dummy interface
// with the default routes, so that a packet to any address leaves the process
// instead of failing for want of a route. It sends a marker packet at the start and
// at the end. Both must come back through the same recording, else it fails.
func record(ctx context.Context, w io.Writer, routes bool) error {
	r, err := newRecorder(w)
	if err != nil {
		return err
	}
	defer r.close()
	if routes {
		if err := addDummy(); err != nil {
			return fmt.Errorf("dummy interface: %w", err)
		}
	}
	// next records one packet and reports whether it was the marker text.
	next := func(text string) (bool, error) {
		p, err := r.packet(true)
		if p == nil {
			return false, err
		}
		for _, line := range describe(p) {
			if isMarker(line) {
				return markerText(p) == text, nil
			}
			r.print(line)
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
	return r.complete()
}

// recordBridge records on the host's side of a Docker bridge what its members
// send, to anywhere: also to each other, because the bridge is promiscuous. Each
// line begins with the member's address. The markers come from the members, and it
// prints them as MARK <text> <address>.
func recordBridge(ctx context.Context, w io.Writer, bridge string) error {
	ifi, err := net.InterfaceByName(bridge)
	if err != nil {
		return err
	}
	r, err := newRecorder(w)
	if err != nil {
		return err
	}
	defer r.close()
	if err := unix.Bind(r.fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
		return fmt.Errorf("bind to %s: %w", bridge, err)
	}
	if err := unix.SetsockoptPacketMreq(r.fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &unix.PacketMreq{Ifindex: int32(ifi.Index), Type: unix.PACKET_MR_PROMISC}); err != nil { //nolint:gosec // an interface index
		return fmt.Errorf("listen to all of %s: %w", bridge, err)
	}
	_, _ = fmt.Fprintln(w, "READY")
	for ctx.Err() == nil {
		p, err := r.packet(false)
		if err != nil {
			return err
		}
		if p == nil {
			continue
		}
		for _, line := range describeFrom(p) {
			if text := markerText(p); isMarker(line) && (text == "start" || text == "end") {
				line = "MARK " + text + " " + strings.Fields(line)[0]
			}
			r.print(line)
		}
	}
	return r.complete()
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
