package dovecotapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// Session is one row of `who` with separate connections. Stock 2.4.5 has the
// columns username, service, pid, ip and dest_ip and no connection GUID
// (dovecot-reload.md, M4); store LMTP rows have no ip.
type Session struct {
	Username string
	Service  string
	PID      int
	IP       netip.Addr
	DestIP   netip.Addr
}

// Who lists the sessions. An answer above the role's row cap or MaxWhoBody is
// ErrTooLarge (a who answer above the cap); part 4 defines what it means.
func (c *Client) Who(ctx context.Context) ([]Session, error) {
	data, err := c.Call(ctx, "who", map[string]any{"separateConnections": true}, MaxWhoBody)
	if err != nil {
		return nil, err
	}
	return parseWho(data, c.maxRows)
}

func parseWho(data json.RawMessage, maxRows int) ([]Session, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return nil, ErrProtocol
	}
	var out []Session
	for dec.More() {
		if len(out) == maxRows {
			return nil, ErrTooLarge
		}
		var row map[string]string
		if err := dec.Decode(&row); err != nil {
			return nil, ErrProtocol
		}
		s, ok := session(row)
		if !ok {
			return nil, ErrProtocol
		}
		out = append(out, s)
	}
	if t, err := dec.Token(); err != nil || t != json.Delim(']') {
		return nil, ErrProtocol
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrProtocol
	}
	return out, nil
}

// session accepts exactly the stock columns: username, service and pid
// required, ip and dest_ip optional and empty or an address.
func session(row map[string]string) (Session, bool) {
	var s Session
	for k := range row {
		switch k {
		case "username", "service", "pid", "ip", "dest_ip":
		default:
			return s, false
		}
	}
	s.Username, s.Service = row["username"], row["service"]
	if !printable(s.Username, 320) || s.Username == "" || !printable(s.Service, 32) || s.Service == "" || strings.ContainsAny(s.Service, " /") {
		return s, false
	}
	pid, err := strconv.Atoi(row["pid"])
	if err != nil || pid <= 0 || strconv.Itoa(pid) != row["pid"] {
		return s, false
	}
	s.PID = pid
	for _, f := range []struct {
		raw string
		out *netip.Addr
	}{{row["ip"], &s.IP}, {row["dest_ip"], &s.DestIP}} {
		if f.raw == "" {
			continue
		}
		a, err := netip.ParseAddr(f.raw)
		if err != nil || a.Zone() != "" {
			return s, false
		}
		*f.out = a
	}
	return s, true
}

func printable(s string, limit int) bool {
	if len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// ProxyKick ends proxied sessions in every generation (M4) and returns
// Dovecot's count. With both arguments it ends the sessions of the given exact
// usernames from ip only: Dovecot ORs the users and ANDs the one address
// (pklnx/nuntius#40, measured). With the zero ip it ends every session of the
// users; without users, every session from ip. The address goes out as `who`
// gave it, with the full prefix length, and is never unmapped: an IPv4-mapped
// address matches only itself. A name with a mask character (*, ?) or outside
// printable ASCII is refused before any I/O; the caller validates names
// against the canonical address grammar first (plan, design 9). A store client
// refuses before any I/O: stores never kick and their allowlist has no
// proxyKick (maintainer, Q1 (c)).
func (c *Client) ProxyKick(ctx context.Context, users []string, ip netip.Addr) (int, error) {
	if c.role != Edge || len(users) > MaxKickBatch || (len(users) == 0 && !ip.IsValid()) || ip.Zone() != "" {
		return 0, ErrInvalid
	}
	mask := make([]string, 0, len(users)+1)
	for _, u := range users {
		// A name that is itself an address or a prefix would be read as one.
		if u == "" || !printable(u, 320) || strings.ContainsAny(u, "*?%\\\"'") {
			return 0, ErrInvalid
		}
		if _, err := netip.ParseAddr(u); err == nil {
			return 0, ErrInvalid
		}
		if _, err := netip.ParsePrefix(u); err == nil {
			return 0, ErrInvalid
		}
		mask = append(mask, u)
	}
	if ip.IsValid() {
		mask = append(mask, ip.String()+"/"+strconv.Itoa(ip.BitLen()))
	}
	data, err := c.Call(ctx, "proxyKick", map[string]any{"mask": mask}, MaxBody)
	if err != nil {
		return 0, err
	}
	var rows []map[string]string
	if json.Unmarshal(data, &rows) != nil || len(rows) != 1 || len(rows[0]) != 1 {
		return 0, ErrProtocol
	}
	n, err := strconv.Atoi(rows[0]["count"])
	if err != nil || n < 0 || strconv.Itoa(n) != rows[0]["count"] {
		return 0, ErrProtocol
	}
	return n, nil
}
