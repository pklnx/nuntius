package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// EgressFileName is the edge gate's store routes and its way to the filter
// (encrypt.go) in its material directory (G8). The agent (#98) writes it by write-and-rename before
// "generation".
const EgressFileName = "egress.json"

const (
	// MaxEgressFile bounds the file (G8, as C12's reads): all routes, and the
	// certificate for the filter with the largest list.
	MaxEgressFile = 128 << 10
	// maxRoutes bounds the listeners in it.
	maxRoutes = 256
	// maxFilters bounds the filter gates, as in the edge's replica.
	maxFilters = 8
)

// Route is one store route of the edge gate: a port of a store's block
// on the edge-private addresses, passed through to that store gate's
// ingress port on the mesh (G3, G8).
type Route struct {
	Port   uint16
	Remote netip.AddrPort
	// Store names the store gate, for logs only.
	Store string
}

type egressFile struct {
	Version   int           `json:"version"`
	Listeners []egressEntry `json:"listeners"`
	// Filter is judged alone (parseFilter): only version 2 has it.
	Filter json.RawMessage `json:"filter,omitempty"`
}

// FilterGate is a filter gate in egress.json.
type FilterGate struct {
	Name   string
	Remote netip.AddrPort
}

type egressEntry struct {
	Port   int    `json:"port"`
	Remote string `json:"remote"`
	Store  string `json:"store"`
}

// storeName is what a route's store field may hold: a DNS name, so a log
// line never carries anything else.
var storeName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

// readEgressFile reads and checks dir's egress.json (G8, V6). It never
// follows a symlink, never blocks on a FIFO, reads at most 128 KiB, and no
// error quotes the file: a refusal names the listener by its index and
// the rule it breaks. The filter part comes back unchecked: nil when there is no
// filter.
func readEgressFile(dir string, meshNet []netip.Prefix) ([]Route, json.RawMessage, error) {
	raw, err := readBounded(filepath.Join(dir, EgressFileName), MaxEgressFile)
	if err != nil {
		return nil, nil, err
	}
	return parseEgress(raw, meshNet)
}

func parseEgress(raw []byte, meshNet []netip.Prefix) ([]Route, json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f egressFile
	if err := dec.Decode(&f); err != nil {
		return nil, nil, fmt.Errorf("%s: %s", EgressFileName, jsonClass(err))
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, nil, fmt.Errorf("%s: data after the object", EgressFileName)
	}
	if f.Version != 1 && f.Version != 2 {
		return nil, nil, fmt.Errorf("%s: version must be 1 or 2", EgressFileName)
	}
	if f.Version == 1 && f.Filter != nil {
		return nil, nil, fmt.Errorf("%s: version 1 has no filter", EgressFileName)
	}
	if len(f.Listeners) > maxRoutes {
		return nil, nil, fmt.Errorf("%s: more than %d listeners", EgressFileName, maxRoutes)
	}
	seen := map[int]bool{}
	routes := make([]Route, 0, len(f.Listeners))
	for i, e := range f.Listeners {
		bad := func(why string) error { return fmt.Errorf("%s: listener %d: %s", EgressFileName, i, why) }
		if e.Port < RouteBase || e.Port > RouteLast {
			return nil, nil, bad(fmt.Sprintf("the port is outside %d-%d", RouteBase, RouteLast))
		}
		if seen[e.Port] {
			return nil, nil, bad("the port is a duplicate")
		}
		seen[e.Port] = true
		offset := (e.Port - RouteBase) % 4
		if offset >= len(routeRemotePort) {
			return nil, nil, bad("the port is offset 3 of its block, reserved until 0.4.0")
		}
		remote, err := netip.ParseAddrPort(e.Remote)
		if err != nil || remote.Addr().Zone() != "" {
			return nil, nil, bad("the remote is not an IP address and port")
		}
		remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
		if !inPrefixes(remote.Addr(), meshNet) || bindable(remote.Addr()) != nil {
			return nil, nil, bad("the remote is outside the mesh subnet")
		}
		if !slices.Contains(routeRemotePort[:], remote.Port()) {
			return nil, nil, bad("the remote port is not a store ingress port")
		}
		if remote.Port() != routeRemotePort[offset] {
			return nil, nil, bad("the remote port does not match the port's offset in its block")
		}
		if !storeName.MatchString(e.Store) {
			return nil, nil, bad("the store is not a DNS name")
		}
		routes = append(routes, Route{Port: uint16(e.Port), Remote: remote, Store: e.Store}) // #nosec G115 -- checked above
	}
	slices.SortFunc(routes, func(a, b Route) int { return int(a.Port) - int(b.Port) })
	if string(f.Filter) == "null" {
		f.Filter = nil
	}
	return routes, f.Filter, nil
}

// parseFilter checks the filter part of egress.json: the filter gates in the order
// in which they are tried, and the certificate for them as decode reads it.
func parseFilter(raw []byte, meshNet []netip.Prefix, decode func([]byte) (*Bundle, error)) ([]FilterGate, *Bundle, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f struct {
		Gates []struct {
			Name   string `json:"name"`
			Remote string `json:"remote"`
		} `json:"gates"`
		Bundle string `json:"bundle"`
	}
	if err := dec.Decode(&f); err != nil {
		return nil, nil, errors.New(jsonClass(err))
	}
	if len(f.Gates) == 0 || len(f.Gates) > maxFilters {
		return nil, nil, fmt.Errorf("want 1 to %d filter gates", maxFilters)
	}
	var gates []FilterGate
	for i, e := range f.Gates {
		remote, err := netip.ParseAddrPort(e.Remote)
		if err != nil || remote.Port() != PortFilter {
			return nil, nil, fmt.Errorf("filter gate %d: the remote is not an IP address and port %d", i, PortFilter)
		}
		remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
		if !inPrefixes(remote.Addr(), meshNet) || bindable(remote.Addr()) != nil {
			return nil, nil, fmt.Errorf("filter gate %d: the remote is outside the mesh subnet", i)
		}
		if !storeName.MatchString(e.Name) {
			return nil, nil, fmt.Errorf("filter gate %d: the name is not a DNS name", i)
		}
		gates = append(gates, FilterGate{Name: e.Name, Remote: remote})
	}
	b, err := decode([]byte(f.Bundle))
	if err != nil {
		return nil, nil, fmt.Errorf("the certificate for the filter: %w", err)
	}
	return gates, b, nil
}

// jsonClass describes a decoding error without quoting the input: Go's
// JSON errors can quote a character or a field name of the file.
func jsonClass(err error) string {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return fmt.Sprintf("not valid JSON (at byte %d)", syn.Offset)
	case errors.As(err, &typ):
		// Field is the path of known keys only.
		return fmt.Sprintf("a value of the wrong type for %s", typ.Field)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "not valid JSON (truncated)"
	case strings.HasPrefix(err.Error(), "json: unknown field"):
		return "an unknown field"
	}
	return "not valid JSON"
}

// ValidateEgress is the producer/consumer policy of egress.json, including encoded
// size. It is stricter than the gate: a fault in the filter part, which decode reads,
// refuses the file.
func ValidateEgress(raw []byte, mesh []netip.Prefix, decode func([]byte) (*Bundle, error)) ([]Route, error) {
	if len(raw) > MaxEgressFile {
		return nil, errors.New("egress.json: exceeds byte limit")
	}
	routes, filter, err := parseEgress(raw, mesh)
	if err != nil || filter == nil {
		return routes, err
	}
	if decode == nil {
		return nil, errors.New("egress.json: a filter part is not expected")
	}
	if _, _, err := parseFilter(filter, mesh, decode); err != nil {
		return nil, fmt.Errorf("egress.json: the filter part: %w", err)
	}
	return routes, nil
}
