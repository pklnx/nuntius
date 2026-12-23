// Package dovecotapi is the agent's client for the stock Dovecot 2.4.5 doveadm
// HTTP API (plan of pklnx/nuntius#2, revision 2, design 1; maintainer decision
// on #2, 2026-12-06). The API is served only on a Unix socket that only the
// agent can open: any peer that reaches it can block it (dovecot-reload.md,
// M4). Every request uses its own connection, closed after the answer, and
// never asks the server to close it: 2.4.5 never answers a refused request
// that carries "Connection: close" and keeps a doveadm process busy with it.
package dovecotapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Timeout bounds one request, from dial to the last byte of the answer.
const Timeout = 5 * time.Second

// Response bounds (plan, design 1 and 4).
const (
	MaxBody     = 64 << 10
	MaxWhoBody  = 512 << 10
	EdgeWhoRows = 1024
	StoreWhoRow = 256
	// MaxKickBatch bounds the users of one proxyKick call (M4 accepted two
	// per call; the reload measurement kicked in batches of 50).
	MaxKickBatch = 50
	maxHeader    = 8 << 10
)

var (
	// ErrUnavailable is a failed dial, deadline or connection.
	ErrUnavailable = errors.New("doveadm API unavailable")
	// ErrUnauthorized is an HTTP 401: the key in nuntius.conf is not loaded.
	ErrUnauthorized = errors.New("doveadm API refused the key")
	// ErrProtocol is any answer other than exactly one matching response.
	ErrProtocol = errors.New("doveadm API answer refused")
	// ErrTooLarge is an answer above its byte or row cap, such as a who
	// answer above the cap. What the caller makes of it is its policy (part 4).
	ErrTooLarge = errors.New("doveadm API answer above its limit")
	// ErrInvalid refuses a client configuration or argument before any I/O.
	ErrInvalid = errors.New("doveadm API request refused")
)

// CommandError is an error tuple, also when it came with HTTP 200, such as the
// allowlist's refusal (unknownMethod, unAuthorized).
type CommandError struct{ Type string }

func (e *CommandError) Error() string { return "doveadm command failed: " + e.Type }

// Client sends one command per connection to a fixed socket path from the
// agent's configuration, never from wire data. Its key is never printed.
type Client struct {
	socket  string
	key     string
	role    Role
	maxRows int
	dial    func(ctx context.Context) (net.Conn, error)
}

// Role selects the who row cap.
type Role string

// The two Dovecot roles.
const (
	Edge  Role = "edge"
	Store Role = "store"
)

// New returns a client for the socket at an absolute, clean path. key is the
// doveadm_api_key read back from nuntius.conf.
func New(socket, key string, r Role) (*Client, error) {
	rows := map[Role]int{Edge: EdgeWhoRows, Store: StoreWhoRow}[r]
	if rows == 0 || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || len(socket) > 107 || !validKey(key) {
		return nil, ErrInvalid
	}
	c := &Client{socket: socket, key: key, role: r, maxRows: rows}
	c.dial = c.dialSocket
	return c, nil
}

// validKey accepts the agent's key format: 64 lowercase hex characters.
func validKey(k string) bool {
	b, err := hex.DecodeString(k)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == k
}

// String, GoString and LogValue keep the key out of every log line.
func (c *Client) String() string { return "dovecotapi.Client{" + c.socket + "}" }

// GoString is String.
func (c *Client) GoString() string { return c.String() }

// LogValue is String.
func (c *Client) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Format prints String for every verb, so %+v and %#v cannot reach the key.
func (c *Client) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// dialSocket refuses anything but a socket that is not world-accessible. The
// cause (such as EACCES or ENOENT) stays wrapped under ErrUnavailable.
func (c *Client) dialSocket(ctx context.Context) (net.Conn, error) {
	st, err := os.Lstat(c.socket)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if st.Mode().Type() != os.ModeSocket || st.Mode().Perm()&0o007 != 0 {
		return nil, fmt.Errorf("%w: %s is not a socket closed to others (%v)", ErrUnavailable, c.socket, st.Mode())
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.socket)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return conn, nil
}

func newTag() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "k" + hex.EncodeToString(b), nil
}

// Call sends one command and returns its response data. command and params
// are compiled by the caller; the typed methods below are the agent's use.
func (c *Client) Call(ctx context.Context, command string, params map[string]any, limit int) (json.RawMessage, error) {
	if command == "" || limit <= 0 || limit > MaxWhoBody {
		return nil, ErrInvalid
	}
	if params == nil {
		params = map[string]any{}
	}
	tag, err := newTag()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	body, err := json.Marshal([]any{[]any{command, params, tag}})
	if err != nil {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	conn, err := c.dial(ctx)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// HTTP/1.1 without a Connection header: a wrong key is then answered
	// with 401 at once. No Accept-Encoding, no redirect is ever followed.
	var req bytes.Buffer
	req.WriteString("POST /doveadm/v1 HTTP/1.1\r\nHost: doveadm\r\nContent-Type: application/json\r\n")
	req.WriteString("Authorization: X-Dovecot-API " + base64.StdEncoding.EncodeToString([]byte(c.key)) + "\r\n")
	req.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n")
	req.Write(body)
	if _, err := conn.Write(req.Bytes()); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	raw, err := readAnswer(io.LimitReader(conn, int64(limit+maxHeader)), limit)
	if err != nil {
		if ctx.Err() != nil && !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrUnavailable) {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
		}
		return nil, err
	}
	return parseResponse(raw, tag)
}

func readAnswer(r io.Reader, limit int) ([]byte, error) {
	resp, err := http.ReadResponse(bufio.NewReaderSize(r, 4096), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrUnauthorized
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" || resp.ContentLength > int64(limit) {
		if resp.ContentLength > int64(limit) {
			return nil, ErrTooLarge
		}
		return nil, ErrProtocol
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if len(raw) > limit {
		return nil, ErrTooLarge
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return raw, nil
}

// parseResponse accepts exactly one ["doveadmResponse", data, tag] tuple with
// the request's tag. Every error tuple is refused, also with HTTP 200.
func parseResponse(raw []byte, tag string) (json.RawMessage, error) {
	var tuples [][]json.RawMessage
	if err := json.Unmarshal(raw, &tuples); err != nil || len(tuples) != 1 || len(tuples[0]) != 3 {
		return nil, ErrProtocol
	}
	var kind, got string
	if json.Unmarshal(tuples[0][0], &kind) != nil || json.Unmarshal(tuples[0][2], &got) != nil || got != tag {
		return nil, ErrProtocol
	}
	switch kind {
	case "doveadmResponse":
		return tuples[0][1], nil
	case "error":
		var e struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(tuples[0][1], &e) != nil || e.Type == "" || !printable(e.Type, 64) {
			return nil, ErrProtocol
		}
		return nil, &CommandError{Type: e.Type}
	}
	return nil, ErrProtocol
}

// Reload asks the master to reread its configuration. Dovecot answers OK even
// when it refuses the new configuration; only the marker proves a reload
// (plan, design 1).
func (c *Client) Reload(ctx context.Context) error {
	data, err := c.Call(ctx, "reload", nil, MaxBody)
	if err != nil {
		return err
	}
	if !bytes.Equal(bytes.TrimSpace(data), []byte("[]")) {
		return ErrProtocol
	}
	return nil
}

// Stop asks the master to end (doveadm stop: SIGTERM to the master). On the
// edge the container ends with it and its restart policy starts it again, so
// every session of every generation ends, also one that who cannot list
// (pklnx/nuntius#40, measured). Dovecot sends no answer: the connection drops,
// which is ErrUnavailable. Only a CommandError or ErrUnauthorized says that it
// did not run; whether it did, only the greeting's marker proves. A store
// client refuses before any I/O.
func (c *Client) Stop(ctx context.Context) error {
	if c.role != Edge {
		return ErrInvalid
	}
	_, err := c.Call(ctx, "stop", nil, MaxBody)
	return err
}
