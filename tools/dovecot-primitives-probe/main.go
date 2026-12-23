// Command dovecot-primitives-probe drives the Dovecot apply primitives of
// pklnx/nuntius#39 (part 3 of #2) against the real nuntius-dovecot image:
// internal/dovecotset writes the sets and nuntius.conf, internal/dovecotapi
// talks to the doveadm HTTP API on its Unix socket and reads the greeting.
// scripts/dovecot-primitives-test.sh builds it and runs it in fixture
// containers; it is never copied into a production image. Synthetic keys and
// certificates only, generated in memory per run. Modes:
//
//   - write: validates and writes the next material set and the pointer; the
//     API key is generated on the first write and read back from nuntius.conf
//     afterwards (plan, design 1, N4); prints the marker;
//   - marker: waits for a greeting that carries -marker and prints S;
//   - api: allowlist refusals, wrong and missing key, then a right-key call;
//   - reload: one reload through the client;
//   - sessions: who and proxyKick on live IMAP sessions.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/dovecotset"
)

type settings struct {
	mode, role, dir, socket, imap, marker, users, password, dest string
	set                                                          uint64
}

func main() {
	var s settings
	flag.StringVar(&s.mode, "mode", "", "write, marker, api, reload, sessions")
	flag.StringVar(&s.role, "role", "", "edge or store")
	flag.StringVar(&s.dir, "dir", "", "the role's material volume, as the agent mounts it")
	flag.StringVar(&s.socket, "socket", "/run/nuntius/dovecot-api/doveadm.sock", "doveadm HTTP API socket")
	flag.StringVar(&s.imap, "imap", "", "host:port of the private plain IMAP listener")
	flag.StringVar(&s.marker, "marker", "", "expected marker T (marker)")
	flag.StringVar(&s.users, "users", "", "comma-separated fixture users: the first is kicked (sessions)")
	flag.StringVar(&s.password, "password", "", "fixture password (sessions)")
	flag.StringVar(&s.dest, "dest", "", "expected dest_ip of proxied sessions (sessions, edge)")
	flag.Uint64Var(&s.set, "set", 0, "set number (write)")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var err error
	switch s.mode {
	case "write":
		err = write(s)
	case "marker":
		err = waitMarker(ctx, s)
	case "api":
		err = api(ctx, s)
	case "reload":
		var c *dovecotapi.Client
		if c, err = newClient(s, ""); err == nil {
			err = c.Reload(ctx)
		}
	case "sessions":
		err = sessions(ctx, s)
	default:
		err = fmt.Errorf("unknown mode %q", s.mode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dovecot-primitives-probe: error:", err)
		os.Exit(1)
	}
}

func role(s settings) (dovecotset.Role, dovecotapi.Role, error) {
	switch s.role {
	case "edge":
		return dovecotset.Edge, dovecotapi.Edge, nil
	case "store":
		return dovecotset.Store, dovecotapi.Store, nil
	}
	return "", "", fmt.Errorf("unknown role %q", s.role)
}

func mustKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func certificate(tpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func pemKey(k *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// material makes fresh synthetic material: for the edge a store-client CA, a
// client leaf of it and a service CA for trust.pem; for the store a
// mail_crypt pair.
func material(r dovecotset.Role) (dovecotset.Material, dovecotset.Trust, error) {
	now := time.Now()
	if r == dovecotset.Store {
		k := mustKey()
		pub, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			return dovecotset.Material{}, dovecotset.Trust{}, err
		}
		return dovecotset.Material{Role: r, CryptPrivatePEM: pemKey(k), CryptPublicPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})}, dovecotset.Trust{Now: now}, nil
	}
	ca := func(name string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
		k := mustKey()
		tpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		c, err := certificate(tpl, tpl, &k.PublicKey, k)
		return c, k, err
	}
	client, clientKey, err := ca("fixture store-client")
	if err != nil {
		return dovecotset.Material{}, dovecotset.Trust{}, err
	}
	service, _, err := ca("fixture service")
	if err != nil {
		return dovecotset.Material{}, dovecotset.Trust{}, err
	}
	leafKey := mustKey()
	leaf, err := certificate(&x509.Certificate{SerialNumber: big.NewInt(now.UnixNano() + 1), Subject: pkix.Name{CommonName: "fixture edge-dovecot"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, client, &leafKey.PublicKey, clientKey)
	if err != nil {
		return dovecotset.Material{}, dovecotset.Trust{}, err
	}
	m := dovecotset.Material{Role: r, ClientPEM: append(pemKey(leafKey), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})...), TrustPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: service.Raw})}
	return m, dovecotset.Trust{Issuers: []*x509.Certificate{client}, Anchors: []*x509.Certificate{service}, Now: now}, nil
}

func write(s settings) error {
	r, _, err := role(s)
	if err != nil {
		return err
	}
	v, err := dovecotset.Open(s.dir, r)
	if err != nil {
		return err
	}
	defer func() { _ = v.Close() }()
	key := ""
	previous := uint64(0)
	if p, err := v.ReadPointer(); err == nil {
		key, previous = p.APIKey, p.Set
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	} else if key, err = dovecotset.NewAPIKey(); err != nil {
		return err
	}
	m, trust, err := material(r)
	if err != nil {
		return err
	}
	if err := v.Prune(previous); err != nil {
		return err
	}
	if err := v.WriteSet(s.set, m, trust); err != nil {
		return err
	}
	marker, err := dovecotset.NewMarker()
	if err != nil {
		return err
	}
	if err := v.WritePointer(dovecotset.Pointer{Role: r, Set: s.set, APIKey: key, Marker: marker}); err != nil {
		return err
	}
	fmt.Println(marker)
	return nil
}

// newClient reads the key back from nuntius.conf, as the agent does on start;
// key overrides it (wrong-key check).
func newClient(s settings, key string) (*dovecotapi.Client, error) {
	r, ar, err := role(s)
	if err != nil {
		return nil, err
	}
	if key == "" {
		v, err := dovecotset.Open(s.dir, r)
		if err != nil {
			return nil, err
		}
		p, err := v.ReadPointer()
		_ = v.Close()
		if err != nil {
			return nil, err
		}
		key = p.APIKey
	}
	return dovecotapi.New(s.socket, key, ar)
}

func dialer(addr string) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
}

// waitMarker probes new connections until one greets with the marker. The
// waiting greeting and an older marker mean "not yet".
func waitMarker(ctx context.Context, s settings) error {
	var last string
	for ctx.Err() == nil {
		g, err := dovecotapi.ProbeGreeting(ctx, dialer(s.imap))
		switch {
		case err == nil && g.Marker == s.marker:
			fmt.Println(g.Start)
			return nil
		case err == nil:
			last = "marker " + g.Marker
		case errors.Is(err, dovecotapi.ErrNotYet):
			last = "waiting for authentication"
		case !errors.Is(err, dovecotapi.ErrUnavailable):
			return err
		default:
			last = err.Error()
		}
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("marker %s not seen (last: %s)", s.marker, last)
}

func pass(format string, a ...any) { fmt.Printf("PASS "+format+"\n", a...) }

// api: allowlist refusals as error tuples with HTTP 200, a wrong key and a
// missing key refused with 401 at once, then the right key still answered.
func api(ctx context.Context, s settings) error {
	c, err := newClient(s, "")
	if err != nil {
		return err
	}
	for cmd, want := range map[string]string{"quotaRecalc": "unknownMethod", "mailboxDelete": "unAuthorized"} {
		_, err := c.Call(ctx, cmd, map[string]any{"user": "a@example.test"}, dovecotapi.MaxBody)
		var ce *dovecotapi.CommandError
		if !errors.As(err, &ce) || ce.Type != want {
			return fmt.Errorf("%s: got %w, want error tuple %s", cmd, err, want)
		}
		pass("allowlist refuses %s (%s)", cmd, ce.Type)
	}
	if s.role == "store" {
		// The store client refuses ProxyKick before any I/O; the raw call
		// shows that the store's allowlist refuses it as well.
		if _, err := c.ProxyKick(ctx, []string{"a@example.test"}, netip.Addr{}); !errors.Is(err, dovecotapi.ErrInvalid) {
			return fmt.Errorf("store client sent proxyKick: %w", err)
		}
		_, err := c.Call(ctx, "proxyKick", map[string]any{"mask": []string{"a@example.test"}}, dovecotapi.MaxBody)
		var ce *dovecotapi.CommandError
		if !errors.As(err, &ce) {
			return fmt.Errorf("store proxyKick: %w", err)
		}
		pass("store allowlist refuses proxyKick (%s)", ce.Type)
	}
	wrong, err := dovecotset.NewAPIKey()
	if err != nil {
		return err
	}
	wc, err := newClient(s, wrong)
	if err != nil {
		return err
	}
	for i := range 3 {
		if err := wc.Reload(ctx); !errors.Is(err, dovecotapi.ErrUnauthorized) {
			return fmt.Errorf("wrong key %d: %w", i, err)
		}
	}
	pass("wrong key refused with 401 (3 requests, more than process_limit)")
	for i := range 3 {
		if status, err := noKey(ctx, s.socket); err != nil || status != 401 {
			return fmt.Errorf("missing key %d: %d %w", i, status, err)
		}
	}
	pass("missing key refused with 401 (3 requests)")
	if _, err := c.Who(ctx); err != nil {
		return fmt.Errorf("right key after the refusals: %w", err)
	}
	pass("right key answered after the refusals")
	return nil
}

// noKey sends one request without Authorization, as the client would but
// without its key, and returns the status.
func noKey(ctx context.Context, socket string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, dovecotapi.Timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(dovecotapi.Timeout))
	body := `[["who",{},"k1"]]`
	if _, err := fmt.Fprintf(conn, "POST /doveadm/v1 HTTP/1.1\r\nHost: doveadm\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body); err != nil {
		return 0, err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return 0, err
	}
	var status int
	if _, err := fmt.Sscanf(line, "HTTP/1.1 %d", &status); err != nil {
		return 0, err
	}
	return status, nil
}

type imapSession struct {
	user string
	conn net.Conn
	r    *bufio.Reader
	tag  int
}

func (m *imapSession) command(cmd string) error {
	m.tag++
	tag := fmt.Sprintf("a%d", m.tag)
	_ = m.conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(m.conn, "%s %s\r\n", tag, cmd); err != nil {
		return err
	}
	for {
		line, err := m.r.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.HasPrefix(line, tag+" OK") {
			return nil
		}
		if strings.HasPrefix(line, tag+" ") {
			return fmt.Errorf("%s: %s", cmd, strings.TrimSpace(line))
		}
	}
}

func login(ctx context.Context, addr, user, password string) (*imapSession, error) {
	conn, err := dialer(addr)(ctx)
	if err != nil {
		return nil, err
	}
	m := &imapSession{user: user, conn: conn, r: bufio.NewReader(conn)}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := m.r.ReadString('\n'); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := m.command(fmt.Sprintf("LOGIN %q %q", user, password)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return m, nil
}

// sessions logs every user in twice, checks that who lists each session with
// its parsed columns, and on the edge kicks the first user: its sessions end
// in Dovecot, the others still answer, and who no longer lists it.
func sessions(ctx context.Context, s settings) error {
	c, err := newClient(s, "")
	if err != nil {
		return err
	}
	users := strings.Split(s.users, ",")
	var open []*imapSession
	defer func() {
		for _, m := range open {
			_ = m.conn.Close()
		}
	}()
	for _, u := range users {
		for range 2 {
			m, err := login(ctx, s.imap, u, s.password)
			if err != nil {
				return fmt.Errorf("login %s: %w", u, err)
			}
			open = append(open, m)
		}
	}
	rows, err := c.Who(ctx)
	if err != nil {
		return err
	}
	service := "imap"
	if s.role == "edge" {
		service = "imap-login"
	}
	for _, u := range users {
		n := 0
		for _, r := range rows {
			if r.Username == u && r.Service == service && r.PID > 0 && r.IP.IsValid() && (s.role != "edge" || r.DestIP.String() == s.dest) {
				n++
			}
		}
		if n != 2 {
			raw, _ := json.Marshal(rows)
			return fmt.Errorf("who lists %d sessions of %s as %s, want 2: %s", n, u, service, raw)
		}
	}
	pass("who parses %d rows (%s, pid, ip%s)", len(rows), service, map[bool]string{true: ", dest_ip " + s.dest}[s.role == "edge"])
	if s.role != "edge" {
		return nil
	}
	kicked := users[0]
	n, err := c.ProxyKick(ctx, []string{kicked}, netip.Addr{})
	if err != nil || n != 2 {
		return fmt.Errorf("proxyKick %s: %d %w", kicked, n, err)
	}
	for _, m := range open {
		if m.user == kicked {
			_ = m.conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.Copy(io.Discard, m.r); err != nil {
				return fmt.Errorf("kicked session of %s did not end: %w", kicked, err)
			}
			continue
		}
		if err := m.command("NOOP"); err != nil {
			return fmt.Errorf("session of %s did not survive the kick: %w", m.user, err)
		}
	}
	rows, err = c.Who(ctx)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(rows, func(r dovecotapi.Session) bool { return r.Username == kicked }) {
		return fmt.Errorf("who still lists %s after the kick", kicked)
	}
	pass("proxyKick parses count %d; %s ended, %d other sessions answer NOOP", n, kicked, len(open)-2)
	return nil
}
