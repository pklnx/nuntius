// Command edge-probe writes and checks bounded synthetic edge fixtures for
// integration tests. It is never copied into a production image and never
// stands in for the agent's authenticated replica delivery.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
)

type settings struct {
	mode, dir, edgeIP, storeIP, phase, dirMode string
	user, password64, protocol, service        string
	rcptReply                                  string
	agentDir, apiSocket, apiKey, srv, addr     string
	rip, sockets                               string
	listen, target                             string
	generation                                 uint64
	stale, partialRoute, postmaster, argon2id  bool
	locked, outside                            bool
	sending, srsKeys, mailName                 string
	manyTargets                                int
	storedHash                                 string
	count, sessions                            int
	ca, serverName                             string
	hold                                       time.Duration
}

func main() {
	var s settings
	flag.StringVar(&s.mode, "mode", "", "init-ipc, init-local, health, status, counters, sasl, sasl-flood, cgroup, boundary, identities, imap-hold, imap-keep, lmtp-latency, auth-flood, mail-clients, relay (synthetic fixtures only) or unjoined")
	flag.StringVar(&s.dir, "dir", "/var/lib/nuntius-edge", "owned private directory (replica or socket parent)")
	flag.StringVar(&s.dirMode, "dir-mode", "0750", "init-ipc: socket parent mode, 0750 (auth, maps) or 0700 (status)")
	flag.StringVar(&s.edgeIP, "edge-gate-ip", "172.30.1.2", "configured private edge-gate IPv4")
	flag.StringVar(&s.storeIP, "store-gate-ip", "10.20.0.1", "fixture store-gate IPv4")
	flag.Uint64Var(&s.generation, "generation", 1, "fixture publication generation")
	flag.BoolVar(&s.stale, "stale", false, "init-local: material already past its store deadline")
	flag.BoolVar(&s.partialRoute, "partial-route", false, "init-local: an alias with an eligible but unroutable target")
	flag.BoolVar(&s.postmaster, "postmaster", false, "init-local: the mailbox postmaster@other.test and the alias postmaster@example.test")
	flag.BoolVar(&s.locked, "locked", false, "init-local: one@example.test is disabled")
	flag.BoolVar(&s.outside, "outside", false, "init-local: away@example.test leads only outside, both@example.test also to one@example.test")
	flag.StringVar(&s.sending, "sending", "", "init-local: the domains and alias domains that may send, comma separated")
	flag.StringVar(&s.srsKeys, "srs-keys", "", "init-local: the keys for return addresses, comma separated, the newest first")
	flag.StringVar(&s.mailName, "mail-name", "", "init-local: the mail name")
	flag.IntVar(&s.manyTargets, "many", 0, "init-local: many@example.test leads to so many addresses outside")
	flag.StringVar(&s.storedHash, "stored-hash", "", "init-local: the stored hash of another password for one@example.test (synthetic)")
	flag.BoolVar(&s.argon2id, "argon2id", false, "init-local: production-cost Argon2id hashes instead of the cheap fixture hash")
	flag.IntVar(&s.count, "count", 40, "imap-hold: connections; auth-flood: clients; sasl-flood: logins; mail-clients: users")
	flag.IntVar(&s.sessions, "sessions", 4, "mail-clients: connections of each user")
	flag.StringVar(&s.ca, "ca", "", "mail-clients: the file with the CA of the server's certificate")
	flag.StringVar(&s.serverName, "server-name", "", "mail-clients: the name in the server's certificate")
	flag.StringVar(&s.rcptReply, "rcpt-reply", "451 4.4.0", "lmtp-latency: the only accepted RCPT reply (code and enhanced code)")
	flag.DurationVar(&s.hold, "hold", 30*time.Second, "imap-hold: how long the connections stay open; lmtp-latency and auth-flood: how long to run")
	flag.StringVar(&s.phase, "phase", "ready", "health or status phase (waiting, ready, expired) or SASL verdict (ok, failed, tempfail)")
	flag.StringVar(&s.user, "user", "one@example.test", "sasl: synthetic login")
	flag.StringVar(&s.password64, "password-b64", "c2hvcnQ=", "sasl: synthetic password bytes, base64")
	flag.StringVar(&s.protocol, "protocol", "smtp", "sasl: service")
	flag.StringVar(&s.rip, "rip", "", "sasl: the client address Dovecot's auth penalty counts by (optional); sasl-flood: the first three octets, login i comes from <rip>.<i+1>")
	flag.StringVar(&s.service, "service", "", "boundary: the template service this runs in (nuntius-edge, edge-dovecot, edge-postfix or other)")
	flag.StringVar(&s.agentDir, "agent-dir", "/var/lib/nuntius/edge-dovecot", "identities: the agent directory (nuntius.conf, client.key), if present")
	flag.StringVar(&s.apiSocket, "api-socket", "", "identities: the agent-only doveadm HTTP socket, if any")
	flag.StringVar(&s.apiKey, "api-key", "", "identities: the doveadm API key (base64) for -api-socket")
	flag.StringVar(&s.srv, "srv", "", "identity-check (internal): per-pid admin sockets, comma separated")
	flag.StringVar(&s.sockets, "sockets", "", "identity-check (internal): every other socket in /run/dovecot, comma separated")
	flag.StringVar(&s.addr, "addr", "", "imap-keep, mail-clients: IMAP host:port")
	flag.StringVar(&s.listen, "listen", "", "relay: the unix socket to listen on")
	flag.StringVar(&s.target, "target", "", "relay: the unix socket to copy to")
	flag.Parse()
	if err := run(s); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL edge-probe:", err)
		os.Exit(1)
	}
}

func run(s settings) error {
	switch s.mode {
	case "init-ipc":
		return initIPC(s)
	case "init-local":
		return initLocal(s)
	case "health":
		return waitHealth(s)
	case "status":
		return waitStatus(s)
	case "counters":
		return countersStream()
	case "sasl":
		return saslProbe(s)
	case "sasl-flood":
		return saslFlood(s)
	case "cgroup":
		return cgroupMemory()
	case "boundary":
		return boundary(s)
	case "identities":
		return identities(s)
	case "identity-check":
		return identityCheck(s)
	case "imap-hold":
		return imapHold(s)
	case "imap-keep":
		return imapKeep(s)
	case "relay":
		return relay(s)
	case "unjoined":
		return unjoined(s.dir)
	case "lmtp-latency":
		return lmtpLatency(s)
	case "auth-flood":
		return authFlood(s)
	case "mail-clients":
		return mailClients(s)
	}
	return errors.New("unknown fixture mode")
}

// initIPC gives a fresh volume (owner 65532, 0700 from the image's mount
// point) the socket parent's group and mode. It never makes it world-accessible.
func initIPC(s settings) error {
	mode, err := strconv.ParseUint(s.dirMode, 8, 32)
	if err != nil || (mode != 0o750 && mode != 0o700) {
		return errors.New("socket parent mode must be 0750 or 0700")
	}
	if err := os.Chown(s.dir, -1, os.Getgid()); err != nil {
		return fmt.Errorf("socket parent group: %w", err)
	}
	return os.Chmod(s.dir, os.FileMode(mode)) // #nosec G302 -- owner and group only, never world.
}

// unjoined refuses an agent identity whose join was sent. An agent that only
// waits has stored at most a name, which does not count. The two fields are all
// it takes from the file, and it prints nothing of it.
func unjoined(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "identity.json")) // #nosec G304 -- the mounted agent-identity volume.
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var state struct {
		ServerID int64 `json:"server_id"`
		JoinSent bool  `json:"join_sent"`
	}
	if err != nil || json.Unmarshal(raw, &state) != nil {
		return errors.New("agent identity unreadable")
	}
	if state.ServerID != 0 || state.JoinSent {
		return errors.New("this server is enrolled: its agent writes the replica, synthetic records would replace it")
	}
	return nil
}

func pointer[T any](v T) *T { return &v }

// cgroupMemory prints the container's memory peak and limit in bytes, and
// its pids peak and limit where the kernel has them (the fixture images
// have no cat).
func cgroupMemory() error {
	for _, name := range []string{"/sys/fs/cgroup/memory.peak", "/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/pids.peak", "/sys/fs/cgroup/pids.max"} {
		raw, err := os.ReadFile(name) // #nosec G304 -- one of four fixed cgroup files.
		name = filepath.Base(name)
		if err != nil && strings.HasPrefix(name, "pids.") {
			continue // pids.peak needs Linux 6.1
		}
		if err != nil {
			return fmt.Errorf("%s unreadable", name)
		}
		fmt.Printf("%s=%s\n", name, strings.TrimSpace(string(raw)))
	}
	return nil
}

// longAlias is a name with which Postfix has to break the first line about a recipient.
const longAlias = "an-alias-with-a-name-that-is-nearly-as-long-as-it-can-be"

// fixturePayload: canonical, alias and inactive domains, disabled and
// protocol-disabled mailboxes, explicit, inactive and all-disabled aliases,
// an active catch-all, a second group with an inactive catch-all, send-as.
// Passwords: "short" for every mailbox except unicode@ ("päss🔐") and
// maximum@ (1024 bytes of "x"), stored with hash.
func fixturePayload(ip, storeIP string, hash func(string) (string, error)) (edgereplica.Payload, error) {
	p := edgereplica.Payload{
		Groups:       []edgereplica.Group{{ID: 1, Name: "fixture"}, {ID: 2, Name: "other"}},
		Domains:      []edgereplica.Domain{{ID: 1, GroupID: 1, Name: "example.test", Active: true}, {ID: 2, GroupID: 1, Name: "inactive.test"}, {ID: 3, GroupID: 2, Name: "other.test", Active: true}},
		AliasDomains: []edgereplica.AliasDomain{{ID: 1, DomainID: 1, Name: "alias.test", Active: true}},
		Stores:       []edgereplica.Store{{ID: 1, ServerID: 1, GateName: "s1.store.nuntius.internal", GateIPv4: pointer(storeIP), EgressPort: pointer(20000), State: "active"}},
		Mailboxes:    []edgereplica.Mailbox{},
		Aliases: []edgereplica.Alias{
			{ID: 1, DomainID: 1, LocalPart: pointer("list"), Active: true, Targets: []int64{1}},
			{ID: 2, DomainID: 1, LocalPart: pointer("inactive"), Targets: []int64{1}},
			{ID: 3, DomainID: 1, LocalPart: pointer("empty"), Active: true, Targets: []int64{4}},
			{ID: 4, DomainID: 1, Active: true, Targets: []int64{1}},
			{ID: 5, DomainID: 3, Targets: []int64{9}},
		},
		SendAs: []edgereplica.SendAs{{ID: 1, MailboxID: 1, DomainID: 1, LocalPart: pointer("send"), Active: true}},
		Role:   edgereplica.Role{EdgeGateIPv4: ip, MasterUser: "nuntius-master", MasterPassword: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))},
	}.WithoutSending()
	for i, item := range []struct {
		name, pw string
		domain   int64
	}{
		{"one", "short", 1}, {"unicode", "päss🔐", 1}, {"maximum", strings.Repeat("x", 1024), 1},
		{"disabled", "short", 1}, {"noimap", "short", 1}, {"nopop3", "short", 1}, {"nosmtp", "short", 1},
		{"one", "short", 2}, {"other", "short", 3},
	} {
		stored, err := hash(item.pw)
		if err != nil {
			return p, err
		}
		m := edgereplica.Mailbox{ID: int64(i + 1), DomainID: item.domain, LocalPart: item.name, StoreID: 1, PasswordHash: stored, IMAP: true, POP3: true, SMTP: true, State: "active"}
		switch item.name {
		case "disabled":
			m.State = "disabled"
		case "noimap":
			m.IMAP = false
		case "nopop3":
			m.POP3 = false
		case "nosmtp":
			m.SMTP = false
		}
		p.Mailboxes = append(p.Mailboxes, m)
	}
	return p, nil
}

// argon2idOnce hashes each distinct fixture password once with today's
// Argon2id (64 MiB per hash) and returns its 64 MiB to the system before the
// next one, so the writer stays near one array plus the runtime, bounded in
// its 128 MiB container (a collection left to GOGC could hold two).
func argon2idOnce() func(string) (string, error) {
	done := map[string]string{}
	return func(pw string) (string, error) {
		if h, ok := done[pw]; ok {
			return h, nil
		}
		h, err := password.Hash(pw)
		debug.FreeOSMemory()
		done[pw] = h
		return h, err
	}
}

// writerPeak is " memory_peak_mib=N" from the writer's own cgroup, if readable.
func writerPeak() string {
	raw, err := os.ReadFile("/sys/fs/cgroup/memory.peak")
	if err != nil {
		return ""
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return ""
	}
	return fmt.Sprintf(" memory_peak_mib=%.1f", float64(n)/(1<<20))
}

// fixtureHash is the cheap salted SHA-256 the matrices use.
func fixtureHash(pw string) (string, error) {
	sum := sha256.Sum256([]byte(pw + "synthetic-salt"))
	return "{SSHA256}" + base64.StdEncoding.EncodeToString(append(sum[:], []byte("synthetic-salt")...)), nil
}

// initLocal writes identity.json and replica.json (owner-only 0400) with a
// locally created store-client anchor. -stale backdates the material so the
// publication loads past its store deadline.
func initLocal(s settings) error {
	now := time.Now()
	id := edgereplica.Identity{DeploymentID: strings.Repeat("07", 16), EdgeServerID: 2, EdgeGateIP: s.edgeIP}
	hash := fixtureHash
	if s.argon2id {
		hash = argon2idOnce()
	}
	p, err := fixturePayload(s.edgeIP, s.storeIP, hash)
	if err != nil {
		return err
	}
	if s.partialRoute {
		p.Stores = append(p.Stores, edgereplica.Store{ID: 2, ServerID: 3, GateName: "s2.store.nuntius.internal", State: "joining"})
		p.Mailboxes = append(p.Mailboxes, edgereplica.Mailbox{ID: 10, DomainID: 1, LocalPart: "unavailable", StoreID: 2, PasswordHash: p.Mailboxes[0].PasswordHash, IMAP: true, POP3: true, SMTP: true, State: "active"})
		p.Aliases = append(p.Aliases, edgereplica.Alias{ID: 6, DomainID: 1, LocalPart: pointer("partial"), Active: true, Targets: []int64{1, 10}})
	}
	if s.postmaster {
		p.Mailboxes = append(p.Mailboxes, edgereplica.Mailbox{ID: 11, DomainID: 3, LocalPart: "postmaster", StoreID: 1, PasswordHash: p.Mailboxes[0].PasswordHash, IMAP: true, POP3: true, SMTP: true, State: "active"})
		p.Aliases = append(p.Aliases, edgereplica.Alias{ID: 7, DomainID: 1, LocalPart: pointer("postmaster"), Active: true, Targets: []int64{5}})
	}
	if s.outside {
		p.Aliases = append(p.Aliases, edgereplica.Alias{ID: 8, DomainID: 1, LocalPart: pointer("away"), Active: true, Targets: []int64{}}, edgereplica.Alias{ID: 9, DomainID: 1, LocalPart: pointer("both"), Active: true, Targets: []int64{1}},
			edgereplica.Alias{ID: 10, DomainID: 1, LocalPart: pointer(longAlias), Active: true, Targets: []int64{}}, edgereplica.Alias{ID: 11, DomainID: 1, LocalPart: pointer("silent"), Active: true, Targets: []int64{}},
			edgereplica.Alias{ID: 13, DomainID: 1, LocalPart: pointer("s"), Active: true, Targets: []int64{}})
		p.ExternalTargets = []edgereplica.ExternalTarget{{AliasID: 8, Address: "secret@outside.test"}, {AliasID: 9, Address: "o'secret-2@outside.test"}, {AliasID: 9, Address: "secret-3@second.test"},
			{AliasID: 10, Address: strings.Repeat("secret-", 8) + "4@outside.test"}, {AliasID: 11, Address: "secret-5@gone.test"}, {AliasID: 13, Address: "t@second.test"}}
	}
	if s.manyTargets > 0 {
		p.Aliases = append(p.Aliases, edgereplica.Alias{ID: 14, DomainID: 1, LocalPart: pointer("many"), Active: true, Targets: []int64{}})
		for i := range s.manyTargets {
			p.ExternalTargets = append(p.ExternalTargets, edgereplica.ExternalTarget{AliasID: 14, Address: fmt.Sprintf("many-%03d@outside.test", i)})
		}
	}
	p.MailName = s.mailName
	if s.srsKeys != "" {
		p.Role.SRSKeys = strings.Split(s.srsKeys, ",")
	}
	for name := range strings.SplitSeq(s.sending, ",") {
		for i := range p.Domains {
			p.Domains[i].Sending = p.Domains[i].Sending || p.Domains[i].Name == name
		}
		for i := range p.AliasDomains {
			p.AliasDomains[i].Sending = p.AliasDomains[i].Sending || p.AliasDomains[i].Name == name
		}
	}
	if s.locked {
		p.Mailboxes[0].State = "disabled"
	}
	if s.storedHash != "" {
		p.Mailboxes[0].PasswordHash = s.storedHash
	}
	stamp := now
	if s.stale {
		stamp = now.Add(-6*24*time.Hour - time.Minute)
	}
	a, err := pki.NewAnchor(pki.AnchorStoreClient, bytes.Repeat([]byte{7}, 16), stamp)
	if err != nil {
		return err
	}
	crl, err := pki.CreateCRL(a, 1, nil, stamp)
	if err != nil {
		return err
	}
	p.Role.StoreClientMaterial = edgereplica.Material{Generation: s.generation, AnchorDER: base64.StdEncoding.EncodeToString(a.Cert.Raw), CRLDER: base64.StdEncoding.EncodeToString(crl)}
	raw, err := edgereplica.Encode(id, s.generation, p, now)
	if err != nil {
		return err
	}
	d, err := privatefile.Open(s.dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err = d.Lock(); err != nil {
		return err
	}
	identity, _ := json.Marshal(struct {
		DeploymentID string `json:"deployment_id"`
		EdgeServerID int64  `json:"edge_server_id"`
	}{id.DeploymentID, id.EdgeServerID})
	if err = d.Write("identity.json", identity, 0o400); err != nil {
		return err
	}
	if err = d.Write("replica.json", raw, 0o400); err != nil {
		return err
	}
	fmt.Printf("fixture generation=%d bytes=%d sha256=%x stale=%t partial=%t argon2id=%t%s (not agent delivery)\n", s.generation, len(raw), sha256.Sum256(raw), s.stale, s.partialRoute, s.argon2id, writerPeak())
	return nil
}

// poll repeats one bounded local read until check accepts it or 20 s pass.
func poll(what string, read func(context.Context) (string, error), check func(string) bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	last := ""
	for {
		got, err := read(ctx)
		if err == nil {
			last = got
			if check(got) {
				fmt.Println(what+":", got)
				return nil
			}
		}
		if !pause(ctx) {
			return fmt.Errorf("%s not reached, last %q", what, last)
		}
	}
}

// pause waits a short backoff between polls; false once ctx is done.
func pause(ctx context.Context) bool {
	t := time.NewTimer(50 * time.Millisecond)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func get(ctx context.Context, client *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(b) > 4096 {
		return "", errors.New("bounded body")
	}
	return strconv.Itoa(resp.StatusCode) + " " + strings.TrimSpace(string(b)), nil
}

// waitHealth reads the loopback /healthz inside the edge container.
func waitHealth(s settings) error {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	g := strconv.FormatUint(s.generation, 10)
	want := map[string]func(string) bool{
		"waiting": func(b string) bool { return strings.HasPrefix(b, "503 ") && strings.Contains(b, `"Loaded":false`) },
		"ready":   func(b string) bool { return strings.HasPrefix(b, "200 ") && strings.Contains(b, `"Generation":`+g+",") },
		"expired": func(b string) bool {
			return strings.HasPrefix(b, "503 ") && strings.Contains(b, `"Generation":`+g+",") && strings.Contains(b, `"StoreReady":false`)
		},
	}[s.phase]
	if want == nil {
		return errors.New("invalid health phase")
	}
	return poll("health "+s.phase, func(ctx context.Context) (string, error) { return get(ctx, client, "http://127.0.0.1:8083/healthz") }, want)
}

func statusClient() *http.Client {
	return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", "/run/nuntius-edge-status/status.sock")
		}}}
}

// waitStatus reads the status socket (schema 1) inside the edge container.
func waitStatus(s settings) error {
	client := statusClient()
	g := strconv.FormatUint(s.generation, 10)
	want := map[string]func(string) bool{
		"waiting": func(b string) bool {
			return strings.Contains(b, `"ready":false,"applied_generation":null,`) && strings.Contains(b, `"refusal_code":"waiting"`)
		},
		"ready": func(b string) bool {
			return strings.Contains(b, `"ready":true,"applied_generation":`+g+",") && strings.Contains(b, `"refusal_code":""`)
		},
		"expired": func(b string) bool {
			return strings.Contains(b, `"ready":false,"applied_generation":`+g+",") && strings.Contains(b, `"refusal_code":"expired"`)
		},
	}[s.phase]
	if want == nil {
		return errors.New("invalid status phase")
	}
	return poll("status "+s.phase, func(ctx context.Context) (string, error) {
		return get(ctx, client, "http://nuntius-edge.invalid/status")
	}, func(b string) bool {
		return strings.HasPrefix(b, "200 ") && want(b)
	})
}

// countersStream answers each stdin line with one line holding the status
// socket's counters object, so a test can read counter deltas around every
// operation without starting a process per read.
func countersStream() error {
	client := statusClient()
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		body, err := get(context.Background(), client, "http://nuntius-edge.invalid/status")
		code, raw, _ := strings.Cut(body, " ")
		var st struct {
			Counters json.RawMessage `json:"counters"`
		}
		if err != nil || code != "200" || json.Unmarshal([]byte(raw), &st) != nil || len(st.Counters) == 0 {
			return errors.New("invalid status response")
		}
		if _, err = fmt.Printf("%s\n", st.Counters); err != nil {
			return err
		}
	}
	return in.Err()
}
