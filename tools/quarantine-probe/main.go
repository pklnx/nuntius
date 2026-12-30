// Command quarantine-probe plays the filters that bring refused mail to control
// (scripts/quarantine-test.sh). It has control's database and its key-encryption key, so
// it gets the certificate of a filter from control's own code, without an agent, and
// signs the wrong ones itself. It is never part of an image.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/config"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/quarantine"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
)

const (
	agentPort      = "7400"
	joinPort       = "7401"
	quarantinePort = "7402"
	// filterGate is the volume of the filter gate, as the agent has it.
	filterGate = "/var/lib/nuntius/filter-gate"
)

type probe struct {
	cfg    config.Config
	gates  []string // the control gate's addresses in the mesh
	st     *store.Store
	keys   *secrets.Keyring
	roots  *x509.CertPool
	agent  *tls.Certificate // of the filter's server
	newest int64            // the server that joined last
	name   string           // of the same
	mail   []byte           // of the largest size that is kept
}

func main() {
	mode := flag.String("mode", "", "check, load, broken, interrupted, one, locked, intake, files, through")
	gates := flag.String("gate", "", "the control gate's addresses in the mesh, comma-separated")
	span := flag.Duration("for", time.Minute, "how long load and broken go on")
	total := flag.Int64("total", 320<<20, "broken, intake: the limit for all copies")
	purpose := flag.String("purpose", string(pki.PurposeFilter), "files: the purpose of the client certificate")
	senders := flag.Int("senders", 8, "load: how many send mail; 0 to compare")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *mode, strings.Split(*gates, ","), *span, *total, *senders, pki.Purpose(*purpose)); err != nil {
		fmt.Println("FAIL", err)
		stop()
		os.Exit(1) //nolint:gocritic // stop has run
	}
}

func run(ctx context.Context, mode string, gates []string, span time.Duration, total int64, senders int, purpose pki.Purpose) error {
	p := &probe{cfg: config.Load(os.Getenv), gates: gates}
	if mode == "through" {
		return p.through(ctx)
	}
	if mode == "locked" {
		return p.locked(ctx)
	}
	var err error
	if p.st, err = store.Open(ctx, p.cfg.DatabaseURL, store.WithMaxConnections(4)); err != nil {
		return err
	}
	defer p.st.Close()
	res, err := secrets.Bootstrap(ctx, p.st, secrets.Config{KEKFile: p.cfg.KEKFile})
	if err != nil {
		return err
	}
	if res.Created {
		return errors.New("control has no secrets yet")
	}
	p.keys = res.Keyring
	p.roots = x509.NewCertPool()
	p.roots.AddCert(p.keys.Anchor(pki.AnchorService).Cert)
	if mode == "intake" {
		return p.intake(ctx, total)
	}
	if mode == "files" {
		return p.files(ctx, purpose)
	}
	p.mail = make([]byte, quarantine.Limits.Copy)
	_, _ = rand.Read(p.mail)
	filter, err := p.server(ctx, pki.RoleFilter)
	if err != nil {
		return err
	}
	switch mode {
	case "check":
		return p.check(ctx, filter)
	case "load":
		return p.load(ctx, filter, span, senders)
	case "broken":
		return p.broken(ctx, filter, span, total)
	case "interrupted":
		return p.interrupted(ctx, filter)
	case "one":
		return p.wantKept(ctx, p.gates[0], filter, len(p.mail), 0)
	}
	return fmt.Errorf("no mode %q", mode)
}

// server joins a new server with one role. Its certificate is that of its agent,
// for a filter the one with the purpose filter.
func (p *probe) server(ctx context.Context, role string) (*tls.Certificate, error) {
	name := make([]byte, 6)
	_, _ = rand.Read(name)
	now := time.Now()
	p.name = "probe-" + hex.EncodeToString(name)
	token, err := join.AddServer(ctx, p.st, p.keys.Anchor(pki.AnchorService).Cert, p.name, []string{role}, join.DefaultTTL, now)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, err
	}
	res, err := join.Redeem(ctx, p.st, p.keys, token, csr, now)
	if err != nil {
		return nil, err
	}
	p.newest = res.ServerID
	if role == pki.RoleFilter {
		p.agent = &tls.Certificate{Certificate: [][]byte{res.AgentCert}, PrivateKey: key}
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, err
		}
		c, err := pki.IssueForServer(ctx, p.st, p.keys, p.name, pki.PurposeFilter, role, key.Public(), now)
		if err != nil {
			return nil, err
		}
		return &tls.Certificate{Certificate: [][]byte{c.Raw}, PrivateKey: key}, nil
	}
	return &tls.Certificate{Certificate: [][]byte{res.AgentCert}, PrivateKey: key}, nil
}

// files writes what the agent writes for a filter gate, with a client certificate of
// this purpose.
func (p *probe) files(ctx context.Context, purpose pki.Purpose) error {
	client, err := p.server(ctx, pki.RoleFilter)
	if err != nil {
		return err
	}
	if purpose != pki.PurposeFilter {
		if client, err = p.sign(purpose, p.newest); err != nil {
			return err
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	gate, err := pki.IssueForServer(ctx, p.st, p.keys, p.name, pki.PurposeGate, pki.RoleFilter, key.Public(), time.Now())
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(client.Certificate[0])
	if err != nil {
		return err
	}
	rows, err := p.st.ListCRLs(ctx)
	if err != nil {
		return err
	}
	service, lists := p.keys.Anchor(pki.AnchorService).Cert, map[pki.AnchorName][]byte{}
	for _, r := range rows {
		if r.Anchor == string(pki.AnchorService) {
			lists[pki.AnchorService] = r.DER
		}
	}
	bundle := func(leaf *x509.Certificate, key any) *gatebundle.Bundle {
		return &gatebundle.Bundle{Chain: []*x509.Certificate{leaf, service}, Key: key.(*ecdsa.PrivateKey),
			Anchors: map[pki.AnchorName]*x509.Certificate{pki.AnchorService: service}, Lists: lists}
	}
	_, err = gatebundle.WriteFilterWithFloorState(filterGate, bundle(gate, key), bundle(leaf, client.PrivateKey), 0, false, 1, func(uint64) error { return nil })
	return err
}

// through: a mail goes as rspamd sends it, in plain HTTP to the filter gate.
func (p *probe) through(ctx context.Context) error {
	p.mail = make([]byte, quarantine.Limits.Copy)
	_, _ = rand.Read(p.mail)
	for _, gate := range p.gates {
		c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(gate, quarantinePort))
		if err != nil {
			return err
		}
		_ = c.SetDeadline(time.Now().Add(100 * time.Second))
		if err = begin(c, len(p.mail)); err == nil {
			_, err = c.Write(p.mail)
		}
		status, word := 0, ""
		if err == nil {
			status, word, err = answer(c)
		}
		_ = c.Close()
		if err != nil || status != http.StatusOK || word != store.CopyKept {
			return fmt.Errorf("through %s: %d %q (%w)", gate, status, word, err)
		}
	}
	fmt.Println("ok   the largest mail goes through the filter gate and the control gate to nuntius")
	return nil
}

func (p *probe) sign(purpose pki.Purpose, server int64) (*tls.Certificate, error) {
	leaf, err := pki.ClientLeaf(purpose, server)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	anchor, _ := purpose.Anchor()
	c, err := pki.Issue(p.keys.Anchor(anchor), leaf, key.Public(), time.Now())
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{c.Raw}, PrivateKey: key}, nil
}

func (p *probe) dial(ctx context.Context, gate, port string, cert *tls.Certificate) (net.Conn, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: p.roots, ServerName: pki.ControlGateName}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(gate, port))
	if err != nil {
		return nil, err
	}
	// Longer than the gate's own limit for an upload.
	return c, c.SetDeadline(time.Now().Add(100 * time.Second))
}

// place dials the port for refused mail. The gate gives a place back a moment after
// its connection has ended, so the next one may come too early.
func (p *probe) place(ctx context.Context, gate string, cert *tls.Certificate) (net.Conn, error) {
	for limit := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		c, err := p.dial(ctx, gate, quarantinePort, cert)
		if err == nil || ctx.Err() != nil || time.Now().After(limit) {
			return c, err
		}
	}
}

// begin sends the request and the data about a mail of this size.
func begin(c net.Conn, size int) error {
	line, err := json.Marshal(quarantine.Upload{Reason: "virus", Size: int64(size), Details: quarantine.Details{
		From: "a@example.test", To: []string{"b@example.test"}, Recipients: 1, Subject: "probe", Client: netip.MustParseAddr("192.0.2.1"), Finding: "Test.Virus"}})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(c, "POST /quarantine/v1/mails HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s\n", pki.ControlGateName, len(line)+1+size, line)
	return err
}

func answer(c net.Conn) (int, string, error) {
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = r.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	return r.StatusCode, strings.TrimSpace(string(b)), err
}

// upload sends a mail within took, which is 0 for as fast as it goes.
func (p *probe) upload(ctx context.Context, gate string, cert *tls.Certificate, size int, took time.Duration) (string, error) {
	c, err := p.place(ctx, gate, cert)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	if err := begin(c, size); err != nil {
		return "", err
	}
	// The time counts from the first MiB on: that is more than the buffers on the way
	// take, so from then on the upload has its place.
	start := time.Now()
	const chunk = 64 << 10
	for at := 0; at < size; at += chunk {
		if at == 1<<20 {
			start = time.Now()
		}
		if _, err := c.Write(p.mail[at:min(at+chunk, size)]); err != nil {
			return "", err
		}
		time.Sleep(time.Until(start.Add(took * time.Duration(at) / time.Duration(size))))
	}
	status, word, err := answer(c)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("%d %s", status, word)
	}
	return word, err
}

func (p *probe) wantKept(ctx context.Context, gate string, cert *tls.Certificate, size int, took time.Duration) error {
	word, err := p.upload(ctx, gate, cert, size, took)
	if err == nil && word != store.CopyKept {
		err = fmt.Errorf("the answer is %q", word)
	}
	if err != nil {
		return fmt.Errorf("an upload over %s: %w", gate, err)
	}
	return nil
}

// check: a filter brings mail over both address families, and nobody else does.
func (p *probe) check(ctx context.Context, filter *tls.Certificate) error {
	agent, err := p.server(ctx, pki.RoleGroupware)
	if err != nil {
		return err
	}
	edge, err := p.sign(pki.PurposeEdge, 1)
	if err != nil {
		return err
	}
	// The gate lets it through, and only nuntius sees that this server, the one of
	// agent, is no filter.
	other, err := p.sign(pki.PurposeFilter, p.newest)
	if err != nil {
		return err
	}
	for _, gate := range p.gates {
		if err := p.wantKept(ctx, gate, filter, len(p.mail), 0); err != nil {
			return err
		}
		// A whole mail is sent before the answer is read.
		if _, err := p.upload(ctx, gate, other, len(p.mail), 0); err == nil || err.Error() != "403 forbidden" {
			return fmt.Errorf("a server without the role filter over %s: %w", gate, err)
		}
		for name, cert := range map[string]*tls.Certificate{"none": nil, "agent": agent, "edge": edge} {
			if word, err := p.upload(ctx, gate, cert, 10, 0); err == nil {
				return fmt.Errorf("the certificate %s got the answer %q over %s", name, word, gate)
			}
		}
		if _, _, err := p.get(ctx, gate, agentPort, filter, "/agent/v1/manifest"); err == nil {
			return errors.New("a filter reached the agent API")
		}
		status, word, err := p.get(ctx, gate, quarantinePort, filter, "/quarantine/v1/mails")
		if err != nil || status != http.StatusMethodNotAllowed || word != "method_not_allowed" {
			return fmt.Errorf("GET: %d %q (%w)", status, word, err)
		}
	}
	// Past the gate nobody is let in.
	for _, bind := range strings.Split(p.cfg.ControlPrivateIPs, ",") {
		c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(bind, "8083"))
		if err != nil {
			return err
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_ = begin(c, 0)
		b, err := io.ReadAll(c)
		_ = c.Close()
		var ne net.Error
		if len(b) != 0 || errors.As(err, &ne) && ne.Timeout() {
			return fmt.Errorf("%s:8083 answers past the gate: %q (%w)", bind, b, err)
		}
	}
	fmt.Println("ok   a filter brings mail over IPv4 and IPv6; no other certificate, no GET, and nobody past the gate")
	return nil
}

func (p *probe) get(ctx context.Context, gate, port string, cert *tls.Certificate, path string) (int, string, error) {
	c, err := p.dial(ctx, gate, port, cert)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = c.Close() }()
	return request(c, path)
}

func request(c net.Conn, path string) (int, string, error) {
	if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n%s: dev\r\n%s: 1\r\n\r\n", path, pki.ControlGateName, agentprotocol.ReleaseHeader, agentprotocol.SchemaHeader); err != nil {
		return 0, "", err
	}
	return answer(c)
}

// load: eight senders for the four places, each mail of the largest size takes 5 s;
// agents and joins beside them get their answers.
func (p *probe) load(ctx context.Context, filter *tls.Certificate, span time.Duration, senders int) error {
	agents := []*tls.Certificate{p.agent}
	for range 39 {
		a, err := p.server(ctx, pki.RoleGroupware)
		if err != nil {
			return err
		}
		agents = append(agents, a)
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	end := time.Now().Add(span)
	var wg sync.WaitGroup
	var kept atomic.Int64
	var mu sync.Mutex
	longest := map[string]time.Duration{}
	for range senders {
		wg.Go(func() {
			for time.Now().Before(end) {
				if err := p.wantKept(ctx, p.gates[0], filter, len(p.mail), 5*time.Second); err != nil {
					cancel(err)
					return
				}
				kept.Add(1)
			}
		})
	}
	var most int64
	wg.Go(func() {
		for time.Now().Before(end) && ctx.Err() == nil {
			states, err := p.st.RefusedMailStates(ctx)
			if err != nil {
				cancel(err)
				return
			}
			most = max(most, states[store.CopyWriting])
			time.Sleep(100 * time.Millisecond)
		}
	})
	// ask gets path again and again and holds each connection for a second first, so 40
	// agents take all 32 places. The gate gives one address eight connections before it
	// knows the certificate, and here all come from one, so few shake hands at once. An
	// agent tries again when control is busy or it cannot connect.
	hands := make(chan struct{}, 2)
	var again, answered, busy atomic.Int64
	ask := func(who, port string, cert *tls.Certificate, path string) {
		begun := time.Now()
		good := begun
		for time.Now().Before(end) {
			if cert != nil {
				hands <- struct{}{}
			}
			c, err := p.dial(ctx, p.gates[0], port, cert)
			if cert != nil {
				<-hands
			}
			if err != nil {
				again.Add(1)
				time.Sleep(200 * time.Millisecond)
				continue
			}
			time.Sleep(time.Second)
			status, word, err := request(c, path)
			_ = c.Close()
			if err != nil || status != http.StatusOK && status != http.StatusServiceUnavailable {
				cancel(fmt.Errorf("%s beside the uploads: %d %.100s (%w)", who, status, word, err))
				return
			}
			if status != http.StatusOK {
				busy.Add(1)
			} else {
				answered.Add(1)
				mu.Lock()
				longest[who] = max(longest[who], time.Since(good))
				mu.Unlock()
				good = time.Now()
			}
		}
		if good.Equal(begun) {
			cancel(fmt.Errorf("%s got no answer", who))
		}
	}
	for _, a := range agents {
		wg.Go(func() { ask("an agent", agentPort, a, "/agent/v1/manifest") })
	}
	for range 4 {
		wg.Go(func() { ask("a join", joinPort, nil, "/join/v1/lists") })
	}
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return err
	}
	fmt.Printf("%d mails of 25 MiB kept in %s; longest time between two answers: agent %s, join %s; %d answers, %d times busy, %d connections tried again\n", kept.Load(), span, longest["an agent"].Round(time.Millisecond), longest["a join"].Round(time.Millisecond), answered.Load(), busy.Load(), again.Load())
	if senders != 0 && most != quarantine.Uploads {
		return fmt.Errorf("at most %d uploads at once, want %d", most, quarantine.Uploads)
	}
	// How many mails and answers there are is up to the disk, but each sender had one
	// kept, and each agent and join got an answer.
	if kept.Load() < int64(senders) {
		return fmt.Errorf("only %d mails", kept.Load())
	}
	return nil
}

// broken: uploads that break off do not fill the disk (pklnx/nuntius#164).
func (p *probe) broken(ctx context.Context, filter *tls.Certificate, span time.Duration, total int64) error {
	var largest int64
	var begun atomic.Int64
	before, err := p.st.RefusedMailStates(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	end := time.Now().Add(span)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for time.Now().Before(end) {
				if err := p.breakOff(ctx, filter); err != nil {
					cancel(err)
					return
				}
				begun.Add(1)
			}
		})
	}
	wg.Go(func() {
		for time.Now().Before(end) && ctx.Err() == nil {
			size, err := p.tableSize(ctx)
			if err != nil {
				cancel(err)
				return
			}
			largest = max(largest, size)
			time.Sleep(100 * time.Millisecond)
		}
	})
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return err
	}
	size, err := p.tableSize(ctx)
	if err != nil {
		return err
	}
	largest = max(largest, size)
	after, err := p.st.RefusedMailStates(ctx)
	if err != nil {
		return err
	}
	full := after[store.CopyFull] - before[store.CopyFull]
	fmt.Printf("%d uploads broken off in %s, %d of them without room: the table had at most %d MiB with a limit of %d MiB\n", begun.Load(), span, full, largest>>20, total>>20)
	if largest*10 > total*13 {
		return errors.New("the table grew above 1.3 times the limit")
	}
	if full == 0 {
		return errors.New("the space never came near the limit, so this proves nothing")
	}
	// The clean-up was woken and made room, at the latest after its rest of a minute.
	for limit := time.Now().Add(90 * time.Second); ; time.Sleep(time.Second) {
		word, err := p.upload(ctx, p.gates[0], filter, len(p.mail), 0)
		if err != nil {
			return err
		}
		if word == store.CopyKept {
			fmt.Println("ok   broken uploads do not fill the disk, and afterwards there is room again")
			return nil
		}
		if time.Now().After(limit) {
			return fmt.Errorf("after the broken uploads the answer stays %q", word)
		}
	}
}

// breakOff ends an upload one byte before its end.
func (p *probe) breakOff(ctx context.Context, filter *tls.Certificate) error {
	c, err := p.place(ctx, p.gates[0], filter)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if err := begin(c, len(p.mail)); err != nil {
		return err
	}
	_, err = c.Write(p.mail[1:])
	return err
}

func (p *probe) tableSize(ctx context.Context) (size int64, err error) {
	c, err := pgx.Connect(ctx, p.cfg.DatabaseURL)
	if err != nil {
		return 0, err
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	return size, c.QueryRow(ctx, "SELECT pg_total_relation_size('refused_mail_pieces')").Scan(&size)
}

// interrupted begins an upload and says so; then the script stops the database.
func (p *probe) interrupted(ctx context.Context, filter *tls.Certificate) error {
	c, err := p.dial(ctx, p.gates[0], quarantinePort, filter)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if err := begin(c, len(p.mail)); err != nil {
		return err
	}
	const first = 3 << 20
	if _, err := c.Write(p.mail[:first]); err != nil {
		return err
	}
	for {
		states, err := p.st.RefusedMailStates(ctx)
		if err != nil {
			return err
		}
		if states[store.CopyWriting] == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The place for the copy was taken without waiting for the disk: now it is there.
	db, err := pgx.Connect(ctx, p.cfg.DatabaseURL)
	if err != nil {
		return err
	}
	var end string
	if err := db.QueryRow(ctx, "SELECT pg_current_wal_insert_lsn()::text").Scan(&end); err != nil {
		return err
	}
	for there := false; !there; time.Sleep(20 * time.Millisecond) {
		if err := db.QueryRow(ctx, "SELECT pg_current_wal_flush_lsn() >= $1::text::pg_lsn", end).Scan(&there); err != nil {
			return err
		}
	}
	_ = db.Close(ctx)
	fmt.Println("READY")
	for {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", databaseAddress(p.cfg.DatabaseURL))
		if err != nil {
			break
		}
		_ = conn.Close()
		time.Sleep(20 * time.Millisecond)
	}
	// First all of the mail, then the answer.
	if _, err := c.Write(p.mail[first:]); err != nil {
		return err
	}
	status, word, err := answer(c)
	if err != nil || status != http.StatusServiceUnavailable || word != "failed" {
		return fmt.Errorf("without a database the answer is %d %q (%w)", status, word, err)
	}
	fmt.Println("ok   the database stopped during an upload, and the sender got the answer failed")
	return nil
}

func databaseAddress(raw string) string {
	c, err := pgx.ParseConfig(raw)
	if err != nil {
		return ""
	}
	return net.JoinHostPort(c.Host, strconv.Itoa(int(c.Port)))
}

// locked: without the key-encryption key nobody listens for refused mail, and the
// agent API still does.
func (p *probe) locked(ctx context.Context) error {
	for _, bind := range strings.Split(p.cfg.ControlPrivateIPs, ",") {
		for port, want := range map[string]bool{"8081": true, "8083": false} {
			c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(bind, port))
			if err == nil {
				_ = c.Close()
			}
			if want != (err == nil) || err != nil && !errors.Is(err, syscall.ECONNREFUSED) {
				return fmt.Errorf("%s port %s: %w", bind, port, err)
			}
		}
	}
	fmt.Println("ok   without the key-encryption key nobody listens for refused mail")
	return nil
}

// intake is the intake of serve with a smaller limit for all copies.
func (p *probe) intake(ctx context.Context, total int64) error {
	bind, peers, err := p.cfg.AgentAddresses()
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	cleaner := quarantine.NewCleaner(p.st, log)
	if err := cleaner.Start(ctx); err != nil {
		return err
	}
	go cleaner.Run(ctx, nil)
	limits := quarantine.Limits
	limits.Total = total
	pool, err := store.Open(ctx, p.cfg.DatabaseURL, store.WithMaxConnections(quarantine.Uploads), store.WithLockTimeout(quarantine.LockWait))
	if err != nil {
		return err
	}
	defer pool.Close()
	keeper := &quarantine.Keeper{Store: pool, Key: p.keys.Quarantine(), Limits: limits, Log: log, Now: time.Now, Cleaner: cleaner}
	done, err := (&quarantine.Intake{Keeper: keeper, Store: pool, Keys: p.keys}).Start(ctx, bind, peers)
	if err != nil {
		return err
	}
	fmt.Println("READY")
	return <-done
}
