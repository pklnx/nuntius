package quarantine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/gatehttp"
	"github.com/pklnx/nuntius/internal/join"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/proxyproto"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testwait"
)

// intakeFixture is an Intake on a real socket, with one server that has joined
// with the role filter.
type intakeFixture struct {
	*fixture
	intake *Intake
	keys   pkitest.Keys
	leaf   *x509.Certificate
	places chan struct{}
	addr   string
}

var loopback = []netip.Addr{netip.MustParseAddr("127.0.0.1")}

func newIntake(t *testing.T) *intakeFixture {
	t.Helper()
	f := &intakeFixture{fixture: newFixture(t)}
	f.now = time.Now()
	f.keys = pkitest.NewKeys(t, f.now)
	must(t, pki.Reissue(context.Background(), f.st, f.keys, f.now))
	f.server, _ = f.joined("filter-two", "filter")
	f.leaf = f.sign(pki.PurposeFilter, f.server)
	f.intake = &Intake{Keeper: f.keeper, Store: f.st, Keys: f.keys}
	f.places, f.addr = f.serve(loopback)
	return f
}

func (f *intakeFixture) serve(peers []netip.Addr) (places chan struct{}, addr string) {
	srv := f.intake.server(Uploads)
	// No upload of a test ends because the machine is slow.
	srv.ReadTime, srv.Time = 2*testwait.Limit(f.t), 2*testwait.Limit(f.t)
	return srv.Places, f.run(srv, peers)
}

func (f *intakeFixture) run(srv *gatehttp.Server, peers []netip.Addr) (addr string) {
	f.t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(f.t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln, peers) }()
	f.t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			must(f.t, err)
		case <-time.After(testwait.Limit(f.t)):
			f.t.Error("the intake did not stop")
		}
	})
	return ln.Addr().String()
}

// joined adds a server with the roles and lets it join.
func (f *intakeFixture) joined(name string, roles ...string) (int64, *x509.Certificate) {
	f.t.Helper()
	token, err := join.AddServer(context.Background(), f.st, f.keys.Anchor(pki.AnchorService).Cert, name, roles, join.DefaultTTL, f.now)
	must(f.t, err)
	csr, _ := pkitest.CSR(f.t)
	res, err := join.Redeem(context.Background(), f.st, f.keys, token, csr, f.now)
	must(f.t, err)
	agent, err := x509.ParseCertificate(res.AgentCert)
	must(f.t, err)
	return res.ServerID, agent
}

// sign makes a certificate without the checks of control, also a wrong one.
func (f *intakeFixture) sign(p pki.Purpose, server int64) *x509.Certificate {
	f.t.Helper()
	l, err := pki.ClientLeaf(p, server)
	must(f.t, err)
	csr, _ := pkitest.CSR(f.t)
	pub, err := pki.CSRPublicKey(csr)
	must(f.t, err)
	anchor, _ := p.Anchor()
	leaf, err := pki.Issue(f.keys.Anchor(anchor), l, pub, f.now)
	must(f.t, err)
	return leaf
}

func (f *intakeFixture) dial(addr string, leaf *x509.Certificate) net.Conn {
	f.t.Helper()
	c, err := net.DialTimeout("tcp", addr, testwait.Limit(f.t))
	must(f.t, err)
	f.t.Cleanup(func() { _ = c.Close() })
	must(f.t, c.SetDeadline(time.Now().Add(testwait.Limit(f.t))))
	if leaf != nil {
		h, err := proxyproto.Encode(proxyproto.Header{Source: netip.MustParseAddrPort("203.0.113.1:1234"), Destination: netip.MustParseAddrPort("192.0.2.1:7402"), LeafDER: leaf.Raw})
		must(f.t, err)
		_, err = c.Write(h)
		must(f.t, err)
	}
	return c
}

const goodLine = `{"reason":"virus","size":%d,"from":"a@example.org","to":["b@example.net"],"recipients":1,"subject":"Hello","client":"192.0.2.1","finding":"Test.Virus"}` + "\n"

func upload(size int) string { return fmt.Sprintf(goodLine, size) }

func post(length int) string {
	return fmt.Sprintf("POST /quarantine/v1/mails HTTP/1.1\r\nHost: control.nuntius.internal\r\nContent-Length: %d\r\n\r\n", length)
}

// send sends a request and returns the status and the whole answer.
func (f *intakeFixture) send(leaf *x509.Certificate, head string, body []byte) (int, string) {
	f.t.Helper()
	c := f.dial(f.addr, leaf)
	_, err := io.WriteString(c, head)
	must(f.t, err)
	_, err = c.Write(body)
	must(f.t, err)
	return f.answer(c)
}

func (f *intakeFixture) answer(c net.Conn) (int, string) {
	f.t.Helper()
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	must(f.t, err)
	b, err := io.ReadAll(r.Body)
	must(f.t, err)
	if !r.Close {
		f.t.Error("the connection goes on after the answer")
	}
	return r.StatusCode, string(b)
}

func (f *intakeFixture) want(leaf *x509.Certificate, line string, mail []byte, status int, word string) {
	f.t.Helper()
	body := append([]byte(line), mail...)
	if got, b := f.send(leaf, post(len(body)), body); got != status || b != word+"\n" {
		f.t.Errorf("%.80q: %d %q, want %d %s", line, got, b, status, word)
	}
}

func TestIntakeKeepsMail(t *testing.T) {
	f := newIntake(t)
	mail := random(PieceSize + 7)
	f.want(f.leaf, upload(len(mail)), mail, 200, "kept")
	m := f.newest()
	d, err := Open(f.keeper.Key, m)
	must(t, err)
	if m.ServerID != f.server || m.Reason != "virus" || d.From != "a@example.org" || d.To[0] != "b@example.net" || d.Recipients != 1 || d.Subject != "Hello" || d.Client.String() != "192.0.2.1" || d.Finding != "Test.Virus" {
		t.Errorf("%+v, %+v", m, d)
	}
	must(t, f.reader.Check(context.Background(), m))
	var out bytes.Buffer
	must(t, f.reader.Write(context.Background(), m, &out))
	if !bytes.Equal(out.Bytes(), mail) {
		t.Error("another mail came back")
	}

	// rspamd passes a raw 8-bit subject on as it is.
	f.want(f.leaf, strings.Replace(upload(2), "Hello", "Gr\xfc\xdfe", 1), []byte("hi"), 200, "kept")
	if d, err := Open(f.keeper.Key, f.newest()); err != nil || d.Subject != "Gr\uFFFD\uFFFDe" {
		t.Errorf("a subject with wrong bytes: %q (%v)", d.Subject, err)
	}
	// Above the limit for a copy only the data come.
	f.want(f.leaf, upload(int(Limits.Copy)+1), nil, 200, "too_large")
	if m := f.newest(); m.Size != Limits.Copy+1 || m.Copy != store.CopyTooLarge {
		t.Errorf("above the limit: %+v", m)
	}
	// The answer arrives although nobody keeps what is sent.
	f.keeper.Limits.Total = 1
	f.want(f.leaf, upload(5<<20), random(5<<20), 200, "full")
	f.keeper.Limits.Mails = 1
	f.want(f.leaf, upload(5<<20), random(5<<20), 200, "full")
	if n := len(f.list()); n != 4 {
		t.Errorf("%d mails, want 4", n)
	}
	if n := strings.Count(f.log.String(), "no room for more copies"); n != 1 {
		t.Errorf("%d lines about a full store\n%s", n, f.log)
	}
}

// Whatever is not exactly a mail with its data leaves nothing.
func TestIntakeRefusesOtherRequests(t *testing.T) {
	f := newIntake(t)
	line := upload(2)
	for name, c := range map[string]struct {
		line, mail string
	}{
		"no client":        {strings.Replace(line, `"client":"192.0.2.1",`, "", 1), "hi"},
		"an empty client":  {strings.Replace(line, "192.0.2.1", "", 1), "hi"},
		"no address":       {strings.Replace(line, "192.0.2.1", "localhost", 1), "hi"},
		"another reason":   {strings.Replace(line, "virus", "mood", 1), "hi"},
		"no reason":        {strings.Replace(line, `"reason":"virus",`, "", 1), "hi"},
		"a negative size":  {upload(-1), ""},
		"too short":        {line, "h"},
		"too long":         {line, "hii"},
		"a mail too large": {upload(int(Limits.Copy) + 1), "hi"},
		"no line":          {"", "hi"},
		"no JSON":          {"hi\n", "hi"},
		"a long line":      {strings.Repeat(" ", maxLine) + line, "hi"},
		"nothing":          {"", ""},
	} {
		t.Run(name, func(t *testing.T) { f.want(f.leaf, c.line, []byte(c.mail), 400, "invalid_request") })
	}
	body := line + "hi"
	head := post(len(body))
	for _, c := range []struct {
		name, head string
		status     int
		word       string
	}{
		{"GET", strings.Replace(head, "POST", "GET", 1), 400, "invalid_request"},
		{"PUT", strings.Replace(head, "POST", "PUT", 1), 405, "method_not_allowed"},
		{"DELETE", strings.Replace(head, "POST", "DELETE", 1), 405, "method_not_allowed"},
		{"a mail's path", strings.Replace(head, "/mails", "/mails/1", 1), 404, "not_found"},
		{"a query", strings.Replace(head, "/mails", "/mails?id=1", 1), 404, "not_found"},
		{"the agent API's path", strings.Replace(head, "/quarantine/v1/mails", "/agent/v1/manifest", 1), 404, "not_found"},
		{"compressed", strings.Replace(head, "Host:", "Content-Encoding: gzip\r\nHost:", 1), 400, "invalid_request"},
	} {
		if status, b := f.send(f.leaf, c.head, []byte(body)); status != c.status || b != c.word+"\n" {
			t.Errorf("%s: %d %q", c.name, status, b)
		}
	}
	for _, path := range []string{"/quarantine/v1/mails", "/quarantine/v1/mails/1", "/", "/healthz"} {
		if status, b := f.send(f.leaf, "GET "+path+" HTTP/1.1\r\nHost: control.nuntius.internal\r\n\r\n", nil); status != 404 && status != 405 || strings.Count(b, " ") != 0 {
			t.Errorf("GET %s: %d %q", path, status, b)
		}
	}
	if status, b := f.send(f.leaf, "OPTIONS * HTTP/1.1\r\nHost: control.nuntius.internal\r\n\r\n", nil); status != 404 || b != "not_found\n" {
		t.Errorf("OPTIONS *: %d %q", status, b)
	}
	// A body of unknown length ends the connection.
	c := f.dial(f.addr, f.leaf)
	_, err := io.WriteString(c, "POST /quarantine/v1/mails HTTP/1.1\r\nHost: control.nuntius.internal\r\nTransfer-Encoding: chunked\r\n\r\n")
	must(t, err)
	if b, err := io.ReadAll(c); len(b) != 0 && !strings.Contains(string(b), " 400 ") {
		t.Errorf("chunked: %q (%v)", b, err)
	}
	if l := f.list(); len(l) != 0 {
		t.Errorf("%d mails are kept", len(l))
	}
}

// The gate has checked the certificate; nuntius checks it again, with the
// database.
func TestIntakeChecksTheCertificate(t *testing.T) {
	f := newIntake(t)
	ctx := context.Background()
	edge, _ := f.joined("edge-two", "edge", "store")
	waiting, err := f.st.CreateServer(ctx, "filter-waiting", []string{"filter"})
	must(t, err)
	removed, _ := f.joined("filter-removed", "filter")
	gone := f.sign(pki.PurposeFilter, removed)
	_, err = pki.RevokeServer(ctx, f.st, f.keys, "filter-removed", f.now)
	must(t, err)
	foreign := f.sign(pki.PurposeFilter, f.server)
	other := f.keys
	f.keys = pkitest.NewKeys(t, f.now)
	strange := f.sign(pki.PurposeFilter, f.server)
	f.keys = other
	for name, leaf := range map[string]*x509.Certificate{
		"purpose edge":       f.sign(pki.PurposeEdge, f.server),
		"purpose store":      f.sign(pki.PurposeStore, f.server),
		"purpose control":    f.sign(pki.PurposeControl, f.server),
		"purpose agent":      f.sign(pki.PurposeAgent, f.server),
		"no role filter":     f.sign(pki.PurposeFilter, edge),
		"not joined":         f.sign(pki.PurposeFilter, waiting.ID),
		"removed":            gone,
		"no such server":     f.sign(pki.PurposeFilter, 999),
		"another deployment": strange,
	} {
		t.Run(name, func(t *testing.T) { f.want(leaf, upload(2), []byte("hi"), 403, "forbidden") })
	}
	// On the list. Control issues no such certificate yet, so the row is written here.
	f.want(foreign, upload(2), []byte("hi"), 200, "kept")
	f.exec("INSERT INTO certificates (serial, anchor, server_id, purpose, spki_sha256, not_before, not_after, der, revoked_at, revocation_reason) SELECT $1, 'service', $2, 'filter', $3, $4, $5, $6, $4, 1",
		foreign.SerialNumber.FillBytes(make([]byte, 16)), f.server, random(32), foreign.NotBefore, foreign.NotAfter, foreign.Raw)
	must(t, pki.Reissue(ctx, f.st, f.keys, f.now))
	f.want(foreign, upload(2), []byte("hi"), 403, "forbidden")
	f.want(f.leaf, upload(2), []byte("hi"), 200, "kept")

	if l := f.list(); len(l) != 2 {
		t.Errorf("%d mails are kept, want 2", len(l))
	}
	// No PROXY header, and not from the gate.
	_, elsewhere := f.serve([]netip.Addr{netip.MustParseAddr("127.0.0.9")})
	for name, c := range map[string]net.Conn{"no PROXY header": f.dial(f.addr, nil), "not from the gate": f.dial(elsewhere, f.leaf)} {
		body := upload(2) + "hi"
		_, _ = io.WriteString(c, post(len(body))+body)
		if b, err := io.ReadAll(c); len(b) != 0 || isTimeout(err) {
			t.Errorf("%s: %q (%v)", name, b, err)
		}
	}
	if l := f.list(); len(l) != 2 {
		t.Errorf("%d mails are kept, want 2", len(l))
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Four uploads at once; a fifth waits, also with its first byte, and then gets
// its answer.
func TestFifthUploadWaits(t *testing.T) {
	f := newIntake(t)
	mail := random(100)
	line := upload(len(mail))
	head := post(len(line) + len(mail))
	var slow []net.Conn
	for range Uploads {
		c := f.dial(f.addr, f.leaf)
		_, err := io.WriteString(c, head+line)
		must(t, err)
		slow = append(slow, c)
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for limit := time.Now().Add(testwait.Limit(t)); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(limit) {
				t.Fatal(what)
			}
		}
	}
	// On a connection of its own: the uploads can hold all of the pool.
	count := func(where string) (n int) {
		must(t, f.conn.QueryRow(context.Background(), "SELECT count(*) FROM refused_mails WHERE "+where).Scan(&n))
		return n
	}
	writing := func() int { return count("copy = 'writing'") }
	wait("the four uploads did not begin", func() bool { return writing() == Uploads })
	fifth := f.dial(f.addr, f.leaf)
	_, err := io.WriteString(fifth, head+line+string(mail))
	must(t, err)
	if places, mails := len(f.places), count("true"); places != Uploads || mails != Uploads {
		t.Errorf("%d places, %d mails", places, mails)
	}
	must(t, fifth.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
	if _, err := fifth.Read(make([]byte, 1)); !isTimeout(err) {
		t.Fatalf("the fifth upload does not wait: %v", err)
	}
	must(t, fifth.SetReadDeadline(time.Now().Add(testwait.Limit(t))))
	_, err = slow[0].Write(mail)
	must(t, err)
	for _, c := range []net.Conn{slow[0], fifth} {
		if status, b := f.answer(c); status != 200 || b != "kept\n" {
			t.Errorf("%d %q", status, b)
		}
	}
	// A sender that goes away leaves a row without a copy.
	_ = slow[1].Close()
	wait("no failed copy", func() bool { return count("copy = 'failed'") == 1 })
}

func (f *fixture) states() map[string]int64 {
	f.t.Helper()
	s, err := f.st.RefusedMailStates(context.Background())
	must(f.t, err)
	return s
}

// The row of a new mail keeps a lock on that of its server until its commit is done,
// on a slow disk for seconds. Another upload of the same server does not wait for it
// (pklnx/nuntius#187).
func TestUploadBesideAReservation(t *testing.T) {
	f := newIntake(t)
	tx, err := f.conn.Begin(context.Background())
	must(t, err)
	_, err = tx.Exec(context.Background(), "SELECT FROM servers WHERE id = $1 FOR KEY SHARE", f.server)
	must(t, err)
	f.want(f.leaf, upload(2), []byte("hi"), 200, "kept")
	must(t, tx.Rollback(context.Background()))
}

// Whoever sends all of a mail first gets the answer, also when nobody wants the mail.
func TestEarlyAnswersArrive(t *testing.T) {
	f := newIntake(t)
	mail := random(8 << 20) // more than the buffers of both sides
	line := upload(len(mail))
	f.want(f.sign(pki.PurposeEdge, f.server), line, mail, 403, "forbidden")
	f.want(f.leaf, strings.Replace(line, "virus", "mood", 1), mail, 400, "invalid_request")
	f.want(f.leaf, strings.Repeat(" ", maxLine)+line, mail, 400, "invalid_request")
	body := append([]byte(line), mail...)
	if status, b := f.send(f.leaf, strings.Replace(post(len(body)), "/mails", "/mail", 1), body); status != 404 || b != "not_found\n" {
		t.Errorf("another path: %d %q", status, b)
	}
	f.keeper.Limits.Total = 1
	f.want(f.leaf, line, mail, 200, "full")
	closed, err := store.Open(context.Background(), f.url)
	must(t, err)
	closed.Close()
	f.intake.Store = closed
	f.want(f.leaf, line, mail, 503, "failed")
	// A mail that ends early is never an empty 200.
	c := f.dial(f.addr, f.leaf)
	_, err = io.WriteString(c, post(len(line)+2)+line)
	must(t, err)
	must(t, c.(*net.TCPConn).CloseWrite())
	if b, err := io.ReadAll(c); strings.Contains(string(b), " 200 ") {
		t.Errorf("a mail without its end: %q (%v)", b, err)
	}
}

func TestIntakeTimes(t *testing.T) {
	f := newIntake(t)
	if s := f.intake.server(Uploads); s.ReadTime != 30*time.Second || s.Time != 30*time.Second || LockWait >= s.Time-answerTime || LockWait < 10*time.Second {
		t.Errorf("an upload has %s to read and %s in all, and waits %s for a lock", s.ReadTime, s.Time, LockWait)
	}
	// What these times do: a sender that stands still loses its place.
	srv := f.intake.server(1)
	srv.ReadTime, srv.Time = time.Second, uploadTime
	addr := f.run(srv, loopback)
	line := upload(2)
	c := f.dial(addr, f.leaf)
	_, err := io.WriteString(c, post(len(line)+2)+line+"h")
	must(t, err)
	if b, err := io.ReadAll(c); isTimeout(err) || strings.Contains(string(b), " 200 ") {
		t.Errorf("a sender that stands still: %q (%v)", b, err)
	}
	next := f.dial(addr, f.leaf)
	_, err = io.WriteString(next, post(len(line)+2)+line+"hi")
	must(t, err)
	if status, b := f.answer(next); status != 200 || b != "kept\n" {
		t.Errorf("the next one: %d %q", status, b)
	}
}

// A database that stands still does not take the time for the answer.
func TestSlowDatabaseStillGivesAnAnswer(t *testing.T) {
	f := newIntake(t)
	srv := f.intake.server(1)
	srv.ReadTime, srv.Time = answerTime+time.Second, answerTime+time.Second
	addr := f.run(srv, loopback)
	tx, err := f.conn.Begin(context.Background())
	must(t, err)
	_, err = tx.Exec(context.Background(), "LOCK TABLE refused_mail_pieces IN SHARE MODE")
	must(t, err)
	mail := random(8 << 20)
	line := upload(len(mail))
	c := f.dial(addr, f.leaf)
	_, err = io.WriteString(c, post(len(line)+len(mail))+line)
	must(t, err)
	_, err = c.Write(mail)
	must(t, err)
	if status, b := f.answer(c); status != 503 || b != "failed\n" {
		t.Errorf("%d %q", status, b)
	}
	must(t, tx.Rollback(context.Background()))
	if s := f.states(); s[store.CopyFailed] != 1 {
		t.Errorf("%v", s)
	}
}

func TestIntakeNeedsTheCleaner(t *testing.T) {
	f := newIntake(t)
	f.keeper.Cleaner = nil
	if _, err := f.intake.Start(context.Background(), loopback, loopback); err == nil || !strings.Contains(err.Error(), "clean-up") {
		t.Errorf("%v", err)
	}
}

// Whatever happens to a mail, the log has nothing of it.
func TestLogHasNothingOfAMail(t *testing.T) {
	f := newIntake(t)
	const mark = "Marker7f3a"
	line := fmt.Sprintf(`{"reason":"virus","size":%d,"from":"%[2]s@example.org","to":["%[2]s@example.net"],"recipients":1,"subject":"%[2]s","client":"192.0.2.1","finding":"%[2]s"}`+"\n", len(mark), mark)
	mail := []byte(mark)
	f.want(f.leaf, line, mail, 200, "kept")
	f.want(f.sign(pki.PurposeEdge, f.server), line, mail, 403, "forbidden")
	f.want(f.leaf, strings.Replace(line, "virus", "mood", 1), mail, 400, "invalid_request")
	f.want(f.leaf, line[1:], mail, 400, "invalid_request")
	f.keeper.Limits.Total = 1
	f.want(f.leaf, line, mail, 200, "full")
	f.keeper.Limits.Total = Limits.Total
	f.exec("ALTER TABLE refused_mails ADD CONSTRAINT nothing CHECK (false) NOT VALID")
	f.want(f.leaf, line, mail, 503, "failed")
	if log := f.log.String(); strings.Contains(log, mark) || !strings.Contains(log, "no copy of a refused mail was kept") {
		t.Errorf("the log: %s", log)
	}
}

func TestKeepRefusesANegativeSize(t *testing.T) {
	f := newFixture(t)
	if _, err := f.keeper.Keep(context.Background(), Mail{ServerID: f.server, Reason: "virus", Size: -1}, strings.NewReader("")); !errors.Is(err, errSize) {
		t.Errorf("%v", err)
	}
	if l := f.list(); len(l) != 0 {
		t.Errorf("%d mails", len(l))
	}
}

// While a mail comes in, nuntius holds one piece of it.
func TestIntakeHoldsOnePiece(t *testing.T) {
	f := newIntake(t)
	const size = 3 * PieceSize
	line := upload(size)
	c := f.dial(f.addr, f.leaf)
	_, err := io.WriteString(c, post(len(line)+size)+line)
	must(t, err)
	var sent atomic.Int64
	go func() { // it stops when the kernel's buffers are full
		for range 2 * 16 {
			n, _ := c.Write(random(PieceSize / 16))
			sent.Add(int64(n))
		}
	}()
	for limit := time.Now().Add(testwait.Limit(t)); ; time.Sleep(time.Millisecond) {
		var held int64
		must(t, f.conn.QueryRow(context.Background(), "SELECT coalesce(sum(pg_relation_size(reltoastrelid)), 0)::bigint FROM pg_class WHERE oid = 'refused_mail_pieces'::regclass").Scan(&held))
		if held >= 2*PieceSize {
			break // the database has them although the mail is not complete
		}
		if time.Now().After(limit) {
			t.Fatalf("%d bytes sent, %d in the database", sent.Load(), held)
		}
	}
}

// The database ends in the middle of an upload: an error, the intake goes on, and
// the clean-up gives the row up.
func TestDatabaseEndsDuringAnUpload(t *testing.T) {
	f := newIntake(t)
	const size = 2 * PieceSize
	line := upload(size)
	c := f.dial(f.addr, f.leaf)
	_, err := io.WriteString(c, post(len(line)+size)+line)
	must(t, err)
	for limit := time.Now().Add(testwait.Limit(t)); f.states()[store.CopyWriting] == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(limit) {
			t.Fatal("the upload did not begin")
		}
	}
	// No connection works and no new one opens, so the row cannot be marked either.
	var name string
	must(t, f.conn.QueryRow(context.Background(), "SELECT current_database()").Scan(&name))
	config, err := pgx.ParseConfig(f.url)
	must(t, err)
	config.Database = "postgres"
	admin, err := pgx.ConnectConfig(context.Background(), config)
	must(t, err)
	defer func() { _ = admin.Close(context.Background()) }()
	_, err = admin.Exec(context.Background(), `ALTER DATABASE "`+name+`" ALLOW_CONNECTIONS false`)
	must(t, err)
	_, err = admin.Exec(context.Background(), "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1", name)
	must(t, err)
	go func() { _, _ = c.Write(random(size)) }()
	if status, b := f.answer(c); status != 503 || b != "failed\n" {
		t.Errorf("%d %q", status, b)
	}
	if !strings.Contains(f.log.String(), "no copy of a refused mail was kept") {
		t.Errorf("log: %s", f.log)
	}
	_, err = admin.Exec(context.Background(), `ALTER DATABASE "`+name+`" ALLOW_CONNECTIONS true`)
	must(t, err)
	f.conn = f.connect()
	if s := f.states(); s[store.CopyWriting] != 1 {
		t.Fatalf("%v, want one that is still being written", s)
	}
	f.want(f.leaf, upload(2), []byte("hi"), 200, "kept")
	f.now = f.now.Add(uploadLimit + time.Minute)
	must(t, f.cleaner.Once(context.Background()))
	if s := f.states(); s[store.CopyFailed] != 1 || s[store.CopyWriting] != 0 {
		t.Errorf("after the clean-up: %v", s)
	}
}

// The line is what the filter must send (pklnx/nuntius#167).
func TestUploadLine(t *testing.T) {
	b, err := json.Marshal(Upload{Reason: "virus", Size: 5, Details: Details{From: "a@example.org", To: []string{"b@example.net"}, Recipients: 1, Subject: "Hello", Client: netip.MustParseAddr("192.0.2.1"), Finding: "Test.Virus"}})
	must(t, err)
	if string(b)+"\n" != upload(5) {
		t.Errorf("%s", b)
	}
}

// The longest line that rspamd can send, with characters that JSON must escape, bytes that
// are no UTF-8 and 1000 recipients. scripts/filter-test.sh compares the file with what
// rspamd sends (copies.py line).
func TestLongestLineOfTheFilter(t *testing.T) {
	line, err := os.ReadFile("testdata/line-from-rspamd.json")
	must(t, err)
	var u Upload
	must(t, json.Unmarshal(line, &u))
	f := newIntake(t)
	mail := random(int(u.Size))
	f.want(f.leaf, string(line), mail, 200, "kept")
	d, err := Open(f.keeper.Key, f.newest())
	must(t, err)
	if len(u.To) != 20 || len(d.To) == 0 || len(d.To) > 20 || d.Recipients != 1000 || len(d.To[0]) != 320 || !strings.HasPrefix(d.Subject, "\\\"") || !strings.Contains(d.Subject, "\uFFFD") {
		t.Errorf("%d of %d recipients, the first with %d bytes, subject %.40q", len(d.To), d.Recipients, len(d.To[0]), d.Subject)
	}
	// Without the cut of the texts it would be longer than the intake reads.
	long := strings.Replace(string(line), `"subject":"`, `"subject":"`+strings.Repeat(`\u0001`, maxLine/6), 1)
	f.want(f.leaf, long, mail, 400, "invalid_request")
}
