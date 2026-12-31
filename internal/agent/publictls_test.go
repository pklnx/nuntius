package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/acmeresponder"
	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testfixtures/acmefixture"
	"github.com/pklnx/nuntius/internal/testfixtures/publictlsfixture"
	"github.com/pklnx/nuntius/internal/testwait"
)

var tlsTestNames = []string{"mail.example.org"}

// tlsFixture runs the public TLS pass against real directories and a control
// that the test plays. reopen is an agent restart: memory is lost, disk stays.
type tlsFixture struct {
	t                       *testing.T
	jdir, dir, status       string
	a                       *Agent
	logs                    *logBuffer
	now                     time.Time
	answer                  publictls.Envelope
	raw                     []byte // sent in place of answer
	away                    bool   // control does not answer
	conditional, full, sent int
	report                  agentprotocol.TLSStatusRequest
	crash                   string // the step to fail at, once
}

func newTLSFixture(t *testing.T) *tlsFixture {
	t.Helper()
	f := &tlsFixture{t: t, jdir: ownDir(t), dir: ownDir(t), logs: &logBuffer{}, now: publictlsfixture.Now}
	// A socket path has at most 108 bytes.
	status, e := os.MkdirTemp("", "acme")
	must(t, e)
	t.Cleanup(func() { _ = os.RemoveAll(status) })
	f.status = status
	f.answer = f.envelope(1, publictls.StateNone)
	must(t, f.reopen())
	return f
}

func (f *tlsFixture) reopen() error {
	f.t.Helper()
	if f.a != nil {
		must(f.t, f.a.journal.Close())
	}
	j, e := OpenJournal(f.jdir, strings.Repeat("ab", 16), 1)
	must(f.t, e)
	f.t.Cleanup(func() { _ = j.Close() })
	f.a = &Agent{cfg: Config{Roles: []string{"edge"}, Volumes: map[Volume]string{EdgeACME: f.dir}, Status: map[Volume]string{EdgeACME: f.status}}, journal: j,
		opt: Options{Log: slog.New(slog.NewTextHandler(f.logs, nil))}, now: func() time.Time { return f.now }}
	f.a.hook = func(v Volume, step string) error {
		if f.crash == string(v)+"/"+step {
			f.crash = ""
			return errCrash
		}
		return nil
	}
	f.a.tls.get = func(_ context.Context, etag string) ([]byte, error) {
		if f.away {
			return nil, errTransport
		}
		if f.raw != nil {
			return f.raw, nil
		}
		if etag == fmt.Sprintf("%q", fmt.Sprintf("%d-%s", f.answer.Sequence, f.answer.ContentID)) {
			f.conditional++
			return nil, errUnchanged
		}
		f.full++
		return publictls.Validate(f.answer)
	}
	f.a.tls.send = func(_ context.Context, b []byte) error {
		if f.away {
			return errTransport
		}
		var r agentprotocol.TLSStatusRequest
		must(f.t, agentprotocol.Decode(b, &r))
		if e := agentprotocol.ValidateTLSStatus(r); e != nil {
			f.t.Errorf("control refuses the report %s: %v", b, e)
		}
		f.report = r
		f.sent++
		return nil
	}
	return f.a.openPublicTLS()
}

// envelope is an answer; the content ID differs for each T and state.
func (f *tlsFixture) envelope(sequence int64, state string) publictls.Envelope {
	e := publictls.Envelope{Version: 1, DeploymentID: strings.Repeat("ab", 16), ServerID: 1, Sequence: sequence, State: state, Names: []string{},
		ContentID: fmt.Sprintf("%064x", sequence*10+int64(slices.Index([]string{"certificate", "none", "not_assigned", "dropped"}, state)))}
	if state == publictls.StateCertificate || state == publictls.StateNone {
		e.Mode, e.Names = "acme", tlsTestNames
	}
	if state == publictls.StateDropped {
		e.DroppedSequence = sequence
	}
	return e
}

func tlsActive(t testing.TB, version int) *publictls.Active {
	t.Helper()
	m, e := publictls.ParseBundle(publictlsfixture.Bundle(t, publictlsfixture.Key(t), tlsTestNames, 0), tlsTestNames, publictlsfixture.Now)
	must(t, e)
	return publictls.NewActive(m, version)
}

func (f *tlsFixture) certificate(sequence int64, active *publictls.Active) publictls.Envelope {
	e := f.envelope(sequence, publictls.StateCertificate)
	e.Active = active
	return e
}

func (f *tlsFixture) challenge(epoch int64) *publictls.Challenge {
	f.t.Helper()
	c, e := acmefixture.Challenge(tlsTestNames, epoch, f.now.Add(time.Hour))
	must(f.t, e)
	return c
}

func (f *tlsFixture) pass() { f.t.Helper(); must(f.t, f.a.publicTLSPass(f.t.Context())) }

// held is the certificate version in the file on disk, 0 for none.
func (f *tlsFixture) held() int64 {
	f.t.Helper()
	b, e := os.ReadFile(filepath.Join(f.jdir, publicTLSFile))
	must(f.t, e)
	var r tlsRecord
	must(f.t, json.Unmarshal(b, &r))
	if r.Certificate == nil {
		return 0
	}
	return int64(r.Certificate.CertificateVersion)
}

// The rules for each answer, each followed by a restart: what counts is the
// file. The names say what the edge must do.
func TestPublicTLSAcceptedAnswers(t *testing.T) {
	f := newTLSFixture(t)
	first, second := tlsActive(t, 1), tlsActive(t, 2)
	other := f.certificate(5, second)
	other.ContentID = strings.Repeat("f", 64)
	foreign := f.certificate(40, second)
	foreign.ServerID = 2
	elsewhere := f.certificate(40, second)
	elsewhere.DeploymentID = strings.Repeat("cd", 16)
	drop := func(sequence, dropped int64) publictls.Envelope {
		e := f.envelope(sequence, publictls.StateDropped)
		e.DroppedSequence = dropped
		return e
	}
	for _, c := range []struct {
		name            string
		answer          publictls.Envelope
		held            int64
		state, conflict string
		sequence        int64
	}{
		{"nothing yet", f.envelope(1, publictls.StateNone), 0, "none", "", 1},
		{"certificate", f.certificate(5, first), 1, "certificate", "", 5},
		{"replayed older answer", f.envelope(4, publictls.StateDropped), 1, "unknown", "control_rollback", 5},
		{"same T, other content", other, 1, "unknown", "control_rollback", 5},
		{"for another server", foreign, 1, "unknown", "", 5},
		{"of another deployment", elsewhere, 1, "unknown", "", 5},
		{"none keeps", f.envelope(6, publictls.StateNone), 1, "none", "certificate_kept", 6},
		{"not assigned keeps", f.envelope(7, publictls.StateNotAssigned), 1, "not_assigned", "certificate_kept", 7},
		{"replacement", f.certificate(8, second), 2, "certificate", "", 8},
		// After a restore: T has passed the edge's, the drop is an old one.
		{"drop from before the certificate", drop(9, 3), 2, "dropped", "certificate_kept", 9},
		{"drop at the certificate's T", drop(10, 8), 2, "dropped", "certificate_kept", 10},
		{"new drop", drop(11, 11), 0, "dropped", "", 11},
		{"assigned again", f.certificate(12, first), 1, "certificate", "", 12},
	} {
		f.answer = c.answer
		f.pass()
		if got := f.held(); got != c.held {
			t.Fatalf("%s: certificate version %d on disk, want %d", c.name, got, c.held)
		}
		r := f.report
		if r.State != c.state || r.Conflict != c.conflict || r.TLSSequence != c.sequence {
			t.Fatalf("%s: reported %+v", c.name, r)
		}
		// Nothing loads the certificate yet, so nothing may be called applied.
		if r.PostfixVersion != nil || r.DovecotVersion != nil {
			t.Fatalf("%s: a waiting certificate is reported as applied", c.name)
		}
		must(t, f.reopen())
	}
	f.away = true
	f.pass()
	if f.held() != 1 {
		t.Fatal("the certificate is gone while control is away")
	}
}

// A damaged file, or one of another edge, stops the agent. It is never taken
// for "nothing accepted yet", which would let an older answer in.
func TestPublicTLSDamagedFile(t *testing.T) {
	f := newTLSFixture(t)
	f.answer = f.certificate(5, tlsActive(t, 1))
	f.pass()
	path := filepath.Join(f.jdir, publicTLSFile)
	good, e := os.ReadFile(path)
	must(t, e)
	edit := func(change func(*tlsRecord)) []byte {
		var r tlsRecord
		must(t, json.Unmarshal(good, &r))
		change(&r)
		b, e := json.Marshal(r)
		must(t, e)
		return b
	}
	for name, b := range map[string][]byte{
		"empty":                    {},
		"cut":                      good[:len(good)/2],
		"unknown field":            append([]byte(`{"x":1,`), good[1:]...),
		"other server":             edit(func(r *tlsRecord) { r.ServerID = 2 }),
		"other deployment":         edit(func(r *tlsRecord) { r.DeploymentID = strings.Repeat("cd", 16) }),
		"other key":                edit(func(r *tlsRecord) { r.Certificate.Key = tlsActive(t, 1).Key }),
		"certificate missing":      edit(func(r *tlsRecord) { r.Certificate = nil }),
		"certificate from later":   edit(func(r *tlsRecord) { r.CertificateSequence = 6 }),
		"certificate from earlier": edit(func(r *tlsRecord) { r.CertificateSequence = 4 }),
	} {
		must(t, os.WriteFile(path, b, 0o600))
		if e := f.reopen(); !errors.Is(e, ErrRecovery) {
			t.Errorf("%s: %v, want a refusal to start", name, e)
		}
	}
	must(t, os.WriteFile(path, good, 0o600))
	f.now = f.now.Add(10 * 365 * 24 * time.Hour)
	if e := f.reopen(); e != nil {
		t.Fatalf("the good file with an expired certificate: %v", e)
	}
}

// The file is written before any volume, holds no challenge, and a write that
// fails leaves the last accepted answer in force.
func TestPublicTLSFileComesFirst(t *testing.T) {
	f := newTLSFixture(t)
	f.answer = f.certificate(5, tlsActive(t, 1))
	f.answer.Challenge = f.challenge(1)
	must(t, os.Chmod(f.jdir, 0o500))
	f.pass()
	must(t, os.Chmod(f.jdir, 0o700))
	if f.report.State != agentprotocol.TLSUnknown || f.report.TLSSequence != 0 {
		t.Fatalf("an answer that was not stored is reported as accepted: %+v", f.report)
	}
	f.crash = "public-tls/stored"
	if e := f.a.publicTLSPass(t.Context()); !errors.Is(e, errCrash) {
		t.Fatal(e)
	}
	if f.held() != 1 {
		t.Fatal("fixture: not stored before the crash")
	}
	b, e := os.ReadFile(filepath.Join(f.jdir, publicTLSFile))
	must(t, e)
	if bytes.Contains(b, []byte("challenge")) {
		t.Fatal("the file speaks of a challenge")
	}
	if _, e := os.Lstat(filepath.Join(f.dir, publictls.ChallengeFile)); !errors.Is(e, fs.ErrNotExist) {
		t.Fatal("the volume was written before the file")
	}
	// The same T and ID are accepted already, and the challenge still comes.
	must(t, f.reopen())
	full := f.full
	f.pass()
	if _, e := os.Lstat(filepath.Join(f.dir, publictls.ChallengeFile)); e != nil || f.full != full+1 {
		t.Fatalf("the stored answer hides the challenge after a restart: %v", e)
	}
}

// acmeHarness is the real responder on the fixture's directories. It listens on
// loopback and looks when the test says so.
type acmeHarness struct {
	t     *testing.T
	r     *acmeresponder.Responder
	looks chan time.Time
	mu    sync.Mutex
	last  string
}

func (f *tlsFixture) responder() *acmeHarness {
	f.t.Helper()
	h := &acmeHarness{t: f.t, looks: make(chan time.Time)}
	cfg := acmeresponder.Config{Listen: []netip.Addr{netip.MustParseAddr("172.29.3.20")}, Published: []netip.Addr{netip.MustParseAddr("192.0.2.10")}, Dir: f.dir, StatusDir: f.status}
	now := f.now
	r, e := acmeresponder.New(cfg, acmeresponder.Options{Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return now }, Looks: h.looks, Listen: func(ctx context.Context, _ string) (net.Listener, error) {
		l, e := new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
		if e == nil {
			h.mu.Lock()
			h.last = l.Addr().String()
			h.mu.Unlock()
		}
		return l, e
	}})
	must(f.t, e)
	h.r = r
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	f.t.Cleanup(func() {
		cancel()
		select {
		case e := <-done:
			must(f.t, e)
		case <-time.After(testwait.Limit(f.t)):
			f.t.Error("the responder does not end")
		}
	})
	h.look()
	return h
}

// look returns after a whole look: the responder takes the second value only
// when the first is done.
func (h *acmeHarness) look() {
	h.t.Helper()
	for range 2 {
		select {
		case h.looks <- time.Time{}:
		case <-time.After(testwait.Limit(h.t)):
			h.t.Fatal("the responder does not look")
		}
	}
}

// want looks and then tries the port that was opened last.
func (h *acmeHarness) want(what string, open bool) {
	h.t.Helper()
	h.look()
	h.mu.Lock()
	last := h.last
	h.mu.Unlock()
	got := false
	if last != "" {
		c, e := net.DialTimeout("tcp", last, testwait.Limit(h.t))
		if got = e == nil; got {
			_ = c.Close()
		}
	}
	if got != open {
		h.t.Fatalf("%s: port open=%t, want %t (%+v)", what, got, open, h.r.Status())
	}
}

// A challenge opens the responder's port and its removal closes it, also when
// the agent is killed after any step of either. No generation number is used
// for two contents.
func TestPublicTLSChallengeOpensAndCloses(t *testing.T) {
	for _, crash := range []string{"", "reserved", "file", "generation"} {
		t.Run("crash after "+crash, func(t *testing.T) {
			f := newTLSFixture(t)
			h := f.responder()
			used := map[uint64]string{}
			pass := func() {
				t.Helper()
				if crash != "" {
					f.crash = "edge-acme/" + crash
					if e := f.a.publicTLSPass(t.Context()); !errors.Is(e, errCrash) {
						t.Fatalf("no crash: %v", e)
					}
					// The responder may look at any time.
					h.look()
					must(t, f.reopen())
				}
				f.pass()
				n, e := gatebundle.ReadGeneration(f.dir)
				must(t, e)
				b, _ := os.ReadFile(filepath.Join(f.dir, publictls.ChallengeFile))
				if before, ok := used[n]; ok && before != string(b) {
					t.Fatalf("generation %d is used for two contents", n)
				}
				used[n] = string(b)
			}
			for epoch := range int64(2) {
				f.answer = f.envelope(10*epoch+2, publictls.StateNone)
				f.answer.Challenge = f.challenge(epoch + 1)
				pass()
				h.want("challenge", true)
				f.pass()
				if r := f.report; r.Challenge != agentprotocol.TLSChallengeReady || *r.ChallengeEpoch != epoch+1 || *r.ChallengeID != f.answer.Challenge.ID() {
					t.Fatalf("the open port is reported as %+v", r)
				}
				f.answer = f.envelope(10*epoch+3, publictls.StateNone)
				pass()
				h.want("challenge removed", false)
				if f.report.Challenge != agentprotocol.TLSChallengeNone {
					t.Fatalf("the closed port is reported as %+v", f.report)
				}
			}
		})
	}
}

// The volume is repaired from memory: control only confirms its ETag, or is
// away. The wiped volume does not get a number that was used before.
func TestPublicTLSChallengeVolumeRepaired(t *testing.T) {
	f := newTLSFixture(t)
	f.answer.Challenge = f.challenge(1)
	f.pass()
	want, e := os.ReadFile(filepath.Join(f.dir, publictls.ChallengeFile))
	must(t, e)
	before, e := gatebundle.ReadGeneration(f.dir)
	must(t, e)
	for _, away := range []bool{false, true} {
		f.away = away
		full := f.full
		for _, name := range []string{publictls.ChallengeFile, gatebundle.GenerationFile} {
			must(t, os.Remove(filepath.Join(f.dir, name)))
		}
		f.pass()
		got, e := os.ReadFile(filepath.Join(f.dir, publictls.ChallengeFile))
		n, ne := gatebundle.ReadGeneration(f.dir)
		if e != nil || ne != nil || !bytes.Equal(got, want) || n <= before || f.full != full {
			t.Fatalf("away=%t: not repaired: %v %v, generation %d after %d", away, e, ne, n, before)
		}
		before = n
		f.pass()
		if n, _ := gatebundle.ReadGeneration(f.dir); n != before {
			t.Fatal("a volume in order is written again")
		}
	}
	// Away and restarted, the agent still ends the challenge at its deadline.
	must(t, f.reopen())
	f.now = f.now.Add(time.Hour)
	f.pass()
	if _, e := os.Lstat(filepath.Join(f.dir, publictls.ChallengeFile)); !errors.Is(e, fs.ErrNotExist) {
		t.Fatal("the expired challenge stays")
	}
	f.away = false
	f.pass()
	if f.report.Challenge != agentprotocol.TLSChallengeExpired {
		t.Fatalf("the expired challenge is reported as %q", f.report.Challenge)
	}
}

// A challenge that the responder would refuse is not published.
func TestPublicTLSBadChallenge(t *testing.T) {
	f := newTLSFixture(t)
	c := f.challenge(1)
	// A plain certificate, without the extension of RFC 8737.
	c.Certificates = []publictls.ChallengeCertificate{acmefixture.Certificate(tlsTestNames[0], []byte("no certificate"))}
	f.answer.Challenge = c
	f.pass()
	if _, e := os.Lstat(filepath.Join(f.dir, publictls.ChallengeFile)); !errors.Is(e, fs.ErrNotExist) || f.report.Challenge != agentprotocol.TLSChallengeWaiting {
		t.Fatalf("a refused challenge: file %v, reported %q", e, f.report.Challenge)
	}
}

// The responder does not know the configured names, so the agent refuses a
// challenge for any other name, with the whole answer.
func TestPublicTLSChallengeForOtherName(t *testing.T) {
	f := newTLSFixture(t)
	f.pass()
	e := f.envelope(2, publictls.StateNone)
	e.Challenge = f.challenge(1)
	send := func(names []string) {
		t.Helper()
		// Encoded here with a right digest, because control's encoder refuses it.
		e.Names, e.Digest = names, ""
		b, err := json.Marshal(e)
		must(t, err)
		payload := append(bytes.TrimSuffix(b, []byte(`,"payload_sha256":""}`)), '}')
		e.Digest = fmt.Sprintf("%x", sha256.Sum256(payload))
		f.raw, err = json.Marshal(e)
		must(t, err)
		f.pass()
	}
	send([]string{"other.example.org"})
	if _, err := os.Lstat(filepath.Join(f.dir, publictls.ChallengeFile)); !errors.Is(err, fs.ErrNotExist) || f.report.State != agentprotocol.TLSUnknown || f.report.TLSSequence != 1 {
		t.Fatalf("a challenge for a name that is not configured: %v, reported %+v", err, f.report)
	}
	send(tlsTestNames)
	if _, err := os.Lstat(filepath.Join(f.dir, publictls.ChallengeFile)); err != nil {
		t.Fatalf("fixture: the same challenge for the configured name is refused: %v", err)
	}
}

// What the responder's status volume says is untrusted.
func TestPublicTLSResponderStatus(t *testing.T) {
	f := newTLSFixture(t)
	c := f.challenge(3)
	f.answer.Challenge = c
	var body []byte
	l, e := net.Listen("unix", filepath.Join(f.status, "status.sock"))
	must(t, e)
	must(t, os.Chmod(filepath.Join(f.status, "status.sock"), 0o600))
	server := &http.Server{ReadHeaderTimeout: testwait.Limit(t), Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })}
	go func() { _ = server.Serve(l) }()
	t.Cleanup(func() { _ = server.Close() })
	good := acmeresponder.Status{Schema: acmeresponder.StatusSchema, Listening: true, Epoch: 3, ChallengeID: c.ID(), ExpiresAt: c.Expires}
	with := func(change func(*acmeresponder.Status)) []byte {
		s := good
		change(&s)
		b, e := json.Marshal(s)
		must(t, e)
		return b
	}
	const marker = "text-of-the-responder"
	for _, c := range []struct {
		name string
		body []byte
		want string
	}{
		{"ready", with(func(*acmeresponder.Status) {}), agentprotocol.TLSChallengeReady},
		{"not listening", with(func(s *acmeresponder.Status) { s.Listening, s.RefusalCode = false, acmeresponder.RefusalNotListening }), agentprotocol.TLSChallengeWaiting},
		{"expired there", with(func(s *acmeresponder.Status) { s.Listening, s.RefusalCode = false, acmeresponder.RefusalExpired }), agentprotocol.TLSChallengeExpired},
		{"another epoch", with(func(s *acmeresponder.Status) { s.Epoch = 2 }), agentprotocol.TLSChallengeWaiting},
		{"another challenge", with(func(s *acmeresponder.Status) { s.ChallengeID = marker }), agentprotocol.TLSChallengeWaiting},
		{"another deadline", with(func(s *acmeresponder.Status) { s.ExpiresAt = marker }), agentprotocol.TLSChallengeWaiting},
		{"unknown code", with(func(s *acmeresponder.Status) { s.Listening, s.RefusalCode = false, marker }), agentprotocol.TLSChallengeWaiting},
		{"listening with a code", with(func(s *acmeresponder.Status) { s.RefusalCode = acmeresponder.RefusalExpired }), agentprotocol.TLSChallengeWaiting},
		{"another schema", with(func(s *acmeresponder.Status) { s.Schema = 9 }), agentprotocol.TLSChallengeWaiting},
		{"too long", append(with(func(*acmeresponder.Status) {}), bytes.Repeat([]byte(" "), 64<<10)...), agentprotocol.TLSChallengeNoResponder},
		{"no JSON", []byte(marker), agentprotocol.TLSChallengeNoResponder},
	} {
		body = c.body
		f.pass()
		if f.report.Challenge != c.want {
			t.Errorf("%s: reported %q, want %q", c.name, f.report.Challenge, c.want)
		}
	}
	if f.logs.count(marker) != 0 {
		t.Error("text of the responder reached the log")
	}
}

// Without a usable volume only the challenge waits. The agent says so once.
func TestPublicTLSVolumeNotUsable(t *testing.T) {
	f := newTLSFixture(t)
	f.answer = f.certificate(2, tlsActive(t, 1))
	f.answer.Challenge = f.challenge(1)
	for name, spoil := range map[string]func(){
		"missing":      func() { f.a.cfg.Volumes[EdgeACME] = filepath.Join(f.dir, "none") },
		"mode":         func() { must(t, os.Chmod(f.dir, 0o755)) },
		"foreign file": func() { must(t, os.WriteFile(filepath.Join(f.dir, "x"), nil, 0o600)) },
	} {
		spoil()
		before := f.logs.count("missing or unsafe")
		f.pass()
		f.pass()
		if f.held() != 1 || f.report.Challenge != agentprotocol.TLSChallengeNoResponder || f.logs.count("missing or unsafe") != before+1 {
			t.Errorf("%s: held %d, reported %q, %d lines", name, f.held(), f.report.Challenge, f.logs.count("missing or unsafe")-before)
		}
		must(t, os.Chmod(f.dir, 0o700))
		_ = os.Remove(filepath.Join(f.dir, "x"))
		must(t, f.reopen())
		f.pass()
		if _, e := os.Lstat(filepath.Join(f.dir, publictls.ChallengeFile)); e != nil {
			t.Errorf("%s: the challenge does not come afterwards: %v", name, e)
		}
	}
}

// One report per change and one every 30 seconds; a lost one is sent again.
func TestPublicTLSReportInterval(t *testing.T) {
	f := newTLSFixture(t)
	step := func(what string, want int) {
		t.Helper()
		before := f.sent
		f.pass()
		if f.sent-before != want {
			t.Fatalf("%s: %d reports, want %d", what, f.sent-before, want)
		}
	}
	step("first", 1)
	step("unchanged", 0)
	f.now = f.now.Add(reportInterval)
	step("due", 1)
	f.now = f.now.Add(-time.Hour)
	step("clock set back", 1)
	f.answer = f.envelope(2, publictls.StateNotAssigned)
	step("changed", 1)
	f.away = true
	step("away", 0)
	f.away = false
	f.now = f.now.Add(reportInterval)
	step("back", 1)
	if f.conditional == 0 || f.full != 2 {
		t.Fatalf("%d whole answers, want one for each change", f.full)
	}
}

func TestPublicTLSFlags(t *testing.T) {
	base := []string{"--name", "mail-one", "--roles", "edge", "--gates", "edge=172.29.2.20", "--private-net", "172.29.1.0/24,172.29.2.0/24", "--mesh-net", "172.29.8.0/24", "--edge-gate-ipv4", "172.29.2.20"}
	c, e := ParseFlags(base, "dev")
	must(t, e)
	if c.Volumes[EdgeACME] != "/var/lib/nuntius/edge-acme" || c.Status[EdgeACME] != "/run/nuntius-acme-status" {
		t.Fatalf("defaults: %v %v", c.Volumes, c.Status)
	}
	for _, bad := range [][]string{
		{"--edge-acme-dir", "relative"}, {"--edge-acme-dir", "/var/lib/nuntius/edge-replica"},
		{"--edge-acme-dir", "/var/lib/nuntius/agent-journal/x"}, {"--edge-acme-status-dir", "/var/lib/nuntius/edge-acme"},
	} {
		if _, e := ParseFlags(append(slices.Clone(base), bad...), "dev"); !errors.Is(e, ErrConfig) {
			t.Errorf("%v accepted: %v", bad, e)
		}
	}
}

// Through the real gates and control. An answer that is refused keeps neither
// the internal certificates nor G from moving; keys reach only their files; and
// after a restore an old drop is not obeyed, a new one is.
func TestPublicTLSThroughGates(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.cfg.Volumes[EdgeACME] = ownDir(t)
	f.provision()
	sid := f.a.id.state.ServerID
	configure := func(edges, drop []int64) {
		t.Helper()
		must(t, secrets.ConfigureTLS(f.ctx, f.st, f.sec, secrets.TLSConfiguration{Mode: "imported", Names: tlsTestNames, Edges: edges, DropEdges: drop}))
	}
	imported := func() {
		t.Helper()
		must(t, secrets.ImportTLS(f.ctx, f.st, f.sec, publictlsfixture.BundleAt(t, publictlsfixture.Key(t), tlsTestNames, 0, f.clock.Now())))
	}
	pass := func() {
		t.Helper()
		if e := f.a.Reconcile(f.ctx); e != nil && !errors.Is(e, ErrNotReady) {
			t.Fatal(e)
		}
	}
	reported := func(state, conflict string) {
		t.Helper()
		status, e := secrets.TLSStatus(f.ctx, f.st, f.sec)
		must(t, e)
		if got := f.a.tls.record; !strings.Contains(string(f.a.tls.report), `"state":"`+state+`","conflict":"`+conflict+`"`) {
			t.Fatalf("reported %s, want state %q conflict %q; T %d\n%s", f.a.tls.report, state, conflict, got.Sequence, status)
		}
	}
	configure([]int64{sid}, nil)
	imported()
	pass()
	reported("certificate", "")
	key := f.a.tls.record.Certificate.Key
	// Where the private key is, and with which mode: the agent's own file, one
	// file for Postfix and one for the config process of edge Dovecot.
	places := map[string]fs.FileMode{
		filepath.Join(f.cfg.JournalDir, publicTLSFile):   0o600,
		filepath.Join(f.cfg.Volumes[Postfix], "tls.pem"): 0o400,
		filepath.Join(f.cfg.Volumes[EdgeDovecot], "sets", strconv.FormatUint(f.a.journal.State().Dovecot[EdgeDovecot].Set, 10), "server.pem"): 0o440,
	}
	for _, root := range append(slices.Collect(maps.Values(f.cfg.Volumes)), f.cfg.JournalDir, f.cfg.StagingDir, f.cfg.IdentityDir) {
		must(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, e error) error {
			if e != nil || !d.Type().IsRegular() {
				return e
			}
			b, e := os.ReadFile(path)
			body, _ := json.Marshal(key)
			has := bytes.Contains(b, []byte(key)) || bytes.Contains(b, body[1:len(body)-1])
			mode, want := places[path]
			if has != want {
				t.Errorf("%s: mail key there=%t, want %t", path, has, want)
			}
			if st, e := d.Info(); e != nil || want && st.Mode() != mode {
				t.Errorf("%s: mode %v, want %v (%v)", path, st.Mode(), mode, e)
			}
			delete(places, path)
			return e
		}))
	}
	if len(places) != 0 {
		t.Errorf("no mail key at %v", places)
	}
	versions := func(what, postfix, dovecot string) {
		t.Helper()
		if want := `"postfix_version":` + postfix + `,"dovecot_version":` + dovecot; !strings.Contains(string(f.a.tls.report), want) {
			t.Fatalf("%s: reported %s, want %s", what, f.a.tls.report, want)
		}
	}
	versions("first pass", "null", "null")
	pass()
	versions("Dovecot is not started", "1", "null")
	f.dc[EdgeDovecot].Start()
	pass()
	pass()
	versions("both", "1", "1")
	// A renewal keeps the open session. The one after it waits for that session,
	// and the report still names what Dovecot has.
	f.dc[EdgeDovecot].Open("a@example.test", "192.0.2.1")
	for _, dovecot := range []string{"2", "2"} {
		f.clock.seconds.Add(120)
		imported()
		pass()
		pass()
		versions("renewal", strconv.Itoa(f.a.tls.record.Certificate.CertificateVersion), dovecot)
	}
	if n := len(f.dc[EdgeDovecot].Users()); n != 1 || f.dc[EdgeDovecot].stops != 0 {
		t.Fatalf("%d sessions after the renewals", n)
	}
	f.dc[EdgeDovecot].CloseAll()
	sql := func(statement string) {
		t.Helper()
		must(t, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			_, e := tx.Tx.Exec(ctx, statement)
			return e
		}))
	}
	// A restored database: a lower T, and the drop that had been taken back.
	restored := f.a.tls.record.Sequence
	sql(`UPDATE public_tls_profile SET tls_sequence=1; UPDATE public_tls_edge SET dropped_at=now(),dropped_sequence=1`)
	g := f.a.journal.State().HighestGeneration
	leaf := f.a.id.key("agent").Certificate
	f.clock.seconds.Add(int64(11 * 24 * time.Hour / time.Second))
	f.publish()
	f.publish()
	// This pass posts the new CSRs, and control has no publication for them yet.
	if e := f.a.Reconcile(f.ctx); !errors.Is(e, errTransport) {
		t.Fatal(e)
	}
	f.publish()
	pass()
	reported("unknown", "control_rollback")
	if f.a.journal.State().HighestGeneration <= g || bytes.Equal(leaf, f.a.id.key("agent").Certificate) {
		t.Fatal("a refused public TLS answer holds up G or the renewal of the agent's certificate")
	}
	sql(`UPDATE public_tls_profile SET tls_sequence=` + strconv.FormatInt(restored+5, 10))
	pass()
	reported("dropped", "certificate_kept")
	sql(`INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(900,'edge-other','{edge}',now())`)
	configure([]int64{900}, []int64{sid})
	pass()
	reported("dropped", "")
	if f.a.tls.record.Certificate != nil {
		t.Fatal("the new drop is not obeyed")
	}
	f.clock.seconds.Add(120)
	pass()
	pass()
	versions("dropped", "null", "null")
	if _, e := os.Lstat(filepath.Join(f.cfg.Volumes[Postfix], "tls.pem")); !errors.Is(e, fs.ErrNotExist) || bytes.Contains(f.dc[EdgeDovecot].readConf(), []byte("server.pem")) {
		t.Fatalf("the dropped certificate is still in use: %v", e)
	}
}

func TestPublicTLSKeysNotLogged(t *testing.T) {
	f := newTLSFixture(t)
	f.answer = f.certificate(2, tlsActive(t, 1))
	f.answer.Challenge = f.challenge(1)
	f.pass()
	f.answer = f.envelope(3, publictls.StateDropped)
	f.pass()
	if f.held() != 0 || f.logs.count("a new answer is accepted") != 2 {
		t.Fatal("fixture: the answers were not accepted")
	}
	if f.logs.count("PRIVATE KEY") != 0 {
		t.Fatal("a private key reached the log")
	}
}

func TestPublicTLSGenerationLast(t *testing.T) {
	f := newTLSFixture(t)
	hook, seen := f.a.hook, 0
	f.a.hook = func(v Volume, step string) error {
		if v == EdgeACME && step == "file" {
			seen++
			n, e := gatebundle.ReadGeneration(f.dir)
			if e == nil && n == f.a.journal.State().Volumes[EdgeACME].Reserved {
				t.Error("generation is written before the file")
			}
		}
		return hook(v, step)
	}
	f.answer.Challenge = f.challenge(1)
	f.pass()
	f.answer = f.envelope(2, publictls.StateNone)
	f.pass()
	if seen != 2 {
		t.Fatalf("fixture: %d writes, want 2", seen)
	}
}

func TestPublicTLSNotModified(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.cfg.Volumes[EdgeACME] = ownDir(t)
	f.provision()
	sid := f.a.id.state.ServerID
	must(t, secrets.ConfigureTLS(f.ctx, f.st, f.sec, secrets.TLSConfiguration{Mode: "imported", Names: tlsTestNames, Edges: []int64{sid}}))
	must(t, secrets.ImportTLS(f.ctx, f.st, f.sec, publictlsfixture.BundleAt(t, publictlsfixture.Key(t), tlsTestNames, 0, f.clock.Now())))
	if state, _, e := f.a.fetchPublicTLS(f.ctx); e != nil || state != publictls.StateCertificate {
		t.Fatal(state, e)
	}
	if _, e := f.a.transport.publicTLS(f.ctx, f.a.tls.etag); !errors.Is(e, errUnchanged) {
		t.Fatalf("the same ETag: %v", e)
	}
	if state, _, e := f.a.fetchPublicTLS(f.ctx); e != nil || state != publictls.StateCertificate {
		t.Fatalf("second pass: state %q, %v", state, e)
	}
}
