package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/quarantine"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testwait"
)

// released is the mail as LMTP gets it, with body in pieces of this size.
func released(body string, size int, add ...string) string {
	var out bytes.Buffer
	m := &releasedMail{w: bufio.NewWriter(&out)}
	for i := 0; i < len(add); i += 2 {
		m.add(add[i], add[i+1])
	}
	for len(body) > 0 {
		n := min(size, len(body))
		_, _ = m.Write([]byte(body[:n]))
		body = body[n:]
	}
	m.finish()
	_ = m.w.Flush()
	return out.String()
}

// The lines that only our filter may set go, however they are written and wherever a piece
// ends. Everything else stays byte for byte, but for the ends of lines and the dots.
func TestReleasedMailText(t *testing.T) {
	long := strings.Repeat("a", 3*maxHeldLine)
	for name, c := range map[string]struct{ in, want string }{
		"plain":                    {"Subject: a\r\n\r\nb\r\n", "Subject: a\r\n\r\nb\r\n"},
		"our lines":                {"A: 1\r\nX-Nuntius-Junk: yes\r\nB: 2\r\nX-Nuntius-Reason: r\r\n\r\nb\r\n", "A: 1\r\nB: 2\r\n\r\nb\r\n"},
		"capitals":                 {"X-NUNTIUS-JUNK: yes\r\nx-nuntius-scan: no\r\nA: 1\r\n\r\n", "A: 1\r\n\r\n"},
		"folded":                   {"X-Nuntius-Reason: a\r\n b\r\n\tc: d\r\nA: 1\r\n 2\r\n\r\n", "A: 1\r\n 2\r\n\r\n"},
		"a blank before the colon": {"X-Nuntius-Junk : yes\r\nX-Nuntius-Junk\t:yes\r\nA: 1\r\n\r\n", "A: 1\r\n\r\n"},
		"an empty folded line":     {"X-Nuntius-Junk:\r\n \r\n yes\r\nA: 1\r\n\r\n", "A: 1\r\n\r\n"},
		"bare LF":                  {"X-Nuntius-Junk: yes\nA: 1\n\nb\n.\nc\n", "A: 1\r\n\r\nb\r\n..\r\nc\r\n"},
		"a lone CR in the header":  {"A: 1\rX-Nuntius-Junk: yes\r\n\r\nb\rc\r\n", "A: 1 X-Nuntius-Junk: yes\r\n\r\nb\rc\r\n"},
		"not a field":              {"A: 1\r\nno field here\r\nX-Nuntius-Junk: yes\r\n\r\nb\r\n", "A: 1\r\nno field here\r\n\r\nb\r\n"},
		"in the text it stays":     {"A: 1\r\n\r\nX-Nuntius-Junk: yes\r\n", "A: 1\r\n\r\nX-Nuntius-Junk: yes\r\n"},
		"like ours, but not":       {"X-Nuntiusx: 1\r\nX-Nuntius: 2\r\n\r\n", "X-Nuntiusx: 1\r\nX-Nuntius: 2\r\n\r\n"},
		"a long line of ours":      {"X-Nuntius-Reason: " + long + "\r\n " + long + "\r\nA: 1\r\n\r\n", "A: 1\r\n\r\n"},
		"a long line":              {"A: " + long + "\r\n\r\n" + long, "A: " + long + "\r\n\r\n" + long + "\r\n"},
		"dots":                     {".A: 1\r\n\r\n.\r\n..\r\n.b\r\nc.\r\n", "..A: 1\r\n\r\n..\r\n...\r\n..b\r\nc.\r\n"},
		"begins with a blank":      {" x\r\n\ty\r\nA: 1\r\n\r\n", "A: 1\r\n\r\n"},
		"no text":                  {"A: 1", "A: 1\r\n"},
		"ends in our line":         {"A: 1\r\nX-Nuntius-Junk: yes", "A: 1\r\n"},
		"ends with CR":             {"A: 1\r\n\r\nb\r", "A: 1\r\n\r\nb\r\n"},
		"empty":                    {"", ""},
		"only text":                {"\r\nb", "\r\nb\r\n"},
	} {
		for _, size := range []int{1, 2, 7, 1 << 20} {
			if got := released(c.in, size, "X-Nuntius-Released", "now"); got != "X-Nuntius-Released: now\r\n"+c.want {
				t.Errorf("%s, pieces of %d: %.200q, want %.200q", name, size, got, c.want)
			}
		}
	}
}

// Whatever a mail is made of, no end of the mail and no line of ours comes out of it, and
// where the pieces end does not matter.
func TestReleasedMailCannotEndEarly(t *testing.T) {
	words := []string{"\r\n", "\r", "\n", ".", "\r\n.\r\n", "\n.\n", "X-Nuntius-Junk: yes", "x-nUntius-Junk", ":", " ", "\t", "A: 1", "\r\n\r\n"}
	for range 3000 {
		var in strings.Builder
		for range 1 + rand.IntN(20) {
			in.WriteString(words[rand.IntN(len(words))])
		}
		whole := released(in.String(), 1<<20)
		if got := released(in.String(), 1+rand.IntN(4)); got != whole {
			t.Fatalf("%q: %q in pieces, %q whole", in.String(), got, whole)
		}
		if strings.HasPrefix(whole, ".\r\n") || strings.Contains(whole, "\n.\r") || strings.Contains(whole, "\n.\n") || whole != "" && !strings.HasSuffix(whole, "\r\n") {
			t.Fatalf("%q ends early: %q", in.String(), whole)
		}
		if strings.Contains(strings.ReplaceAll(whole, "\r\n", ""), "\n") {
			t.Fatalf("%q has a bare LF: %q", in.String(), whole)
		}
		head, _, _ := strings.Cut("\r\n"+whole, "\r\n\r\n")
		if strings.Contains(strings.ToLower(head), "\r\nx-nuntius-") {
			t.Fatalf("%q keeps a line of ours: %q", in.String(), whole)
		}
	}
}

// mailServer stands in for the edge's Dovecot. What it answers is set for each address.
type mailServer struct {
	t    *testing.T
	addr string
	sig  testwait.Signal

	mu sync.Mutex
	// rcpt and last are the answers before and after the mail; "" is none at all, and no
	// entry is 250. gate holds the answers after the mail back until it is closed.
	rcpt, last map[string]string
	gate       chan struct{}
	data       string              // the answer to DATA, if it is not 354
	got        map[string][]string // the mails of each address
	sessions   int
	cut        int // mails that ended without their end
}

func newMailServer(t *testing.T) *mailServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	m := &mailServer{t: t, addr: ln.Addr().String(), rcpt: map[string]string{}, last: map[string]string{}, got: map[string][]string{}}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.serve(c)
		}
	}()
	return m
}

func (m *mailServer) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", m.addr)
}

func (m *mailServer) answer(of map[string]string, address string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := of[address]; ok {
		return s
	}
	return "250 2.1.5 OK"
}

func (m *mailServer) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	m.mu.Lock()
	m.sessions++
	m.mu.Unlock()
	r := textproto.NewReader(bufio.NewReader(c))
	say := func(s string) {
		if s != "" {
			_, _ = io.WriteString(c, s+"\r\n")
		}
	}
	say("220 test ready")
	var to []string
	for {
		line, err := r.ReadLine()
		if err != nil {
			return
		}
		switch {
		case strings.HasPrefix(line, "LHLO "):
			say("250-test\r\n250 ENHANCEDSTATUSCODES")
		case line == "MAIL FROM:<>":
			say("250 2.1.0 OK")
		case strings.HasPrefix(line, "RCPT TO:<"):
			address := strings.TrimSuffix(strings.TrimPrefix(line, "RCPT TO:<"), ">")
			a := m.answer(m.rcpt, address)
			if strings.HasPrefix(a, "2") {
				to = append(to, address)
			}
			say(a)
		case line == "DATA":
			m.mu.Lock()
			no := m.data
			m.mu.Unlock()
			if no != "" {
				say(no)
				continue
			}
			say("354 OK")
			var text strings.Builder
			for {
				l, err := r.R.ReadString('\n')
				if err != nil {
					m.mu.Lock()
					m.cut++
					m.mu.Unlock()
					m.sig.Notify()
					return
				}
				if l == ".\r\n" {
					break
				}
				text.WriteString(strings.TrimPrefix(l, "."))
			}
			m.mu.Lock()
			gate := m.gate
			for _, a := range to {
				if s, ok := m.last[a]; !ok || s == "" || strings.HasPrefix(s, "2") {
					m.got[a] = append(m.got[a], text.String())
				}
			}
			m.mu.Unlock()
			m.sig.Notify()
			if gate != nil {
				<-gate
			}
			for _, a := range to {
				say(m.answer(m.last, a))
			}
		case line == "QUIT":
			return
		default:
			m.t.Errorf("unexpected command %q", line)
			return
		}
	}
}

// copies is how many mails each address has.
func (m *mailServer) copies(want map[string]int) {
	m.t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	got := map[string]int{}
	for a, l := range m.got {
		got[a] = len(l)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		m.t.Fatalf("copies %v, want %v", got, want)
	}
}

func (m *mailServer) set(of map[string]string, address, answer string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	of[address] = answer
}

// releaseWorld is an agent of an edge, behind the real gates and the real control, with a
// refused mail of three pieces.
type releaseWorld struct {
	*producerFixture
	dovecot *mailServer
	logs    *logBuffer
	mail    int64
	text    string
	away    bool // control does not answer, so no report gets there
}

const (
	alice = "alice@example.org"
	bob   = "bob@example.org"
)

func newReleaseWorld(t *testing.T) *releaseWorld {
	t.Helper()
	w := &releaseWorld{producerFixture: newProducerFixture(t), dovecot: newMailServer(t), logs: &logBuffer{}}
	w.provision()
	log := slog.New(slog.NewTextHandler(w.logs, nil))
	w.a.opt.Log = log
	w.a.opt.LMTP = w.dovecot.dial
	w.a.lmtpTimes = &lmtpTimes{reply: 500 * time.Millisecond, open: testwait.Limit(t), fetch: testwait.Limit(t), mail: testwait.Limit(t), write: testwait.Limit(t), last: 500 * time.Millisecond}
	stores, err := w.st.ListStores(w.ctx)
	must(t, err)
	must(t, w.st.SetStoreState(w.ctx, stores[0].GateName, store.StoreActive))
	for _, a := range []string{"alice", "bob"} {
		addMailbox(t, w.producerFixture, "example.org", a)
	}
	w.text = "Subject: the invoice\r\nX-Nuntius-Junk: yes\r\n\r\n" + strings.Repeat(".a line of the text\r\n", 2*agentprotocol.RefusedPiece/20)
	keeper := &quarantine.Keeper{Store: w.st, Key: w.kr.Quarantine(), Limits: quarantine.Limits, Log: log, Now: w.clock.Now, Cleaner: quarantine.NewCleaner(w.st, log)}
	_, err = keeper.Keep(w.ctx, quarantine.Mail{ServerID: w.a.id.state.ServerID, Reason: "spam", Size: int64(len(w.text)), Details: quarantine.Details{From: "sender@example.com"}}, strings.NewReader(w.text))
	must(t, err)
	must(t, w.st.WalkRefusedMails(w.ctx, func(m store.RefusedMail) bool { w.mail = m.ID; return false }))
	return w
}

func (w *releaseWorld) order(again bool, to ...string) {
	w.t.Helper()
	o, err := w.st.OrderRelease(w.ctx, store.ReleaseOrder{Mail: w.mail, To: to, Again: again, Find: func(dir *store.Recipients, a string) (int64, int64) {
		_, _, mailbox, alias := edgereplica.FindRecipient(dir, a)
		return mailbox, alias
	}}, w.clock.Now())
	must(w.t, err)
	if o.New == 0 {
		w.t.Fatal("nothing was ordered")
	}
}

// states wants "state cause" of alice and bob, as far as the mail was released to them.
func (w *releaseWorld) states(want ...string) {
	w.t.Helper()
	list, err := w.st.Releases(w.ctx, w.mail, w.clock.Now())
	must(w.t, err)
	var got []string
	for _, r := range list {
		got = append(got, strings.TrimSpace(r.State+" "+r.Cause))
	}
	if !slices.Equal(got, want) {
		w.t.Fatalf("states %q, want %q\n%s", got, want, w.logs.text())
	}
}

// ends runs the pass until the release that it began is over. Control can still be busy
// with the last piece when the report comes, and then a later pass repeats it.
func (w *releaseWorld) ends() {
	w.t.Helper()
	w.a.refusedPass(w.ctx)
	for i := 0; w.a.refused.answers != nil || w.a.refused.report != nil && !w.away; i++ {
		if i > 100 {
			w.t.Fatal("the release does not end")
		}
		time.Sleep(time.Millisecond)
		w.a.refusedPass(w.ctx)
	}
}

// The mail arrives once, whole, with the sender it had and without the lines of ours, in
// the mailboxes of the order and in no other.
func TestReleasedMailArrives(t *testing.T) {
	w := newReleaseWorld(t)
	w.ends()
	w.dovecot.copies(map[string]int{})
	w.order(false, alice)
	// Control has no publication for this pass, so it ends with an error. The mail goes on.
	if err := w.a.Reconcile(w.ctx); err == nil {
		t.Fatal("the pass has no error")
	}
	w.dovecot.copies(map[string]int{alice: 1})
	w.ends()
	w.states("done")
	want := fmt.Sprintf("X-Nuntius-Released: %s\r\nX-Nuntius-Sender: sender@example.com\r\n", w.clock.Now().UTC().Format("Mon, 02 Jan 2006 15:04"))
	got := w.dovecot.got[alice][0]
	if !strings.HasPrefix(got, want[:len("X-Nuntius-Released: Mon, 02 Jan 2006")]) || !strings.Contains(got, "\r\nX-Nuntius-Sender: sender@example.com\r\nSubject: the invoice\r\n\r\n") {
		t.Errorf("the mail begins with %.300q", got)
	}
	if _, body, _ := strings.Cut(got, "\r\n\r\n"); body != w.text[strings.Index(w.text, "\r\n\r\n")+4:] {
		t.Error("the text is not that of the mail")
	}
	w.ends()
	w.dovecot.copies(map[string]int{alice: 1})
	if s := w.logs.text(); strings.Contains(s, "example.") {
		t.Errorf("the log has an address: %s", s)
	}
	// Without the role edge it asks for nothing.
	w.a.cfg.Roles = []string{"store"}
	w.order(true, alice)
	n := w.calls.Load()
	w.ends()
	if w.calls.Load() != n {
		t.Error("a store asks for released mail")
	}
}

// While the operator has to repair the agent first, it delivers nothing.
func TestNoReleasedMailBeforeRecovery(t *testing.T) {
	w := newReleaseWorld(t)
	w.publish()
	w.order(false, alice)
	for _, name := range []string{"generation", "egress.json"} {
		must(t, os.Remove(filepath.Join(w.cfg.Volumes[EdgeGate], name)))
	}
	if err := w.a.Reconcile(w.ctx); !errors.Is(err, ErrRecovery) {
		t.Fatalf("a wiped edge gate: %v", err)
	}
	w.dovecot.copies(map[string]int{})
	w.states("waiting")
}

// Each mailbox has its own result: one is full, one has a silent store, and the others get
// the mail once.
func TestReleasedMailForSeveral(t *testing.T) {
	w := newReleaseWorld(t)
	full, silent := "452 4.2.2 <"+bob+"> Mailbox is full", ""
	for _, c := range []struct {
		name string
		of   map[string]string
		says string
		want string
	}{
		{"full before the mail", w.dovecot.rcpt, full, "waiting full"},
		{"full after the mail", w.dovecot.last, full, "waiting full"},
		{"over quota for good", w.dovecot.last, "552 5.2.2 over quota", "waiting full"},
		{"no answer before the mail", w.dovecot.rcpt, silent, "waiting store"},
		{"its store is away", w.dovecot.rcpt, "451 4.4.0 Remote server not answering", "waiting store"},
		{"refused before the mail", w.dovecot.rcpt, "550 5.1.1 User doesn't exist", "waiting refused"},
		{"refused after the mail", w.dovecot.last, "451 4.3.0 Temporary internal error", "waiting refused"},
		{"the network failed after the mail", w.dovecot.last, "451 4.4.0 Remote server not answering", "waiting"},
		{"no answer after the mail", w.dovecot.last, silent, "waiting"},
	} {
		w.dovecot.mu.Lock()
		clear(w.dovecot.got)
		w.dovecot.mu.Unlock()
		w.order(true, alice, bob)
		w.dovecot.set(c.of, bob, c.says)
		w.ends()
		t.Log(c.name)
		w.states("done", c.want)
		w.dovecot.mu.Lock()
		delete(c.of, bob)
		w.dovecot.mu.Unlock()
		w.clock.seconds.Add(60)
		w.ends()
		w.states("done", "done")
		copies := map[string]int{alice: 1, bob: 1}
		if c.says == silent && c.want == "waiting" {
			copies[bob] = 2 // it had arrived, and nobody could know
		}
		w.dovecot.copies(copies)
	}
}

// Nobody was accepted: no piece leaves control, and the mail does not count as sent.
func TestNoPieceWithoutAMailbox(t *testing.T) {
	w := newReleaseWorld(t)
	w.order(false, alice)
	w.dovecot.set(w.dovecot.rcpt, alice, "451 4.4.0 Remote server not answering")
	n := w.calls.Load()
	w.ends()
	if got := w.calls.Load() - n; got != 2 {
		t.Errorf("%d requests, want the claim and the report", got)
	}
	w.states("waiting store")
	w.a.opt.LMTP = func(context.Context) (net.Conn, error) { return nil, errors.New("no Dovecot") }
	w.clock.seconds.Add(60)
	w.ends()
	w.states("waiting edge")
}

// Condition 3: the store answers only after the agent's time. The mail goes out once more
// at most, and nobody says that it did not arrive.
func TestReleasedMailWithoutAnAnswer(t *testing.T) {
	w := newReleaseWorld(t)
	w.order(false, alice)
	w.dovecot.gate = make(chan struct{})
	for _, want := range []string{"waiting", "unclear", "unclear", "unclear"} {
		w.ends()
		w.states(want)
		w.clock.seconds.Add(3600)
	}
	close(w.dovecot.gate)
	w.dovecot.copies(map[string]int{alice: 2})
}

// The stores need longer than a pass waits: the agent goes on, and a later pass has the
// answer. Meanwhile it begins nothing.
func TestSlowStoreDoesNotHoldUpTheAgent(t *testing.T) {
	w := newReleaseWorld(t)
	w.a.lmtpTimes.last = testwait.Limit(t)
	w.order(false, alice)
	w.dovecot.gate = make(chan struct{})
	w.a.refusedPass(w.ctx)
	w.states("sending")
	n := w.calls.Load()
	w.a.refusedPass(w.ctx)
	if w.calls.Load() != n || w.a.refused.answers == nil {
		t.Fatal("a pass asked for something before the answer")
	}
	close(w.dovecot.gate)
	w.ends()
	w.states("done")
	w.dovecot.copies(map[string]int{alice: 1})
}

// The agent ends after the third piece: nobody has the mail. After the lease it comes once.
func TestAgentEndsBeforeTheEndOfTheMail(t *testing.T) {
	w := newReleaseWorld(t)
	w.order(false, alice)
	w.a.hook = func(_ Volume, at string) error {
		if at == "refused-piece-2" {
			return errors.New("the agent ends")
		}
		return nil
	}
	w.a.deliverRefused(w.ctx, w.try())
	testwait.Until(t, &w.dovecot.sig, "the connection ends", func() bool {
		w.dovecot.mu.Lock()
		defer w.dovecot.mu.Unlock()
		return w.dovecot.cut == 1
	})
	w.dovecot.copies(map[string]int{})
	w.a.refused, w.a.hook = refusedMemory{}, nil // a new process knows nothing
	for until := time.Now().Add(testwait.Limit(t)); ; time.Sleep(time.Millisecond) {
		if _, err := w.a.claimRefused(w.ctx); err == nil {
			break // control is no longer busy with the last piece
		} else if time.Now().After(until) {
			t.Fatal(err)
		}
	}
	w.ends()
	w.states("sending")
	w.clock.seconds.Add(int64(store.ReleaseLease / time.Second))
	w.ends()
	w.dovecot.copies(map[string]int{})
	w.clock.seconds.Add(60)
	w.ends()
	w.states("done")
	w.dovecot.copies(map[string]int{alice: 1})
}

// A mail whose pieces do not add up to its size goes out without its end: nobody has it.
func TestReleasedMailOfAnotherSize(t *testing.T) {
	for name, more := range map[string]int64{"a byte is missing": 1, "a byte too many": -1} {
		w := newReleaseWorld(t)
		w.order(false, alice)
		try := w.try()
		try.Size += more
		if try.Pieces() != 3 {
			t.Fatalf("%d pieces", try.Pieces())
		}
		w.a.deliverRefused(w.ctx, try)
		if w.a.refused.answers != nil {
			t.Fatalf("%s: the mail has its end", name)
		}
		testwait.Until(t, &w.dovecot.sig, "the connection ends", func() bool {
			w.dovecot.mu.Lock()
			defer w.dovecot.mu.Unlock()
			return w.dovecot.cut == 1
		})
		w.dovecot.copies(map[string]int{})
		w.ends()
		w.states("waiting edge")
	}
}

// A sender that is no plain address stays out of the mail, and nothing else changes.
func TestReleasedMailWithAnOddSender(t *testing.T) {
	w := newReleaseWorld(t)
	for name, sender := range map[string]string{
		"a line end": "sender@example.com\r\nA: 1",
		"a bare LF":  "sender@example.com\nA: 1",
		"a blank":    "the sender@example.com",
		"a bracket":  "<sender@example.com",
		"too long":   strings.Repeat("a", 320) + "@example.com",
		"none":       "",
	} {
		w.order(true, alice)
		try := w.try()
		try.Sender = sender
		w.a.deliverRefused(w.ctx, try)
		w.ends()
		w.states("done")
		w.dovecot.mu.Lock()
		got := w.dovecot.got[alice]
		clear(w.dovecot.got)
		w.dovecot.mu.Unlock()
		if len(got) != 1 {
			t.Fatalf("%s: %d mails", name, len(got))
		}
		first, rest, _ := strings.Cut(got[0], "\r\n")
		if !strings.HasPrefix(first, "X-Nuntius-Released: ") || !strings.HasPrefix(rest, "Subject: the invoice\r\n\r\n") {
			t.Errorf("%s: the mail begins with %.300q", name, got[0])
		}
	}
}

// An answer of control that cannot be right begins no session.
func TestReleasedMailToAnOddAddress(t *testing.T) {
	w := newReleaseWorld(t)
	w.order(false, alice)
	must(t, w.st.PublicationTransaction(w.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		if _, err := tx.Tx.Exec(ctx, "SET LOCAL session_replication_role = replica"); err != nil { // no triggers
			return err
		}
		if _, err := tx.Tx.Exec(ctx, "ALTER TABLE mailboxes DROP CONSTRAINT mailboxes_local_part_format"); err != nil {
			return err
		}
		_, err := tx.Tx.Exec(ctx, "UPDATE mailboxes SET local_part = 'al>ice' WHERE local_part = 'alice'")
		return err
	}))
	w.ends()
	w.states("sending")
	if !strings.Contains(w.logs.text(), "control's answer cannot be right") {
		t.Errorf("log %s", w.logs.text())
	}
	w.dovecot.mu.Lock()
	defer w.dovecot.mu.Unlock()
	if w.dovecot.sessions != 0 {
		t.Errorf("%d sessions", w.dovecot.sessions)
	}
}

// The edge's Dovecot refuses the mail before it comes: it gets no line of it.
func TestReleasedMailThatDovecotDoesNotWant(t *testing.T) {
	w := newReleaseWorld(t)
	w.order(false, alice)
	w.dovecot.data = "451 4.3.0 Temporary internal error"
	w.ends()
	w.dovecot.copies(map[string]int{})
	w.states("waiting edge")
}

// Control was there for the claim and then stays away: the pass goes on after a time.
func TestPiecesHaveATimeInAll(t *testing.T) {
	w := newReleaseWorld(t)
	w.order(false, alice)
	try, dial := w.try(), w.a.transport.dial
	var away atomic.Bool
	away.Store(true)
	w.a.transport.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if away.Load() {
			return nil, errors.New("control is away")
		}
		return dial(ctx, network, address)
	}
	w.a.lmtpTimes.fetch = short
	within(t, "the wait for a piece", func() { w.a.deliverRefused(w.ctx, try) })
	away.Store(false)
	w.ends()
	w.dovecot.copies(map[string]int{})
	w.states("waiting edge")
}

// A server that lost its place in the installation while it delivered: control takes no
// report from it, and the agent does not keep it.
func TestReportThatControlForbids(t *testing.T) {
	w := newReleaseWorld(t)
	w.order(false, alice)
	w.a.deliverRefused(w.ctx, w.try())
	must(t, w.st.PublicationTransaction(w.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
		_, err := tx.Tx.Exec(ctx, "UPDATE servers SET roles = '{control,store}'")
		return err
	}))
	w.ends()
	w.dovecot.copies(map[string]int{alice: 1})
	if w.a.refused.report != nil {
		t.Error("the agent keeps the report")
	}
	w.states("sending")
}

const short = 200 * time.Millisecond

// within wants that do ends by itself.
func within(t *testing.T, what string, do func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { do(); close(done) }()
	select {
	case <-done:
	case <-time.After(testwait.Limit(t)):
		t.Fatalf("%s has no limit", what)
	}
}

// Each limit alone ends its part of a session, while the others are far away.
func TestLMTPTimes(t *testing.T) {
	far := lmtpTimes{reply: time.Hour, open: time.Hour, mail: time.Hour, write: time.Hour, last: time.Hour}
	// The Dovecot of session answers DATA, and then reads if it is told to. It never answers.
	session := func(times lmtpTimes, reads bool) *lmtpSession {
		c, dovecot := net.Pipe()
		t.Cleanup(func() { _ = dovecot.Close() })
		go func() {
			r := bufio.NewReader(dovecot)
			_, _ = r.ReadString('\n')
			_, _ = io.WriteString(dovecot, "354 OK\r\n")
			if reads {
				_, _ = io.Copy(io.Discard, r)
			}
		}()
		return &lmtpSession{c: c, r: textproto.NewReader(bufio.NewReader(c)), accepted: []agentprotocol.RefusedMailbox{{ID: 1, Address: alice}}, times: times}
	}
	endless := func(w *releasedMail) error {
		for w.w.Flush() == nil {
			_, _ = w.Write([]byte("a line\r\n"))
		}
		return nil
	}

	times := far
	times.open = short
	within(t, "the start", func() {
		s, results := openLMTP(context.Background(), func(context.Context) (net.Conn, error) {
			c, dovecot := net.Pipe()
			t.Cleanup(func() { _ = dovecot.Close() })
			go func() {
				r := bufio.NewReader(dovecot)
				_, _ = io.WriteString(dovecot, "220 test ready\r\n")
				for range 2 { // LHLO and MAIL
					_, _ = r.ReadString('\n')
					_, _ = io.WriteString(dovecot, "250 OK\r\n")
				}
				_, _ = io.Copy(io.Discard, r)
			}()
			return c, nil
		}, times, []agentprotocol.RefusedMailbox{{ID: 1, Address: alice}, {ID: 2, Address: bob}})
		want := []agentprotocol.RefusedResult{{Mailbox: 1, Result: "failed", Cause: "store"}, {Mailbox: 2, Result: "failed", Cause: "store"}}
		if s != nil || !slices.Equal(results, want) {
			t.Errorf("results %+v", results)
		}
	})

	times = far
	times.write = short
	within(t, "a write", func() {
		if session(times, false).send(endless) == nil {
			t.Error("a mail that nobody read was sent")
		}
	})

	// Every write is in time, and still the mail does not last for ever.
	times = far
	times.mail = short
	within(t, "the mail", func() {
		if session(times, true).send(endless) == nil {
			t.Error("a mail without an end was sent")
		}
	})
	within(t, "the answer", func() {
		s := session(times, true)
		if err := s.send(func(*releasedMail) error { return nil }); err != nil {
			t.Error(err)
			return
		}
		if got := s.end(); len(got) != 1 || got[0].Result != agentprotocol.RefusedUnknown {
			t.Errorf("results %+v", got)
		}
	})
}

func (w *releaseWorld) try() agentprotocol.RefusedTry {
	w.t.Helper()
	try, err := w.a.claimRefused(w.ctx)
	must(w.t, err)
	if try == nil {
		w.t.Fatal("no mail to deliver")
	}
	return *try
}

// The mail arrived, and control is away: the agent keeps the result and delivers nothing
// until control has it, also after the lease.
func TestLostReportIsNoSecondDelivery(t *testing.T) {
	w := newReleaseWorld(t)
	w.order(false, alice)
	dial := w.a.transport.dial
	w.dovecot.gate = make(chan struct{})
	w.a.lmtpTimes.last = testwait.Limit(t)
	w.a.refusedPass(w.ctx)
	w.a.transport.dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("control is away") }
	w.away = true
	close(w.dovecot.gate)
	w.ends()
	w.ends()
	if n := strings.Count(w.logs.text(), refusedNoReport); n != 1 {
		t.Errorf("%d lines about it: %s", n, w.logs.text())
	}
	w.clock.seconds.Add(int64(store.ReleaseLease/time.Second) + 60)
	w.states("waiting")
	w.a.transport.dial = dial
	w.away = false
	w.ends()
	w.states("done")
	w.ends()
	w.dovecot.copies(map[string]int{alice: 1})
}

// Control is busy or starts again while the mail is on its way: the agent asks again, and
// it is no failed try. When control takes the mail back, it does not arrive.
func TestPiecesAreAskedForAgain(t *testing.T) {
	w := newReleaseWorld(t)
	w.order(false, alice)
	dial, n := w.a.transport.dial, 0
	w.a.transport.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if n++; n > 2 && n < 6 { // the claim and the first piece passed
			return nil, errors.New("control is away")
		}
		return dial(ctx, network, address)
	}
	w.ends()
	w.states("done")
	w.dovecot.copies(map[string]int{alice: 1})

	w.a.transport.dial = dial
	w.order(true, alice)
	w.a.hook = func(_ Volume, at string) error {
		if at == "refused-piece-0" {
			return w.st.DeleteRefusedMailsByID(w.ctx, []int64{w.mail})
		}
		return nil
	}
	w.ends()
	w.dovecot.copies(map[string]int{alice: 1})
}
