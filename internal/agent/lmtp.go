package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"regexp"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
)

// A refused mail that the operator released goes to the edge's own Dovecot over LMTP, the
// way that Postfix takes for every mail, so it needs no second way to the stores
// (pklnx/nuntius#167).

const (
	// lmtpReply is how long one answer before the mail may take, and lmtpOpen all of them
	// together: a mailbox whose store is silent must not hold up the others for long.
	lmtpReply = 10 * time.Second
	lmtpOpen  = 60 * time.Second
	// lmtpMail is for all that comes after: the mail and the answers to it. With lmtpOpen it
	// is below the ten minutes that the mail belongs to this edge (store.ReleaseLease).
	lmtpMail = 420 * time.Second
	// lmtpWrite is how long Dovecot may take no bytes.
	lmtpWrite = 30 * time.Second
	// lmtpLast is for the answers after the end of the mail. The edge's Dovecot gives a
	// store up after 125 s and then answers itself.
	lmtpLast = 150 * time.Second
	// maxLMTPReplies bounds what is read of one session.
	maxLMTPReplies = 1 << 20
)

// lmtpTimes are these limits; tests make them short.
type lmtpTimes struct{ reply, open, fetch, mail, write, last time.Duration }

var defaultLMTPTimes = lmtpTimes{lmtpReply, lmtpOpen, refusedFetch, lmtpMail, lmtpWrite, lmtpLast}

// lmtpSession is an open session with the mailboxes that were accepted, in the order of
// the answers after the mail.
type lmtpSession struct {
	c        net.Conn
	r        *textproto.Reader
	times    lmtpTimes
	accepted []agentprotocol.RefusedMailbox
	over     *time.Timer // closes the connection when times.mail is over
}

// errSilent: no answer in time, or the connection ended.
var errSilent = errors.New("no answer")

// reply reads one answer.
func (s *lmtpSession) reply(d time.Duration) (code int, text string, err error) {
	if err := s.c.SetReadDeadline(time.Now().Add(d)); err != nil {
		return 0, "", errSilent
	}
	code, text, err = s.r.ReadResponse(0)
	if err != nil {
		return 0, "", errSilent
	}
	return code, text, nil
}

func (s *lmtpSession) ask(d time.Duration, format string, args ...any) (int, string, error) {
	if err := s.c.SetWriteDeadline(time.Now().Add(d)); err != nil {
		return 0, "", errSilent
	}
	if _, err := fmt.Fprintf(s.c, format+"\r\n", args...); err != nil {
		return 0, "", errSilent
	}
	return s.reply(d)
}

var enhanced = regexp.MustCompile(`^[245]\.(\d{1,3})\.(\d{1,3})(\s|$)`)

// cause is why an answer refuses a mailbox: before the mail, or after it.
func cause(code int, text string) string {
	m := enhanced.FindStringSubmatch(text)
	switch {
	case m != nil && m[1] == "2" && m[2] == "2":
		return "full"
	case code >= 500:
		return "refused"
	}
	return "store"
}

func failed(m agentprotocol.RefusedMailbox, why string) agentprotocol.RefusedResult {
	return agentprotocol.RefusedResult{Mailbox: m.ID, Result: agentprotocol.RefusedFailed, Cause: why}
}

// openLMTP begins a session for a mail to these mailboxes, up to the answer to each of
// them. A mailbox that gets no answer is given up, and the session begins again without it.
// It returns nil if none is accepted, and what became of the others.
func openLMTP(ctx context.Context, dial func(context.Context) (net.Conn, error), times lmtpTimes, to []agentprotocol.RefusedMailbox) (*lmtpSession, []agentprotocol.RefusedResult) {
	ctx, cancel := context.WithTimeout(ctx, times.open)
	defer cancel()
	out := map[int64]agentprotocol.RefusedResult{}
	left := to
	for {
		s, silent := tryLMTP(ctx, dial, times, left, out)
		if silent < 0 {
			var results []agentprotocol.RefusedResult
			for _, m := range to {
				if r, ok := out[m.ID]; ok {
					results = append(results, r)
				}
			}
			return s, results
		}
		var next []agentprotocol.RefusedMailbox
		for i, m := range left {
			if _, refused := out[m.ID]; i == silent {
				out[m.ID] = failed(m, "store")
			} else if !refused {
				next = append(next, m)
			}
		}
		left = next
	}
}

// tryLMTP is one session. silent is the mailbox that got no answer, or -1.
func tryLMTP(ctx context.Context, dial func(context.Context) (net.Conn, error), times lmtpTimes, to []agentprotocol.RefusedMailbox, out map[int64]agentprotocol.RefusedResult) (_ *lmtpSession, silent int) {
	fail := func(why string) (*lmtpSession, int) {
		for _, m := range to {
			if _, done := out[m.ID]; !done {
				out[m.ID] = failed(m, why)
			}
		}
		return nil, -1
	}
	if len(to) == 0 {
		return nil, -1
	}
	if ctx.Err() != nil {
		return fail("store")
	}
	dialCtx, cancel := context.WithTimeout(ctx, times.reply)
	defer cancel()
	c, err := dial(dialCtx)
	if err != nil {
		return fail("edge")
	}
	// Only up to the return: the session goes on after ctx.
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	s := &lmtpSession{c: c, times: times, r: textproto.NewReader(bufio.NewReader(io.LimitReader(c, maxLMTPReplies)))}
	code, _, err := s.reply(times.reply)
	for _, step := range []string{"LHLO agent.nuntius.internal", "MAIL FROM:<>"} {
		if err != nil || code/100 != 2 {
			_ = c.Close()
			return fail("edge")
		}
		code, _, err = s.ask(times.reply, "%s", step)
	}
	if err != nil || code/100 != 2 {
		_ = c.Close()
		return fail("edge")
	}
	for i, m := range to {
		if ctx.Err() != nil {
			break
		}
		code, text, err := s.ask(times.reply, "RCPT TO:<%s>", m.Address)
		switch {
		case err != nil:
			_ = c.Close()
			return nil, i
		case code/100 == 2:
			s.accepted = append(s.accepted, m)
		default:
			out[m.ID] = failed(m, cause(code, text))
		}
	}
	if len(s.accepted) == 0 || !stop() {
		_ = c.Close()
		return fail("store")
	}
	return s, -1
}

// each is the same result for every mailbox that was accepted.
func (s *lmtpSession) each(result, why string) []agentprotocol.RefusedResult {
	out := make([]agentprotocol.RefusedResult, 0, len(s.accepted))
	for _, m := range s.accepted {
		out = append(out, agentprotocol.RefusedResult{Mailbox: m.ID, Result: result, Cause: why})
	}
	return out
}

// send sends the mail that body writes, without its end. If anything goes wrong it closes
// the connection: Dovecot throws away a mail without an end.
func (s *lmtpSession) send(body func(*releasedMail) error) error {
	s.over = time.AfterFunc(s.times.mail, func() { _ = s.c.Close() })
	code, _, err := s.ask(s.times.reply, "DATA")
	if err == nil && code != 354 {
		err = fmt.Errorf("answer %d to DATA", code)
	}
	if err == nil {
		w := bufio.NewWriterSize(patientWriter{s.c, s.times.write}, 64<<10)
		m := &releasedMail{w: w}
		if err = body(m); err == nil {
			m.finish()
			err = w.Flush()
		}
	}
	if err != nil {
		s.close()
	}
	return err
}

func (s *lmtpSession) close() {
	s.over.Stop()
	_ = s.c.Close()
}

// end sends the end of the mail and waits for the answer for each mailbox. From its first
// byte on, a mailbox without an answer may have the mail.
func (s *lmtpSession) end() []agentprotocol.RefusedResult {
	defer s.close()
	out := s.each(agentprotocol.RefusedUnknown, "")
	if s.c.SetWriteDeadline(time.Now().Add(s.times.write)) != nil {
		return out
	}
	if _, err := io.WriteString(s.c, ".\r\n"); err != nil {
		return out
	}
	until := time.Now().Add(s.times.last)
	for i, m := range s.accepted {
		code, text, err := s.reply(time.Until(until))
		if err != nil {
			return out
		}
		e := enhanced.FindStringSubmatch(text)
		switch {
		case code/100 == 2:
			out[i].Result = agentprotocol.RefusedStored
		case e != nil && e[1] == "4":
			// The network to the store failed after the mail was on its way there.
		default:
			why := cause(code, text)
			if why == "store" {
				why = "refused"
			}
			out[i] = failed(m, why)
		}
	}
	_, _ = io.WriteString(s.c, "QUIT\r\n")
	return out
}

// patientWriter gives each write its own time.
type patientWriter struct {
	c net.Conn
	d time.Duration
}

func (w patientWriter) Write(p []byte) (int, error) {
	if err := w.c.SetWriteDeadline(time.Now().Add(w.d)); err != nil {
		return 0, err
	}
	return w.c.Write(p)
}

// maxHeldLine is how much of a line of the header is held to look at its name.
const maxHeldLine = 8 << 10

// releasedMail writes a refused mail as LMTP wants it, piece by piece. It leaves out the
// lines of the header that only our own filter may set: with one of them a sender could
// put the mail into a folder, or write a text that looks like ours. Lines get the ends of
// SMTP, and a dot at their start a second one.
type releasedMail struct {
	w *bufio.Writer
	// body: the header is over. inside: the current line has begun.
	body, inside bool
	// cr: the last byte was a CR that nothing says about yet.
	cr bool
	// line is the start of the current line of the header. When it is known what it is,
	// open says so, and drop says whether its field is left out.
	line       []byte
	open, drop bool
	fields     bool // there was a field
}

// add writes a line of ours. It comes before the mail.
func (m *releasedMail) add(name, value string) { _, _ = m.w.WriteString(name + ": " + value + "\r\n") }

// Write never fails; the writer below keeps its error for Flush.
func (m *releasedMail) Write(p []byte) (int, error) {
	for _, c := range p {
		if m.cr {
			m.cr = false
			if c != '\n' {
				if m.body {
					m.put('\r')
				} else {
					m.put(' ') // some programs would see a new line there
				}
			}
		}
		switch c {
		case '\r':
			m.cr = true
		case '\n':
			m.endLine()
		default:
			m.put(c)
		}
	}
	return len(p), nil
}

// put is one byte inside a line.
func (m *releasedMail) put(c byte) {
	if m.body {
		if !m.inside && c == '.' {
			_ = m.w.WriteByte('.')
		}
		m.inside = true
		_ = m.w.WriteByte(c)
		return
	}
	m.inside = true
	if m.open {
		if !m.drop {
			_ = m.w.WriteByte(c)
		}
		return
	}
	if m.line = append(m.line, c); len(m.line) == maxHeldLine {
		m.look()
	}
}

// look decides about the current line of the header and writes what is held of it.
func (m *releasedMail) look() {
	m.open = true
	if m.line[0] != ' ' && m.line[0] != '\t' {
		name, _, _ := bytes.Cut(m.line, []byte(":"))
		m.drop = strings.HasPrefix(strings.ToLower(string(name)), "x-nuntius-")
		m.fields = true
	} else if !m.fields {
		m.drop = true // it would continue a line of ours
	}
	if !m.drop {
		if m.line[0] == '.' {
			_ = m.w.WriteByte('.')
		}
		_, _ = m.w.Write(m.line)
	}
	m.line = m.line[:0]
}

func (m *releasedMail) endLine() {
	switch {
	case m.body:
		_, _ = m.w.WriteString("\r\n")
	case !m.inside:
		m.body = true
		_, _ = m.w.WriteString("\r\n")
	default:
		if !m.open {
			m.look()
		}
		if !m.drop {
			_, _ = m.w.WriteString("\r\n")
		}
	}
	m.inside, m.open = false, false
}

// finish ends the last line.
func (m *releasedMail) finish() {
	if m.cr = false; m.inside {
		m.endLine()
	}
}
