package gate

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

// The proof of the filter from outside (pklnx/nuntius#160). An rspamd whose rule is
// empty accepts every mail, and nothing inside it notices. So the filter gate sends
// it a mail with the EICAR test virus, over the way that every mail takes, and lets
// mail in only while the answer is our rule's refusal.

const (
	// probeClosed and probeOpen are the times between two test viruses.
	probeClosed = 5 * time.Second
	probeOpen   = 30 * time.Second
	// probeLimit bounds one: beside ten costly mails the answer took up to 28 s.
	probeLimit = 120 * time.Second
	// probeTries is how many in a row may stay without a result before the port
	// closes. A filter that is busy or loads new signatures gives none for a time.
	probeTries = 3
	// maxMilterPacket bounds an answer.
	maxMilterPacket = 64 << 10
)

// The right answer. deploy/filter/rspamd/scan.lua has the text.
const virusAnswer = "554 5.7.1 this mail contains a virus"

// errNoResult: the filter said "try again later", or nothing in time. This is never
// a sign that a virus passes. Every other error is one, or says that nothing
// listens, and closes the port at once.
var errNoResult = errors.New("no result")

// eicar is the EICAR test file, put together here so that no scanner finds it in the
// program or the repository.
func eicar() string {
	return `X5O!P%@AP[4\PZX54(P^)7CC)7}$EIC` + `AR-STANDARD-ANTIVIRUS-` + `TEST-FILE!$H+H*`
}

// proveFilter sends test viruses until ctx ends.
func (g *Gate) proveFilter(ctx context.Context) {
	defer g.wg.Done()
	tries := 0
	for {
		err := g.probe(ctx)
		if ctx.Err() != nil {
			return
		}
		next := g.proved(err, &tries)
		again := make(chan struct{})
		t := g.clock.AfterFunc(next, func() { close(again) })
		if h := g.hooks.probed; h != nil {
			h(next)
		}
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-again:
		}
	}
}

// proved opens or closes the port after a test virus, and returns the time until the
// next one.
func (g *Gate) proved(err error, tries *int) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err == nil {
		*tries = 0
		if !g.passed {
			g.log.Info("the filter refused the test virus: mail may pass")
		}
		g.passed = true
	} else {
		*tries++
		g.rate.warn("milter", "the filter did not refuse the test virus", "in a row", *tries, "err", err.Error())
		if g.passed && errors.Is(err, errNoResult) && *tries < probeTries {
			return probeOpen
		}
		g.passed = false
	}
	if m := g.mat.Load(); m != nil && !g.stopped {
		g.applyProof(m, g.clock.Now())
	}
	g.observeLocked()
	if !g.passed {
		return probeClosed
	}
	return probeOpen
}

// applyProof opens or closes the milter port (g.mu held).
func (g *Gate) applyProof(m *material, now time.Time) {
	for _, grp := range g.ingress {
		switch may := g.mayListen(m, grp.spec, now); {
		case !grp.spec.Milter || may == (grp.lns != nil):
		case may:
			lns, err := g.bind(grp)
			if err != nil {
				g.log.Error("the port does not open", "listener", grp.spec.Name, "err", err.Error())
				g.passed = false // the next test virus tries again
				return
			}
			g.open(grp, lns)
		default:
			g.shut(grp, "the filter did not refuse the test virus")
		}
	}
}

// probe sends one test virus; nil when the filter refused it with our text.
func (g *Gate) probe(ctx context.Context) error {
	c, err := g.dial(netip.AddrPortFrom(g.cfg.Target, milterPort()))
	if err != nil {
		return probeError(err)
	}
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	late := make(chan struct{})
	t := g.clock.AfterFunc(probeLimit, func() { close(late); _ = c.Close() })
	defer t.Stop()
	answer, err := askMilter(c)
	select {
	case <-late:
		return fmt.Errorf("%w: silent for %s", errNoResult, probeLimit)
	default:
	}
	switch {
	case err != nil:
		return probeError(err)
	case answer == virusAnswer:
		return nil
	case strings.HasPrefix(answer, "451 ") || answer == "t":
		return fmt.Errorf("%w: it answered %.80q", errNoResult, answer)
	}
	return fmt.Errorf("it answered %.80q", answer)
}

// milterPort is the port of the filter gate's target.
func milterPort() uint16 {
	return specs[RoleFilter][slices.IndexFunc(specs[RoleFilter], func(s Spec) bool { return s.Milter })].TargetPort
}

// probeError tells a dial without an answer from a refused connection.
func probeError(err error) error {
	var ne net.Error
	if !errors.Is(err, syscall.ECONNREFUSED) && (errors.Is(err, context.Canceled) || errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()) {
		return fmt.Errorf("%w: %w", errNoResult, err)
	}
	return err
}

// readMilter reads one answer: its letter and its text.
func readMilter(r io.Reader) (byte, string, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, "", err
	}
	n := binary.BigEndian.Uint32(head[:4])
	if n < 1 || n > maxMilterPacket {
		return 0, "", errors.New("not the milter protocol")
	}
	b := make([]byte, n-1)
	_, err := io.ReadFull(r, b)
	return head[4], strings.TrimRight(string(b), "\x00"), err
}

// milterStep adds one step to out.
func milterStep(out []byte, step byte, data string) []byte {
	out = binary.BigEndian.AppendUint32(out, uint32(len(data)+1)) // #nosec G115 -- short constants
	return append(append(out, step), data...)
}

// greetMilter is the start of every connection of Postfix, before any mail.
func greetMilter(w io.Writer, r io.Reader) error {
	// Version 6, every change allowed, no answer before the end of the mail.
	if _, err := w.Write(milterStep(nil, 'O', "\x00\x00\x00\x06\x00\x00\x01\xff\x00\x1f\xf0\x80")); err != nil {
		return err
	}
	if step, _, err := readMilter(r); err != nil {
		return err
	} else if step != 'O' {
		return errors.New("not the milter protocol")
	}
	return nil
}

// askMilter sends the test virus over the milter protocol, as Postfix would, and
// returns the answer: the text of a reply, or the letter of another decision. It
// tells no address of a client, so that no rule about addresses sees one.
func askMilter(c net.Conn) (string, error) {
	r := bufio.NewReader(c)
	if err := greetMilter(c, r); err != nil {
		return "", err
	}
	packet := milterStep
	mail := packet(nil, 'C', "probe.nuntius.internal\x00U")
	mail = packet(mail, 'H', "probe.nuntius.internal\x00")
	mail = packet(mail, 'M', "<>\x00")
	mail = packet(mail, 'R', "<probe@filter.nuntius.internal>\x00")
	for _, h := range []string{"From\x00 probe@filter.nuntius.internal", "Subject\x00 test virus", "MIME-Version\x00 1.0", "Content-Type\x00 text/plain"} {
		mail = packet(mail, 'L', h+"\x00")
	}
	mail = packet(mail, 'N', "")
	mail = packet(mail, 'B', eicar()+"\r\n")
	mail = packet(mail, 'E', "")
	if _, err := c.Write(mail); err != nil {
		return "", err
	}
	for {
		switch step, text, err := readMilter(r); {
		case err != nil:
			return "", err
		case step == 'y':
			_, _ = c.Write(packet(nil, 'Q', ""))
			return text, nil
		case strings.IndexByte("artd", step) >= 0:
			return string(step), nil
		case step == 'c':
			// "Continue" at the end of a mail accepts it. No other step is answered.
			return "c", nil
		}
	}
}
