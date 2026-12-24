package agent

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/publictls"
	"github.com/pklnx/nuntius/internal/testwait"
)

// publicPhase are the phases of the public certificate (pklnx/nuntius#101).
// The clients use STARTTLS on 143, which shows the certificate that 993 and 995
// show.
func (n *native) publicPhase(phase string) bool {
	t := n.t
	switch phase {
	case "public-first":
		// Dovecot answers OK to STARTTLS also without a certificate, and then
		// ends the handshake without showing one.
		c := n.dial(EdgeDovecot)
		if r := c.cmd("STARTTLS"); !strings.HasPrefix(r, "a OK") {
			t.Fatalf("STARTTLS: %s", r)
		}
		tc := tls.Client(c.c, &tls.Config{ServerName: tlsTestNames[0], MinVersion: tls.VersionTLS12})
		must(t, tc.SetDeadline(time.Now().Add(testwait.Limit(t))))
		var shown *tls.CertificateVerificationError
		if err := tc.HandshakeContext(t.Context()); err == nil || errors.As(err, &shown) || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("TLS without a certificate: %v", err)
		}
		_ = tc.Close()
		one := n.publicCert(1, 90*24*time.Hour)
		n.publicStep("public", one)
		n.observed(EdgeDovecot, 0)
		n.reloads(1)
		n.tlsSession("one@example.test", one).logout()
	case "public":
		n.publicRenewal()
	case "public-close":
		n.publicClose()
	default:
		return false
	}
	return true
}

// publicCert is a certificate that ends after d by the agent's clock.
func (n *native) publicCert(version int, d time.Duration) *publictls.Active {
	n.t.Helper()
	return tlsActiveUntil(n.t, version, n.a.now().Add(d))
}

// publicStep is a step whose only change is the public certificate.
func (n *native) publicStep(leaf string, c *publictls.Active) {
	n.t.Helper()
	n.public = c
	n.revoke()
	server, err := firstCertificate([]byte(c.Chain))
	must(n.t, err)
	n.needs.server = server
	must(n.t, n.step(EdgeDovecot, leaf))
}

// tlsSession logs in after STARTTLS and requires the certificate want, with its
// chain and key.
func (n *native) tlsSession(user string, want *publictls.Active) *imapConn {
	n.t.Helper()
	certs := certificateBlocks([]byte(want.Chain))
	root, err := x509.ParseCertificate(certs[len(certs)-1])
	must(n.t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	c := n.dial(EdgeDovecot)
	if r := c.cmd("STARTTLS"); !strings.HasPrefix(r, "a OK") {
		n.t.Fatalf("STARTTLS: %s", r)
	}
	tc := tls.Client(c.c, &tls.Config{RootCAs: roots, ServerName: tlsTestNames[0], MinVersion: tls.VersionTLS12})
	must(n.t, tc.SetDeadline(time.Now().Add(testwait.Limit(n.t))))
	if err := tc.HandshakeContext(n.t.Context()); err != nil {
		n.t.Fatalf("a new connection does not get certificate %d: %v", want.CertificateVersion, err)
	}
	if !bytes.Equal(tc.ConnectionState().PeerCertificates[0].Raw, certs[0]) {
		n.t.Fatalf("a new connection gets another certificate than %d", want.CertificateVersion)
	}
	s := &imapConn{n.t, tc, bufio.NewReader(tc)}
	if r := s.cmd(fmt.Sprintf("LOGIN %q %q", user, n.pass)); !strings.HasPrefix(r, "a OK") {
		n.t.Fatalf("login after STARTTLS: %s", r)
	}
	n.selected(s, "a TLS session")
	return s
}

// publicRenewal: open TLS sessions survive a normal renewal; the next one waits
// for the session from before, and in the last 72 hours only that one ends.
func (n *native) publicRenewal() {
	t := n.t
	restarts := n.ask("restarts")
	one := n.publicCert(2, 90*24*time.Hour)
	n.publicStep("public", one)
	n.observed(EdgeDovecot, 0)
	old := n.tlsSession("a@example.test", one)
	two := n.publicCert(3, needExpiry+time.Hour)
	n.publicStep("public", two)
	n.observed(EdgeDovecot, 0)
	n.reloads(2)
	n.selected(old, "the session after a normal renewal")
	current := n.tlsSession("b@example.test", two)
	three := n.publicCert(4, 90*24*time.Hour)
	n.publicStep("public", three)
	if st := n.a.DovecotStatus(EdgeDovecot); st.Code != DovecotDeferred || !st.Healthy {
		t.Fatalf("the renewal does not wait for the old session: %+v", st)
	}
	n.reloads(2)
	n.selected(old, "the old session while the renewal waits")
	n.tlsSession("c@example.test", two).logout()
	n.advance(time.Hour)
	n.publicStep("public", three)
	n.observed(EdgeDovecot, 0)
	n.reloads(3)
	if !closedByPeer(old) {
		t.Fatal("the old session is still open in the last 72 hours")
	}
	n.selected(current, "a session that was not old")
	n.tlsSession("c@example.test", three).logout()
	n.publicStep("public", three)
	n.reloads(3)
	n.selected(current, "the same session after one more pass")
	if got := n.ask("restarts"); got != restarts || slices.Contains(n.calls, "stop") {
		t.Fatalf("restarts %s → %s, calls %v", restarts, got, n.calls)
	}
	// The key is for the config process alone: the login processes that serve
	// the certificate cannot read the file.
	path := filepath.Join(n.dir(EdgeDovecot), "sets", strconv.FormatUint(n.rec(EdgeDovecot).Set, 10), "server.pem")
	if st, err := os.Stat(path); err != nil || st.Mode() != 0o440 {
		t.Fatalf("server.pem: %v %v", st, err)
	}
	current.logout()
	n.untilNoOld()
}

// publicClose: an anvil restart hides the old sessions in the last 72 hours. All
// sessions end, once.
func (n *native) publicClose() {
	t := n.t
	one := n.publicCert(5, needExpiry+reloadSpacing)
	n.publicStep("public", one)
	n.observed(EdgeDovecot, 0)
	s := n.tlsSession("a@example.test", one)
	n.killAnvil()
	restarts, err := strconv.Atoi(n.ask("restarts"))
	must(t, err)
	// The agent's clock is ahead of the client's, for which it must be valid too.
	two := n.publicCert(6, 80*24*time.Hour)
	n.publicStep("public", two)
	n.observed(EdgeDovecot, 0)
	if !closedByPeer(s) {
		t.Fatal("a session survived the forced close")
	}
	next := n.tlsSession("a@example.test", two)
	n.publicStep("public", two)
	n.selected(next, "the session after one more pass")
	if got := n.ask("restarts"); got != strconv.Itoa(restarts+1) {
		t.Fatalf("container restarts %d → %s, want one", restarts, got)
	}
	next.logout()
	n.untilNoOld()
}
