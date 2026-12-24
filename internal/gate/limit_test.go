package gate

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/testwait"
)

// U20: at the cap the next connection is closed at once; 25 refusals in
// one minute give 10 WARN lines and one count line.
func TestConnectionCap(t *testing.T) {
	h := newHarness(t, RoleEdge, withMaxConns(2))
	h.targetAt(netip.AddrPortFrom(h.ctrl, PortAgentAPI))
	h.start()
	h.log.waitFor(t, `msg="waiting for material`, 1)
	addr := h.addr(h.priv, PortAgentAPI)
	for range 2 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(testwait.Limit(t)))
		if err := echo(c, "held"); err != nil {
			t.Fatal(err)
		}
	}
	for range 25 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		closed(t, c)
		_ = c.Close()
	}
	const line = `msg="connection refused: the connection cap is reached"`
	if n := h.log.count(line); n != rateLines {
		t.Fatalf("%d refusal lines, want %d", n, rateLines)
	}
	h.fc.Advance(rateWindow)
	h.log.waitFor(t, `msg="refusals suppressed" listener=egress-agent-api count=15`, 1)
	if n := h.log.count(line); n != rateLines {
		t.Fatalf("%d refusal lines, want %d", n, rateLines)
	}
}

// Mail programs never take the last connections: with every place of IMAP and
// POP3 taken together, one more is closed and a delivery still gets through.
func TestClientsLeaveRoomForMail(t *testing.T) {
	h := newHarness(t, RoleStore, withMaxConns(8)) // six for the mail programs
	h.target(143)
	h.target(110)
	h.target(24)
	h.startWith()
	client := h.f.edgeDovecot(7, h.fc.Now())
	open := func(port uint16) error {
		c, err := h.dialTLS(h.addr(h.mesh, port), sendCert(h.clientConfig(nil), client.tlsCert()))
		if err != nil {
			return err
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(testwait.Limit(t)))
		return echo(c, "held\r\n")
	}
	for i := range 6 {
		if err := open([]uint16{PortIMAP, PortPOP3}[i%2]); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
	}
	for _, port := range []uint16{PortIMAP, PortPOP3} {
		if open(port) == nil {
			t.Fatalf("a seventh connection of a mail program got through on port %d", port)
		}
	}
	for i := range 2 {
		if err := open(PortLMTP); err != nil {
			t.Fatalf("delivery %d beside full mail programs: %v", i, err)
		}
	}
	if open(PortLMTP) == nil {
		t.Fatal("a ninth connection got through")
	}

	// Mail can fill the whole cap while mail programs still have places. A mail
	// program refused then gives its place back. Counter-proof: without that, they
	// do not get their six places afterwards.
	c := &connCap{max: 8}
	for range 8 {
		if !c.acquire(false) {
			t.Fatal("a delivery below the cap was refused")
		}
	}
	for range 10 {
		if c.acquire(true) {
			t.Fatal("a mail program got through although the whole cap is full")
		}
	}
	for range 8 {
		c.release(false)
	}
	for i := range 6 {
		if !c.acquire(true) {
			t.Fatalf("mail programs have only %d places after refusals, want 6", i)
		}
	}
}

func TestClientMaxAndPorts(t *testing.T) {
	for role, want := range map[Role]int64{RoleStore: 220, RoleEdge: 476} {
		if got := (&connCap{max: int64(DefaultMaxConns[role])}).clientMax(); got != want {
			t.Errorf("%s: %d connections of mail programs, want %d", role, got, want)
		}
	}
	for port, want := range map[uint16]bool{PortIMAP: true, PortPOP3: true, PortLMTP: false, PortAgentAPI: false,
		20000: true, 20005: true, 20006: false, 20007: false} {
		if got := (&group{spec: Spec{Port: port}}).clients(); got != want {
			t.Errorf("port %d: %v", port, got)
		}
	}
}
