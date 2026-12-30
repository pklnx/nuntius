package gate

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/proxyproto"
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
		if !c.acquire(classOther) {
			t.Fatal("a delivery below the cap was refused")
		}
	}
	for range 10 {
		if c.acquire(classClient) {
			t.Fatal("a mail program got through although the whole cap is full")
		}
	}
	for range 8 {
		c.release(classOther)
	}
	for i := range 6 {
		if !c.acquire(classClient) {
			t.Fatalf("mail programs have only %d places after refusals, want 6", i)
		}
	}
}

// controlPorts is a control gate with 8 places for its agent and join ports.
func controlPorts(t *testing.T) (h *harness, freed chan struct{}) {
	h = newHarness(t, RoleControl, withMaxConns(8))
	h.target(8081)
	h.target(8082)
	h.target(8083)
	freed = make(chan struct{}, 64)
	h.g.hooks.released = func() { freed <- struct{}{} }
	h.startWith()
	return h, freed
}

// from opens a TCP connection to port from another loopback address.
func (h *harness) from(source string, port uint16) net.Conn {
	h.t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
	c, err := d.Dial("tcp", h.addr(h.mesh, port))
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(testwait.Limit(h.t)))
	return c
}

// join opens a session on the join port.
func (h *harness) join(source string) (*tls.Conn, error) {
	h.t.Helper()
	c := tls.Client(h.from(source, PortJoin), h.clientConfig(nil))
	return c, echo(c, "held\r\n")
}

// agentOf opens a session of the server's agent and reads the PROXY header that
// the target sends back.
func (h *harness) agentOf(source string, leaf issued) (*tls.Conn, error) {
	h.t.Helper()
	return h.withHeader(source, PortAgentAPI, leaf)
}

// filterOf is agentOf for a filter that brings refused mail.
func (h *harness) filterOf(source string, leaf issued) (*tls.Conn, error) {
	h.t.Helper()
	return h.withHeader(source, PortQuarantine, leaf)
}

func (h *harness) withHeader(source string, port uint16, leaf issued) (*tls.Conn, error) {
	h.t.Helper()
	c := tls.Client(h.from(source, port), sendCert(h.clientConfig(nil), leaf.tlsCert()))
	if _, err := io.WriteString(c, "held\r\n"); err != nil {
		return nil, err
	}
	header, err := proxyproto.Read(c)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(header.LeafDER, leaf.cert.Raw) {
		h.t.Error("the PROXY header has another certificate")
	}
	buf := make([]byte, len("held\r\n"))
	_, err = io.ReadFull(c, buf)
	return c, err
}

func (h *harness) serviceLeaf(p pki.Purpose, id int64) issued {
	h.t.Helper()
	return issue(h.t, h.f.service, clientLeaf(h.t, p, id), h.fc.Now())
}

func (h *harness) agentLeaf(id int64) issued {
	h.t.Helper()
	return issue(h.t, h.f.agent, clientLeaf(h.t, pki.PurposeAgent, id), h.fc.Now())
}

func waitFreed(t *testing.T, freed chan struct{}, n int) {
	t.Helper()
	for range n {
		select {
		case <-freed:
		case <-time.After(testwait.Limit(t)):
			t.Fatal("no place came back")
		}
	}
}

// The join port needs no client certificate. It has a small part of the places,
// one address gets half of that part, and a connection ends after
// controlLifetime, also one that goes on talking.
func TestJoinLeavesRoomForAgents(t *testing.T) {
	h, freed := controlPorts(t) // two places for the join port
	first, err := h.join("127.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.join("127.0.0.2"); err == nil {
		t.Fatal("one address got every place of the join port")
	}
	second, err := h.join("127.0.0.3")
	if err != nil {
		t.Fatalf("a second address: %v", err)
	}
	if _, err := h.join("127.0.0.4"); err == nil {
		t.Fatal("the join port got more places than its own")
	}
	h.log.waitLine(t, "the connection cap is reached", "max=8", `"port max"=2`)
	waitFreed(t, freed, 1) // the refusal at the address's limit
	agent, err := h.agentOf("127.0.0.2", h.agentLeaf(7))
	if err != nil {
		t.Fatalf("an agent beside a full join port: %v", err)
	}
	h.fc.Advance(controlLifetime - time.Second)
	for _, c := range []net.Conn{first, second, agent} {
		if err := echo(c, "still\r\n"); err != nil {
			t.Fatalf("a connection ended early: %v", err)
		}
	}
	h.fc.Advance(time.Second)
	for _, c := range []net.Conn{first, second, agent} {
		closed(t, c)
	}
	waitFreed(t, freed, 3)
	if _, err := h.join("127.0.0.2"); err != nil {
		t.Fatalf("the join port after its connections ended: %v", err)
	}
}

// The agent port leaves the join port its places, and one server gets only
// serverConns of them, wherever it connects from. Servers behind one address do
// not count against each other.
func TestAgentsLeaveRoomForEachOtherAndJoin(t *testing.T) {
	h, _ := controlPorts(t) // six places for the agents
	seven, eight := h.agentLeaf(7), h.agentLeaf(8)
	for i := range serverConns {
		if _, err := h.agentOf("127.0.0.2", seven); err != nil {
			t.Fatalf("connection %d of a server: %v", i+1, err)
		}
	}
	if _, err := h.agentOf("127.0.0.3", seven); err == nil {
		t.Fatal("a server got more connections than its own")
	}
	h.log.waitFor(t, "server 7 has 4 connections already", 1)
	for i := range 2 {
		if _, err := h.agentOf("127.0.0.2", eight); err != nil {
			t.Fatalf("connection %d of another server at the same address: %v", i+1, err)
		}
	}
	if _, err := h.agentOf("127.0.0.4", h.agentLeaf(9)); err == nil {
		t.Fatal("the agents got the places of the join port")
	}
	if _, err := h.join("127.0.0.4"); err != nil {
		t.Fatalf("a join beside a full agent port: %v", err)
	}
}

// Without a certificate an address holds only a quarter of the places on the
// agent port.
func TestHandshakesLeaveRoomForAgents(t *testing.T) {
	h, freed := controlPorts(t) // two handshakes for each address
	silent := []net.Conn{h.from("127.0.0.2", PortAgentAPI), h.from("127.0.0.2", PortAgentAPI)}
	closed(t, h.from("127.0.0.2", PortAgentAPI))
	waitFreed(t, freed, 1)
	if _, err := h.agentOf("127.0.0.3", h.agentLeaf(7)); err != nil {
		t.Fatalf("an agent at another address: %v", err)
	}
	for _, c := range silent {
		_ = c.Close()
	}
	waitFreed(t, freed, 2)
	if _, err := h.agentOf("127.0.0.2", h.agentLeaf(8)); err != nil {
		t.Fatalf("an agent at the same address afterwards: %v", err)
	}
}

// A connection of the agent and join ports ends after controlLifetime on the
// gates of the other servers too, where these ports lead to control.
func TestControlPortsEndOnEgress(t *testing.T) {
	h := newHarness(t, RoleEdge)
	h.targetAt(netip.AddrPortFrom(h.ctrl, PortAgentAPI))
	h.targetAt(netip.AddrPortFrom(h.ctrl, PortJoin))
	h.start()
	h.log.waitFor(t, `msg="waiting for material`, 1)
	var open []net.Conn
	for _, port := range []uint16{PortAgentAPI, PortJoin} {
		c, err := net.Dial("tcp", h.addr(h.priv, port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(testwait.Limit(t)))
		if err := echo(c, "held"); err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
	}
	h.fc.Advance(controlLifetime - time.Second)
	for _, c := range open {
		if err := echo(c, "still"); err != nil {
			t.Fatalf("a connection ended early: %v", err)
		}
	}
	h.fc.Advance(time.Second)
	for _, c := range open {
		closed(t, c)
	}
}

// Only a filter brings refused mail, and only with a certificate that holds.
func TestOnlyFiltersBringRefusedMail(t *testing.T) {
	h, _ := controlPorts(t)
	revoked := h.serviceLeaf(pki.PurposeFilter, 8)
	lists := h.f.lists(RoleControl, 2, h.fc.Now())
	lists[pki.AnchorService] = listDER(t, h.f.service, 2, h.fc.Now(), revoked.cert)
	h.provide(2, h.f.bundle(RoleControl, lists))
	h.log.waitFor(t, `msg="applied generation 2"`, 1)
	for name, leaf := range map[string]issued{
		"edge": h.serviceLeaf(pki.PurposeEdge, 7), "store": h.serviceLeaf(pki.PurposeStore, 7),
		"control": h.serviceLeaf(pki.PurposeControl, 7), "groupware": h.serviceLeaf(pki.PurposeGroupware, 7),
		"agent": h.agentLeaf(7), "edge-dovecot": h.f.edgeDovecot(7, h.fc.Now()), "revoked": revoked,
	} {
		if _, err := h.filterOf("127.0.0.2", leaf); err == nil {
			t.Errorf("a certificate %s got through", name)
		}
	}
	h.log.waitFor(t, "reason=revoked", 1)
	if _, err := h.filterOf("127.0.0.2", h.serviceLeaf(pki.PurposeFilter, 7)); err != nil {
		t.Errorf("a filter: %v", err)
	}
	if _, err := h.agentOf("127.0.0.2", h.serviceLeaf(pki.PurposeFilter, 7)); err == nil {
		t.Error("a filter got to the agent API")
	}
}

// Refused mail, agents and joins never take each other's places. An upload has
// more time than a connection of an agent.
func TestRefusedMailHasPlacesOfItsOwn(t *testing.T) {
	h, freed := controlPorts(t) // eight places without those for refused mail
	filter := h.serviceLeaf(pki.PurposeFilter, 7)
	var uploads []net.Conn
	upload := func() {
		t.Helper()
		c, err := h.filterOf("127.0.0.2", filter)
		if err != nil {
			t.Fatalf("upload %d: %v", len(uploads)+1, err)
		}
		uploads = append(uploads, c)
	}
	for range quarantineConns - 1 {
		upload()
	}
	for i := range 6 {
		if _, err := h.agentOf("127.0.0.2", h.agentLeaf(int64(10+i))); err != nil {
			t.Fatalf("agent %d beside the uploads: %v", i+1, err)
		}
	}
	for i, from := range []string{"127.0.0.2", "127.0.0.3"} {
		if _, err := h.join(from); err != nil {
			t.Fatalf("join %d beside the uploads: %v", i+1, err)
		}
	}
	upload() // also beside agents and joins at their caps
	closed(t, h.from("127.0.0.3", PortQuarantine))
	h.log.waitLine(t, "the connection cap is reached", "listener=quarantine", `"port max"=8`)

	h.fc.Advance(quarantineLifetime - time.Second)
	waitFreed(t, freed, 8) // the agents and joins
	for _, c := range uploads {
		if err := echo(c, "still\r\n"); err != nil {
			t.Fatalf("an upload ended early: %v", err)
		}
	}
	h.fc.Advance(time.Second)
	for _, c := range uploads {
		closed(t, c)
	}
	waitFreed(t, freed, quarantineConns)
	uploads = nil
	upload()
}

// One address without a certificate holds half of the places for refused mail.
func TestHandshakesLeaveRoomForRefusedMail(t *testing.T) {
	h, freed := controlPorts(t)
	for range quarantineConns / 2 {
		h.from("127.0.0.2", PortQuarantine)
	}
	for range quarantineConns / 2 {
		closed(t, h.from("127.0.0.2", PortQuarantine))
	}
	waitFreed(t, freed, quarantineConns/2)
	if _, err := h.filterOf("127.0.0.3", h.serviceLeaf(pki.PurposeFilter, 7)); err != nil {
		t.Fatalf("an upload beside eight connections without a certificate: %v", err)
	}
}

func TestClientMaxAndPorts(t *testing.T) {
	for role, want := range map[Role]int64{RoleStore: 220, RoleEdge: 476} {
		if got := (&connCap{max: int64(DefaultMaxConns[role])}).clientMax(); got != want {
			t.Errorf("%s: %d connections of mail programs, want %d", role, got, want)
		}
	}
	for limit, want := range map[int64]int64{128: 16, 64: 16, 8: 2, 1: 1} {
		if got := (&connCap{max: limit}).joinMax(); got != want {
			t.Errorf("--max-conns %d: %d join connections, want %d", limit, got, want)
		}
	}
	for port, want := range map[uint16]class{PortIMAP: classClient, PortPOP3: classClient, PortLMTP: classOther, PortAgentAPI: classAgent, PortJoin: classJoin, PortQuarantine: classQuarantine,
		20000: classClient, 20005: classClient, 20006: classOther, 20007: classOther} {
		if got := (&group{spec: Spec{Port: port}}).class(); got != want {
			t.Errorf("port %d: %v", port, got)
		}
	}
}
