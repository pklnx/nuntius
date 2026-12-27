package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/password"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/privatefile"
)

// revokePhase are the phases of pklnx/nuntius#42: the kick pass against the
// production passdb (nuntius.lua), a real nuntius-edge and signed replicas.
// It returns false for a phase it does not know.
//
// Signals: as in needPhase. The script pauses its own store gate on request.
func (n *native) revokePhase(phase string) bool {
	switch phase {
	case "revoke-setup":
		n.settle()
	case "revoke":
		n.revokeEach()
	case "revoke-late":
		n.revokeLate()
	case "revoke-kill": // SIGKILL of the agent at the point
		n.killRevocationAt(os.Getenv("NUNTIUS_APPLY_POINT"))
	case "revoke-resume":
		n.advance(0)
		g := n.lastReplica()
		n.deliver(g)
		n.served(g)
		n.finishKicks()
		n.holder("closed")
	case "revoke-anvil":
		n.revokeAnvil()
	case "revoke-lost":
		n.revokeLost()
	default:
		return false
	}
	return true
}

// revokeEach: every change that takes away access ends that user's sessions,
// and nobody else's.
func (n *native) revokeEach() {
	t := n.t
	n.settle()
	neighbour := n.edgeSession("neighbour@example.test")
	n.selected(neighbour, "the neighbour's session")
	old := n.edgeSession("a@example.test")
	must(t, n.step(EdgeDovecot, "r1")) // a's first session is now an old one
	n.observed(EdgeDovecot, 0)
	n.reloads(1)
	n.ask("hold") // a third one, from another address
	sessions := map[string]*imapConn{
		"password, old generation": old,
		"password":                 n.edgeSession("a@example.test"),
		"status":                   n.edgeSession("status@example.test"),
		"flag, mixed-case login":   n.edgeSession("Flag@Example.TEST"),
		"domain":                   n.edgeSession("domain@off.test"),
		"route":                    n.edgeSession("route@example.test"),
		"rename":                   n.edgeSession("rename@example.test"),
		"delete":                   n.edgeSession("delete@example.test"),
	}
	for what, s := range sessions {
		n.selected(s, what)
	}
	fresh, err := password.Hash("new-" + n.pass)
	must(t, err)
	g := n.publish(func(p *edgereplica.Payload) {
		p.Domains[1].Active = false
		for i := range p.Mailboxes {
			switch m := &p.Mailboxes[i]; m.LocalPart {
			case "a":
				m.PasswordHash = fresh
			case "status":
				m.State = "disabled"
			case "flag":
				m.IMAP = false
			case "route":
				m.StoreID = 2
			case "rename":
				m.LocalPart = "renamed"
			}
		}
		p.Mailboxes = slices.DeleteFunc(p.Mailboxes, func(m edgereplica.Mailbox) bool { return m.LocalPart == "delete" })
	})
	n.served(g)
	must(t, n.a.kickPass(context.Background()))
	if r := n.a.journal.State().Revocation; r.ClosingThrough != g {
		t.Fatalf("pass 1 is not confirmed: %+v, %q", r, n.a.kickCause(r))
	}
	for what, s := range sessions {
		if !closedByPeer(s) {
			t.Errorf("%s: the session survived", what)
		}
	}
	n.holder("closed")
	n.finishKicks()
	if r := neighbour.cmd("NOOP"); !strings.HasPrefix(r, "a OK") {
		t.Fatalf("the neighbour's session: %s", r)
	}
	n.selected(neighbour, "the neighbour's session after both passes")
	n.reloads(1)
	if slices.Contains(n.calls, "stop") {
		t.Fatalf("a forced close: %v", n.calls)
	}
	c := n.dial(EdgeDovecot)
	if r := c.cmd(fmt.Sprintf("LOGIN %q %q", "a@example.test", n.pass)); !strings.HasPrefix(r, "a NO") {
		t.Fatalf("a login with the old password: %s", r)
	}
	_ = c.c.Close()
	neighbour.logout()
}

// revokeLate: a login is accepted with the old password, but reaches its store
// only after pass 1. Pass 2 ends it. dovecot.conf of this phase has a
// login_proxy_timeout of 10 minutes, so Dovecot keeps the login while the
// store gate is paused.
func (n *native) revokeLate() {
	t := n.t
	n.settle()
	neighbour := n.edgeSession("neighbour@example.test")
	accepted := func() uint64 {
		st, err := n.a.edgeStatus(context.Background())
		must(t, err)
		return st.Counters.AuthOK
	}
	before := accepted()
	n.ask("pause-store-gate")
	late := n.dial(EdgeDovecot)
	_, err := fmt.Fprintf(late.c, "a LOGIN %q %q\r\n", "a@example.test", n.pass)
	must(t, err)
	n.until("nuntius-edge to accept the old password", func() bool { return accepted() > before })
	g := n.publish(n.rehash("a"))
	n.served(g)
	must(t, n.a.kickPass(context.Background()))
	if r := n.a.journal.State().Revocation; r.ClosingThrough != g {
		t.Fatalf("pass 1 is not confirmed: %+v, %q", r, n.a.kickCause(r))
	}
	n.ask("unpause-store-gate")
	for {
		l := late.line()
		if strings.HasPrefix(l, "a OK") {
			break
		}
		if strings.HasPrefix(l, "a ") {
			t.Fatalf("the late login: %s", l)
		}
	}
	n.selected(late, "the late session after pass 1")
	must(t, n.a.kickPass(context.Background())) // D has not passed: nothing is due
	n.selected(late, "the late session before pass 2")
	n.finishKicks()
	if !closedByPeer(late) {
		t.Fatal("the late session survived pass 2")
	}
	n.selected(neighbour, "the neighbour's session")
	if slices.Contains(n.calls, "stop") {
		t.Fatalf("a forced close: %v", n.calls)
	}
	neighbour.logout()
}

// revokeAnvil: an anvil restart hides the session of a revoked user from who
// and from the kick, so edge Dovecot restarts once.
func (n *native) revokeAnvil() {
	t := n.t
	n.settle()
	sessions := []*imapConn{n.edgeSession("a@example.test"), n.edgeSession("neighbour@example.test")}
	for _, s := range sessions {
		n.selected(s, "a session before the close")
	}
	n.killAnvil()
	restarts, err := strconv.Atoi(n.ask("restarts"))
	must(t, err)
	if got := n.ask("store-conns"); got != "2" {
		t.Fatalf("the store holds %s connections before the close, want 2", got)
	}
	g := n.publish(n.rehash("a"))
	n.served(g)
	n.until("the forced close", func() bool {
		must(t, n.a.kickPass(context.Background()))
		return n.a.journal.State().Revocation.KickSet == ""
	})
	for i, s := range sessions {
		if !closedByPeer(s) {
			t.Fatalf("session %d survived the forced close", i)
		}
	}
	n.until("the store's connections from the edge to end", func() bool { return n.ask("store-conns") == "0" })
	if got := n.ask("restarts"); got != strconv.Itoa(restarts+1) {
		t.Fatalf("container restarts %d → %s, want one", restarts, got)
	}
	n.reloads(0)
	s := n.edgeSession("a@example.test")
	n.selected(s, "a new session after the close")
	s.logout()
}

// revokeLost: the replica on the volume is gone, so nobody knows what the next
// one changes. Every session ends once, by kicks and without a restart.
func (n *native) revokeLost() {
	t := n.t
	n.settle()
	sessions := []*imapConn{n.edgeSession("a@example.test"), n.edgeSession("neighbour@example.test")}
	must(t, os.Remove("/var/lib/nuntius/edge-replica/replica.json"))
	g := n.publish(func(*edgereplica.Payload) {})
	n.served(g)
	n.finishKicks()
	for i, s := range sessions {
		if !closedByPeer(s) {
			t.Fatalf("session %d survived a lost baseline", i)
		}
	}
	if slices.Contains(n.calls, "stop") {
		t.Fatalf("a forced close: %v", n.calls)
	}
}

// killRevocationAt changes the held user's password and kills the agent at a
// step of the publication, or right after pass 1 is journaled.
func (n *native) killRevocationAt(point string) {
	n.advance(0)
	next := n.lastReplica() + 1
	n.a.hook = func(v Volume, step string) error {
		if v == EdgeReplica && step == point && (point != "kicks-passed" || n.a.journal.State().Revocation.ClosingThrough == next) {
			n.killSelf(point)
		}
		return nil
	}
	g := n.publish(n.rehash("a"))
	n.served(g)
	must(n.t, n.a.kickPass(context.Background()))
	n.t.Fatalf("not killed at %q", point)
}

// finishKicks moves the agent's clock past D and runs passes until nothing is
// pending; the set file is gone then.
func (n *native) finishKicks() {
	n.t.Helper()
	n.until("both passes", func() bool {
		must(n.t, n.a.kickPass(context.Background()))
		n.advance(kickSpacing)
		return n.a.journal.State().Revocation.KickSet == ""
	})
	if _, err := os.Stat(filepath.Join(n.state, "journal", kickSetFile)); !errors.Is(err, fs.ErrNotExist) {
		n.t.Fatalf("the kick set file is left: %v", err)
	}
}

// settle brings the edge to a known state: the loaded set observed with this
// anvil, the base rows served, no kick pending.
func (n *native) settle() {
	n.t.Helper()
	n.advance(0)
	must(n.t, n.step(EdgeDovecot, "r0"))
	n.observed(EdgeDovecot, 0)
	n.n.Store(0)
	hash, err := password.Hash(n.pass)
	must(n.t, err)
	var names []string
	gate, port := "10.255.255.254", []int{20000, 20004}
	rows := edgereplica.Payload{Groups: []edgereplica.Group{{ID: 1, Name: "customer"}},
		Domains:      []edgereplica.Domain{{ID: 1, GroupID: 1, Name: "example.test", Active: true}, {ID: 2, GroupID: 1, Name: "off.test", Active: true}},
		AliasDomains: []edgereplica.AliasDomain{}, Aliases: []edgereplica.Alias{}, SendAs: []edgereplica.SendAs{},
		Stores: []edgereplica.Store{{ID: 1, ServerID: 1, GateName: "s1.store.nuntius.internal", GateIPv4: &gate, EgressPort: &port[0], State: "active"},
			{ID: 2, ServerID: 2, GateName: "s2.store.nuntius.internal", GateIPv4: &gate, EgressPort: &port[1], State: "active"}}}.WithoutSending()
	for i, local := range []string{"a", "delete", "domain", "flag", "neighbour", "rename", "route", "status"} {
		m := edgereplica.Mailbox{ID: int64(i + 1), DomainID: 1, LocalPart: local, StoreID: 1, PasswordHash: hash, IMAP: true, POP3: true, SMTP: true, State: "active"}
		domain := "example.test"
		if local == "domain" {
			m.DomainID, domain = 2, "off.test"
		}
		rows.Mailboxes, names = append(rows.Mailboxes, m), append(names, local+"@"+domain)
	}
	n.storeUsers(names)
	g := n.publish(func(p *edgereplica.Payload) { *p = rows })
	n.served(g)
	n.finishKicks()
	n.calls = nil
}

// storeUsers writes the store's users and the master user the replica names.
func (n *native) storeUsers(addresses []string) {
	d, err := privatefile.OpenDovecot(n.dir(StoreDovecot))
	must(n.t, err)
	defer func() { _ = d.Close() }()
	var b []byte
	for i, a := range addresses {
		b = userLine(b, desiredstate.User{ID: int64(i + 1), Address: a, Quota: 1 << 20})
	}
	must(n.t, d.Write("users", b, 0o440))
	must(n.t, d.Write("master", []byte("nuntius-master:{PLAIN}"+n.replicaMaster()+"\n"), 0o440))
}

// replicaMaster is the master password in the form a replica demands.
func (n *native) replicaMaster() string {
	h := sha256.Sum256([]byte(n.master))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// rehash is a password change that keeps the fixture's password: a new salt.
func (n *native) rehash(local string) func(*edgereplica.Payload) {
	hash, err := password.Hash(n.pass)
	must(n.t, err)
	return func(p *edgereplica.Payload) {
		for i := range p.Mailboxes {
			if p.Mailboxes[i].LocalPart == local {
				p.Mailboxes[i].PasswordHash = hash
			}
		}
	}
}

func (n *native) replicaPath(g int64) string {
	return filepath.Join(n.state, "replica-"+strconv.FormatInt(g, 10)+".json")
}

// lastReplica is the G of the newest signed replica, the first one's G less one
// without any.
func (n *native) lastReplica() int64 {
	raw, err := os.ReadFile(filepath.Join(n.state, "replica-g"))
	if errors.Is(err, os.ErrNotExist) {
		return 1000
	}
	must(n.t, err)
	g, err := strconv.ParseInt(string(raw), 10, 64)
	must(n.t, err)
	return g
}

func (n *native) replicaID() edgereplica.Identity {
	return edgereplica.Identity{DeploymentID: strings.Repeat("ab", 16), EdgeServerID: 1, EdgeGateIP: os.Getenv("NUNTIUS_EDGE_GATE")}
}

// publish signs the next G's replica, as control does, from the last rows with
// a change, keeps it for the phases after a kill, and delivers it.
func (n *native) publish(change func(*edgereplica.Payload)) int64 {
	n.t.Helper()
	now, g := time.Now(), n.lastReplica()+1
	var rows edgereplica.Payload
	rowsPath := filepath.Join(n.state, "rows.json")
	if raw, err := os.ReadFile(rowsPath); err == nil {
		must(n.t, json.Unmarshal(raw, &rows))
	}
	change(&rows)
	anchorPath := filepath.Join(n.state, "anchor-replica.pem")
	var anchor *testPair
	if raw, err := os.ReadFile(anchorPath); err == nil {
		anchor = parsePair(n.t, raw)
	} else {
		id, err := hex.DecodeString(n.replicaID().DeploymentID)
		must(n.t, err)
		made, err := pki.NewAnchor(pki.AnchorStoreClient, id, now)
		must(n.t, err)
		anchor = &testPair{made.Cert, made.Signer.(*ecdsa.PrivateKey)}
		must(n.t, os.WriteFile(anchorPath, pairPEM(n.t, anchor), 0o600))
	}
	der, err := pki.CreateCRL(&pki.Anchor{Name: pki.AnchorStoreClient, Cert: anchor.cert, Signer: anchor.key}, g, nil, now)
	must(n.t, err)
	id := n.replicaID()
	rows.Role = edgereplica.Role{EdgeGateIPv4: id.EdgeGateIP, MasterUser: "nuntius-master", MasterPassword: n.replicaMaster(), SRSKeys: []string{},
		StoreClientMaterial: edgereplica.Material{Generation: uint64(g), AnchorDER: base64.StdEncoding.EncodeToString(anchor.cert.Raw), CRLDER: base64.StdEncoding.EncodeToString(der)}} // #nosec G115 -- a test's small G.
	raw, err := edgereplica.Encode(id, uint64(g), rows, now) // #nosec G115 -- a test's small G.
	must(n.t, err)
	kept, err := json.Marshal(rows)
	must(n.t, err)
	must(n.t, os.WriteFile(rowsPath, kept, 0o600))
	must(n.t, os.WriteFile(n.replicaPath(g), raw, 0o600))
	must(n.t, os.WriteFile(filepath.Join(n.state, "replica-g"), strconv.AppendInt(nil, g, 10), 0o600))
	n.deliver(g)
	return g
}

// deliver is the agent's own path for G's replica: accept G, stage, publish.
// It is repeated after a kill.
func (n *native) deliver(g int64) {
	n.t.Helper()
	raw, err := os.ReadFile(n.replicaPath(g))
	must(n.t, err)
	info, err := edgereplica.Inspect(raw, n.replicaID(), time.Now())
	must(n.t, err)
	s := n.a.journal.State()
	if s.HighestGeneration != g {
		s.HighestGeneration = g
		for v, p := range s.Volumes {
			p.Staged, p.Applied = false, false
			s.Volumes[v] = p
		}
		must(n.t, n.a.journal.Update(s))
	}
	must(n.t, n.a.staging.Write("edge.json", raw, 0o600))
	must(n.t, n.a.publishReplica(&candidate{users: info.Users,
		manifest: agentprotocol.Manifest{Generation: g, Bundles: []agentprotocol.Bundle{{Kind: "edge", SHA256: sum(raw)}}}}))
}

// served waits until nuntius-edge serves G.
func (n *native) served(g int64) {
	n.t.Helper()
	n.until("nuntius-edge to serve the replica", func() bool {
		st, err := n.a.edgeStatus(context.Background())
		return err == nil && st.Ready && st.AppliedGeneration != nil && *st.AppliedGeneration == uint64(g) // #nosec G115 -- a test's small G.
	})
}
