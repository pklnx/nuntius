package agent

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pklnx/nuntius/internal/dovecotapi"
	"github.com/pklnx/nuntius/internal/testwait"
)

// configPhase are the phases of pklnx/nuntius#44, part B: what the production
// dovecot.conf of both roles answers. It returns false for a phase it does not
// know.
func (n *native) configPhase(phase string) bool {
	switch phase {
	case "bare":
		n.bare()
	case "roles":
		n.roles()
	case "mail":
		n.interruptedMail()
	default:
		return false
	}
	return true
}

// bare: a store whose agent volume is empty, then one with users but without
// the mail key. Nothing may bounce, and nothing may be stored.
func (n *native) bare() {
	t := n.t
	if r, _ := n.deliverLMTP(StoreDovecot, "a@example.test"); !strings.HasPrefix(r, "451 ") {
		t.Fatalf("RCPT on an empty store: %s", r)
	}
	n.storeMaster("a@example.test", false)
	n.users("a@example.test")
	if r, d := n.deliverLMTP(StoreDovecot, "a@example.test"); !strings.HasPrefix(r, "250 ") || !strings.HasPrefix(d, "451 ") {
		t.Fatalf("a delivery without the mail key: RCPT %s, DATA %s", r, d)
	}
	for _, name := range []string{"users", "master"} {
		must(t, os.Remove(filepath.Join(n.dir(StoreDovecot), name)))
	}
}

// roles: recipients and the master login on the store, the allowlist of each
// role, and that only the LMTP greeting is read as a proof.
func (n *native) roles() {
	t := n.t
	if r, d := n.deliverLMTP(StoreDovecot, "b@example.test"); !strings.HasPrefix(r, "250 ") || !strings.HasPrefix(d, "250 ") {
		t.Fatalf("a mailbox of the store: RCPT %s, DATA %s", r, d)
	}
	if r, _ := n.deliverLMTP(StoreDovecot, "elsewhere@example.test"); !strings.HasPrefix(r, "451 4.3.0 ") {
		t.Fatalf("a mailbox of no store here: RCPT %s", r)
	}
	n.storeMaster("b@example.test", true)
	// The master password is right, so only the missing mailbox can end this
	// login; Dovecot closes the connection, with or without a tagged NO.
	c := n.dial(StoreDovecot)
	_, err := fmt.Fprintf(c.c, "a AUTHENTICATE PLAIN %s\r\n", base64.StdEncoding.EncodeToString([]byte("elsewhere@example.test\x00master\x00"+n.master)))
	must(t, err)
	for l := ""; err == nil && !strings.HasPrefix(l, "a NO"); {
		if l, err = c.r.ReadString('\n'); strings.HasPrefix(l, "a OK") {
			t.Fatal("the master user opened a mailbox the store does not hold")
		}
	}
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	_ = c.c.Close()

	for v, command := range map[Volume]string{StoreDovecot: "who", EdgeDovecot: "kick"} {
		role := dovecotapi.Edge
		if v == StoreDovecot {
			role = dovecotapi.Store
		}
		c, err := dovecotapi.New(n.a.cfg.DovecotAPI[v], n.pointerKey(v), role)
		must(t, err)
		_, err = c.Call(context.Background(), command, map[string]any{"mask": []string{"nobody@example.test"}}, dovecotapi.MaxBody)
		var refused *dovecotapi.CommandError
		if !errors.As(err, &refused) {
			t.Fatalf("%s: %s was not refused: %v", v, command, err)
		}
		fmt.Printf("RECORD %s refuses %s: %v\n", v, command, err)

		// The IMAP greeting carries the same T and S, but a login process
		// writes it.
		g, err := n.a.greeting(context.Background(), v)
		must(t, err)
		var line string
		_, err = dovecotapi.ProbeGreeting(context.Background(), func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(n.ips[v], 143).String())
			return &teeConn{Conn: conn, seen: &line}, err
		})
		if !strings.Contains(line, "Nuntius ready "+g.Marker+" "+g.Start) || !errors.Is(err, dovecotapi.ErrProtocol) {
			t.Fatalf("%s: the IMAP greeting %q is taken as a proof: %v", v, line, err)
		}
	}
}

// teeConn keeps what was read.
type teeConn struct {
	net.Conn
	seen *string
}

func (c *teeConn) Read(b []byte) (int, error) {
	k, err := c.Conn.Read(b)
	*c.seen += string(b[:k])
	return k, err
}

// interruptedMail: Postfix has a delivery open to edge Dovecot, which waits for
// the paused store gate, when a forced close ends edge Dovecot. The script
// checks what Postfix makes of it.
func (n *native) interruptedMail() {
	t := n.t
	n.settle()
	asked := func() uint64 {
		st, err := n.a.edgeStatus(context.Background())
		must(t, err)
		return st.Counters.AuthRequests
	}
	before := asked()
	n.ask("pause-store-gate")
	n.ask("mail neighbour@example.test")
	n.until("edge Dovecot to ask for the recipient's store", func() bool { return asked() > before })
	if got := n.ask("mail-conns"); got != "1" {
		t.Fatalf("Postfix holds %s connections to edge Dovecot, want 1", got)
	}
	n.killAnvil()
	restarts, err := strconv.Atoi(n.ask("restarts"))
	must(t, err)
	n.served(n.publish(n.rehash("a")))
	n.until("the forced close", func() bool {
		must(t, n.a.kickPass(context.Background()))
		return n.a.journal.State().Revocation.KickSet == ""
	})
	if got := n.ask("restarts"); got != strconv.Itoa(restarts+1) {
		t.Fatalf("container restarts %d → %s, want one", restarts, got)
	}
	n.ask("unpause-store-gate")
}

// deliverLMTP hands one mail to the role's LMTP listener and returns the
// replies to RCPT and to the end of the data, "" when RCPT was refused.
func (n *native) deliverLMTP(v Volume, to string) (rcpt, data string) {
	t := n.t
	t.Helper()
	conn, err := net.DialTimeout("tcp", netip.AddrPortFrom(n.ips[v], 24).String(), testwait.Limit(t))
	must(t, err)
	defer func() { _ = conn.Close() }()
	must(t, conn.SetDeadline(time.Now().Add(testwait.Limit(t))))
	r := bufio.NewReader(conn)
	say := func(s string) string {
		if s != "" {
			_, err := fmt.Fprintf(conn, "%s\r\n", s)
			must(t, err)
		}
		for {
			l, err := r.ReadString('\n')
			must(t, err)
			if len(l) > 3 && l[3] == ' ' {
				return strings.TrimSpace(l)
			}
		}
	}
	for _, s := range []string{"", "LHLO agent.example.test", "MAIL FROM:<s@example.test>"} {
		if l := say(s); !strings.HasPrefix(l, "2") {
			t.Fatalf("%q: %s", s, l)
		}
	}
	if rcpt = say("RCPT TO:<" + to + ">"); !strings.HasPrefix(rcpt, "2") {
		return rcpt, ""
	}
	if l := say("DATA"); !strings.HasPrefix(l, "354") {
		t.Fatal(l)
	}
	return rcpt, say("From: s@example.test\r\nTo: " + to + "\r\nSubject: lmtp\r\n\r\nplaintext-marker-44\r\n.")
}
