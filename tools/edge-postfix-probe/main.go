// Command edge-postfix-probe is a bounded, synthetic SMTP client run inside a
// real Postfix fixture container. Its first modes never send DATA, so no mail is
// accepted or delivered; receiving.go has those that do, and the LMTP server that
// takes the mail. It is not copied into production images.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/pklnx/nuntius/internal/vmail"
)

// The fixture's two loopback ports (testdata/master.cf): 2526 inbound
// without SASL, 2527 submission-style with Dovecot SASL and sender checks.
const (
	inbound    = "127.0.0.1:2526"
	submission = "127.0.0.1:2527"
)

func main() {
	mode := flag.String("mode", "", "ready, groups, socket, recipients, senders, partial, unavailable or sasl-unavailable (synthetic only)")
	address := flag.String("addr", "", "address and port of the modes talk, hold and lmtp")
	count := flag.Int("n", 1, "connections of the mode hold")
	wait := flag.Duration("wait", 10*time.Second, "longest wait for a greeting in the mode hold")
	secure := flag.Bool("tls", false, "the mode hold: with TLS")
	ca := flag.String("ca", "", "PEM certificates that the modes talk and hold trust")
	flag.Parse()
	var err error
	switch *mode {
	case "hold":
		err = hold(*address, *ca, *count, *wait, *secure)
	case "lmtp":
		err = lmtp(context.Background(), *address)
	case "talk":
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		err = talk(ctx, *address, *ca, flag.Arg(0))
	default:
		err = bounded(*mode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL edge-postfix-probe:", err)
		os.Exit(1)
	}
}

func bounded(mode string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	return probe(ctx, mode)
}

type smtpPeer struct {
	conn   net.Conn
	reader *textproto.Reader
}

func connect(ctx context.Context, address string) (*smtpPeer, error) {
	d := &net.Dialer{Timeout: 2 * time.Second}
	if address == submission {
		// Each submission session from its own loopback source: Postfix
		// passes it to Dovecot as the remote address, and Dovecot's
		// per-address auth penalty (up to 15 s after refusals) would
		// otherwise stretch the refusal matrix past the probe's deadline.
		var b [3]byte
		_, _ = rand.Read(b[:]) // never fails (crypto/rand)
		d.LocalAddr = &net.TCPAddr{IP: net.IPv4(127, 1+b[0]%254, b[1], 1+b[2]%254)}
	}
	c, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, errors.New("fixture SMTP unavailable")
	}
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err = c.SetDeadline(deadline); err != nil {
		_ = c.Close()
		return nil, err
	}
	p := &smtpPeer{c, textproto.NewReader(bufio.NewReader(io.LimitReader(c, 64<<10)))}
	if _, err = p.reply("greeting", 220); err != nil {
		_ = c.Close()
		return nil, err
	}
	if _, err = p.command("EHLO", "EHLO fixture.invalid", 250); err != nil {
		_ = c.Close()
		return nil, err
	}
	return p, nil
}

func (p *smtpPeer) reply(label string, want int) (string, error) {
	code, msg, err := p.reader.ReadResponse(0)
	if err != nil && code == 0 {
		return "", fmt.Errorf("%s: bounded SMTP reply unavailable", label)
	}
	if code != want {
		return msg, fmt.Errorf("%s: status %d %q want %d", label, code, msg, want)
	}
	return msg, nil
}

func (p *smtpPeer) command(label, line string, want int) (string, error) {
	if _, err := io.WriteString(p.conn, line+"\r\n"); err != nil {
		return "", fmt.Errorf("%s: write unavailable", label)
	}
	return p.reply(label, want)
}

// auth runs AUTH PLAIN with a synthetic fixture credential; the label never
// carries the password.
func (p *smtpPeer) auth(user, password string, want int) (string, error) {
	encoded := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + password))
	return p.command("AUTH "+user, "AUTH PLAIN "+encoded, want)
}

// submit authenticates on the submission port (want 235, or the refusal
// code, which ends the session), then runs MAIL FROM and, after a 250, one
// RCPT TO. No DATA.
func submit(ctx context.Context, user, password string, authCode int, sender string, mailCode int, recipient string, rcptCode int) (string, error) {
	p, err := connect(ctx, submission)
	if err != nil {
		return "", err
	}
	defer func() { _ = p.conn.Close() }()
	if user != "" {
		msg, err := p.auth(user, password, authCode)
		if err != nil || authCode != 235 {
			return msg, err
		}
	}
	msg, err := p.command("MAIL "+sender, "MAIL FROM:<"+sender+">", mailCode)
	if err != nil || mailCode != 250 {
		return msg, err
	}
	return p.command("RCPT "+recipient, "RCPT TO:<"+recipient+">", rcptCode)
}

// rcpt runs MAIL FROM and one RCPT TO without DATA and returns the RCPT reply text.
func rcpt(ctx context.Context, sender, recipient string, want int) (string, error) {
	p, err := connect(ctx, inbound)
	if err != nil {
		return "", err
	}
	defer func() { _ = p.conn.Close() }()
	if _, err = p.command("MAIL "+sender, "MAIL FROM:<"+sender+">", 250); err != nil {
		return "", err
	}
	msg, err := p.command("RCPT "+recipient, "RCPT TO:<"+recipient+">", want)
	if err != nil {
		return msg, err
	}
	_, err = p.command("QUIT", "QUIT", 221)
	return msg, err
}

type recipientCase struct {
	address string
	code    int
}

// unknownText is the 550 text without the address. Unknown, disabled and
// inactive-domain recipients must get the same one (R-DISABLED-AS-UNKNOWN).
func unknownText(address, msg string) string {
	return strings.Replace(msg, "<"+address+">", "<>", 1)
}

func recipients(ctx context.Context) error {
	var unknown string
	for _, tc := range []recipientCase{
		{"one@example.test", 250}, {"one@alias.test", 250}, {"list@example.test", 250},
		{"catchall@example.test", 250}, {"inactive@example.test", 250}, {"other@other.test", 250},
		{"disabled@example.test", 550}, {"empty@example.test", 550}, {"missing@other.test", 550}, {"one@inactive.test", 550},
		{"foreign@foreign.test", 554},
	} {
		msg, err := rcpt(ctx, "outside@sender.test", tc.address, tc.code)
		if err != nil {
			return err
		}
		if tc.code == 550 {
			if !strings.HasPrefix(msg, "5.1.1 ") {
				return fmt.Errorf("recipient %s: %q is not 5.1.1", tc.address, msg)
			}
			if unknown == "" {
				unknown = unknownText(tc.address, msg)
			} else if got := unknownText(tc.address, msg); got != unknown {
				return fmt.Errorf("recipient %s: %q differs from %q", tc.address, got, unknown)
			}
		}
		if tc.code == 554 && !strings.Contains(msg, "Relay access denied") {
			return fmt.Errorf("recipient %s: %q is not a relay refusal", tc.address, msg)
		}
		fmt.Printf("recipient %s: %d %s\n", tc.address, tc.code, msg)
	}
	// The null reverse path grants no relay either.
	for _, tc := range []recipientCase{{"one@example.test", 250}, {"foreign@foreign.test", 554}} {
		if _, err := rcpt(ctx, "", tc.address, tc.code); err != nil {
			return err
		}
	}
	fmt.Println("null sender: local 250, foreign 554; no DATA sent")
	return nil
}

func probe(ctx context.Context, mode string) error {
	switch mode {
	case "ready":
		for {
			p, err := connect(ctx, inbound)
			if err == nil {
				_ = p.conn.Close()
				fmt.Println("Postfix SMTP ready")
				return nil
			}
			if !pause(ctx) {
				return errors.New("fixture SMTP startup deadline")
			}
		}
	case "groups":
		// Run in the Dovecot image, which has no cat: its /etc/group, for
		// the fixture's copy with the SASL group's name.
		b, err := os.ReadFile("/etc/group")
		if err != nil {
			return err
		}
		if len(b) > 16384 {
			return errors.New("group file too large")
		}
		fmt.Print(string(b))
	case "socket":
		// Run in the Dovecot fixture: the SASL listener is 61143:2525 0660,
		// the group Postfix's user has.
		info, err := os.Stat("/run/nuntius-sasl/auth")
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o660 || stat.Uid != vmail.ID || stat.Gid != 2525 {
			return errors.New("SASL socket owner, group or mode mismatch")
		}
		fmt.Println("SASL socket 61143:2525 0660")
	case "recipients":
		return recipients(ctx)
	case "senders":
		return senders(ctx)
	case "sasl-unavailable":
		// Without the edge service, its replica or past the store deadline
		// Dovecot answers SASL with code=temp_fail (the test asserts that in
		// the Dovecot container), but Postfix 3.10's Dovecot SASL client does
		// not map that code: the client gets 535 5.7.8 without a reason, as
		// for a wrong password. No mail is accepted or refused by it. Pinned
		// here so that a change of the mapping is noticed (edge-service.md,
		// "Dovecot authentication").
		msg, err := submit(ctx, "one@example.test", "short", 535, "", 0, "", 0)
		if err != nil {
			return err
		}
		if !strings.Contains(msg, "(reason unavailable)") {
			return fmt.Errorf("SASL without the edge service: %q", msg)
		}
		fmt.Println("SASL without the edge service: Postfix 535 5.7.8 (reason unavailable)")
	case "partial":
		// A partial alias and an unroutable mailbox defer as a whole; a
		// healthy recipient is still accepted.
		for _, tc := range []recipientCase{{"partial@example.test", 451}, {"unavailable@example.test", 451}, {"one@example.test", 250}} {
			if _, err := rcpt(ctx, "outside@sender.test", tc.address, tc.code); err != nil {
				return err
			}
		}
		fmt.Println("partial alias and unroutable target defer; healthy recipient 250")
	case "unavailable":
		// No replica, past the store deadline or no service: every recipient
		// defers, including the foreign one (no relay decision without maps).
		for _, address := range []string{"one@example.test", "disabled@example.test", "missing@other.test", "foreign@foreign.test"} {
			if _, err := rcpt(ctx, "outside@sender.test", address, 451); err != nil {
				return err
			}
		}
		fmt.Println("unavailable maps: every recipient 451, never 550 or 250")
	default:
		return errors.New("unknown fixture mode")
	}
	return nil
}

// senders is plan test 3's authenticated part on the submission port:
// SMTP SASL through Dovecot's auth socket and the Lua passdb, sender
// ownership (smtpd_sender_login_maps, reject_authenticated_sender_login_mismatch),
// cross-group 553, the null sender, and the deferral of authenticated
// external recipients (no outbound delivery before its milestone).
func senders(ctx context.Context) error {
	// one@example.test owns itself, its alias-domain form and send@ (send-as
	// on example.test); not the alias list@, an unlisted name, a mailbox of
	// the other group, or send@ in the other group's domain.
	for _, tc := range []recipientCase{
		{"one@example.test", 250}, {"one@alias.test", 250}, {"send@example.test", 250}, {"", 250},
		{"list@example.test", 553}, {"unlisted@example.test", 553}, {"other@other.test", 553}, {"send@other.test", 553},
	} {
		msg, err := submit(ctx, "one@example.test", "short", 235, tc.address, tc.code, "one@example.test", 250)
		if err != nil {
			return err
		}
		if tc.code == 553 && !strings.HasPrefix(msg, "5.7.1 ") {
			return fmt.Errorf("sender %s: %q is not 5.7.1", tc.address, msg)
		}
		fmt.Printf("one@example.test as sender <%s>: %d\n", tc.address, tc.code)
	}
	// Cross-group: other@other.test may not send as example.test's send@.
	if _, err := submit(ctx, "other@other.test", "short", 235, "send@example.test", 553, "", 0); err != nil {
		return err
	}
	if _, err := submit(ctx, "other@other.test", "short", 235, "other@other.test", 250, "one@example.test", 250); err != nil {
		return err
	}
	fmt.Println("other@other.test: own sender 250, cross-group sender 553")
	// SASL refusals: alias, alias domain, catch-all-only name, disabled,
	// inactive domain, SMTP flag off, unknown and wrong password.
	for _, user := range []string{"list@example.test", "one@alias.test", "catchall@example.test", "disabled@example.test", "one@inactive.test", "nosmtp@example.test", "missing@example.test"} {
		msg, err := submit(ctx, user, "short", 535, "", 0, "", 0)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(msg, "5.7.8 ") {
			return fmt.Errorf("SASL %s: %q is not 5.7.8", user, msg)
		}
	}
	if _, err := submit(ctx, "one@example.test", "wrong", 535, "", 0, "", 0); err != nil {
		return err
	}
	fmt.Println("SASL refusals: 535 5.7.8")
	// Without authentication the submission port relays nothing, the null
	// sender included.
	for _, sender := range []string{"", "one@example.test"} {
		if _, err := submit(ctx, "", "", 0, sender, 250, "foreign@foreign.test", 554); err != nil {
			return err
		}
	}
	// Authenticated mail to an external recipient is deferred, never
	// accepted for a delivery that does not exist yet and never bounced.
	for _, sender := range []string{"one@example.test", ""} {
		msg, err := submit(ctx, "one@example.test", "short", 235, sender, 250, "foreign@foreign.test", 450)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(msg, "4.") {
			return fmt.Errorf("external recipient from <%s>: %q is not 4.x.x", sender, msg)
		}
	}
	fmt.Println("authenticated external recipients: 450 for canonical and null senders; no DATA sent")
	return nil
}

// pause waits a short backoff between startup probes; false once ctx is done.
func pause(ctx context.Context) bool {
	t := time.NewTimer(50 * time.Millisecond)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
