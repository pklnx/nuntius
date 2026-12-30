package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// The store's session limits through the gate (load, phase store) and the
// protocol checks of compose-test.sh, test 25, directly against store Dovecot
// (mode store).

// storePort is the gate's address with another of its ingress ports.
func storePort(s settings, port string) (string, error) {
	host, _, e := net.SplitHostPort(s.address)
	return net.JoinHostPort(host, port), e
}

// imapFull expects that one login more than the IMAP limit ends without an
// answer: store Dovecot closes the connection after 10 s, which edge Dovecot
// reports as NO [UNAVAILABLE], never as a wrong password. A delivery succeeds
// meanwhile.
func imapFull(ctx context.Context, s settings) error {
	c, e := connectTLS(ctx, s, s.address, "good", storeTLS)
	if e != nil {
		return fmt.Errorf("login above the IMAP limit: %w", e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	start := time.Now()
	r := bufio.NewReader(c)
	if _, e = r.ReadString('\n'); e != nil {
		return e
	}
	line, e := imapCommand(c, r, "a", fmt.Sprintf("LOGIN load%d@example.org compose-test", s.count))
	if !errors.Is(e, io.EOF) || strings.HasPrefix(line, "a ") {
		return fmt.Errorf("login above the IMAP limit: %q %w, want a closed connection", line, e)
	}
	fmt.Printf("IMAP limit: login %d closed without an answer after %.0f s\n", s.count+1, time.Since(start).Seconds())
	l, e := lmtpSession(ctx, s, "probe@example.org")
	if e != nil {
		return fmt.Errorf("delivery with every IMAP session in use: %w", e)
	}
	defer l.Close()
	reply, e := lmtpData(l, bufio.NewReader(l), "beside a full IMAP service", 100)
	if e != nil || !strings.HasPrefix(reply, "250 ") {
		return fmt.Errorf("delivery with every IMAP session in use: %q %w", reply, e)
	}
	fmt.Println("IMAP limit: a delivery meanwhile:", reply)
	return nil
}

// fillStore opens the sessions of the other services, each with a process of
// its own on the store, and the spare connections on the LMTP port: the gate has a place for them, Dovecot
// has no process left, so they get no greeting. With them the gate's cap is full.
// IMAP and POP3 together have the smaller cap that the IMAP and POP3 sessions
// fill (aboveCap).
func fillStore(ctx context.Context, s settings) ([]net.Conn, error) {
	var conns []net.Conn
	pop, e := storePort(s, "7110")
	if e != nil {
		return nil, e
	}
	for i := range s.pop3 {
		c, e := connectTLS(ctx, s, pop, "good", storeTLS)
		if e != nil {
			return conns, fmt.Errorf("POP3 session %d: %w", i, e)
		}
		conns = append(conns, c)
		p := &popClient{c: c, r: bufio.NewReader(c)}
		if e = p.login(fmt.Sprintf("load%d@example.org", i), "compose-test", ""); e != nil {
			return conns, fmt.Errorf("POP3 session %d: %w", i, e)
		}
		if n, e := p.retrieveOver(64 << 10); e != nil || n <= 64<<10 {
			return conns, fmt.Errorf("POP3 session %d: %d bytes: %w", i, n, e)
		}
		_ = c.SetDeadline(time.Time{})
	}
	for i := range s.lmtp {
		c, e := lmtpSession(ctx, s, fmt.Sprintf("load%d@example.org", i))
		if e != nil {
			return conns, fmt.Errorf("LMTP session %d: %w", i, e)
		}
		conns = append(conns, c)
	}
	lmtp, e := storePort(s, "7024")
	if e != nil {
		return conns, e
	}
	for i := range s.spare {
		c, e := connectTLS(ctx, s, lmtp, "good", storeTLS)
		if e != nil {
			return conns, fmt.Errorf("spare connection %d: %w", i, e)
		}
		conns = append(conns, c)
		_ = c.SetDeadline(time.Time{})
	}
	return conns, nil
}

// aboveCap expects the gate to close one more connection of a mail program.
func aboveCap(ctx context.Context, s settings) error {
	c, e := connectTLS(ctx, s, s.address, "good", storeTLS)
	if e != nil {
		return nil //nolint:nilerr // a handshake that the gate ends is the refusal
	}
	defer c.Close()
	var b [1]byte
	n, e := c.Read(b[:])
	if n > 0 || e == nil {
		return errors.New("connection above cap served")
	}
	var ne net.Error
	if errors.As(e, &ne) && ne.Timeout() {
		return fmt.Errorf("over-cap session timed out instead of closing: %w", e)
	}
	return nil
}

// lmtpSession opens an LMTP session through the gate up to an accepted RCPT.
func lmtpSession(ctx context.Context, s settings, rcpt string) (net.Conn, error) {
	address, e := storePort(s, "7024")
	if e != nil {
		return nil, e
	}
	c, e := connectTLS(ctx, s, address, "good", storeTLS)
	if e != nil {
		return nil, e
	}
	if line, e := lmtpEnvelope(c, bufio.NewReader(c), rcpt); e != nil || !strings.HasPrefix(line, "250") {
		_ = c.Close()
		return nil, fmt.Errorf("RCPT: %q %w", line, e)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// lmtpEnvelope reads the greeting and returns the reply to RCPT.
func lmtpEnvelope(c net.Conn, r *bufio.Reader, rcpt string) (string, error) {
	line, e := smtpReply(r)
	for _, cmd := range []string{"LHLO probe.example.org", "MAIL FROM:<sender@example.org>", "RCPT TO:<" + rcpt + ">"} {
		if e != nil {
			return line, e
		}
		if _, e = fmt.Fprintf(c, "%s\r\n", cmd); e != nil {
			return "", e
		}
		line, e = smtpReply(r)
	}
	return line, e
}

// lmtpData sends one mail of about size bytes and returns the final reply.
func lmtpData(c net.Conn, r *bufio.Reader, subject string, size int) (string, error) {
	return lmtpWrite(c, r, func(w *bufio.Writer) {
		_, _ = fmt.Fprintf(w, "Subject: %s\r\n\r\n", subject)
		for line := strings.Repeat("x", 1022) + "\r\n"; size > 0; size -= len(line) {
			_, _ = w.WriteString(line)
		}
	})
}

// lmtpWrite sends DATA and the mail that message writes, and returns the
// reply.
func lmtpWrite(c net.Conn, r *bufio.Reader, message func(*bufio.Writer)) (string, error) {
	if _, e := io.WriteString(c, "DATA\r\n"); e != nil {
		return "", e
	}
	if line, e := smtpReply(r); e != nil || !strings.HasPrefix(line, "354") {
		return line, e
	}
	w := bufio.NewWriter(c)
	message(w)
	_, _ = w.WriteString(".\r\n")
	if e := w.Flush(); e != nil {
		return "", e
	}
	return smtpReply(r)
}

type popClient struct {
	c net.Conn
	r *bufio.Reader
}

// command sends one line, or nothing before the greeting, and wants +OK.
func (p *popClient) command(line string) error {
	if line != "" {
		if _, e := fmt.Fprintf(p.c, "%s\r\n", line); e != nil {
			return e
		}
	}
	reply, e := p.r.ReadString('\n')
	if e == nil && !strings.HasPrefix(reply, "+OK") {
		e = fmt.Errorf("POP3 reply %q", strings.TrimSpace(reply))
	}
	return e
}

// login authenticates as user, or as master on behalf of user.
func (p *popClient) login(user, password, master string) error {
	if e := p.command(""); e != nil {
		return e
	}
	if master != "" {
		return p.command("AUTH PLAIN " + saslPlain(user, master, password))
	}
	if e := p.command("USER " + user); e != nil {
		return e
	}
	return p.command("PASS " + password)
}

func saslPlain(user, master, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + "\x00" + master + "\x00" + password))
}

// lines reads a multi-line reply up to its final dot.
func (p *popClient) lines(command string) ([]string, error) {
	if e := p.command(command); e != nil {
		return nil, e
	}
	var out []string
	for {
		line, e := p.r.ReadString('\n')
		if e != nil {
			return nil, e
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "." {
			return out, nil
		}
		out = append(out, strings.TrimPrefix(line, "."))
	}
}

// retrieveOver fetches the first mail larger than size and returns its bytes.
func (p *popClient) retrieveOver(size int) (int, error) {
	list, e := p.lines("LIST")
	if e != nil {
		return 0, e
	}
	for _, row := range list {
		number, octets, _ := strings.Cut(row, " ")
		if n, e := strconv.Atoi(octets); e != nil || n <= size {
			continue
		}
		mail, e := p.lines("RETR " + number)
		total := 0
		for _, line := range mail {
			total += len(line) + 2
		}
		return total, e
	}
	return 0, errors.New("no such mail")
}

// storeProbe checks store Dovecot itself: phase quota (R-QUOTA-4XX) and
// phase pop3 (a master login on behalf of a mailbox, its UIDL and a mail).
func storeProbe(ctx context.Context, s settings) error {
	dial := func(port string) (net.Conn, *bufio.Reader, error) {
		d := net.Dialer{Timeout: 3 * time.Second}
		c, e := d.DialContext(ctx, "tcp", net.JoinHostPort(s.address, port))
		if e != nil {
			return nil, nil, e
		}
		_ = c.SetDeadline(time.Now().Add(time.Minute))
		return c, bufio.NewReader(c), nil
	}
	// deliver returns the step that decided and its reply.
	deliver := func(rcpt string, size int) (string, error) {
		c, r, e := dial("24")
		if e != nil {
			return "", e
		}
		defer c.Close()
		line, e := lmtpEnvelope(c, r, rcpt)
		if e != nil || !strings.HasPrefix(line, "250") {
			return "RCPT " + line, e
		}
		line, e = lmtpData(c, r, "quota probe", size)
		return "DATA " + line, e
	}
	switch s.phase {
	case "quota":
		// full@ may hold 1 MiB. The size of a mail is known only after DATA.
		for _, step := range []struct {
			name string
			size int
			want string
		}{
			{"a 12 MB mail to an empty mailbox of 1 MiB", 12 << 20, "DATA 452 4.2.2 "},
			{"the mail that crosses the limit", 2 << 20, "DATA 250 "},
			{"the next mail", 10, "RCPT 452 4.2.2 "},
		} {
			got, e := deliver("full@example.org", step.size)
			if e != nil || !strings.HasPrefix(got, step.want) {
				return fmt.Errorf("%s: %q %w, want %q", step.name, got, e, step.want)
			}
			fmt.Printf("quota: %s: %s\n", step.name, got)
		}
		c, r, e := dial("143")
		if e != nil {
			return e
		}
		defer c.Close()
		if e = fullMailbox(c, r); e != nil {
			return e
		}
		got, e := deliver("full@example.org", 10)
		if e != nil || !strings.HasPrefix(got, "RCPT 452 4.2.2 ") {
			return fmt.Errorf("a mail after the move to the trash: %q %w, want RCPT 452 4.2.2", got, e)
		}
		return nil
	case "users":
		// One user, logging in one after another: the login above the limit is
		// refused, and another user still gets in.
		imap := func(user string) (net.Conn, error) {
			c, r, e := dial("143")
			if e != nil {
				return nil, e
			}
			return c, imapMaster(c, r, user)
		}
		pop := func(user string) (net.Conn, error) {
			c, r, e := dial("110")
			if e != nil {
				return nil, e
			}
			// Dovecot answers a POP3 login first, then opens the mailbox and
			// counts the session. It reads the next command after that, so the
			// answer to NOOP shows that the session is counted. IMAP counts
			// before it answers the login.
			p := &popClient{c: c, r: r}
			if e = p.login(user, os.Getenv("STORE_MASTER_PASSWORD"), "nuntius-master"); e != nil {
				return c, e
			}
			return c, p.command("NOOP")
		}
		if e := userLimit("IMAP", 20, imap); e != nil {
			return e
		}
		return userLimit("POP3", 3, pop)
	case "pop3":
		c, r, e := dial("110")
		if e != nil {
			return e
		}
		defer c.Close()
		p := &popClient{c: c, r: r}
		if e = p.login("probe@example.org", os.Getenv("STORE_MASTER_PASSWORD"), "nuntius-master"); e != nil {
			return e
		}
		uidl, e := p.lines("UIDL")
		if e != nil {
			return e
		}
		mail, e := p.lines("RETR 1")
		if e != nil || len(uidl) == 0 {
			return fmt.Errorf("%d mails, RETR: %w", len(uidl), e)
		}
		if e = p.command("QUIT"); e != nil {
			return e
		}
		fmt.Printf("pop3: mails=%d uidl=%q first=%q\n", len(uidl), uidl[0], strings.Join(mail, "|"))
		return nil
	case "index":
		// The same mail once in the inbox and, with the filter's mark, once in the
		// folder Junk (pklnx/nuntius#162).
		for _, mail := range []struct{ folder, header string }{{"INBOX", ""}, {"Junk", "X-Nuntius-Junk: yes\r\n"}} {
			c, r, e := dial("24")
			if e != nil {
				return e
			}
			defer c.Close()
			if line, e := lmtpEnvelope(c, r, "index@example.org"); e != nil || !strings.HasPrefix(line, "250") {
				return fmt.Errorf("RCPT: %q %w", line, e)
			}
			line, e := lmtpWrite(c, r, func(w *bufio.Writer) { _, _ = w.WriteString(mail.header + indexMail) })
			if e != nil || !strings.HasPrefix(line, "250") {
				return fmt.Errorf("DATA: %q %w", line, e)
			}
			c, r, e = dial("143")
			if e != nil {
				return e
			}
			defer c.Close()
			if e = indexCommands(c, r, mail.folder); e != nil {
				return fmt.Errorf("%s: %w", mail.folder, e)
			}
		}
		return nil
	}
	return fmt.Errorf("unknown store phase %q", s.phase)
}

// indexMail has a word of its own in each place that test 25 looks for in the
// store's files.
const indexMail = "From: wordfrom <sender@example.org>\r\n" +
	"Subject: wordsubject\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=b\r\n\r\n" +
	"--b\r\nContent-Type: text/plain\r\n\r\n" +
	"wordstart is where the text starts\r\n\r\nand here it ends: wordend\r\n" +
	"--b\r\nContent-Type: text/plain; name=wordfile.txt\r\n" +
	"Content-Disposition: attachment; filename=wordfile.txt\r\n\r\n" +
	"wordattached\r\n--b--\r\n"

// imapMaster reads the greeting and logs in as the master user on behalf of
// user, like the edge.
func imapMaster(c net.Conn, r *bufio.Reader, user string) error {
	if _, e := r.ReadString('\n'); e != nil {
		return e
	}
	login := saslPlain(user, "nuntius-master", os.Getenv("STORE_MASTER_PASSWORD"))
	if _, e := fmt.Fprint(c, "a AUTHENTICATE PLAIN\r\n"); e != nil {
		return e
	}
	if line, e := r.ReadString('\n'); e != nil || !strings.HasPrefix(line, "+") {
		return fmt.Errorf("AUTHENTICATE: %q %w", line, e)
	}
	if _, e := fmt.Fprintf(c, "%s\r\n", login); e != nil {
		return e
	}
	for {
		line, e := r.ReadString('\n')
		if e != nil {
			return e
		}
		if strings.HasPrefix(line, "a OK") {
			return nil
		}
		if strings.HasPrefix(line, "a ") {
			return fmt.Errorf("login: %q", strings.TrimSpace(line))
		}
	}
}

// indexCommands does what mail programs do with a folder, twice, so that
// Dovecot also stores what it caches only on repeated use. The folder has one
// mail, and its preview must have the start of the text.
func indexCommands(c net.Conn, r *bufio.Reader, folder string) error {
	if e := imapMaster(c, r, "index@example.org"); e != nil {
		return e
	}
	commands := []string{
		"FETCH 1:* (FLAGS ENVELOPE PREVIEW)", "FETCH 1:* (BODY BODYSTRUCTURE RFC822.SIZE)",
		"FETCH 1:* (BODY.PEEK[HEADER.FIELDS (SUBJECT)])", "SEARCH TEXT wordend", "SEARCH BODY wordattached",
		"SORT (SUBJECT FROM) UTF-8 ALL", "THREAD REFERENCES UTF-8 ALL", "FETCH 1:* BODY.PEEK[]",
	}
	if line, e := imapCommand(c, r, "b", "SELECT "+folder); e != nil || !strings.HasPrefix(line, "b OK") {
		return fmt.Errorf("SELECT: %q %w", line, e)
	}
	previews := 0
	for range 2 {
		for _, command := range commands {
			if _, e := fmt.Fprintf(c, "c %s\r\n", command); e != nil {
				return e
			}
			for {
				line, e := r.ReadString('\n')
				if e != nil {
					return fmt.Errorf("%s: %w", command, e)
				}
				if strings.Contains(line, `PREVIEW "wordstart is where`) {
					previews++
				}
				if strings.HasPrefix(line, "c OK") {
					break
				}
				if strings.HasPrefix(line, "c ") {
					return fmt.Errorf("%s: %q", command, line)
				}
			}
		}
	}
	if previews != 2 {
		return fmt.Errorf("%d previews with the start of the text, want 2", previews)
	}
	if line, e := imapCommand(c, r, "z", "LOGOUT"); e != nil || !strings.HasPrefix(line, "z OK") {
		return fmt.Errorf("LOGOUT: %q %w", line, e)
	}
	fmt.Printf("index: %s: %d commands, preview right both times\n", folder, 2*len(commands))
	return nil
}

// fullMailbox does what mail programs do to make room in the full mailbox of
// phase "quota": delete by moving to the trash, whose name they choose. Any
// other folder stays full.
func fullMailbox(c net.Conn, r *bufio.Reader) error {
	if e := imapMaster(c, r, "full@example.org"); e != nil {
		return e
	}
	const over = "NO [OVERQUOTA]"
	steps := []struct{ command, want string }{{"SELECT INBOX", "OK"}, {"CREATE Archive", "OK"}, {"COPY 1 Archive", over}}
	for _, trash := range []string{
		"Deleted Items", "Deleted Messages", "Papierkorb", "Gel&APY-schte Elemente", "Gel&APY-schte Objekte", "Trash",
	} {
		steps = append(steps, struct{ command, want string }{`CREATE "` + trash + `"`, "OK"},
			struct{ command, want string }{`COPY 1 "` + trash + `"`, "OK"})
	}
	steps = append(steps, struct{ command, want string }{"MOVE 1 Trash", "OK"})
	for _, step := range steps {
		line, e := imapCommand(c, r, "m", step.command)
		if e != nil || !strings.HasPrefix(line, "m "+step.want) {
			return fmt.Errorf("full mailbox: %s: %q %w, want %s", step.command, line, e, step.want)
		}
	}
	// The trash is not unlimited: doubling its mails (hard links, no space) ends
	// at its extra room of 100 MB.
	line, e := imapCommand(c, r, "m", "SELECT Trash")
	for i := 0; i < 10 && e == nil && strings.HasPrefix(line, "m OK"); i++ {
		line, e = imapCommand(c, r, "m", "COPY 1:* Trash")
	}
	if e != nil || !strings.HasPrefix(line, "m "+over) {
		return fmt.Errorf("the trash takes more and more: %q %w, want %s", line, e, over)
	}
	// Mail programs show how full the mailbox is (imap_quota).
	if _, e := fmt.Fprint(c, "q GETQUOTAROOT INBOX\r\n"); e != nil {
		return e
	}
	for {
		line, e := r.ReadString('\n')
		if e != nil {
			return e
		}
		if strings.HasPrefix(line, "q ") {
			return fmt.Errorf("GETQUOTAROOT without the limit: %q", line)
		}
		if strings.HasPrefix(line, "* QUOTA ") && strings.HasSuffix(line, " 1024)\r\n") {
			fmt.Printf("quota: MOVE and COPY to the trash folders, %s\n", strings.TrimSpace(line))
			return nil
		}
	}
}

// userLimit logs one user in limit times, wants the next login refused and
// another user let in.
func userLimit(name string, limit int, login func(string) (net.Conn, error)) error {
	for i := range limit {
		c, e := login("full@example.org")
		if c != nil {
			defer c.Close()
		}
		if e != nil {
			return fmt.Errorf("%s login %d of one user: %w", name, i+1, e)
		}
	}
	c, refused := login("full@example.org")
	if c != nil {
		defer c.Close()
	}
	if refused == nil {
		return fmt.Errorf("%s login %d of one user got in, want a refusal", name, limit+1)
	}
	if !strings.Contains(refused.Error(), "[LIMIT]") && !strings.Contains(refused.Error(), "[IN-USE]") {
		return fmt.Errorf("%s login %d of one user: %w, want a refusal for the limit", name, limit+1, refused)
	}
	c, e := login("index@example.org")
	if c != nil {
		defer c.Close()
	}
	if e != nil {
		return fmt.Errorf("%s login of another user: %w", name, e)
	}
	fmt.Printf("%s: %d logins of one user, then %v; another user gets in\n", name, limit, refused)
	return nil
}
