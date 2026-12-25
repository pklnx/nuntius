package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

const (
	slowMail = 4 << 20 // the mail that every session stores and then reads
	slowRead = 2       // so many of them at full speed, before it stops
	slowAsk  = 16      // more than all buffers on the way can take
)

// slowClients is one user with -count IMAP connections to -address that end up as
// slow as a connection can be (pklnx/nuntius#146): each stores a mail, one after the
// other because they share a mailbox; then all read together at full speed, so that the buffers grow, then it reads nothing more while the server
// has much to send, and goes on sending. The password is the first line of stdin.
func slowClients(ctx context.Context, s settings) error {
	pw, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return fmt.Errorf("password: %w", err)
	}
	login := fmt.Sprintf("LOGIN %q %q", s.user, strings.TrimSpace(pw))
	conns := make([]net.Conn, s.count)
	readers := make([]*bufio.Reader, s.count)
	defer func() {
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
	}()
	for i := range conns {
		if conns[i], err = net.DialTimeout("tcp", s.address, 10*time.Second); err != nil {
			return err
		}
		_ = conns[i].SetDeadline(time.Now().Add(220 * time.Second))
		readers[i] = bufio.NewReader(conns[i])
		for _, command := range []string{login, "SELECT INBOX"} {
			if line, err := imapCommand(conns[i], readers[i], "a", command); err != nil || !strings.HasPrefix(line, "a OK") {
				return fmt.Errorf("session %d: %q %w", i, line, err)
			}
		}
	}
	body := []byte("Subject: slow\r\n\r\n" + strings.Repeat(strings.Repeat("s", 1022)+"\r\n", slowMail>>10))
	for i, c := range conns {
		line, err := imapCommand(c, readers[i], "b", fmt.Sprintf("APPEND INBOX {%d+}\r\n%s", len(body), body))
		if err != nil || !strings.HasPrefix(line, "b OK") {
			return fmt.Errorf("session %d: APPEND: %q %w", i, line, err)
		}
	}
	done := make(chan error, s.count)
	for i, c := range conns {
		go func() { done <- slowSession(c, readers[i]) }()
	}
	for range conns {
		if err := <-done; err != nil {
			return err
		}
	}
	fmt.Printf("READY slow connections=%d\n", s.count)
	<-ctx.Done()
	return nil
}

func slowSession(c net.Conn, r *bufio.Reader) error {
	if _, err := io.WriteString(c, strings.Repeat("c FETCH * BODY.PEEK[]\r\n", slowAsk)); err != nil {
		return err
	}
	if _, err := io.CopyN(io.Discard, r, slowRead*slowMail); err != nil {
		return fmt.Errorf("FETCH: %w", err)
	}
	_ = c.SetDeadline(time.Time{})
	go func() {
		more := []byte(strings.Repeat("d NOOP\r\n", 8<<10))
		for err := error(nil); err == nil; {
			_, err = c.Write(more)
		}
	}()
	return nil
}
