package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Every session receives a literal larger than 64KiB before it is held.
// In the stalled case it starts a further >=1MiB transfer and deliberately
// stops reading; memory.peak includes the gate's kernel pipes and sockets.
func load(ctx context.Context, s settings) error {
	if s.count < 1 || s.count > 512 {
		return fmt.Errorf("session count out of range")
	}
	var conns []net.Conn
	var largeUIDs []int
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for i := 0; i < s.count; i++ {
		c, e := connectTLS(ctx, s, s.address, "good", storeTLS)
		if e != nil {
			return fmt.Errorf("session %d handshake: %w", i, e)
		}
		conns = append(conns, c)
		stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stopClose()
		r := bufio.NewReader(c)
		if _, e = r.ReadString('\n'); e != nil {
			return e
		}
		for _, cmd := range []struct{ tag, body string }{{"a", fmt.Sprintf("LOGIN load%d@example.org compose-test", i)}, {"b", "SELECT INBOX"}} {
			line, e := imapCommand(c, r, cmd.tag, cmd.body)
			if e != nil || !strings.Contains(line, " OK") {
				return fmt.Errorf("session %d %s: %q %w", i, cmd.tag, line, e)
			}
		}
		uid, e := searchUID(c, r, "gate-probe-small")
		if e != nil {
			return e
		}
		largeUID, e := searchUID(c, r, "gate-probe-large")
		if e != nil {
			return e
		}
		largeUIDs = append(largeUIDs, largeUID)
		if _, e = fmt.Fprintf(c, "c UID FETCH %d BODY[]\r\n", uid); e != nil {
			return e
		}
		n, e := fetchLiteral(r, "c")
		if e != nil || n <= 64<<10 {
			return fmt.Errorf("session %d fetch %d bytes: %w", i, n, e)
		}
		_ = c.SetDeadline(time.Time{})
	}
	// A small set of simultaneous large transfers is active at the sample.
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < min(4, len(conns)); i++ {
		c := conns[i]
		uid := largeUIDs[i]
		wg.Go(func() {
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			_, e := fmt.Fprintf(c, "d UID FETCH %d BODY[]\r\n", uid)
			if e != nil {
				errs <- e
				return
			}
			r := bufio.NewReader(c)
			line, e := r.ReadString('\n')
			if e != nil {
				errs <- e
				return
			}
			start := strings.LastIndex(line, "{")
			var literal int64
			if start < 0 {
				errs <- fmt.Errorf("no large literal: %q", line)
				return
			}
			_, parseErr := fmt.Sscanf(strings.TrimSpace(line[start:]), "{%d}", &literal)
			if parseErr != nil || literal < 1048576 || literal > 2<<20 {
				errs <- fmt.Errorf("large transfer did not start: %q", line)
				return
			}
			if s.phase != "stalled" {
				n, e := io.CopyN(io.Discard, r, literal)
				if e != nil || n != literal {
					errs <- fmt.Errorf("large transfer: %d %w", n, e)
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		return e
	}
	if s.phase == "store" {
		// The limits of store Dovecot and the cap of the gate: with every IMAP
		// session in use a login is refused as temporary and mail still
		// arrives; then the other services and the last connections of the cap
		// are taken, and one more is closed.
		if e := imapFull(ctx, s); e != nil {
			return e
		}
		more, e := fillStore(ctx, s)
		conns = append(conns, more...)
		if e != nil {
			return e
		}
		if e := aboveCap(ctx, s); e != nil {
			return e
		}
	}
	fmt.Printf("READY sessions=%d every_fetch>65536 large_transfers=4 mode=%s\n", len(conns), s.phase)
	<-ctx.Done()
	fmt.Println("DONE load sessions closed")
	return nil
}
func fetchLiteral(r *bufio.Reader, tag string) (int64, error) {
	var total int64
	for {
		line, e := r.ReadString('\n')
		if e != nil {
			return total, e
		}
		if strings.HasPrefix(line, tag+" ") {
			if !strings.Contains(line, " OK") {
				return total, fmt.Errorf("fetch: %s", line)
			}
			return total, nil
		}
		line = strings.TrimSpace(line)
		if i := strings.LastIndex(line, "{"); i >= 0 {
			var n int64
			if _, e = fmt.Sscanf(line[i:], "{%d}", &n); e != nil || n < 0 || n > 2<<20 {
				return total, fmt.Errorf("invalid literal size")
			}
			read, e := io.CopyN(io.Discard, r, n)
			total += read
			if e != nil {
				return total, e
			}
		}
	}
}

func searchUID(c net.Conn, r *bufio.Reader, subject string) (int, error) {
	if _, e := fmt.Fprintf(c, "s UID SEARCH HEADER Subject %s\r\n", subject); e != nil {
		return 0, e
	}
	uid := 0
	for {
		line, e := r.ReadString('\n')
		if e != nil {
			return 0, e
		}
		if strings.HasPrefix(line, "* SEARCH ") {
			fields := strings.Fields(line)
			uid, e = strconv.Atoi(fields[len(fields)-1])
			if e != nil {
				return 0, e
			}
		}
		if strings.HasPrefix(line, "s ") {
			if uid < 1 || !strings.Contains(line, " OK") {
				return 0, fmt.Errorf("search failed: %q", line)
			}
			return uid, nil
		}
	}
}

func seed(ctx context.Context, s settings) error {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, e := d.DialContext(ctx, "tcp", s.address)
	if e != nil {
		return e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(c)
	if _, e = smtpReply(r); e != nil {
		return e
	}
	for _, item := range []struct {
		name string
		size int
	}{{"small", 128 << 10}, {"large", 1 << 20}} {
		for _, cmd := range []string{"LHLO probe.example.org", "MAIL FROM:<sender@example.org>", "RCPT TO:<probe@example.org>", "DATA"} {
			if _, e = fmt.Fprintf(c, "%s\r\n", cmd); e != nil {
				return e
			}
			line, e := smtpReply(r)
			if e != nil || !strings.HasPrefix(line, "250") && !strings.HasPrefix(line, "354") {
				return fmt.Errorf("seed %s: %s %w", cmd, line, e)
			}
		}
		if _, e = fmt.Fprintf(c, "Subject: gate-probe-%s\r\n\r\n", item.name); e != nil {
			return e
		}
		line := strings.Repeat("x", 1022) + "\r\n"
		for n := 0; n < item.size/1024; n++ {
			if _, e = io.WriteString(c, line); e != nil {
				return e
			}
		}
		if _, e = io.WriteString(c, ".\r\n"); e != nil {
			return e
		}
		reply, e := smtpReply(r)
		if e != nil || !strings.HasPrefix(reply, "250") {
			return fmt.Errorf("seed DATA: %s %w", reply, e)
		}
	}
	return nil
}
