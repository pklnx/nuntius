package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// imapKeep logs in on -addr and keeps the session with a NOOP every second
// until the server ends it or -hold passes (TestEdgeDovecotPrivileges, the
// kick check). It prints "greeting <line>", "login <tagged reply>", one
// "noop <n>" line per answered NOOP and, when the server ends the session,
// "ended <last line>" (exit 0). Still open after -hold: exit 1.
func imapKeep(s settings) error {
	pw, err := base64.StdEncoding.DecodeString(s.password64)
	if err != nil {
		return errors.New("imap-keep needs a base64 password")
	}
	c, err := net.DialTimeout("tcp", s.addr, 10*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	until := time.Now().Add(s.hold)
	if err = c.SetDeadline(until); err != nil {
		return err
	}
	r := bufio.NewReader(c)
	line, err := tagged(r, "* ")
	if err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	fmt.Println("greeting", line)
	if _, err = fmt.Fprintf(c, "a LOGIN %q %q\r\n", s.user, pw); err != nil {
		return err
	}
	if line, err = tagged(r, "a "); err != nil {
		return fmt.Errorf("login: %w", err)
	}
	fields := strings.Fields(line)
	fmt.Println("login", strings.Join(fields[:min(len(fields), 3)], " "))
	if !strings.HasPrefix(line, "a OK") {
		return errors.New("login refused")
	}
	last := line
	// One NOOP a second keeps the session in use until the server ends it.
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for n := 1; ; n++ {
		<-tick.C
		if _, err = fmt.Fprintf(c, "n%d NOOP\r\n", n); err != nil {
			fmt.Println("ended", last)
			return nil
		}
		for {
			line, err = r.ReadString('\n')
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					return errors.New("session still open after the hold")
				}
				fmt.Println("ended", last)
				return nil
			}
			last = strings.TrimRight(line, "\r\n")
			if strings.HasPrefix(last, "* BYE") {
				fmt.Println("ended", last)
				return nil
			}
			if strings.HasPrefix(last, fmt.Sprintf("n%d ", n)) {
				break
			}
		}
		fmt.Println("noop", n)
	}
}

// relay listens on -listen (a unix socket, group 2526, mode 0660) and copies every
// connection to the unix socket -target: it puts a test's in-process peer
// behind a socket in a volume with nuntius-edge's owner and group
// (TestDovecotLoginFlood under the production runtime, pklnx/nuntius#49).
func relay(s settings) error {
	l, err := net.Listen("unix", s.listen)
	if err != nil {
		return err
	}
	// nuntius-edge's socket: group 2526 (one of its supplementary groups,
	// as privatefile sets it), mode 0660. The relay's primary group is
	// 65532, the auth workers reach the socket by group 2526 only.
	if err = os.Chown(s.listen, -1, authGroup); err != nil {
		return err
	}
	if err = os.Chmod(s.listen, 0o660); err != nil { // #nosec G302 -- a test relay socket for the auth group (nuntius-edge's own mode)
		return err
	}
	fmt.Println("relay ready")
	for {
		in, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer func() { _ = in.Close() }()
			out, err := net.DialTimeout("unix", s.target, 2*time.Second)
			if err != nil {
				fmt.Fprintln(os.Stderr, "relay: dial:", errName(err))
				return
			}
			defer func() { _ = out.Close() }()
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(out, in); done <- struct{}{} }()
			go func() { _, _ = io.Copy(in, out); done <- struct{}{} }()
			<-done
		}()
	}
}
