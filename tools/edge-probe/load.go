package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// imapHold runs inside edge Dovecot's container (pklnx/nuntius#35, the
// Dovecot workload): it opens -count real IMAP connections to the loopback
// listener at once, logs each in with -user and -password-b64, keeps every
// connection open for -hold (one imap-login process serves up to 64 of
// them, pklnx/nuntius#49) and then requires
// each to still answer NOOP. It prints the tagged LOGIN replies by class.
func imapHold(s settings) error {
	pw, err := base64.StdEncoding.DecodeString(s.password64)
	if err != nil || s.count < 1 || s.count > 100 {
		return errors.New("imap-hold needs 1-100 connections and a base64 password")
	}
	until := time.Now().Add(s.hold)
	sampled := make(chan int64, 1)
	go func() { sampled <- samplePids(until.Add(5 * time.Second)) }()
	var mu sync.Mutex
	replies := map[string]int{}
	var wg sync.WaitGroup
	errs := make(chan error, s.count)
	for range s.count {
		wg.Go(func() {
			reply, err := imapSession(s.user, string(pw), until)
			if err != nil {
				errs <- err
				return
			}
			mu.Lock()
			replies[reply]++
			mu.Unlock()
		})
	}
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		return err
	}
	fmt.Printf("imap_hold count=%d hold=%s alive=%d replies=%s pids_sampled_max=%d pids_peak=%s pids_max=%s\n", s.count, s.hold, s.count, classes(replies),
		<-sampled, cgroupValue("pids.peak"), cgroupValue("pids.max"))
	return nil
}

// samplePids reads the container's pids.current every 20 ms until the
// deadline and returns the highest value (pids.peak is not on every kernel).
func samplePids(until time.Time) int64 {
	var highest int64
	for time.Now().Before(until) {
		if n, err := strconv.ParseInt(cgroupValue("pids.current"), 10, 64); err == nil && n > highest {
			highest = n
		}
		time.Sleep(20 * time.Millisecond)
	}
	return highest
}

// cgroupValue is one cgroup v2 file of this container, "" if unreadable.
func cgroupValue(name string) string {
	raw, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", name)) // #nosec G304 -- a fixed cgroup file name
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func imapSession(user, pw string, until time.Time) (string, error) {
	c, err := net.DialTimeout("tcp", "127.0.0.1:143", 10*time.Second)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	if err = c.SetDeadline(until.Add(30 * time.Second)); err != nil {
		return "", err
	}
	r := bufio.NewReader(c)
	if _, err = tagged(r, "* OK"); err != nil {
		return "", fmt.Errorf("greeting: %w", err)
	}
	if _, err = fmt.Fprintf(c, "a LOGIN %q %q\r\n", user, pw); err != nil {
		return "", err
	}
	line, err := tagged(r, "a ")
	if err != nil {
		return "", fmt.Errorf("login: %w", err)
	}
	// "a NO [UNAVAILABLE]", "a NO [AUTHENTICATIONFAILED]", "a OK": the
	// tag, the status and the response code, never the text.
	fields := strings.Fields(line)
	reply := strings.Join(fields[:min(len(fields), 2)], " ")
	if len(fields) > 2 && strings.HasPrefix(fields[2], "[") {
		reply += " " + strings.TrimRight(fields[2], "]") + "]"
	}
	time.Sleep(time.Until(until))
	if _, err = send(c, "b NOOP\r\n"); err != nil {
		return "", err
	}
	if line, err = tagged(r, "b "); err != nil || !strings.HasPrefix(line, "b OK") {
		return "", fmt.Errorf("NOOP after the hold: %q: %w", line, err)
	}
	_, _ = send(c, "c LOGOUT\r\n")
	return reply, nil
}

// tagged reads lines until one starts with prefix.
func tagged(r *bufio.Reader, prefix string) (string, error) {
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(line, prefix) {
			return strings.TrimRight(line, "\r\n"), nil
		}
	}
}

func send(c net.Conn, s string) (int, error) { return c.Write([]byte(s)) }

// lmtpLatency runs inside edge Dovecot's container: for -hold it opens one
// LMTP session after another on the loopback listener and times RCPT TO
// -user, the edge's LMTP lookup through Dovecot's auth workers. It prints
// the maximum and median and the replies by class, and fails on a
// session error or any RCPT reply other than -rcpt-reply.
func lmtpLatency(s settings) error {
	until := time.Now().Add(s.hold)
	var times []time.Duration
	replies := map[string]int{}
	for time.Now().Before(until) {
		d, reply, err := lmtpRcpt(s.user)
		if err != nil {
			return err
		}
		replies[reply]++
		if reply != s.rcptReply {
			return fmt.Errorf("RCPT during the workload: %s, want %s (%d probes)", reply, s.rcptReply, len(times))
		}
		times = append(times, d)
	}
	if len(times) == 0 {
		return errors.New("no LMTP probe")
	}
	slices.Sort(times)
	fmt.Printf("lmtp_latency probes=%d max=%s p50=%s replies=%s\n", len(times), times[len(times)-1].Round(time.Millisecond), times[len(times)/2].Round(time.Millisecond), classes(replies))
	return nil
}

func lmtpRcpt(user string) (time.Duration, string, error) {
	c, err := net.DialTimeout("tcp", "127.0.0.1:24", 10*time.Second)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = c.Close() }()
	if err = c.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
		return 0, "", err
	}
	r := bufio.NewReader(c)
	step := func(cmd, want string) (string, error) {
		if cmd != "" {
			if _, err := send(c, cmd+"\r\n"); err != nil {
				return "", err
			}
		}
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return "", err
			}
			if len(line) >= 4 && line[3] == ' ' {
				if !strings.HasPrefix(line, want) {
					return line, fmt.Errorf("%s: %q", cmd, strings.TrimSpace(line))
				}
				return strings.TrimSpace(line), nil
			}
		}
	}
	if _, err = step("", "220"); err != nil {
		return 0, "", err
	}
	if _, err = step("LHLO probe.example.org", "250"); err != nil {
		return 0, "", err
	}
	if _, err = step("MAIL FROM:<sender@example.org>", "250"); err != nil {
		return 0, "", err
	}
	began := time.Now()
	line, _ := step("RCPT TO:<"+user+">", "")
	d := time.Since(began)
	if line == "" {
		return 0, "", errors.New("RCPT: no reply")
	}
	_, _ = send(c, "QUIT\r\n")
	// The code and the enhanced status code, never the text.
	return d, strings.Join(strings.Fields(line)[:min(2, len(strings.Fields(line)))], " "), nil
}

func classes(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%q:%d", k, m[k]))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// authFlood runs inside edge Dovecot's container as one process: -count
// clients, each on its own connection to Dovecot's auth-client socket, send
// PLAIN logins for -user one after another for -hold, every login from its
// own remote address (Dovecot's auth penalty is per address), the even
// clients with the -password-b64 password, the odd ones with a new wrong one
// each time, because nuntius-edge answers a repeated one without a check. The
// addresses are private, so none is banned.
// It fails on a wrong password accepted, a right one refused, any answer
// that is not OK or FAIL, or a connection error.
func authFlood(s settings) error {
	pw, err := base64.StdEncoding.DecodeString(s.password64)
	if err != nil || s.count < 1 || s.count > 64 {
		return errors.New("auth-flood needs 1-64 clients and a base64 password")
	}
	until := time.Now().Add(s.hold)
	var mu sync.Mutex
	counts := map[string]int{}
	var wg sync.WaitGroup
	errs := make(chan error, s.count)
	for i := range s.count {
		wg.Go(func() {
			secret := string(pw)
			if i%2 == 1 {
				secret = "wrong-" + secret
			}
			if err := authClientLoop(i, s.user, secret, until, func(verdict string) {
				mu.Lock()
				counts[verdict]++
				mu.Unlock()
			}); err != nil {
				errs <- fmt.Errorf("client %d: %w", i, err)
			}
		})
	}
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		return err
	}
	fmt.Printf("auth_flood clients=%d hold=%s ok=%d failed=%d tempfail=%d\n", s.count, s.hold, counts["ok"], counts["failed"], counts["tempfail"])
	if counts["wrong-ok"]+counts["right-failed"]+counts["other"] != 0 {
		return fmt.Errorf("unexpected verdicts %s", classes(counts))
	}
	return nil
}

func authClientLoop(client int, user, secret string, until time.Time, count func(string)) error {
	c, err := net.DialTimeout("unix", "/run/dovecot/auth-client", 5*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if err = c.SetDeadline(until.Add(60 * time.Second)); err != nil {
		return err
	}
	if _, err = fmt.Fprintf(c, "VERSION\t1\t2\nCPID\t%d%02d\n", os.Getpid(), client); err != nil {
		return err
	}
	scan := bufio.NewScanner(c)
	scan.Buffer(make([]byte, 1024), 8192)
	for ready := false; !ready; {
		if !scan.Scan() {
			return errors.New("no auth handshake")
		}
		ready = scan.Text() == "DONE"
	}
	wrong := strings.HasPrefix(secret, "wrong-")
	for id := 1; time.Now().Before(until); id++ {
		pw := secret
		if wrong {
			pw += strconv.Itoa(id)
		}
		resp := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pw))
		// SMTP has no places per user (internal/edge/places.go), so every right
		// password counts.
		if _, err = fmt.Fprintf(c, "AUTH\t%d\tPLAIN\tservice=smtp\trip=10.81.%d.%d\tresp=%s\n", id, client, id%250+1, resp); err != nil {
			return err
		}
		prefix := "\t" + strconv.Itoa(id)
		var line string
		for line == "" {
			if !scan.Scan() {
				return fmt.Errorf("no answer to request %d: %w", id, scan.Err())
			}
			if t := scan.Text(); strings.HasPrefix(t, "OK"+prefix) || strings.HasPrefix(t, "FAIL"+prefix) {
				line = t
			}
		}
		verdict := "other"
		switch {
		case strings.HasPrefix(line, "OK") && wrong:
			verdict = "wrong-ok"
		case strings.HasPrefix(line, "OK"):
			verdict = "ok"
		case strings.Contains(line, "\tcode=temp_fail") || strings.Contains(line, "\ttemp"):
			verdict = "tempfail"
		case strings.HasPrefix(line, "FAIL") && !wrong:
			verdict = "right-failed"
		case strings.HasPrefix(line, "FAIL"):
			verdict = "failed"
		}
		count(verdict)
	}
	return nil
}
