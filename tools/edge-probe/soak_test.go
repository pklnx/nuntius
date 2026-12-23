package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/edge"
	"github.com/pklnx/nuntius/internal/testwait"
)

// logLine is one Dovecot log line with the Docker receive time.
type logLine struct {
	at   time.Time
	text string
}

// dovecotLog follows the fixture's log with timestamps for later correlation.
type dovecotLog struct {
	mu     sync.Mutex
	lines  []logLine
	signal testwait.Signal
}

func followLog(t *testing.T, name string) *dovecotLog {
	t.Helper()
	l := &dovecotLog{}
	cmd := exec.Command("docker", "logs", "--follow", "--timestamps", name)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		scan := bufio.NewScanner(pipe)
		scan.Buffer(make([]byte, 4096), 1<<20)
		for scan.Scan() {
			stamp, text, ok := strings.Cut(scan.Text(), " ")
			at, err := time.Parse(time.RFC3339Nano, stamp)
			if !ok || err != nil {
				continue
			}
			l.mu.Lock()
			l.lines = append(l.lines, logLine{at, text})
			l.mu.Unlock()
			l.signal.Notify()
		}
	}()
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); <-done })
	return l
}

func (l *dovecotLog) snapshot() []logLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]logLine(nil), l.lines...)
}

// soakArm returns the Lua script and configuration of one factor arm. Arms
// change exactly one factor of the shipped files and refuse to run when that
// factor is not present as expected.
func soakArm(t *testing.T, arm string) ([]byte, string) {
	t.Helper()
	lua := string(productionLua(t))
	config := adapterConfig + "log_debug = category=http-client\n"
	change := func(from, to string) {
		t.Helper()
		if strings.Count(lua, from) != 1 {
			t.Fatalf("arm %s does not apply to the shipped Lua", arm)
		}
		lua = strings.Replace(lua, from, to, 1)
	}
	switch arm {
	case "baseline":
	case "b": // no delay before failed authentications are answered
		config += "auth_failure_delay = 0\n"
	case "c": // no persistent connection
		change(`request:add_header("Content-Type", "application/json")`, `request:add_header("Content-Type", "application/json")
  request:add_header("Connection", "close")`)
	case "d": // no Expect: 100-continue
		change(`request:set_payload(payload, true)`, `request:set_payload(payload, false)`)
	default:
		t.Fatalf("unknown soak arm %q", arm)
	}
	return []byte(lua), config
}

type soakCase struct {
	user, password string
	want           int
}

// soakOp is one recorded operation; it holds no password.
type soakOp struct {
	Round      int           `json:"round"`
	Protocol   string        `json:"protocol"`
	User       string        `json:"user"`
	Want       int           `json:"want"`
	Got        int           `json:"got"`
	SinceReady int64         `json:"since_ready_ms"`
	Elapsed    int64         `json:"elapsed_ms"`
	Gap        int64         `json:"gap_ms"`
	Delta      edge.Counters `json:"delta"`
	Class      string        `json:"class,omitempty"`
	// IdleAge is how long the reused client connection had been idle when
	// the request was claimed, from the client's debug log; -1 for a new
	// connection, absent when no request was sent.
	IdleAge    *int64   `json:"idle_age_ms,omitempty"`
	Excerpt    []string `json:"excerpt,omitempty"`
	start, end time.Time
}

var (
	classPattern   = regexp.MustCompile(`temporarily unavailable \(([a-z0-9]+)\)`)
	idlePattern    = regexp.MustCompile(`http-client: conn \S+ \(pid=\d+,uid=\d+\) \[(\d+)\]: No more requests queued; going idle`)
	claimPattern   = regexp.MustCompile(`http-client: conn \S+ \(pid=\d+,uid=\d+\) \[(\d+)\]: Claimed request`)
	closingPattern = regexp.MustCompile(`http-client: conn \S+ \(pid=\d+,uid=\d+\) \[(\d+)\]: Connection destroy`)
)

// claim is one request the client assigned to a connection.
type claim struct {
	at      time.Time
	idleAge int64
}

// claims derives, from the client's debug log, the idle age of the
// connection each request was written to.
func claims(lines []logLine) []claim {
	idle := map[string]time.Time{}
	var out []claim
	for _, l := range lines {
		if m := idlePattern.FindStringSubmatch(l.text); m != nil {
			idle[m[1]] = l.at
		} else if m := claimPattern.FindStringSubmatch(l.text); m != nil {
			age := int64(-1)
			if since, ok := idle[m[1]]; ok {
				age = l.at.Sub(since).Milliseconds()
			}
			out = append(out, claim{l.at, age})
		} else if m := closingPattern.FindStringSubmatch(l.text); m != nil {
			delete(idle, m[1])
		}
	}
	return out
}

// TestDovecotSoak repeats refusal after refusal against the real pinned
// Dovecot and the real service (step 0 of #4). Opt-in: NUNTIUS_EDGE_SOAK is the
// number of rounds; each round runs, per protocol in rotated order, one
// positive and five refusals rotating through the whole matrix.
// NUNTIUS_EDGE_SOAK_ARM selects a factor arm of step 0 (baseline, b, c, d;
// arm a, the 1 s client idle close, is the shipped fix). Any
// operation whose exit differs from the expected one fails the test; the run
// continues so that every occurrence is recorded. At most 62500 operations
// (one synthetic remote address each).
func TestDovecotSoak(t *testing.T) {
	raw := os.Getenv("NUNTIUS_EDGE_SOAK")
	if raw == "" {
		t.Skip("opt-in: set NUNTIUS_EDGE_SOAK to the number of rounds")
	}
	rounds, err := strconv.Atoi(raw)
	if err != nil || rounds < 1 || rounds > 3000 {
		t.Fatal("NUNTIUS_EDGE_SOAK must be a positive round count")
	}
	arm := os.Getenv("NUNTIUS_EDGE_SOAK_ARM")
	if arm == "" {
		arm = "baseline"
	}
	lua, config := soakArm(t, arm)
	e := startEdgeService(t)
	e.wait("status", "waiting", "0")
	p := startDovecotWith(t, e.authVol, lua, config, "2526")
	logs := followLog(t, p.name)
	e.load("1")
	counters := e.counters()
	ready := time.Now()

	protocols := []string{"imap", "pop3", "smtp"}
	positives := []soakCase{{"one@example.test", "short", 0}, {"unicode@example.test", "päss🔐", 0}, {"maximum@example.test", strings.Repeat("x", 1024), 0}}
	refusals := func(protocol string) []soakCase {
		return []soakCase{{"one@alias.test", "short", 77}, {"list@example.test", "short", 77}, {"catchall@example.test", "short", 77}, {"disabled@example.test", "short", 77},
			{"one@inactive.test", "short", 77}, {"no" + protocol + "@example.test", "short", 77}, {"one@example.test", "wrong", 77}}
	}
	var ops []*soakOp
	last := ready
	before := counters.read()
	first := before
	for round := range rounds {
		for k := range protocols {
			protocol := protocols[(round+k)%len(protocols)]
			cases := []soakCase{positives[(round+k)%len(positives)]}
			all := refusals(protocol)
			for i := range 5 {
				cases = append(cases, all[(round*5+k*3+i)%len(all)])
			}
			for _, c := range cases {
				op := &soakOp{Round: round, Protocol: protocol, User: c.user, Want: c.want}
				// Each operation comes from its own synthetic remote address, so
				// Dovecot's per-address auth penalty (4-15 s after refusals)
				// never delays a request: every refusal is followed by the
				// next request after only auth_failure_delay.
				rip := fmt.Sprintf("rip=10.77.%d.%d", len(ops)/250, len(ops)%250+1)
				op.start = time.Now()
				out, code := docker(t, "exec", p.name, "doveadm", "auth", "test", "-x", "service="+protocol, "-x", rip, c.user, c.password)
				op.end = time.Now()
				after := counters.read()
				op.Got, op.Delta = code, counterDelta(before, after)
				op.SinceReady, op.Elapsed, op.Gap = op.start.Sub(ready).Milliseconds(), op.end.Sub(op.start).Milliseconds(), op.start.Sub(last).Milliseconds()
				before, last = after, op.end
				if m := classPattern.FindStringSubmatch(out); m != nil {
					op.Class = m[1]
				}
				ops = append(ops, op)
			}
		}
	}
	// Let the log follower catch up with the last operation before
	// correlating: one more login, not recorded, logs client lines after it.
	marker := time.Now()
	p.auth("test", "smtp", "one@example.test", "short", 0, fmt.Sprintf("rip=10.78.%d.%d", len(ops)/250, len(ops)%250+1))
	testwait.Until(t, &logs.signal, "log follower caught up", func() bool {
		lines := logs.snapshot()
		return len(lines) > 0 && !lines[len(lines)-1].at.Before(marker)
	})
	report(t, arm, ops, logs.snapshot())
	if d := counterDelta(first, before); d.ClosesServerIdle != 0 {
		t.Errorf("the service closed %d idle auth connections before the client", d.ClosesServerIdle)
	}
	e.checkNoRestart()
}

// report correlates log lines with operations, writes the record and fails
// the test for every unexpected exit.
func report(t *testing.T, arm string, ops []*soakOp, lines []logLine) {
	t.Helper()
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].at.Before(lines[j].at) })
	requests := claims(lines)
	classes := map[string]int{}
	failures := 0
	// Reused connections by idle age in 100 ms buckets, to show how close the
	// client's requests come to the service's idle timeout.
	ages := map[int64]int{}
	for _, op := range ops {
		// Lines logged while this operation ran; Docker stamps on receipt.
		first := sort.Search(len(lines), func(i int) bool { return !lines[i].at.Before(op.start) })
		var excerpt []string
		for _, l := range lines[first:] {
			if l.at.After(op.end) {
				break
			}
			excerpt = append(excerpt, l.at.Format("15:04:05.000000 ")+l.text)
			if op.Class == "" {
				if m := classPattern.FindStringSubmatch(l.text); m != nil {
					op.Class = m[1]
				}
			}
		}
		i := sort.Search(len(requests), func(i int) bool { return !requests[i].at.Before(op.start) })
		if i < len(requests) && !requests[i].at.After(op.end) {
			age := requests[i].idleAge
			op.IdleAge = &age
			if age >= 0 {
				ages[age/100*100]++
			}
		}
		if op.Got == op.Want {
			continue
		}
		failures++
		classes[op.Class]++
		op.Excerpt = excerpt
		age := "none"
		if op.IdleAge != nil {
			age = strconv.FormatInt(*op.IdleAge, 10) + " ms"
		}
		t.Errorf("round %d %s %s: exit %d, want %d, class %q, %d ms after ready, idle age %s, delta %+v",
			op.Round, op.Protocol, op.User, op.Got, op.Want, op.Class, op.SinceReady, age, op.Delta)
	}
	t.Logf("soak arm %s: %d operations, %d unexpected exits, classes %v", arm, len(ops), failures, classes)
	t.Logf("reused connections by idle age (ms bucket: count): %v", ages)
	dir := os.Getenv("NUNTIUS_EDGE_SOAK_OUT")
	if dir == "" {
		return
	}
	stamp := time.Now().UTC().Format("20060102T150405")
	f, err := os.Create(filepath.Join(dir, fmt.Sprintf("soak-%s-%s.jsonl", arm, stamp)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	w := json.NewEncoder(f)
	for _, op := range ops {
		if err = w.Encode(op); err != nil {
			t.Fatal(err)
		}
	}
	logFile, err := os.Create(filepath.Join(dir, fmt.Sprintf("dovecot-%s-%s.log", arm, stamp)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logFile.Close() }()
	for _, l := range lines {
		_, _ = fmt.Fprintf(logFile, "%s %s\n", l.at.Format(time.RFC3339Nano), l.text)
	}
}
