package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestDovecotWorkload is the edge pair under load (pklnx/nuntius#35): the real
// nuntius-edge (384 MiB, 2 CPUs, pids 128) with a replica of production-cost
// Argon2id hashes, and nuntius-dovecot with the production dovecot.conf
// under the production runtime and edge-dovecot's limits (384 MiB, pids
// 200; pklnx/nuntius#49). For 30 s, 40 real IMAP connections log in and stay
// open (since pklnx/nuntius#49 the login processes serve up to 64 connections
// each, #2's high-performance mode, so the 40 fit into the two
// process_min_avail processes),
// one probe process floods Dovecot's auth-client socket with 16 concurrent
// clients (Dovecot's auth worker limit; every login from its own address,
// half with a wrong password), and LMTP sessions time RCPT, the edge's
// lookup through the auth workers the flood keeps busy. The load comes from
// three long-lived processes, so it does not spend the pids it measures. It
// requires: every RCPT answered 451 4.4.0 (the lookup succeeded, the proxy
// to the store gate cannot connect before pklnx/nuntius#2) within 1 s; the
// flood's logins verified or refused at the edge, with queue_full there;
// every IMAP connection still open after the hold, served by at most
// process_min_avail (2) imap-login processes (one per connection, the
// mode before pklnx/nuntius#49, would be 40); no fork refused in edge Dovecot
// and its pids peak at most 90 % of 200; both memory peaks at most 90 % of
// their limits; no OOM, restart or exit.
func TestDovecotWorkload(t *testing.T) {
	e := startEdgeService(t)
	e.load("1", "-argon2id")
	p := startProductionDovecot(t, e.authVol)
	counters := e.counters()
	before := counters.read()
	const hold = 30 * time.Second

	type result struct {
		out  string
		code int
	}
	run := func(args ...string) chan result {
		c := make(chan result, 1)
		go func() {
			// As vmail: the auth flood uses Dovecot's auth-client socket, which
			// the container's root (no DAC_OVERRIDE) cannot open.
			out, code := docker(t, append([]string{"exec", "-u", "61143:61143", p.name, "/probe"}, args...)...)
			c <- result{out, code}
		}()
		return c
	}
	// One lookup first. It stands in for the production mitigation that the
	// reload path of pklnx/nuntius#2 and pklnx/nuntius#40 needs (tracked on
	// pklnx/nuntius#37): Dovecot's auth process learns the auth workers'
	// process limit from its first worker, so after every start and every
	// reload a burst can open more worker connections than the limit; the
	// master drops the excess and the requests queued on them are aborted
	// as temporary failures after about 10 s (edge-service.md, "Workload").
	// Without it this test fails by design.
	if f := fields(p.auth("lookup", "lmtp", "one@example.test", "", 0)); f["port"] != "20002" {
		t.Fatalf("warm-up lookup: %v", f)
	}
	start := time.Now()
	imap := run("-mode", "imap-hold", "-count", "40", "-hold", (hold + 5*time.Second).String(), "-user", "one@example.test", "-password-b64", "c2hvcnQ=")
	lmtp := run("-mode", "lmtp-latency", "-hold", hold.String(), "-user", "one@example.test", "-rcpt-reply", "451 4.4.0")
	flood := run("-mode", "auth-flood", "-count", "16", "-hold", hold.String(), "-user", "one@example.test", "-password-b64", "c2hvcnQ=")
	fl, l := <-flood, <-lmtp
	elapsed := time.Since(start)
	// imap-hold keeps its 40 connections 5 s longer than the flood runs.
	logins := 0
	for _, comm := range strings.Fields(must(t, "exec", p.name, "sh", "-c", `for d in /proc/[0-9]*; do read -r n < "$d/comm" && echo "$n"; done`)) {
		if comm == "imap-login" {
			logins++
		}
	}
	im := <-imap
	delta := counterDelta(before, counters.read())
	dovecotPeak, dovecotMax := cgroupOf(t, p.name)
	edgePeak, edgeMax := cgroupOf(t, e.name)
	logs, _ := docker(t, "logs", p.name)
	m := regexp.MustCompile(`auth_flood clients=16 hold=\S+ ok=(\d+) failed=(\d+) tempfail=(\d+)`).FindStringSubmatch(fl.out)
	if m == nil {
		t.Fatalf("no flood result (exit %d): %s", fl.code, fl.out)
	}
	ok, _ := strconv.Atoi(m[1])
	failed, _ := strconv.Atoi(m[2])
	verified := ok + failed
	line := fmt.Sprintf("dovecot_workload elapsed=%s imap_login_processes=%d logins=%d logins_per_s=%.2f edge_queue_full=%d edge_auth_requests=%d dovecot_peak_mib=%.1f dovecot_limit_mib=%d edge_peak_mib=%.1f edge_limit_mib=%d %s %s %s",
		elapsed.Round(time.Millisecond), logins, verified, float64(verified)/elapsed.Seconds(), delta.QueueFull, delta.AuthRequests,
		float64(dovecotPeak)/(1<<20), dovecotMax>>20, float64(edgePeak)/(1<<20), edgeMax>>20, strings.TrimSpace(fl.out), strings.TrimSpace(l.out), strings.TrimSpace(im.out))
	t.Log(line)
	if logins < 1 || logins > 2 {
		t.Errorf("%d imap-login processes for 40 held connections, want 1 or 2 (64 connections each): %s", logins, line)
	}
	if fl.code != 0 || l.code != 0 || im.code != 0 {
		t.Fatalf("flood exit %d, LMTP exit %d, IMAP hold exit %d: %s", fl.code, l.code, im.code, line)
	}
	// A fork the pids limit refuses makes Dovecot's master throttle that
	// service for 2 s (a lookup waits for its auth worker that long, an
	// imap-login that cannot start drops the connection); a worker
	// connection above the process limit is dropped and the requests queued
	// on it are aborted. Neither may happen in this workload.
	for _, bad := range []string{"fork() failed", "throttling", "process_limit", "died unexpectedly"} {
		if strings.Contains(logs, bad) {
			t.Errorf("edge Dovecot logged %q: %s", bad, line)
		}
	}
	lm := regexp.MustCompile(`lmtp_latency probes=(\d+) max=(\S+) `).FindStringSubmatch(l.out)
	if lm == nil {
		t.Fatalf("no LMTP result: %s", l.out)
	}
	maximum, err := time.ParseDuration(lm[2])
	if probes, _ := strconv.Atoi(lm[1]); err != nil || probes < 10 || maximum > time.Second {
		t.Errorf("LMTP RCPT during the workload: %s", line)
	}
	if ok == 0 || failed == 0 || delta.QueueFull == 0 {
		t.Errorf("the flood did not reach the edge's admission: %s", line)
	}
	if dovecotMax != 384<<20 || dovecotPeak <= 0 || dovecotPeak > dovecotMax*9/10 || edgeMax != 384<<20 || edgePeak <= 0 || edgePeak > edgeMax*9/10 {
		t.Errorf("memory: %s", line)
	}
	pm := regexp.MustCompile(`pids_sampled_max=(\d+) pids_peak=(\d*) pids_max=(\d+)`).FindStringSubmatch(im.out)
	if pm == nil {
		t.Fatalf("no pids result: %s", im.out)
	}
	pidsLimit, _ := strconv.Atoi(pm[3])
	pidsPeak, _ := strconv.Atoi(pm[1])
	if peak, err := strconv.Atoi(pm[2]); err == nil {
		pidsPeak = max(pidsPeak, peak)
	}
	if pidsLimit != 200 || pidsPeak <= 0 || pidsPeak > pidsLimit*9/10 {
		t.Errorf("edge Dovecot pids: peak %d of %d (at most 90 %%): %s", pidsPeak, pidsLimit, line)
	}
	e.checkNoRestart()
	if got := must(t, "inspect", "--format", "{{.State.OOMKilled}} {{.RestartCount}} {{.State.Running}}", p.name); got != "false 0 true" {
		t.Errorf("edge Dovecot OOM, restart or exit: %s", got)
	}
}

// cgroupOf reads a container's memory peak and limit with the probe.
func cgroupOf(t *testing.T, name string) (peak, limit int64) {
	t.Helper()
	mem := map[string]string{}
	for _, line := range strings.Fields(must(t, "exec", name, "/probe", "-mode", "cgroup")) {
		k, v, _ := strings.Cut(line, "=")
		mem[k] = v
	}
	peak, _ = strconv.ParseInt(mem["memory.peak"], 10, 64)
	limit, _ = strconv.ParseInt(mem["memory.max"], 10, 64)
	return peak, limit
}
