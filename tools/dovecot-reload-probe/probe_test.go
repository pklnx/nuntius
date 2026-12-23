package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseGreeting(t *testing.T) {
	tt := strings.Repeat("a", 32)
	ss := strings.Repeat("0", 31) + "1"
	g := parseGreeting("* OK [CAPABILITY IMAP4rev1] Nuntius ready " + tt + " " + ss + "\r\n")
	if g.T != tt || g.S != ss || g.Waiting {
		t.Fatalf("got %+v", g)
	}
	if g = parseGreeting("* OK Waiting for authentication process to respond..\r\n"); !g.Waiting || g.T != "" {
		t.Fatalf("waiting greeting: %+v", g)
	}
	for _, bad := range []string{
		"* OK Dovecot ready.",
		"* OK Nuntius ready " + strings.Repeat("A", 32) + " " + ss, // upper case
		"* OK Nuntius ready " + tt[:31] + " " + ss,                 // short marker
		"* OK Nuntius ready " + tt,                                 // no S
	} {
		if g = parseGreeting(bad); g.T != "" || g.S != "" {
			t.Errorf("%q parsed as %+v", bad, g)
		}
	}
}

func TestParseAPIResponse(t *testing.T) {
	kind, data, err := parseAPIResponse([]byte(`[["doveadmResponse",[{"a":"b"}],"t1"]]`), "t1")
	if err != nil || kind != "doveadmResponse" || string(data) != `[{"a":"b"}]` {
		t.Fatalf("got %q %s %v", kind, data, err)
	}
	if kind, _, err = parseAPIResponse([]byte(`[["error",{"type":"unAuthorized"},"t1"]]`), "t1"); err != nil || kind != "error" {
		t.Fatalf("error tuple: %q %v", kind, err)
	}
	for _, bad := range []string{
		``, `{}`, `[]`,
		`[["doveadmResponse",[],"t2"]]`,                             // other tag
		`[["doveadmResponse",[],"t1"],["doveadmResponse",[],"t1"]]`, // two tuples
		`[["doveadmResponse",[]]]`,                                  // two fields
		`[["other",[],"t1"]]`,                                       // unknown kind
		`[[1,[],"t1"]]`,
	} {
		if _, _, err := parseAPIResponse([]byte(bad), "t1"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseWho(t *testing.T) {
	rows, err := parseWho(json.RawMessage(`[{"username":"u@example.org","pid":"12","ip":"10.0.0.1","connections":2}]`))
	if err != nil || len(rows) != 1 {
		t.Fatalf("%v %v", rows, err)
	}
	r := rows[0]
	if r["username"] != "u@example.org" || r["pid"] != "12" || r["connections"] != "2" {
		t.Fatalf("row %v", r)
	}
	if _, err := parseWho(json.RawMessage(`{"a":1}`)); err == nil {
		t.Fatal("object accepted")
	}
}

func TestIdentityFields(t *testing.T) {
	a := newIdentity("S", "12", "u", "10.0.0.1")
	if a != newIdentity("S", "12", "u", "10.0.0.1") {
		t.Fatal("identity not stable")
	}
	// Length prefixes keep field boundaries apart.
	if a == newIdentity("S1", "2", "u", "10.0.0.1") || a == newIdentity("S", "12", "u", "10.0.0.2") || a == newIdentity("T", "12", "u", "10.0.0.1") {
		t.Fatal("different fields gave the same identity")
	}
}

func TestTrackerClassify(t *testing.T) {
	var tr tracker
	id := func(pid string) identity { return newIdentity("S", pid, "u", "ip") }
	tr.snapshot("S", []identity{id("1")})          // reload 1: session 1 lives in generation 0
	tr.snapshot("S", []identity{id("1"), id("2")}) // reload 2: session 2 in generation 1
	for _, c := range []struct {
		pid  string
		want int
	}{{"1", 0}, {"2", 1}, {"3", 2}} {
		if got := tr.classify("S", id(c.pid)); got != c.want {
			t.Errorf("pid %s: generation %d, want %d", c.pid, got, c.want)
		}
	}
	// A new start token: everything is generation 0, and the next
	// snapshot starts a new history.
	if got := tr.classify("S2", newIdentity("S2", "1", "u", "ip")); got != 0 {
		t.Errorf("after restart: %d", got)
	}
	tr.snapshot("S2", nil)
	if len(tr.snaps) != 1 || tr.start != "S2" {
		t.Errorf("snapshots not reset: %d %q", len(tr.snaps), tr.start)
	}
	if got := tr.classify("S2", newIdentity("S2", "9", "u", "ip")); got != 1 {
		t.Errorf("new session after reset: %d", got)
	}
}

func TestPercentile(t *testing.T) {
	if percentile(nil, 95) != 0 {
		t.Fatal("empty")
	}
	var d []time.Duration
	for i := 100; i >= 1; i-- {
		d = append(d, time.Duration(i)*time.Millisecond)
	}
	for _, c := range []struct{ p, want float64 }{{50, 50}, {95, 95}, {100, 100}, {1, 1}, {0, 1}} {
		if got := percentile(d, c.p); got != c.want {
			t.Errorf("p%v = %v, want %v", c.p, got, c.want)
		}
	}
	if d[0] != 100*time.Millisecond {
		t.Error("input reordered")
	}
}

func TestProcName(t *testing.T) {
	for in, want := range map[string]string{
		"dovecot/imap-login [10.0.0.1 proxy]\x00": "imap-login",
		"/usr/sbin/dovecot\x00-F\x00-c\x00x\x00":  "dovecot",
		"dovecot/auth\x00-w\x00":                  "auth-worker",
		"dovecot/auth\x00":                        "auth",
		"tini\x00--\x00sh\x00":                    "tini",
		"":                                        "",
	} {
		if got := procName([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestStartTicksAndGen(t *testing.T) {
	stat := "42 (imap login) S 1 42 42 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 12345 1000 10"
	v, err := startTicks([]byte(stat))
	if err != nil || v != 12345 {
		t.Fatalf("%d %v", v, err)
	}
	if _, err := startTicks([]byte("42 imap")); err == nil {
		t.Fatal("stat without comm accepted")
	}
	marks := []uint64{100, 200}
	for ticks, want := range map[uint64]int{50: 0, 100: 1, 150: 1, 200: 2, 900: 2} {
		if got := genOf(marks, ticks); got != want {
			t.Errorf("ticks %d: gen %d, want %d", ticks, got, want)
		}
	}
}

func TestParseKV(t *testing.T) {
	kv := parseKV([]byte("oom 0\noom_kill 2\nbad\nusage_usec 15\n"))
	if kv["oom_kill"] != 2 || kv["usage_usec"] != 15 || len(kv) != 3 {
		t.Fatalf("%v", kv)
	}
}
