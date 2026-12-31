package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/edge"
	"github.com/pklnx/nuntius/internal/store"
)

// Every line of validEdgeStatus (pklnx/nuntius#41, plan, design 1 and note 5
// of its review).
func TestValidEdgeStatus(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	sha, other := strings.Repeat("a", 64), strings.Repeat("b", 64)
	written := Floor{Written: 5, Counter: 7, SHA256: sha}
	good := func(change func(*edge.Status)) edge.Status {
		g := uint64(5)
		st := edge.Status{Schema: 1, Ready: true, AppliedGeneration: &g, ReplicaSHA256: sha, StoreDeadline: "2026-12-23T12:00:01Z"}
		change(&st)
		return st
	}
	applied := func(g uint64, digest string) func(*edge.Status) {
		return func(st *edge.Status) { st.AppliedGeneration, st.ReplicaSHA256 = &g, digest }
	}
	refused := func(code string) func(*edge.Status) {
		return func(st *edge.Status) { st.Ready, st.RefusalCode = false, code }
	}
	none := func(code string) func(*edge.Status) {
		return func(st *edge.Status) { *st = edge.Status{Schema: 1, RefusalCode: code} }
	}
	for name, tc := range map[string]struct {
		change func(*edge.Status)
		want   bool
	}{
		"ready":                                   {func(*edge.Status) {}, true},
		"older generation":                        {applied(4, other), true},
		"waiting":                                 {none("waiting"), true},
		"identity refused":                        {none("identity_refused"), true},
		"candidate refused":                       {refused("candidate_refused"), true},
		"expired":                                 {refused("expired"), true},
		"stopped with a generation":               {refused("stopped"), true},
		"not ready without a deadline":            {func(st *edge.Status) { refused("expired")(st); st.StoreDeadline = "" }, true},
		"deadline in this second":                 {func(st *edge.Status) { st.StoreDeadline = "2026-12-23T12:00:00Z" }, true},
		"schema":                                  {func(st *edge.Status) { st.Schema = 2 }, false},
		"unknown code":                            {refused("fine"), false},
		"ready with a code":                       {func(st *edge.Status) { st.RefusalCode = "expired" }, false},
		"not ready without a code":                {func(st *edge.Status) { st.Ready = false }, false},
		"ready without a generation":              {func(st *edge.Status) { st.AppliedGeneration, st.ReplicaSHA256 = nil, "" }, false},
		"a digest without a generation":           {func(st *edge.Status) { refused("waiting")(st); st.AppliedGeneration = nil }, false},
		"a generation without a digest":           {applied(4, ""), false},
		"upper-case digest":                       {applied(4, strings.Repeat("A", 64)), false},
		"generation 0":                            {applied(0, other), false},
		"generation above int64":                  {applied(math.MaxInt64+1, other), false},
		"above written":                           {applied(6, other), false},
		"written with another digest":             {applied(5, other), false},
		"below written with the written digest":   {applied(4, sha), false},
		"identity refused with a generation":      {refused("identity_refused"), false},
		"ready with an empty deadline":            {func(st *edge.Status) { st.StoreDeadline = "" }, false},
		"ready with a past deadline":              {func(st *edge.Status) { st.StoreDeadline = "2026-12-23T11:59:59Z" }, false},
		"ready with a deadline that is no time":   {func(st *edge.Status) { st.StoreDeadline = "soon" }, false},
		"refused with a generation above written": {func(st *edge.Status) { applied(6, other)(st); refused("expired")(st) }, false},
	} {
		if got := validEdgeStatus(good(tc.change), written, true, 9, now); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// The written G's row is not journaled yet: the edge may be ahead of the
	// row, never of the newest G.
	if !validEdgeStatus(good(applied(6, other)), written, false, 6, now) || validEdgeStatus(good(applied(7, other)), written, false, 6, now) {
		t.Error("the bound without a staged replica is not the newest G")
	}
	if !validEdgeStatus(good(applied(6, other)), Floor{}, false, 6, now) || validEdgeStatus(good(applied(7, other)), Floor{}, false, 6, now) {
		t.Error("the bound without a row is not the newest G")
	}
}

// The one reader serves both schemas; the peer cannot exceed its bounds.
func TestReadEdgeStatus(t *testing.T) {
	dir := ownDir(t)
	ln, e := net.Listen("unix", filepath.Join(dir, "status.sock"))
	must(t, e)
	must(t, os.Chmod(filepath.Join(dir, "status.sock"), 0o600))
	answer := func(http.ResponseWriter) {}
	srv := &http.Server{ReadHeaderTimeout: time.Minute, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" {
			t.Error("the reader followed a redirect")
		}
		answer(w)
	})}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	g := uint64(3)
	want := edge.Status{Schema: 1, Ready: true, AppliedGeneration: &g, ReplicaSHA256: strings.Repeat("a", 64), StoreDeadline: "2026-12-23T12:00:00Z"}
	raw, e := json.Marshal(want)
	must(t, e)
	write := func(b []byte) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { _, _ = w.Write(b) }
	}
	for name, tc := range map[string]struct {
		answer func(http.ResponseWriter)
		ok     bool
	}{
		"status":        {write(raw), true},
		"4 KiB":         {write(append(raw, bytes.Repeat([]byte(" "), edge.MaxStatusBytes-len(raw))...)), true},
		"above 4 KiB":   {write(append(raw, bytes.Repeat([]byte(" "), edge.MaxStatusBytes-len(raw)+1)...)), false},
		"unknown field": {write(append([]byte(`{"extra":1,`), raw[1:]...)), false},
		"two documents": {write(append(slices.Clone(raw), raw...)), false},
		"gate status":   {write([]byte(`{"schema":1,"role":"edge"}`)), false},
		"error status":  {func(w http.ResponseWriter) { w.WriteHeader(503); _, _ = w.Write(raw) }, false},
		"redirect":      {func(w http.ResponseWriter) { w.Header().Set("Location", "/other"); w.WriteHeader(302) }, false},
		"encoded":       {func(w http.ResponseWriter) { w.Header().Set("Content-Encoding", "gzip"); _, _ = w.Write(raw) }, false},
	} {
		answer = tc.answer
		got, e := readEdgeStatus(context.Background(), dir)
		if (e == nil) != tc.ok || tc.ok && (got.ReplicaSHA256 != want.ReplicaSHA256 || *got.AppliedGeneration != g) {
			t.Errorf("%s: %+v %v", name, got, e)
		}
	}
	answer = write(raw)
	must(t, os.Chmod(filepath.Join(dir, "status.sock"), 0o666))
	if _, e := readEdgeStatus(context.Background(), dir); e == nil {
		t.Error("an open socket is read")
	}
	must(t, os.Chmod(filepath.Join(dir, "status.sock"), 0o600))
	must(t, os.Chmod(dir, 0o755)) // #nosec G302 -- the refused mode.
	if _, e := readEdgeStatus(context.Background(), dir); e == nil {
		t.Error("an open directory is read")
	}
	if _, e := readEdgeStatus(context.Background(), filepath.Join(dir, "none")); e == nil {
		t.Error("a missing directory is read")
	}
}

// The probe reads the whole greeting line before it writes. net.Pipe has no
// buffer: a probe that wrote first would block the server's banner.
func TestProbeBanner(t *testing.T) {
	for name, tc := range map[string]struct {
		banner string
		ok     bool
	}{
		"smtp":        {"220 mail.example.test ESMTP\r\n", true},
		"longest":     {"220 " + strings.Repeat("x", maxBanner-6) + "\r\n", true},
		"too long":    {"220 " + strings.Repeat("x", maxBanner-5) + "\r\n", false},
		"no line end": {"220 mail.example.test", false},
		"multiline":   {"220-mail.example.test\r\n220 x\r\n", false},
		"refused":     {"554 no service\r\n", false},
		"no code":     {"* OK ready\r\n", false},
		"nothing":     {"", false},
		"imap":        {"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", true},
		"imap long":   {"* OK [CAPABILITY " + strings.Repeat("x", 900) + "] ready\r\n", true},
		"imap waits":  {"* OK Waiting for authentication process to respond..\r\n", false},
		"imap bye":    {"* BYE Disconnected.\r\n", false},
		"imap 220":    {"220 mail.example.test ESMTP\r\n", false},
	} {
		client, server := net.Pipe()
		said := make(chan string, 1)
		go func() {
			_, _ = io.WriteString(server, tc.banner)
			if !tc.ok {
				_ = server.Close()
				said <- ""
				return
			}
			b, _ := io.ReadAll(server)
			said <- string(b)
		}()
		proto := smtpBanner
		if strings.HasPrefix(name, "imap") {
			proto = imapBanner
		}
		e := probeBanner(context.Background(), proto, func(context.Context) (net.Conn, error) { return client, nil })
		if (e == nil) != tc.ok || e != nil && !errors.Is(e, errBanner) {
			t.Errorf("%s: %v", name, e)
		}
		if got := <-said; tc.ok && got != proto.quit {
			t.Errorf("%s: the probe said %q", name, got)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	if e := probeBanner(ctx, smtpBanner, func(context.Context) (net.Conn, error) { cancel(); return client, nil }); !errors.Is(e, errBanner) {
		t.Errorf("a silent peer: %v", e)
	}
	if e := probeBanner(context.Background(), smtpBanner, func(context.Context) (net.Conn, error) { return nil, errors.New("refused by 10.0.0.1") }); !errors.Is(e, errBanner) {
		t.Errorf("no connection: %v", e)
	}
	// A missing address is unhealthy, never assumed healthy.
	a := &Agent{}
	for _, v := range []Volume{Postfix, EdgeDovecot, StoreDovecot} {
		if !errors.Is(a.banner(context.Background(), v), errBanner) {
			t.Errorf("%s greets without an address", v)
		}
	}
	if _, e := a.edgeStatus(context.Background()); !errors.Is(e, ErrNotReady) {
		t.Error("the edge answers without a status directory")
	}
}

func TestReportFlags(t *testing.T) {
	base := []string{"--name", "mail-one", "--roles", "edge", "--gates", "edge=172.29.2.20", "--private-net", "172.29.1.0/24,172.29.2.0/24", "--mesh-net", "172.29.8.0/24", "--edge-gate-ipv4", "172.29.2.20"}
	c, e := ParseFlags(base, "dev")
	must(t, e)
	if c.Status[EdgeReplica] != "/run/nuntius-edge-status" || c.PostfixSMTP.IsValid() || c.QueueDir != "/run/nuntius-queue" || c.RspamdStatusDir != "/run/nuntius-rspamd-status" || c.ClamdStatusDir != "/run/nuntius-clamd-status" {
		t.Fatalf("defaults: %v %v %v %v %v", c.Status, c.PostfixSMTP, c.QueueDir, c.RspamdStatusDir, c.ClamdStatusDir)
	}
	c, e = ParseFlags(append(slices.Clone(base), "--edge-replica-status-dir", "/run/x", "--edge-postfix-smtp", "172.29.1.25"), "dev")
	must(t, e)
	if c.Status[EdgeReplica] != "/run/x" || c.PostfixSMTP != netip.MustParseAddr("172.29.1.25") {
		t.Fatalf("set: %v %v", c.Status, c.PostfixSMTP)
	}
	for _, bad := range [][]string{
		{"--edge-postfix-smtp", "192.0.2.1"}, {"--edge-postfix-smtp", "172.29.8.5"}, {"--edge-postfix-smtp", "10.9.9.9"},
		{"--edge-postfix-smtp", "postfix.internal"}, {"--edge-postfix-smtp", "172.29.1.25:25"}, {"--edge-postfix-smtp", "::ffff:172.29.1.25"},
		{"--edge-replica-status-dir", "relative"}, {"--edge-replica-status-dir", "/"}, {"--edge-replica-status-dir", "/var/lib/nuntius/edge-replica"}, {"--edge-replica-status-dir", "/var/lib/nuntius/agent-journal/x"},
		{"--edge-queue-dir", "relative"}, {"--edge-queue-dir", "/run/nuntius-edge-status"},
		{"--filter-rspamd-status-dir", "relative"}, {"--filter-rspamd-status-dir", "/run/nuntius-queue"}, {"--filter-clamd-status-dir", "/run/nuntius-rspamd-status/x"},
	} {
		if _, e := ParseFlags(append(slices.Clone(base), bad...), "dev"); !errors.Is(e, ErrConfig) {
			t.Errorf("%v accepted: %v", bad, e)
		}
	}
}

func TestRoleHealth(t *testing.T) {
	row := func(written, applied int64) Floor { return Floor{Written: written, Applied: applied, Counter: 1} }
	all := func() []component {
		return []component{{name: "edge-gate", row: row(4, 4)}, {name: "edge", row: row(4, 4)}, {name: "postfix", row: row(4, 0)}}
	}
	for name, tc := range map[string]struct {
		change     func([]component)
		what, code string
	}{
		"healthy":           {func([]component) {}, "", ""},
		"absent":            {func(c []component) { c[1].row = Floor{} }, "edge", "not_ready"},
		"unhealthy":         {func(c []component) { c[2].cause = "x" }, "postfix", "not_ready"},
		"written behind":    {func(c []component) { c[2].row.Written = 3 }, "postfix", "not_ready"},
		"applied behind":    {func(c []component) { c[0].row.Applied = 3 }, "edge-gate", "not_ready"},
		"failed":            {func(c []component) { c[1].cause, c[1].failed = "x", true }, "edge", "apply_failed"},
		"failed comes last": {func(c []component) { c[0].cause = "y"; c[1].cause, c[1].failed = "x", true }, "edge-gate", "apply_failed"},
	} {
		c := all()
		tc.change(c)
		if what, cause, code := roleHealth("edge", 4, c); what != tc.what || code != tc.code || (cause == "") != (code == "") {
			t.Errorf("%s: %q %q %q", name, what, cause, code)
		}
	}
}

// upWorld is a world whose G is applied and reported healthy everywhere.
func upWorld(t *testing.T) *reportWorld {
	t.Helper()
	w := newReportWorld(t)
	w.pass0(ErrNotReady)
	for _, d := range w.dc {
		d.Start()
	}
	w.edge.load()
	w.pass0(nil)
	return w
}

// pass0 is one pass with a checked result; the model checks its reports.
func (w *reportWorld) pass0(want error) {
	w.t.Helper()
	e := w.pass()
	if !errors.Is(e, want) || want == nil && e != nil || w.model.broken != "" {
		w.t.Fatalf("the pass returned %v, want %v; %s\n%s", e, want, w.model.broken, w.logs.b.String())
	}
	w.now = w.now.Add(5 * time.Second)
}

// row is a component as control has it.
func (w *reportWorld) row(kind, name string) agentprotocol.Component {
	w.t.Helper()
	for _, c := range w.control[kind].Components {
		if c.Name == name {
			return c
		}
	}
	w.t.Fatalf("control has no %s/%s", kind, name)
	return agentprotocol.Component{}
}

// A gate that does not answer holds back neither the repair of the Postfix
// volume nor the report, on the same G and on a new one
// (pklnx/nuntius#41, decision 1 for part 2).
func TestStuckGateRepairsPostfix(t *testing.T) {
	for _, v := range []Volume{StoreGate, EdgeGate} {
		for _, newG := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s new=%v", v, newG), func(t *testing.T) {
				w := upWorld(t)
				w.gate[v] = false
				if newG {
					w.newG()
				}
				w.pass0(ErrNotReady)
				before := w.row("edge", "postfix").Counter
				generation := filepath.Join(w.cfg.Volumes[Postfix], "generation")
				must(t, os.Remove(generation))
				w.now = w.now.Add(reportInterval) // a health-only change waits for it
				w.pass0(ErrNotReady)
				if _, e := os.Stat(generation); e != nil {
					t.Fatal("the wiped volume was not written while the gate is stuck:", e)
				}
				if c := w.row("edge", "postfix"); c.Counter <= before || c.Written != w.g || !c.Healthy {
					t.Fatalf("the repaired row was not reported: %+v", c)
				}
				kind := gateKind(v)
				if c := w.row(kind, string(v)); w.control[kind].Healthy || newG && *c.Applied != w.g-1 {
					t.Fatalf("the stuck gate is reported %+v", c)
				}
			})
		}
	}
}

// After a failed write control gets the held row, unhealthy; without a row
// the component is left out.
func TestFailedPostfixWriteReported(t *testing.T) {
	w := newReportWorld(t)
	w.blocked = true
	w.pass0(ErrNotReady)
	if slices.ContainsFunc(w.control["edge"].Components, func(c agentprotocol.Component) bool { return c.Name == "postfix" }) {
		t.Fatal("a row before the first complete write")
	}
	w = upWorld(t)
	held := w.row("edge", "postfix")
	if !held.Healthy {
		t.Fatal("not healthy before")
	}
	w.blocked, w.files = true, "two"
	w.newG()
	w.pass0(ErrNotReady)
	held.Healthy = false
	if got := w.row("edge", "postfix"); got.Written != w.g-1 || !sameComponents([]agentprotocol.Component{got}, []agentprotocol.Component{held}, true) {
		t.Fatalf("after a failed write: %+v, want %+v", got, held)
	}
	if w.control["edge"].Healthy || w.control["edge"].ErrorCode != "not_ready" {
		t.Fatalf("role: %+v", w.control["edge"])
	}
}

// preflightOutputs refuses an unsafe Postfix volume before any output changes.
func TestPreflightCoversPostfix(t *testing.T) {
	w := upWorld(t)
	must(t, os.WriteFile(filepath.Join(w.cfg.Volumes[Postfix], "foreign"), nil, 0o600))
	before, state := snapshotOutputs(t, w.cfg), w.a.journal.State()
	w.users = "other users"
	w.newG()
	if e := w.a.preflightOutputs(); !errors.Is(e, ErrRecovery) {
		t.Fatal("the preflight accepts a foreign file:", e)
	}
	if e := w.pass(); !errors.Is(e, ErrRecovery) {
		t.Fatal(e)
	}
	requireOutputs(t, w.cfg, before)
	if got := w.a.journal.State(); got.HighestGeneration != state.HighestGeneration || len(w.model.got) != 0 {
		t.Fatalf("the refused pass went on: G %d, reports %v", got.HighestGeneration, w.model.got)
	}
}

// Dovecot's applied needs the same fresh greeting as its health: a data-only
// G on a stopped Dovecot does not raise it (note 1 of the plan review), and a
// Dovecot stopped after its last apply step is not reported healthy (M2).
func TestStoppedDovecotNotApplied(t *testing.T) {
	for v, kind := range map[Volume]string{EdgeDovecot: "edge-dovecot", StoreDovecot: "store"} {
		w := upWorld(t)
		w.dc[v].Stop()
		w.now = w.now.Add(reportInterval)
		w.pass0(ErrNotReady)
		if !w.a.DovecotStatus(v).Healthy {
			t.Fatal("the last apply step already knows; the test shows nothing")
		}
		if c := w.row(kind, "dovecot"); c.Healthy || *c.Applied != w.g {
			t.Fatalf("%s: a stopped Dovecot is reported %+v", v, c)
		}
		w.users = "data only"
		w.newG()
		w.pass0(ErrNotReady)
		if c := w.row(kind, "dovecot"); c.Healthy || c.Written != w.g || *c.Applied != w.g-1 {
			t.Fatalf("%s: a data-only G on a stopped Dovecot is reported %+v", v, c)
		}
		w.dc[v].Start()
		w.pass0(ErrNotReady) // the edge still has the old replica
		if c := w.row(kind, "dovecot"); !c.Healthy || *c.Applied != w.g {
			t.Fatalf("%s: started again: %+v", v, c)
		}
	}
}

// The report bound is one per role and pass, whatever a consumer does: a
// rising applied and a stuck gate reach it (note 4), a health flip waits for
// the interval, and an unchanged world reports every 30 seconds.
func TestReportRate(t *testing.T) {
	w := upWorld(t)
	reports := func(passes int, each func(i int), result error) int {
		n := 0
		for i := range passes {
			each(i)
			w.pass0(result)
			for _, kind := range []string{"agent", "edge", "edge-dovecot", "store"} {
				if c := count(w.model.got, kind); c > 1 {
					t.Fatalf("%d reports of %s in one pass", c, kind)
				}
			}
			n += count(w.model.got, "edge")
		}
		return n
	}
	w.now = w.now.Add(reportInterval)
	w.pass0(nil)
	lines := w.logs.count("report: ")
	// 12 passes, 5 s apart: reports at 30 s and 60 s.
	if n := reports(12, func(int) {}, nil); n != 2 {
		t.Fatalf("%d reports in 60 quiet seconds", n)
	}
	if n := w.logs.count("report: "); n != lines {
		t.Fatalf("%d log lines without a change of health", n-lines)
	}
	// A flipping health alone sends nothing more; between two reports the
	// pass may still count the role as healthy.
	flips := 0
	for i := range 12 {
		w.edge.down = i%2 == 0
		if e := w.pass(); e != nil && !errors.Is(e, ErrNotReady) || w.model.broken != "" {
			t.Fatal(e, w.model.broken)
		}
		w.now = w.now.Add(5 * time.Second)
		flips += count(w.model.got, "edge")
	}
	if flips != 2 {
		t.Fatalf("%d reports while the health flips for 60 seconds", flips)
	}
	// The edge service climbs one generation per pass.
	w.edge.down = false
	for range 6 {
		w.newG()
		w.pass0(ErrNotReady)
	}
	n := reports(5, func(int) {
		w.edge.applied++
		w.edge.sha = sum(w.signed[int64(w.edge.applied)]) // #nosec G115 -- a test's small G.
	}, ErrNotReady)
	if n != 5 {
		t.Fatalf("%d reports for five changes of applied", n)
	}
	// A stuck gate gets a new number, and so a changed row, on every pass.
	w.gate[EdgeGate] = false
	w.newG()
	if n := reports(4, func(int) {}, ErrNotReady); n != 4 {
		t.Fatalf("%d reports in four passes of a stuck gate", n)
	}
}

// A clock that is set back does not hold back a report: control would hear
// nothing until the old time comes again (pklnx/nuntius#42).
func TestReportAfterClockSetBack(t *testing.T) {
	w := upWorld(t)
	w.now = w.now.Add(reportInterval)
	w.pass0(nil)
	for _, back := range []time.Duration{time.Second, 48 * time.Hour} {
		w.now = w.now.Add(-5*time.Second - back) // pass0 went 5 s ahead
		w.pass0(nil)
		if n := count(w.model.got, "edge"); n != 1 {
			t.Fatalf("%d reports after the clock went back by %s", n, back)
		}
		w.pass0(nil)
		if n := count(w.model.got, "edge"); n != 0 {
			t.Fatalf("%d reports 5 s later; the interval starts again at the new time", n)
		}
	}
}

// A contradicting nuntius-edge changes nothing but its own health, and is
// named once, without its text.
func TestEdgeContradiction(t *testing.T) {
	w := upWorld(t)
	w.newG()
	w.pass0(ErrNotReady)
	before := w.row("edge", "edge")
	w.edge.lie = func(st edge.Status) edge.Status {
		g := uint64(w.g) // #nosec G115 -- a test's small G.
		st.Ready, st.RefusalCode, st.AppliedGeneration, st.ReplicaSHA256 = true, "", &g, strings.Repeat("e", 64)
		return st
	}
	for range 8 {
		w.pass0(ErrNotReady)
	}
	if got := w.row("edge", "edge"); *got.Applied != *before.Applied || got.Healthy || got.Counter != before.Counter || got.SHA256 != before.SHA256 {
		t.Fatalf("the contradiction changed %+v to %+v", before, got)
	}
	if w.logs.count("contradicts itself or the written replica; it is ignored") != 1 || w.logs.count(strings.Repeat("e", 64)) != 0 {
		t.Fatal(w.logs.b.String())
	}
	w.edge.lie = func(st edge.Status) edge.Status { st.RefusalCode = "SECRET-TEXT"; return st }
	w.now = w.now.Add(reportInterval)
	w.pass0(ErrNotReady)
	w.edge.lie = nil
	w.edge.load()
	w.pass0(nil)
	if w.logs.count("SECRET-TEXT") != 0 {
		t.Fatal("the edge's text reached the log")
	}
	if n := w.logs.count(`msg="report: the role is healthy" role=edge` + "\n"); n != 2 {
		t.Fatalf("%d healthy lines of the edge role, want one per change\n%s", n, w.logs.b.String())
	}
}

// nuntius-edge has loaded G but does not serve it, or refuses: unhealthy,
// with the role's code, and applied stays what it says.
func TestEdgeNotReadyUnhealthy(t *testing.T) {
	for refusal, code := range map[string]string{
		edge.RefusalExpired: "not_ready", edge.RefusalWaiting: "not_ready", edge.RefusalStopped: "not_ready",
		edge.RefusalCandidateRefused: "apply_failed", edge.RefusalIdentityRefused: "apply_failed",
	} {
		w := upWorld(t)
		w.edge.refuse(refusal)
		w.now = w.now.Add(reportInterval)
		w.pass0(ErrNotReady)
		if c := w.row("edge", "edge"); c.Healthy || c.Written != w.g || *c.Applied != w.g {
			t.Errorf("%s: %+v", refusal, c)
		}
		if r := w.control["edge"]; r.Healthy || r.ErrorCode != code {
			t.Errorf("%s: the role says %v %q, want %q", refusal, r.Healthy, r.ErrorCode, code)
		}
		w.edge.load()
		w.now = w.now.Add(reportInterval)
		w.pass0(nil)
	}
}

// The wanted set can change while G stays (an agent release that renders
// nuntius.conf differently). While its reload is deferred, the row cannot go
// back from G, so the component must not be healthy.
func TestDeferredSetAtSameGUnhealthy(t *testing.T) {
	for v, kind := range map[Volume]string{EdgeDovecot: "edge-dovecot", StoreDovecot: "store"} {
		w := upWorld(t)
		change := func() {
			if v == EdgeDovecot {
				w.newEdgeSet()
			} else {
				m := storeSet(t)
				w.cand.storeSet = &m
			}
		}
		// On the edge a session of an older configuration defers the second
		// reload; the store has none, there it is the spacing of two reloads.
		wait := reportInterval
		if v == EdgeDovecot {
			w.dc[v].Open("a@example.org", "192.0.2.1")
			wait = reloadSpacing
		}
		change()
		w.pass0(nil)
		before := w.row(kind, "dovecot")
		change()
		w.now = w.now.Add(wait)
		w.pass0(ErrNotReady)
		if s := w.a.DovecotStatus(v); s.Code != DovecotDeferred || !s.Healthy {
			t.Fatalf("%s: the step says %+v; the test shows nothing", v, s)
		}
		c := w.row(kind, "dovecot")
		if c.Healthy || w.control[kind].Healthy || w.control[kind].ErrorCode != "not_ready" || c.SHA256 != before.SHA256 {
			t.Fatalf("%s: a deferred set at the same G is reported %+v", v, c)
		}
		w.dc[v].CloseAll()
		w.now = w.now.Add(reloadSpacing)
		w.pass0(nil)
		if c := w.row(kind, "dovecot"); !c.Healthy || c.Counter != before.Counter+1 {
			t.Fatalf("%s: after the reload: %+v, before %+v", v, c, before)
		}
	}
}

// users or master changed on the volume at the same G (a partial restore):
// the report rests on the files, not on the journal. The next G writes them
// again (a known limit).
func TestChangedStoreFilesUnhealthy(t *testing.T) {
	for _, name := range []string{"users", "master"} {
		w := upWorld(t)
		before := w.row("store", "dovecot")
		replaceFile(t, w.cfg.Volumes[StoreDovecot], name, "restored", 0o440)
		for range 3 {
			w.now = w.now.Add(reportInterval)
			w.pass0(ErrNotReady)
			if c := w.row("store", "dovecot"); c.Healthy || w.control["store"].Healthy || c.Counter != before.Counter+1 {
				t.Fatalf("a changed %s is reported %+v", name, c)
			}
		}
		w.newG()
		w.pass0(ErrNotReady) // the edge still has the old replica
		if c := w.row("store", "dovecot"); !c.Healthy || *c.Applied != w.g || c.SHA256 != before.SHA256 {
			t.Fatalf("%s written again: %+v", name, c)
		}
	}
}

// replaceFile puts another file in the place of name, as a restore does, with
// the old file's group: a Dovecot volume's is only an extra group of the test.
func replaceFile(t *testing.T, dir, name, content string, mode os.FileMode) {
	t.Helper()
	var old unix.Stat_t
	must(t, unix.Lstat(filepath.Join(dir, name), &old))
	tmp := filepath.Join(filepath.Dir(dir), "replacement")
	must(t, os.WriteFile(tmp, []byte(content), 0o600))
	must(t, os.Chown(tmp, -1, int(old.Gid)))
	must(t, os.Chmod(tmp, mode))
	must(t, os.Rename(tmp, filepath.Join(dir, name)))
}

// An agent that ends between the replica's reservation and its rename, or
// between the rename and the journal, leaves an open write. While a gate then
// holds it back, the row keeps its counter and digest: control has them.
func TestOpenReplicaWriteKeepsRow(t *testing.T) {
	for _, at := range []string{"edge-replica/reserved", "edge-replica/renamed"} {
		w := upWorld(t)
		want := w.row("edge", "edge")
		want.Healthy = false
		w.newG()
		w.crashAt = at
		w.pass0(errCrash)
		w.reopen()
		// nuntius-edge may load the file the journal does not know yet: the row
		// must not name a G above the written one.
		w.edge.load()
		w.gate[EdgeGate] = false
		w.pass0(ErrNotReady)
		if w.a.journal.State().Volumes[EdgeReplica].Reserved <= want.Counter {
			t.Fatal("no open reservation; the test shows nothing")
		}
		if got := w.row("edge", "edge"); !sameComponents([]agentprotocol.Component{got}, []agentprotocol.Component{want}, true) {
			t.Fatalf("%s: %+v, want %+v", at, got, want)
		}
		w.gate[EdgeGate] = true
		w.pass0(ErrNotReady)
		w.edge.load()
		w.now = w.now.Add(reportInterval)
		w.pass0(nil)
	}
}

// The report names the manifest's digest of the replica, so the bytes on the
// volume must have it.
func TestReplicaDigestChecked(t *testing.T) {
	w := upWorld(t)
	w.newG()
	w.cand.manifest.Bundles[1].SHA256 = strings.Repeat("d", 64)
	if e := w.pass(); !errors.Is(e, ErrRecovery) || len(w.model.got) != 0 {
		t.Fatalf("another replica than the manifest's: %v, reports %v", e, w.model.got)
	}
}

// A wiped or changed replica is unhealthy until the next G (a known limit),
// although nuntius-edge still serves the right one.
func TestWipedReplicaUnhealthy(t *testing.T) {
	for _, change := range []func(dir string){
		func(dir string) { must(t, os.Remove(filepath.Join(dir, "replica.json"))) },
		func(dir string) { replaceFile(t, dir, "replica.json", `{"generation":7}`, 0o400) },
	} {
		w := upWorld(t)
		change(w.cfg.Volumes[EdgeReplica])
		w.now = w.now.Add(reportInterval)
		w.pass0(ErrNotReady)
		if c := w.row("edge", "edge"); c.Healthy || *c.Applied != w.g {
			t.Fatalf("%+v", c)
		}
		w.newG()
		w.pass0(ErrNotReady)
		w.edge.load()
		w.pass0(nil)
	}
}

// TestReportsAccepted runs the real control API, PostgreSQL and Observe: G
// after G, with nuntius-edge lagging, refusing and restarting, both Dovecots
// restarting, lost answers and agent restarts. Every report is accepted, and
// every row of the database is what the table of docs/development/agent.md
// says.
func TestReportsAccepted(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.a.cfg.Status[EdgeReplica] = "/edge-status"
	fe := &fakeEdge{dir: f.cfg.Volumes[EdgeReplica], now: f.clock.Now}
	f.a.opt.EdgeStatus = fe.status
	f.a.opt.Banner = func(context.Context, Volume) error { return nil }
	f.a.opt.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	last, lose := map[string]agentprotocol.StatusRequest{}, false
	wrap := func() {
		post := f.a.postStatus
		f.a.send = func(ctx context.Context, r agentprotocol.StatusRequest) error {
			e := post(ctx, r)
			if e != nil {
				t.Errorf("control refuses %+v: %v", r, e)
				return e
			}
			last[r.RoleDigest.Kind] = r
			if lose {
				return errTransport
			}
			return nil
		}
	}
	wrap()
	g := func() int64 { return f.a.journal.State().HighestGeneration }
	pass := func(what string, want error) {
		t.Helper()
		f.clock.seconds.Add(31)
		if e := f.a.Reconcile(f.ctx); !errors.Is(e, want) || want == nil && e != nil {
			t.Fatalf("%s: %v, want %v", what, e, want)
		}
	}
	type row struct {
		written, applied int64
		counter          uint64
		digest           string
		healthy          bool
	}
	rows := func() map[string]row {
		out := map[string]row{}
		must(t, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			q, e := tx.Tx.Query(ctx, `SELECT role||'/'||component,written_generation,coalesce(applied_generation,0),local_counter::text::bigint,encode(digest,'hex'),healthy FROM agent_component_status`)
			if e != nil {
				return e
			}
			defer q.Close()
			for q.Next() {
				var name string
				var r row
				var n int64
				if e := q.Scan(&name, &r.written, &r.applied, &n, &r.digest, &r.healthy); e != nil {
					return e
				}
				r.counter = uint64(n) // #nosec G115 -- a test's small counter.
				out[name] = r
			}
			return q.Err()
		}))
		return out
	}
	file := func(v Volume, name string) string {
		raw, e := os.ReadFile(filepath.Join(f.cfg.Volumes[v], name))
		must(t, e)
		return sum(raw)
	}
	// check compares the edge and Dovecot rows; the others have one rule.
	check := func(what string, edgeApplied, dovecotApplied int64, edgeHealthy bool) map[string]row {
		t.Helper()
		got, s := rows(), f.a.journal.State()
		want := map[string]row{
			"agent/agent":      {g(), g(), uint64(g()), last["agent"].RoleDigest.SHA256, true}, // #nosec G115 -- a test's small G.
			"store/store-gate": {g(), g(), s.Volumes[StoreGate].Reserved, got["store/store-gate"].digest, true},
			"edge/edge-gate":   {g(), g(), s.Volumes[EdgeGate].Reserved, got["edge/edge-gate"].digest, true},
			"edge/postfix":     {g(), 0, s.Volumes[Postfix].Reserved, postfixSetDigest(nil), true},
		}
		if edgeApplied > 0 {
			want["edge/edge"] = row{g(), edgeApplied, s.Volumes[EdgeReplica].Reserved, file(EdgeReplica, "replica.json"), edgeHealthy}
		}
		if dovecotApplied > 0 {
			for _, name := range []string{"edge-dovecot/dovecot", "store/dovecot"} {
				up := dovecotApplied == g()
				want[name] = row{g(), dovecotApplied, got[name].counter, got[name].digest, up}
			}
			if d := f.a.DovecotStatus(EdgeDovecot).Digest; got["edge-dovecot/dovecot"].digest != d {
				t.Fatalf("%s: the edge's Dovecot digest is not the set's", what)
			}
		}
		if len(got) != len(want) {
			t.Fatalf("%s: rows %+v, want %+v", what, got, want)
		}
		for name, w := range want {
			if got[name] != w {
				t.Fatalf("%s: %s is %+v, want %+v", what, name, got[name], w)
			}
		}
		return got
	}
	must(t, f.st.SetStoreState(f.ctx, f.cfg.Name+".store.nuntius.internal", "active"))
	f.provision()
	check("first G: neither edge nor dovecot has applied anything", 0, 0, false)
	first := g()
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		f.dc[v].Start()
	}
	fe.load()
	pass("everything up", nil)
	before := check("everything up", first, first, true)
	for _, kind := range []string{"agent", "edge", "edge-dovecot", "store"} {
		if r := last[kind]; !r.Healthy || r.ErrorCode != "" {
			t.Fatalf("%s: %+v", kind, r)
		}
	}
	// Data-only G with a lagging edge.
	addMailbox(t, f, "report.test", "a")
	f.publish()
	pass("lagging edge", ErrNotReady)
	after := check("lagging edge", first, g(), false)
	if after["store/dovecot"].counter != before["store/dovecot"].counter+1 || after["store/dovecot"].digest == before["store/dovecot"].digest {
		t.Fatalf("new users did not change the store's row: %+v, before %+v", after["store/dovecot"], before["store/dovecot"])
	}
	if after["edge-dovecot/dovecot"].digest != before["edge-dovecot/dovecot"].digest || after["edge-dovecot/dovecot"].counter != before["edge-dovecot/dovecot"].counter {
		t.Fatal("a data-only G changed the edge set's row")
	}
	// The next one is refused, with a lost answer and an agent restart.
	fe.load()
	second := g()
	addMailbox(t, f, "report.test", "b")
	f.publish()
	fe.refusal = edge.RefusalCandidateRefused
	lose = true
	pass("lost answer", errTransport)
	lose = false
	restartAgent(t, f)
	wrap()
	pass("refused", ErrNotReady)
	check("refused", second, g(), false)
	if last["edge"].ErrorCode != "apply_failed" {
		t.Fatalf("a refused replica: %q", last["edge"].ErrorCode)
	}
	// Restarts: the edge without a replica, the Dovecots stopped.
	fe.restart()
	third := g()
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		f.dc[v].Stop()
	}
	addMailbox(t, f, "report.test", "c")
	f.publish()
	pass("all down", ErrNotReady)
	check("all down", second, third, false)
	// A crash between the replica's reservation and its rename, then late
	// everything, and new key material.
	addMailbox(t, f, "report.test", "d")
	f.publish()
	f.a.hook = func(v Volume, step string) error {
		if v == EdgeReplica && step == "reserved" {
			return errCrash
		}
		return nil
	}
	pass("crash", errCrash)
	restartAgent(t, f)
	wrap()
	for _, v := range []Volume{EdgeDovecot, StoreDovecot} {
		f.dc[v].Start()
	}
	pass("late Dovecots", ErrNotReady)
	check("late Dovecots", second, g(), false)
	fe.load()
	pass("late edge", nil)
	check("late edge", g(), g(), true)
	f.clock.seconds.Add(int64(11 * 24 * time.Hour / time.Second))
	f.publish()
	must(t, f.a.recoverExpired(f.ctx))
	must(t, f.a.ensureCertificates(f.ctx))
	f.publish()
	old := rows()["edge-dovecot/dovecot"]
	pass("renewed certificates", ErrNotReady)
	fe.load()
	pass("renewed certificates", nil)
	if now := check("renewed certificates", g(), g(), true)["edge-dovecot/dovecot"]; now.digest == old.digest || now.counter <= old.counter {
		t.Fatalf("a new edge set kept its row: %+v", now)
	}
}
