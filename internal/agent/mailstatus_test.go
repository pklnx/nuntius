package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/edge"
	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/testwait"
)

// queueJSON is what nuntius-queue writes, counted at this time.
func queueJSON(at int64) string {
	return fmt.Sprintf(`{"version": 1, "time": %d, "here": {"mails": 2, "oldest": %d}, "outside": {"mails": 1, "oldest": %d}, "untried": {"mails": 0, "oldest": 0}, "no_connection": 1, "servers": 1}`+"\n", at, at-600, at-5)
}

func TestReadQueue(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := now.Unix() - 40
	good := queueJSON(at)
	want := agentprotocol.MailQueue{Age: 40, Here: agentprotocol.MailGroup{Mails: 2, Oldest: 600}, Outside: agentprotocol.MailGroup{Mails: 1, Oldest: 5}, NoConnection: 1, Servers: 1}
	for name, c := range map[string]struct {
		text string
		ok   bool
	}{
		"good":            {good, true},
		"another version": {strings.Replace(good, `"version": 1`, `"version": 2`, 1), false},
		"an address":      {strings.Replace(good, `"here"`, `"sender": "x", "here"`, 1), false},
		"below 0":         {strings.Replace(good, `"mails": 2`, `"mails": -2`, 1), false},
		"cut":             {good[:40], false},
		"empty":           {"", false},
		"too long":        {good + strings.Repeat(" ", maxFigures), false},
	} {
		dir := t.TempDir()
		must(t, os.WriteFile(filepath.Join(dir, "queue.json"), []byte(c.text), 0644))
		q, ok := readQueue(dir, now)
		if ok != c.ok || ok && *q != want || !ok && q != nil {
			t.Errorf("%s: %+v, %v", name, q, ok)
		}
	}
	// The clock stood at 1970 when this mail came.
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "queue.json"), []byte(strings.Replace(good, fmt.Sprintf(`"oldest": %d`, at-600), `"oldest": 60`, 1)), 0644))
	old := want
	old.Here.Oldest = agentprotocol.MaxMailAge
	if q, ok := readQueue(dir, now); !ok || *q != old {
		t.Errorf("a mail of 1970: %+v, %v", q, ok)
	}
	dir = t.TempDir()
	if q, ok := readQueue(dir, now); q != nil || !ok {
		t.Errorf("no file: %+v, %v, want none and no fault", q, ok)
	}
	must(t, os.WriteFile(filepath.Join(dir, "other"), []byte(good), 0644))
	must(t, os.Symlink("other", filepath.Join(dir, "queue.json")))
	if q, ok := readQueue(dir, now); q != nil || ok {
		t.Errorf("a link: %+v, %v", q, ok)
	}
	// Nobody writes into the pipe, so an open that waits would hold up the agent.
	dir = t.TempDir()
	must(t, unix.Mkfifo(filepath.Join(dir, "queue.json"), 0644))
	read := make(chan bool, 1)
	go func() {
		q, ok := readQueue(dir, now)
		read <- q == nil && !ok
	}()
	select {
	case right := <-read:
		if !right {
			t.Error("a named pipe counts as figures, or as none")
		}
	case <-time.After(testwait.Limit(t)):
		t.Error("a named pipe holds up the agent")
	}
}

// What rspamd (deploy/filter/rspamd/status.lua) and nuntius-clamd write.
func rspamdJSON(at int64) string {
	return fmt.Sprintf(`{"version":1,"time":%d,"spam":412,"normal":380,"valkey_down":%d,"lists":[{"name":"spamhaus","state":"refused"}]}`+"\n", at, at-30)
}

func clamdJSON(at int64) string {
	return fmt.Sprintf(`{"version":1,"time":%d,"number":28196,"made":%d,"newest_fail":true,"first_day":true}`+"\n", at, at-90000)
}

func TestReadFilterNumbers(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := now.Unix() - 40
	read := func(checks bool, text string) (any, bool, bool) {
		dir := t.TempDir()
		if text != "none" {
			must(t, os.WriteFile(filepath.Join(dir, "status.json"), []byte(text), 0644))
		}
		if checks {
			c, ok := readChecks(dir, now)
			return c, c == nil, ok
		}
		s, ok := readSignatures(dir, now)
		return s, s == nil, ok
	}
	rspamd, clamd := rspamdJSON(at), clamdJSON(at)
	for name, c := range map[string]struct {
		checks bool
		text   string
		none   bool
		ok     bool
	}{
		"rspamd":                         {true, rspamd, false, true},
		"rspamd, no file":                {true, "none", true, true},
		"rspamd, another version":        {true, strings.Replace(rspamd, `"version":1`, `"version":2`, 1), true, false},
		"rspamd, below 0":                {true, strings.Replace(rspamd, "412", "-1", 1), true, false},
		"rspamd, a list with an address": {true, strings.Replace(rspamd, "spamhaus", "ann@example.test", 1), true, false},
		"rspamd, more than we know":      {true, strings.Replace(rspamd, `"spam"`, `"sender":"x","spam"`, 1), true, false},
		"rspamd, too long":               {true, rspamd + strings.Repeat(" ", maxFigures), true, false},
		"clamd":                          {false, clamd, false, true},
		"clamd, no file":                 {false, "none", true, true},
		"clamd, no signatures":           {false, fmt.Sprintf(`{"version":1,"time":%d,"number":0,"made":0,"newest_fail":false,"first_day":false}`, at), false, true},
		"clamd, another version":         {false, strings.Replace(clamd, `"version":1`, `"version":2`, 1), true, false},
		"clamd, cut":                     {false, clamd[:30], true, false},
		"clamd, below 0":                 {false, strings.Replace(clamd, "28196", "-1", 1), true, false},
	} {
		if got, none, ok := read(c.checks, c.text); none != c.none || ok != c.ok {
			t.Errorf("%s: %+v, %v", name, got, ok)
		}
	}
	c, _, _ := read(true, rspamd)
	if got := c.(*agentprotocol.FilterChecks); got.Age != 40 || got.Spam != 412 || got.Normal != 380 || *got.ValkeyDown != 70 || !slices.Equal(got.Lists, []agentprotocol.BlockList{{Name: "spamhaus", State: "refused"}}) {
		t.Errorf("rspamd: %+v", got)
	}
	s, _, _ := read(false, clamd)
	if got := *s.(*agentprotocol.Signatures); got != (agentprotocol.Signatures{Age: 40, Number: 28196, Made: 90000, NewestFail: true, FirstDay: true}) {
		t.Errorf("clamd: %+v", got)
	}
}

// fakeGate answers for a gate at a status socket of its own.
type fakeGate struct {
	dir    string
	status atomic.Pointer[gate.Status]
}

func newFakeGate(t *testing.T) *fakeGate {
	t.Helper()
	g := &fakeGate{dir: ownDir(t)}
	path := filepath.Join(g.dir, "status.sock")
	ln, err := net.Listen("unix", path)
	must(t, err)
	must(t, os.Chmod(path, 0600))
	srv := &http.Server{Handler: gate.StatusHandler(func() any { return g.status.Load() }), ReadHeaderTimeout: time.Second}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	return g
}

func (g *fakeGate) say(ready bool, mail string) {
	g.status.Store(&gate.Status{Schema: 1, Ready: ready, Trust: []gate.StatusTrust{}, Mail: mail})
}

// The report of an agent through the real gate to the real control: what it says,
// how often, and that the pass goes on without it (pklnx/nuntius#163).
func TestMailStatusReachesControl(t *testing.T) {
	t.Parallel()
	f := newProducerFixture(t)
	f.provision()
	logs := &logBuffer{}
	f.a.opt.Log = slog.New(slog.NewTextHandler(logs, nil))
	f.a.cfg.QueueDir = t.TempDir()
	figures := filepath.Join(f.a.cfg.QueueDir, "queue.json")
	f.a.cfg.RspamdStatusDir, f.a.cfg.ClamdStatusDir = t.TempDir(), t.TempDir()
	// There from the start: without the role filter they must not count, and control refuses them.
	checks, signatures := filepath.Join(f.a.cfg.RspamdStatusDir, "status.json"), filepath.Join(f.a.cfg.ClamdStatusDir, "status.json")
	must(t, os.WriteFile(checks, []byte(rspamdJSON(f.clock.Now().Unix())), 0644))
	must(t, os.WriteFile(signatures, []byte(clamdJSON(f.clock.Now().Unix())), 0644))
	real := f.a.cfg.Status[EdgeGate]
	way, own := newFakeGate(t), newFakeGate(t)
	f.a.cfg.Status[EdgeGate], f.a.cfg.Status[FilterGate] = way.dir, own.dir
	f.a.cfg.Status[EdgeReplica] = ownDir(t)
	made := f.clock.Now().Add(-3 * time.Hour).Truncate(time.Second)
	f.a.opt.EdgeStatus = func(context.Context, string) (edge.Status, error) {
		return edge.Status{StoreDeadline: made.Add(pki.CRLLifetime - 24*time.Hour).Format(time.RFC3339)}, nil
	}
	way.say(true, gate.MailReady)
	own.say(true, "the filter has not refused the test virus") // no role filter here: it does not count
	// pass runs the pass and says how many requests it made.
	pass := func() int64 {
		n := f.calls.Load()
		f.a.mailStatusPass(f.ctx)
		return f.calls.Load() - n
	}
	control := func() *store.MailStatus {
		t.Helper()
		list, err := f.st.ListMailStatus(f.ctx)
		must(t, err)
		if len(list) != 1 || list[0].Status == nil {
			t.Fatalf("control has %+v", list)
		}
		return list[0].Status
	}

	if n := pass(); n != 1 {
		t.Fatalf("%d requests for the first report", n)
	}
	if m := control(); !m.FilterOpen || m.Queue != nil || m.Data == nil || !m.Data.Equal(made) {
		t.Errorf("without figures: %+v", m)
	}
	must(t, os.WriteFile(figures, []byte(queueJSON(f.clock.Now().Unix()-20)), 0644))
	f.clock.seconds.Add(59)
	if n := pass(); n != 0 {
		t.Errorf("%d requests within the minute", n)
	}
	f.clock.seconds.Add(1)
	if n := pass(); n != 1 {
		t.Errorf("%d requests after a minute", n)
	}
	m := control()
	if m.Queue == nil || m.Queue.Here.Mails != 2 || m.Queue.Outside.Mails != 1 || f.clock.Now().Sub(m.Queue.Counted) != 80*time.Second || m.Queue.Counted.Sub(*m.Queue.Here.Oldest) != 600*time.Second {
		t.Errorf("figures in control: %+v", m.Queue)
	}
	opened := m.FilterSince

	// The way closes and opens again: at once, and since then.
	for _, c := range []struct {
		ready bool
		mail  string
		open  bool
	}{{true, gate.NoFilterAnswers, false}, {true, gate.MailReady, true}, {false, gate.MailReady, false}, {true, gate.MailReady, true}} {
		f.clock.seconds.Add(5)
		way.say(c.ready, c.mail)
		if n := pass(); n != 1 {
			t.Errorf("%+v: %d requests", c, n)
		}
		if m := control(); m.FilterOpen != c.open || !m.FilterSince.Equal(f.clock.Now()) || m.FilterSince.Equal(opened) {
			t.Errorf("%+v: %+v", c, m)
		}
	}
	// With both roles both gates count.
	roles := f.a.cfg.Roles
	sql := func(q string) {
		t.Helper()
		must(t, f.st.PublicationTransaction(f.ctx, func(ctx context.Context, tx *store.PublicationTx) error {
			_, err := tx.Tx.Exec(ctx, q)
			return err
		}))
	}
	sql("UPDATE servers SET roles = array_append(roles, 'filter')")
	f.a.cfg.Roles = append(slices.Clone(roles), roleFilter)
	for _, c := range []struct{ way, own string }{{gate.MailReady, "the filter has not refused the test virus"}, {gate.NoFilterAnswers, gate.MailReady}} {
		for _, now := range []struct {
			way, own string
			open     bool
		}{{c.way, c.own, false}, {gate.MailReady, gate.MailReady, true}} {
			way.say(true, now.way)
			own.say(true, now.own)
			f.clock.seconds.Add(5)
			if n := pass(); n != 1 || control().FilterOpen != now.open {
				t.Errorf("both roles, way %q, own gate %q: %d requests, control says open %v", now.way, now.own, n, control().FilterOpen)
			}
		}
	}
	// With the role filter alone there is nothing to say about an edge, and control
	// would refuse the whole report.
	f.a.cfg.Roles = []string{roleFilter}
	way.say(true, gate.NoFilterAnswers)
	f.clock.seconds.Add(60)
	if n, m := pass(), control(); n != 1 || !m.FilterOpen || m.Queue != nil || m.Data != nil || m.Checks == nil || m.Checks.Spam != 412 || !slices.Equal(m.Checks.Refused, []string{"spamhaus"}) ||
		m.Signatures == nil || m.Signatures.Number != 28196 || !m.Signatures.NewestFail || !m.Signatures.FirstDay {
		t.Errorf("the role filter alone: %d requests, %+v", n, m)
	}
	f.a.cfg.Roles = roles
	way.say(true, gate.MailReady)
	if n := logs.count("mail status:"); n != 0 {
		t.Errorf("%d lines without a fault:\n%s", n, logs.text())
	}

	// Figures that cannot be right are left out, and the log says so once.
	must(t, os.WriteFile(figures, []byte(`{"version": 7}`), 0644))
	for range 2 {
		f.clock.seconds.Add(60)
		pass()
	}
	if n := logs.count(mailStatusBadFigures); n != 1 || control().Queue != nil {
		t.Errorf("%d lines about bad figures, control has %+v", n, control().Queue)
	}

	must(t, os.Remove(figures))
	f.a.cfg.Roles = []string{roleFilter}
	must(t, os.WriteFile(checks, []byte(`{"version": 7}`), 0644))
	for range 2 {
		f.clock.seconds.Add(60)
		pass()
	}
	if n, m := logs.count(mailStatusBadFilter), control(); n != 1 || m.Checks != nil || m.Signatures == nil {
		t.Errorf("%d lines about bad numbers of the filter, control has %+v", n, m)
	}
	f.a.cfg.Roles = roles
	sql("UPDATE servers SET roles = array_remove(roles, 'filter')")

	// Control fails at this request alone: the publication still gets to the edge and
	// to the store.
	f.a.cfg.Status[EdgeGate] = real
	sql("DROP TABLE mail_status")
	_, err := f.st.CreateGroup(f.ctx, "new")
	must(t, err)
	f.clock.seconds.Add(60)
	f.publish()
	if err := f.a.Reconcile(f.ctx); err != nil && !errors.Is(err, ErrNotReady) {
		t.Fatal(err)
	}
	if n := logs.count(mailStatusNoControl); n != 1 {
		t.Errorf("%d lines about control, want 1:\n%s", n, logs.text())
	}
	pub, err := f.p.Current(f.ctx)
	must(t, err)
	if st := f.a.journal.State(); st.HighestGeneration != pub.Generation || !st.Volumes[EdgeGate].Applied || !st.Volumes[StoreGate].Applied {
		t.Errorf("the pass stopped at generation %d, want %d applied by both gates", st.HighestGeneration, pub.Generation)
	}
}
