package agentapi

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/agentprotocol"
)

const mailStatusPath = "/agent/v1/mail-status"

func mailStatusBody(t *testing.T, r agentprotocol.MailStatusRequest) string {
	t.Helper()
	r.Version = 1
	b, err := json.Marshal(r)
	must(t, err)
	return string(b)
}

// The ages of an edge become times of control's clock, and nothing else changes
// (pklnx/nuntius#163).
func TestMailStatusReport(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, err := f.sql.Exec(ctx, "UPDATE servers SET roles = array_append(roles, 'filter') WHERE id = $1", f.sid)
	must(t, err)
	before := f.counts(t)
	age := int64(7200)
	report := agentprotocol.MailStatusRequest{FilterOpen: true, DataAge: &age, Queue: &agentprotocol.MailQueue{Age: 30, Here: agentprotocol.MailGroup{Mails: 2, Oldest: 600}, Outside: agentprotocol.MailGroup{Mails: 1}, NoConnection: 1, Servers: 1}}
	down := int64(400)
	report.Signatures = &agentprotocol.Signatures{Age: 40, Number: 28196, Made: 90000, NewestFail: true, FirstDay: true}
	report.Checks = &agentprotocol.FilterChecks{Age: 50, Spam: 412, Normal: 380, ValkeyDown: &down, Lists: []agentprotocol.BlockList{{Name: "mailspike", State: agentprotocol.ListOK}, {Name: "spamhaus", State: agentprotocol.ListRefused}, {Name: "surbl", State: agentprotocol.ListSilent}}}
	r, b := f.dial(t, true, f.leaf).request("POST", mailStatusPath, mailStatusBody(t, report), "")
	status(t, r, 200, b)
	if string(b) != `{"version":1}` {
		t.Errorf("answer %s", b)
	}
	list, err := f.st.ListMailStatus(ctx)
	must(t, err)
	if len(list) != 1 || list[0].Status == nil || list[0].Status.Queue == nil {
		t.Fatalf("%+v", list)
	}
	m, q := list[0].Status, list[0].Status.Queue
	for name, c := range map[string]struct {
		got  time.Time
		want int
	}{"reported": {m.Reported, 0}, "since": {m.FilterSince, 0}, "data": {*m.Data, 7200}, "counted": {q.Counted, 30}, "here": {*q.Here.Oldest, 630}, "outside": {*q.Outside.Oldest, 30}} {
		if d := int(f.now().Sub(c.got) / time.Second); d != c.want {
			t.Errorf("%s: %d s ago, want %d", name, d, c.want)
		}
	}
	if !m.FilterOpen || q.Here.Mails != 2 || q.Outside.Mails != 1 || q.Untried.Mails != 0 || q.Untried.Oldest != nil || q.NoConnection != 1 || q.Servers != 1 {
		t.Errorf("%+v %+v", m, q)
	}
	g, c := m.Signatures, m.Checks
	if g == nil || c == nil {
		t.Fatalf("no numbers of the filter: %+v", m)
	}
	for name, one := range map[string]struct {
		got  time.Time
		want int
	}{"asked": {g.Asked, 40}, "made": {*g.Made, 90040}, "written": {c.Written, 50}, "valkey": {*c.ValkeyDown, 400}} {
		if d := int(f.now().Sub(one.got) / time.Second); d != one.want {
			t.Errorf("%s: %d s ago, want %d", name, d, one.want)
		}
	}
	if g.Number != 28196 || !g.NewestFail || !g.FirstDay || c.Spam != 412 || c.Normal != 380 || fmt.Sprint(c.Lists, c.Refused, c.Silent) != "[mailspike spamhaus surbl] [spamhaus] [surbl]" {
		t.Errorf("%+v %+v", g, c)
	}
	if after := f.counts(t); after != before {
		t.Errorf("revision, generation, audit rows %v, before %v", after, before)
	}
}

func TestMailStatusRefused(t *testing.T) {
	f := newFixture(t)
	good := agentprotocol.MailStatusRequest{Queue: &agentprotocol.MailQueue{Here: agentprotocol.MailGroup{Mails: 1}}}
	for name, body := range map[string]string{
		"an address":                   strings.Replace(mailStatusBody(t, good), `"here"`, `"sender":"ann","here"`, 1),
		"a missing member":             `{"version":1,"queue":null,"data_age_seconds":null}`,
		"a number below 0":             strings.Replace(mailStatusBody(t, good), `"mails":1`, `"mails":-1`, 1),
		"without the filter's numbers": `{"version":1,"queue":null,"data_age_seconds":null,"filter_open":true}`,
		"another version":              strings.Replace(mailStatusBody(t, good), `"version":1`, `"version":2`, 1),
		"nothing but a key":            `{}`,
	} {
		if r, b := f.dial(t, true, f.leaf).request("POST", mailStatusPath, body, ""); r.StatusCode != 400 {
			t.Errorf("%s: %d %s", name, r.StatusCode, b)
		}
	}
	for method, path := range map[string]string{"PUT": mailStatusPath, "POST": mailStatusPath + "?x=1"} {
		if r, b := f.dial(t, true, f.leaf).request(method, path, mailStatusBody(t, good), ""); r.StatusCode != 404 {
			t.Errorf("%s %s: %d %s", method, path, r.StatusCode, b)
		}
	}
	// A store has nothing to say about mail, and a filter has no queue.
	_, storeOnly := f.joined(t, "store-two", []string{"store"})
	_, filterOnly := f.joined(t, "filter-two", []string{"filter"})
	none := agentprotocol.MailStatusRequest{FilterOpen: true}
	r, b := f.dial(t, true, storeOnly).request("POST", mailStatusPath, mailStatusBody(t, none), "")
	status(t, r, 403, b)
	r, b = f.dial(t, true, filterOnly).request("POST", mailStatusPath, mailStatusBody(t, good), "")
	status(t, r, 403, b)
	age := int64(60)
	r, b = f.dial(t, true, filterOnly).request("POST", mailStatusPath, mailStatusBody(t, agentprotocol.MailStatusRequest{FilterOpen: true, DataAge: &age}), "")
	status(t, r, 403, b)
	r, b = f.dial(t, true, filterOnly).request("POST", mailStatusPath, mailStatusBody(t, none), "")
	status(t, r, 200, b)
	// Nor does a server without the filter speak for one.
	_, edgeOnly := f.joined(t, "edge-two", []string{"edge"})
	for _, one := range []agentprotocol.MailStatusRequest{{Signatures: &agentprotocol.Signatures{}}, {Checks: &agentprotocol.FilterChecks{Lists: []agentprotocol.BlockList{}}}} {
		r, b = f.dial(t, true, edgeOnly).request("POST", mailStatusPath, mailStatusBody(t, one), "")
		status(t, r, 403, b)
		r, b = f.dial(t, true, filterOnly).request("POST", mailStatusPath, mailStatusBody(t, one), "")
		status(t, r, 200, b)
	}
	list, err := f.st.ListMailStatus(context.Background())
	must(t, err)
	reported := 0
	for _, s := range list {
		if (s.Status != nil) != (s.Server == "filter-two") {
			t.Errorf("%s: %+v", s.Server, s.Status)
		}
		if s.Status != nil {
			reported++
		}
	}
	if len(list) != 3 || reported != 1 {
		t.Errorf("%d servers, %d with a report", len(list), reported)
	}
}
