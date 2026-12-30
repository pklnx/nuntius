package agentapi

import (
	"context"
	"encoding/json"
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
	before := f.counts(t)
	age := int64(7200)
	report := agentprotocol.MailStatusRequest{FilterOpen: true, DataAge: &age, Queue: &agentprotocol.MailQueue{Age: 30, Here: agentprotocol.MailGroup{Mails: 2, Oldest: 600}, Outside: agentprotocol.MailGroup{Mails: 1}, NoConnection: 1, Servers: 1}}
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
	if after := f.counts(t); after != before {
		t.Errorf("revision, generation, audit rows %v, before %v", after, before)
	}
}

func TestMailStatusRefused(t *testing.T) {
	f := newFixture(t)
	good := agentprotocol.MailStatusRequest{Queue: &agentprotocol.MailQueue{Here: agentprotocol.MailGroup{Mails: 1}}}
	for name, body := range map[string]string{
		"an address":        strings.Replace(mailStatusBody(t, good), `"here"`, `"sender":"ann","here"`, 1),
		"a missing member":  `{"version":1,"queue":null,"data_age_seconds":null}`,
		"a number below 0":  strings.Replace(mailStatusBody(t, good), `"mails":1`, `"mails":-1`, 1),
		"another version":   strings.Replace(mailStatusBody(t, good), `"version":1`, `"version":2`, 1),
		"nothing but a key": `{}`,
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
	list, err := f.st.ListMailStatus(context.Background())
	must(t, err)
	if len(list) != 2 || list[0].Status != nil || list[1].Server != "filter-two" || list[1].Status == nil || !list[1].Status.FilterOpen {
		t.Errorf("%+v", list)
	}
}
