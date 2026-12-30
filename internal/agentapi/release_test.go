package agentapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/agentprotocol"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/testwait"
)

// as sends a request with these lines as its release headers.
func (c *client) as(release, path string) int {
	c.t.Helper()
	must(c.t, c.c.SetDeadline(time.Now().Add(testwait.Limit(c.t))))
	_, err := fmt.Fprintf(c.c, "GET %s HTTP/1.1\r\nHost: control.nuntius.internal\r\n%sNuntius-Agent-Schema: 1\r\n\r\n", path, release)
	must(c.t, err)
	r, err := http.ReadResponse(c.r, nil)
	must(c.t, err)
	_, err = io.Copy(io.Discard, r.Body)
	must(c.t, err)
	must(c.t, r.Body.Close())
	return r.StatusCode
}

// recorded is "<release> <compatible>" of a server, "" without a row.
func (f *fixture) recorded(t *testing.T, id int64) string {
	t.Helper()
	var release string
	var compatible bool
	err := f.sql.QueryRow(context.Background(), "SELECT release, compatible FROM agent_release WHERE server_id = $1", id).Scan(&release, &compatible)
	if errors.Is(err, pgx.ErrNoRows) {
		return ""
	}
	must(t, err)
	return fmt.Sprint(release, " ", compatible)
}

// Control notes which release a server runs, also when it refuses the request for
// it. That is no change of the source.
func TestReleaseOfAServer(t *testing.T) {
	f := newFixture(t)
	log := &logLines{}
	f.s.Log = slog.New(slog.NewJSONHandler(log, nil))
	other, otherLeaf := f.joined(t, "edge-two", []string{"edge"})
	f.publish(t)
	before := f.counts(t)
	header := func(release string) string { return "Nuntius-Agent-Release: " + release + "\r\n" }
	ask := func(leaf *x509.Certificate, headers, path string, want int) {
		t.Helper()
		if got := f.dial(t, true, leaf).as(headers, path); got != want {
			t.Fatalf("%q %s: %d, want %d", headers, path, got, want)
		}
	}
	wantRecord := func(want string, warnings int) {
		t.Helper()
		if got := f.recorded(t, f.sid); got != want {
			t.Errorf("recorded %q, want %q", got, want)
		}
		lines := log.take(t)
		if len(lines) != warnings {
			t.Errorf("%d log lines, want %d: %v", len(lines), warnings, lines)
		}
		for _, l := range lines {
			if l["level"] != "WARN" || l["server"] != "edge-one" {
				t.Errorf("log line %v", l)
			}
		}
	}
	ask(f.leaf, header("0.2.0"), "/agent/v1/manifest", 426)
	wantRecord("0.2.0 false", 1)
	ask(f.leaf, header("0.2.0"), "/agent/v1/tls", 426)
	wantRecord("0.2.0 false", 0)
	if f.recorded(t, other) != "" {
		t.Error("a request of one server is recorded for another one")
	}
	out, err := f.st.OutdatedServers(context.Background())
	must(t, err)
	if len(out) != 1 || out[0].Name != "edge-one" || out[0].Release != "0.2.0" {
		t.Errorf("servers that need the update: %+v", out)
	}
	ask(f.leaf, header("dev"), "/agent/v1/manifest", 200)
	wantRecord("dev true", 0)
	for _, headers := range []string{"", header(""), header("0.2.0;rm"), header(strings.Repeat("a", 33)), header("dev") + header("dev"), header("0.2.0") + header("dev")} {
		clear(f.s.releases)
		_, err := f.sql.Exec(context.Background(), "DELETE FROM agent_release")
		must(t, err)
		ask(f.leaf, headers, "/agent/v1/manifest", 426)
		if got := f.recorded(t, f.sid); got != "unknown false" {
			t.Errorf("%q: recorded %q, want unknown false", headers, got)
		}
	}
	log.take(t)
	if f.counts(t) != before {
		t.Error("a release changed the source or the audit log")
	}

	// The same release is written again after ten minutes, not before.
	seen := func() (at time.Time) {
		t.Helper()
		must(t, f.sql.QueryRow(context.Background(), "SELECT seen_at FROM agent_release WHERE server_id = $1", f.sid).Scan(&at))
		return at
	}
	ask(f.leaf, header("dev"), "/agent/v1/manifest", 200)
	first := seen()
	f.clock.Add(int64(releaseSeen/time.Second) - 1)
	ask(f.leaf, header("dev"), "/agent/v1/manifest", 200)
	if !seen().Equal(first) {
		t.Error("the same release was written again before ten minutes")
	}
	f.clock.Add(1)
	ask(f.leaf, header("dev"), "/agent/v1/manifest", 200)
	if !seen().Equal(first.Add(releaseSeen)) {
		t.Errorf("last seen at %s, want %s", seen(), first.Add(releaseSeen))
	}

	// A server that was removed, or one whose place is taken, is not recorded.
	_, err = pki.RevokeServer(context.Background(), f.st, f.keys, "edge-two", f.now())
	must(t, err)
	ask(otherLeaf, header("0.2.0"), "/agent/v1/manifest", 426)
	if got := f.recorded(t, other); got != "" {
		t.Errorf("a removed server is recorded: %q", got)
	}
	if !f.s.claim(f.sid) {
		t.Fatal("no place")
	}
	ask(f.leaf, header("0.2.0"), "/agent/v1/manifest", 426)
	if got := f.recorded(t, f.sid); got != "dev true" {
		t.Errorf("recorded %q beside another request of the server", got)
	}
	f.s.release(f.sid)
	f.clock.Add(int64(warnedAgain / time.Second))
	ask(f.leaf, header("0.2.0"), "/agent/v1/manifest", 426)
	wantRecord("0.2.0 false", 1)
}

// A server that names another release in each request causes one row a minute and
// one line an hour. That it works again is recorded at once.
func TestReleaseNamesThatChange(t *testing.T) {
	f := newFixture(t)
	log := &logLines{}
	f.s.Log = slog.New(slog.NewJSONHandler(log, nil))
	f.publish(t)
	c := f.dial(t, true, f.leaf)
	n := 0
	refused := func() string {
		t.Helper()
		n++
		name := fmt.Sprintf("r%d", n)
		if got := c.as("Nuntius-Agent-Release: "+name+"\r\n", "/agent/v1/manifest"); got != 426 {
			t.Fatalf("%s: %d, want 426", name, got)
		}
		return name + " false"
	}
	want := func(what, record string, warnings int) {
		t.Helper()
		if got := f.recorded(t, f.sid); got != record {
			t.Errorf("%s: recorded %q, want %q", what, got, record)
		}
		lines := log.take(t)
		if len(lines) != warnings {
			t.Errorf("%s: %d log lines, want %d", what, len(lines), warnings)
		}
		for _, l := range lines {
			if s := fmt.Sprint(l); l["server"] != "edge-one" || strings.Contains(s, fmt.Sprintf("r%d", n)) {
				t.Errorf("%s: log line %s", what, s)
			}
		}
	}
	after := func(d time.Duration) { f.clock.Add(int64(d / time.Second)) }

	first := refused()
	want("first", first, 1)
	for range 20 {
		refused()
	}
	want("in the same second", first, 0)
	after(refusedAgain - time.Second)
	refused()
	want("before a minute", first, 0)
	after(time.Second)
	want("after a minute", refused(), 0)
	for range 3 {
		if got := c.as("Nuntius-Agent-Release: dev\r\n", "/agent/v1/manifest"); got != 200 {
			t.Fatalf("dev: %d, want 200", got)
		}
		want("after the update", "dev true", 0)
		refused()
		want("refused again in the same minute", "dev true", 0)
	}
	after(warnedAgain - refusedAgain - time.Second)
	want("before an hour", refused(), 0)
	after(refusedAgain)
	last := refused()
	want("after an hour", last, 1)
	// The same name is not warned about again.
	after(2 * warnedAgain)
	n--
	refused()
	want("the same name later", last, 0)
}

// The bundle with the DKIM keys: named and served only while the server has the
// role filter. The role counts at the moment of the request, not that of the
// publication.
func TestFilterBundleNeedsTheRole(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, err := f.st.CreateGroup(ctx, "acme")
	must(t, err)
	_, err = f.st.CreateDomain(ctx, "example.org", "acme")
	must(t, err)
	_, err = secrets.AddDKIMKey(ctx, f.st, f.cfg, "example.org", "one")
	must(t, err)
	_, err = f.st.ActivateDKIMKey(ctx, "example.org", "one", f.now())
	must(t, err)
	_, leaf := f.joined(t, "edge-two", []string{"edge"})
	must(t, f.st.SetServerRoles(ctx, "edge-one", []string{"edge", "store", "filter"}))
	f.publish(t)
	c, two := f.dial(t, true, f.leaf), f.dial(t, true, leaf)
	kinds := func() (out []string, g int64) {
		t.Helper()
		r, b := c.request("GET", "/agent/v1/manifest", "", "")
		status(t, r, 200, b)
		var m agentprotocol.Manifest
		must(t, desiredstate.DecodeJSON(b, &m))
		for _, x := range m.Bundles {
			out = append(out, x.Kind)
		}
		return out, m.Generation
	}
	got, g := kinds()
	if strings.Join(got, ",") != "agent,edge,edge-dovecot,edge-gate,store,filter" {
		t.Errorf("bundles %v, want the filter's too", got)
	}
	path := fmt.Sprintf("/agent/v1/bundles/filter?generation=%d", g)
	r, b := c.request("GET", path, "", "")
	status(t, r, 200, b)
	var e desiredstate.FilterEnvelope
	must(t, json.Unmarshal(b, &e))
	if e.Counts.DKIMKeys != 1 || !strings.Contains(string(b), "PRIVATE KEY") {
		t.Errorf("the bundle has %d keys, want 1", e.Counts.DKIMKeys)
	}
	r, b = two.request("GET", path, "", "")
	status(t, r, 403, b)
	// Only the filter's bundle may be missing: edge-two has no address of its gate.
	r, b = two.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 503, b)

	// Data that cannot be built stop only this filter: the manifest leaves it out
	// at the same generation, the other bundles are served, and one line an hour
	// names the server.
	var log bytes.Buffer
	f.s.Log = slog.New(slog.NewTextHandler(&log, nil))
	var good []byte
	must(t, f.sql.QueryRow(ctx, "SELECT source FROM desired_state_publication").Scan(&good))
	broken := regexp.MustCompile(`("sealed":")[^"]{8}`).ReplaceAll(good, []byte("${1}AAAAAAAA"))
	stored := func(source []byte) {
		t.Helper()
		_, err := f.sql.Exec(ctx, "UPDATE desired_state_publication SET source = $1", source)
		must(t, err)
	}
	stored(broken)
	for range 2 {
		if got, same := kinds(); strings.Join(got, ",") != "agent,edge,edge-dovecot,edge-gate,store" || same != g {
			t.Errorf("generation %d with a broken filter: %v, %d before", same, got, g)
		}
	}
	r, b = c.request("GET", fmt.Sprintf("/agent/v1/bundles/edge?generation=%d", g), "", "")
	status(t, r, 200, b)
	r, b = c.request("GET", path, "", "")
	status(t, r, 503, b)
	if text := log.String(); strings.Count(text, "level=ERROR") != 1 || !strings.Contains(text, "server=edge-one") || strings.Contains(text, "PRIVATE") {
		t.Errorf("log: %s", text)
	}
	stored(good)

	// Generation g still has the role and the key; the server has lost the role.
	must(t, f.st.SetServerRoles(ctx, "edge-one", []string{"edge", "store"}))
	r, b = c.request("GET", path, "", "")
	status(t, r, 403, b)
	if strings.Contains(string(b), "PRIVATE KEY") {
		t.Error("the refusal holds a key")
	}
	f.publish(t)
	if got, _ := kinds(); strings.Contains(strings.Join(got, ","), "filter") {
		t.Errorf("bundles %v without the role", got)
	}

	// The role is new and not published yet: no manifest until then, and no fault.
	log.Reset()
	must(t, f.st.SetServerRoles(ctx, "edge-one", []string{"edge", "store", "filter"}))
	r, b = c.request("GET", "/agent/v1/manifest", "", "")
	status(t, r, 503, b)
	if log.Len() != 0 {
		t.Errorf("log: %s", log.String())
	}
	f.publish(t)
	if got, _ := kinds(); !slices.Contains(got, "filter") {
		t.Errorf("bundles %v after the next publication", got)
	}
}
