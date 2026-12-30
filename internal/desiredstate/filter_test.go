package desiredstate

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// sendingFixture is an installation that sends. mail-one has every role, mail-two
// is an edge and a store. example.org has an active key, example.net a new one,
// the alias domain example.info an active and an old one.
type sendingFixture struct {
	t    *testing.T
	st   *store.Store
	sql  *pgx.Conn
	p    *Publisher
	cfg  secrets.Config
	now  time.Time
	log  *bytes.Buffer
	ids  map[string]int64
	keys map[string][]byte // private DER by domain/selector
}

func newSendingFixture(t *testing.T) *sendingFixture {
	t.Helper()
	ctx := context.Background()
	url := storetest.NewUnmigrated(t)
	st, err := store.Open(ctx, url)
	filterMust(t, err)
	t.Cleanup(st.Close)
	_, err = st.Migrate(ctx)
	filterMust(t, err)
	conn, err := pgx.Connect(ctx, url)
	filterMust(t, err)
	t.Cleanup(func() { _ = conn.Close(ctx) })
	f := &sendingFixture{t: t, st: st, sql: conn, now: time.Now().UTC().Truncate(time.Second), log: &bytes.Buffer{}, ids: map[string]int64{}, keys: map[string][]byte{}}
	f.cfg = secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek"), Now: func() time.Time { return f.now }}
	keys, err := secrets.Bootstrap(ctx, st, f.cfg)
	filterMust(t, err)
	f.p = &Publisher{Store: st, Keyring: keys.Keyring, Now: f.cfg.Now, Mesh: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}, EdgePrivate: []netip.Prefix{netip.MustParsePrefix("172.20.0.0/24")}, Log: slog.New(slog.NewTextHandler(f.log, nil))}
	f.server("mail-one", []string{"control", "edge", "store", "filter"}, 2)
	f.server("mail-two", []string{"edge", "store"}, 3)
	filterMust(t, st.ConfigureServer(ctx, "mail-one", store.DesiredConfig{FilterIPv4: netip.MustParseAddr("10.20.0.12"), Mesh: f.p.Mesh}))

	_, err = st.CreateGroup(ctx, "acme")
	filterMust(t, err)
	for _, d := range []string{"example.org", "example.net"} {
		_, err = st.CreateDomain(ctx, d, "acme")
		filterMust(t, err)
	}
	_, err = st.CreateAliasDomain(ctx, "example.info", "example.org")
	filterMust(t, err)
	stores, err := st.ListStores(ctx)
	filterMust(t, err)
	filterMust(t, st.SetStoreState(ctx, stores[0].GateName, store.StoreActive))
	hash := "{SSHA256}" + base64.StdEncoding.EncodeToString(make([]byte, 36))
	hour := int32(7)
	for _, local := range []string{"ann", "ben"} {
		_, err = st.CreateMailbox(ctx, store.NewMailbox{Address: at(local), PasswordHash: hash, StoreID: stores[0].ID})
		filterMust(t, err)
	}
	filterMust(t, st.UpdateMailbox(ctx, at("ben"), store.MailboxChange{LimitHour: &hour}))
	f.key("example.org", "one", true)
	f.key("example.net", "made", false)
	f.key("example.info", "before", true)
	f.key("example.info", "now", true)
	for _, d := range []string{"example.org", "example.info"} {
		_, err = st.SetSending(ctx, d, true)
		filterMust(t, err)
	}
	filterMust(t, secrets.WithSRSKey(ctx, st, f.cfg, func(seal store.SealSRSKey) error {
		for _, a := range []store.NewAlias{
			{Address: at("team"), Targets: []store.Address{at("ann")}, External: []string{"b@outside.example", "a+b@outside.example"}, SealSRS: seal},
			{Address: at("away"), External: []string{"a@outside.example"}, SealSRS: seal},
			{Address: at("off"), External: []string{"c@outside.example"}, SealSRS: seal},
			{Address: at("inside"), Targets: []store.Address{at("ben")}},
		} {
			if _, err := st.AddAlias(ctx, a); err != nil {
				return err
			}
		}
		return nil
	}))
	inactive := false
	filterMust(t, st.UpdateAlias(ctx, at("off"), store.AliasChange{Active: &inactive}))
	for domain, network := range map[string]string{"example.org": "192.0.2.0/24", "example.net": "::192.0.2.0/120"} {
		filterMust(t, st.AddTrustedSender(ctx, store.TrustedSender{Domain: domain, Network: netip.MustParsePrefix(network)}))
	}
	for _, network := range []string{"203.0.113.0/24", "::192.0.2.0/120"} {
		_, err = st.AllowNetwork(ctx, netip.MustParsePrefix(network), f.now)
		filterMust(t, err)
	}
	_, err = st.SetMailName(ctx, "mail.example.org")
	filterMust(t, err)
	_, err = st.SetSendingLimits(ctx, store.SendingLimits{EdgeHour: hour})
	filterMust(t, err)
	return f
}

func at(local string) store.Address { return store.Address{LocalPart: local, Domain: "example.org"} }

func filterMust(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// server adds a joined server with addresses that end in host.
func (f *sendingFixture) server(name string, roles []string, host int) {
	f.t.Helper()
	ctx := context.Background()
	sv, err := f.st.CreateServer(ctx, name, roles)
	filterMust(f.t, err)
	f.ids[name] = sv.ID
	c := store.DesiredConfig{Mesh: f.p.Mesh, EdgePrivate: f.p.EdgePrivate}
	if slices.Contains(roles, "store") {
		c.StoreIPv4 = netip.MustParseAddr(fmt.Sprintf("10.20.0.%d", host))
	}
	if slices.Contains(roles, "edge") {
		c.EdgeIPv4 = netip.MustParseAddr(fmt.Sprintf("172.20.0.%d", host))
	}
	filterMust(f.t, f.st.ConfigureServer(ctx, name, c))
	f.exec("UPDATE servers SET joined_at = now() WHERE id = $1", sv.ID)
}

func (f *sendingFixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.sql.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

// key makes a DKIM key and remembers its private part.
func (f *sendingFixture) key(domain, selector string, activate bool) {
	f.t.Helper()
	ctx := context.Background()
	k, err := secrets.AddDKIMKey(ctx, f.st, f.cfg, domain, selector)
	filterMust(f.t, err)
	r := store.SecretRow{Name: store.DKIMSecretName(k.ID)}
	filterMust(f.t, f.sql.QueryRow(ctx, "SELECT version, public, kek_id, sealed FROM control_secrets WHERE name = $1", r.Name).Scan(&r.Version, &r.Public, &r.KEKID, &r.Sealed))
	f.keys[domain+"/"+selector], err = f.p.Keyring.OpenMailKey(r)
	filterMust(f.t, err)
	if activate {
		_, err = f.st.ActivateDKIMKey(ctx, domain, selector, f.now)
		filterMust(f.t, err)
	}
}

func (f *sendingFixture) publish() *Publication {
	f.t.Helper()
	ctx := context.Background()
	if wrote, err := f.p.Publish(ctx, f.now); err != nil || !wrote {
		f.t.Fatalf("publication: wrote=%v err=%v", wrote, err)
	}
	pub, err := f.p.Current(ctx)
	filterMust(f.t, err)
	return pub
}

func (f *sendingFixture) filter(pub *Publication) (FilterPayload, []byte) {
	f.t.Helper()
	raw, err := pub.Bundle("filter", f.ids["mail-one"], f.p.Keyring, f.now)
	filterMust(f.t, err)
	p, err := DecodeFilter(raw, pub.DeploymentID, f.ids["mail-one"], pub.Generation, f.now)
	filterMust(f.t, err)
	return p, raw
}

func (f *sendingFixture) edge(pub *Publication, server string) edgereplica.Payload {
	f.t.Helper()
	raw, err := pub.Bundle("edge", f.ids[server], f.p.Keyring, f.now)
	filterMust(f.t, err)
	var e edgereplica.Envelope
	var p edgereplica.Payload
	filterMust(f.t, json.Unmarshal(raw, &e))
	filterMust(f.t, json.Unmarshal(e.Payload, &p))
	return p
}

// signs are the names with their keys in the bundle, as domain/selector.
func (f *sendingFixture) signs(p FilterPayload) []string {
	f.t.Helper()
	out := []string{}
	for _, k := range p.DKIMKeys {
		block, _ := pem.Decode([]byte(k.PrivateKey))
		name := k.Domain + "/" + k.Selector
		if block == nil || !bytes.Equal(block.Bytes, f.keys[name]) {
			f.t.Errorf("%s has another key", name)
		}
		out = append(out, name)
	}
	return out
}

// hasKey searches text for the key in every form in which it could stand there.
func hasKey(text string, der []byte) bool {
	forms := []string{string(der), hex.EncodeToString(der), base64.StdEncoding.EncodeToString(der), base64.RawURLEncoding.EncodeToString(der)}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		d := k.(*rsa.PrivateKey).D.Bytes()
		lines := strings.Split(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "\n")
		forms = append(forms, hex.EncodeToString(d), base64.StdEncoding.EncodeToString(d), lines[len(lines)/2])
	}
	return slices.ContainsFunc(forms, func(s string) bool { return strings.Contains(text, s) })
}

// The bundle of the filter has every field from the database, and the files of the
// edges have theirs.
func TestSendingDataReachesFilterAndEdge(t *testing.T) {
	f := newSendingFixture(t)
	// PostgreSQL writes this address in another way than netip.
	f.exec("UPDATE server_desired_config SET filter_gate_ipv6 = '::192.0.2.7' WHERE server_id = $1", f.ids["mail-one"])
	f.exec("UPDATE desired_state_head SET data_revision = data_revision + 1")
	pub := f.publish()
	p, _ := f.filter(pub)
	if got, want := f.signs(p), []string{"example.info/now", "example.org/one"}; !slices.Equal(got, want) {
		t.Errorf("the bundle signs %v, want %v", got, want)
	}
	id := map[string]int64{}
	for _, d := range p.Domains {
		id[d.Name] = d.ID
	}
	want := FilterPayload{
		GateName: "mail-one.filter.nuntius.internal", MailName: "mail.example.org",
		Domains:         []FilterDomain{{id["example.org"], "example.org", true, true}, {id["example.net"], "example.net", true, false}},
		AliasDomains:    []FilterAliasDomain{{"example.info", id["example.org"], true, true}},
		ExternalAliases: []ExternalAlias{{id["example.org"], "away"}, {id["example.org"], "team"}},
		TrustedSenders:  []TrustedSender{{id["example.org"], "192.0.2.0/24"}, {id["example.net"], "::c000:200/120"}},
		Certificates:    []Certificate{}, Trust: p.Trust,
	}
	p.DKIMKeys = nil // compared above; a failure must not print them
	if !reflect.DeepEqual(p, want) {
		t.Errorf("filter payload\n%+v\nwant\n%+v", p, want)
	}
	if len(p.Trust) != 1 || p.Trust[0].Anchor != "service" {
		t.Errorf("the filter trusts %d anchors, want only service", len(p.Trust))
	}

	e := f.edge(pub, "mail-two")
	ip4, ip6, seven := "10.20.0.12", "::c000:207", 7
	alias := map[string]int64{}
	for _, a := range e.Aliases {
		alias[*a.LocalPart] = a.ID
	}
	if want := []edgereplica.ExternalTarget{{AliasID: alias["team"], Address: "a+b@outside.example"}, {AliasID: alias["team"], Address: "b@outside.example"}, {AliasID: alias["away"], Address: "a@outside.example"}, {AliasID: alias["off"], Address: "c@outside.example"}}; !reflect.DeepEqual(e.ExternalTargets, want) {
		t.Errorf("outside targets %+v, want %+v", e.ExternalTargets, want)
	}
	if want := []edgereplica.MailboxLimit{{MailboxID: e.Mailboxes[1].ID, Hour: &seven}}; !reflect.DeepEqual(e.MailboxLimits, want) {
		t.Errorf("limits of mailboxes %+v, want %+v", e.MailboxLimits, want)
	}
	if want := []edgereplica.Filter{{ServerID: f.ids["mail-one"], GateName: "mail-one.filter.nuntius.internal", GateIPv4: &ip4, GateIPv6: &ip6}}; !reflect.DeepEqual(e.Filters, want) {
		t.Errorf("filters %+v, want %+v", e.Filters, want)
	}
	if e.SendingLimits != (edgereplica.SendingLimits{MailboxHour: 200, MailboxDay: 1000, EdgeHour: 7}) || e.MailName != "mail.example.org" || !slices.Equal(e.BanExempt, []string{"203.0.113.0/24", "::c000:200/120"}) {
		t.Errorf("limits %+v, mail name %q, never banned %v", e.SendingLimits, e.MailName, e.BanExempt)
	}
	if !e.Domains[0].Sending || e.Domains[1].Sending || !e.AliasDomains[0].Sending {
		t.Errorf("sending: domains %+v, alias domains %+v", e.Domains, e.AliasDomains)
	}

	// After a change of the SRS key the edges have both, the new one first.
	srs := func(p edgereplica.Payload) []string { return p.Role.SRSKeys }
	before := srs(e)
	filterMust(t, secrets.RotateSRSKey(context.Background(), f.st, f.cfg, false, time.Now().Add(store.SRSKeep+time.Hour)))
	after := srs(f.edge(f.publish(), "mail-two"))
	if len(before) != 1 || len(after) != 2 || after[1] != before[0] || after[0] == before[0] {
		t.Errorf("%d SRS keys before the change and %d after it, the old one second: %v", len(before), len(after), len(after) == 2 && len(before) == 1 && after[1] == before[0])
	}
}

// The private keys are only in the bundle of the server with the role filter. The
// database, the log and the bundles of all others hold none in clear.
func TestDKIMKeysGoOnlyToTheFilter(t *testing.T) {
	f := newSendingFixture(t)
	pub := f.publish()
	for name, id := range f.ids {
		for _, kind := range []string{"agent", "edge", "edge-dovecot", "store", "filter"} {
			raw, err := pub.Bundle(kind, id, f.p.Keyring, f.now)
			if kind == "filter" && name == "mail-two" {
				if !errors.Is(err, ErrConfiguration) || len(raw) != 0 {
					t.Errorf("mail-two without the role gets the filter's bundle: %d bytes, %v", len(raw), err)
				}
				continue
			}
			filterMust(t, err)
			for key, der := range f.keys {
				active := key == "example.org/one" || key == "example.info/now"
				if got, want := hasKey(strings.ReplaceAll(string(raw), `\n`, "\n"), der), kind == "filter" && active; got != want {
					t.Errorf("%s of %s holds the key %s: %v, want %v", kind, name, key, got, want)
				}
			}
			if kind != "edge" && bytes.Contains(raw, []byte(f.edge(pub, "mail-two").Role.SRSKeys[0])) {
				t.Errorf("%s of %s holds the SRS key", kind, name)
			}
		}
	}
	var source string
	filterMust(t, f.sql.QueryRow(context.Background(), "SELECT convert_from(source,'UTF8') || convert_from(public_material,'UTF8') FROM desired_state_publication").Scan(&source))
	if !strings.Contains(source, `"dkim/`) {
		t.Error("the stored publication has no sealed keys")
	}
	srs, err := base64.RawURLEncoding.DecodeString(f.edge(pub, "mail-two").Role.SRSKeys[0])
	filterMust(t, err)
	for key, der := range f.keys {
		if hasKey(source, der) || hasKey(f.log.String(), der) {
			t.Errorf("the stored publication or the log holds %s in clear", key)
		}
	}
	if hasKey(source, srs) {
		t.Error("the stored publication holds the SRS key in clear")
	}
}

// A bundle of the filter that cannot be built stops only that filter, and control
// names the server. That of an edge stops the publication, as before.
func TestPublicationChecksTheFilter(t *testing.T) {
	f := newSendingFixture(t)
	broken := ""
	f.p.project = func(pub *Publication, kind string, server int64, kr *secrets.Keyring, at time.Time) ([]byte, error) {
		if kind == broken {
			return nil, ErrInvalid
		}
		return pub.Bundle(kind, server, kr, at)
	}
	for _, broken = range []string{"edge", KindEdgeGate} {
		if wrote, err := f.p.Publish(context.Background(), f.now); wrote || !errors.Is(err, ErrInvalid) {
			t.Errorf("a broken bundle %s: wrote=%v err=%v", broken, wrote, err)
		}
	}
	if f.log.Len() != 0 {
		t.Errorf("log before the filter: %s", f.log)
	}
	broken = "filter"
	pub := f.publish()
	if log := f.log.String(); strings.Count(log, "\n") != 1 || !strings.Contains(log, "level=ERROR") || !strings.Contains(log, "server=mail-one") {
		t.Errorf("log %q, want one ERROR with the server", log)
	}
	f.edge(pub, "mail-two")
	p, raw := f.filter(pub)
	der, err := base64.StdEncoding.DecodeString(p.Trust[0].CRLDER)
	filterMust(t, err)
	filterMust(t, verifyProjectionTrust("filter", raw, pub.Generation, []store.CRLRow{{Anchor: "service", DER: der}}, f.p.Keyring))
	if err := verifyProjectionTrust("filter", raw, pub.Generation, []store.CRLRow{{Anchor: "service", DER: der[1:]}}, f.p.Keyring); !errors.Is(err, ErrInvalid) {
		t.Errorf("another list of the anchor: %v", err)
	}
}

// An old key that is active again is in the next bundle, the other one is not.
func TestOldKeyComesBack(t *testing.T) {
	f := newSendingFixture(t)
	f.publish()
	_, err := f.st.ActivateDKIMKey(context.Background(), "example.info", "before", f.now)
	filterMust(t, err)
	p, _ := f.filter(f.publish())
	if got, want := f.signs(p), []string{"example.info/before", "example.org/one"}; !slices.Equal(got, want) {
		t.Errorf("the bundle signs %v, want %v", got, want)
	}
}

// A key that does not open stops only the mail that needs it.
func TestBrokenMailKeyStopsNoPublication(t *testing.T) {
	f := newSendingFixture(t)
	f.exec("UPDATE control_secrets SET sealed = set_byte(sealed, 40, get_byte(sealed, 40) # 1) WHERE name = 'srs' OR name = (SELECT secret_name FROM dkim_keys WHERE selector = 'one')")
	pub := f.publish()
	p, _ := f.filter(pub)
	if got, want := f.signs(p), []string{"example.info/now"}; !slices.Equal(got, want) {
		t.Errorf("the bundle signs %v, want %v", got, want)
	}
	if n := len(f.edge(pub, "mail-one").Role.SRSKeys); n != 0 {
		t.Errorf("%d SRS keys, want none", n)
	}
	log := f.log.String()
	for _, want := range []string{"level=ERROR", "domain=example.org selector=one key=dkim/", "key=srs version=1"} {
		if !strings.Contains(log, want) {
			t.Errorf("the log lacks %q:\n%s", want, log)
		}
	}
	for key, der := range f.keys {
		if hasKey(log, der) {
			t.Errorf("the log holds %s", key)
		}
	}
}

// 0.2.0 had no limit for servers with the role filter: an edge gets the first
// eight that have joined, and the publication goes on.
func TestMoreFilterServersThanAnEdgeUses(t *testing.T) {
	f := newSendingFixture(t)
	f.exec("INSERT INTO servers (name, roles, joined_at, removed_at) VALUES ('waiting','{filter}',NULL,NULL), ('gone','{filter}',now(),now())")
	f.exec("INSERT INTO servers (name, roles, joined_at) SELECT 'filter-'||n, '{filter}', now() FROM generate_series(1,8) n")
	filters := func() (out []string) {
		for _, x := range f.edge(f.publish(), "mail-two").Filters {
			name, _, _ := strings.Cut(x.GateName, ".")
			out = append(out, name)
		}
		return out
	}
	if got, want := filters(), []string{"mail-one", "filter-1", "filter-2", "filter-3", "filter-4", "filter-5", "filter-6", "filter-7"}; !slices.Equal(got, want) {
		t.Errorf("filters %v, want %v", got, want)
	}
	if !strings.Contains(f.log.String(), "level=WARN") || !strings.Contains(f.log.String(), "servers=9 used=8") {
		t.Errorf("no warning about the ninth server: %s", f.log)
	}
	f.log.Reset()
	f.exec("UPDATE servers SET removed_at = now() WHERE name = 'filter-1'")
	f.exec("UPDATE desired_state_head SET data_revision = data_revision + 1")
	if got := filters(); len(got) != 8 || got[7] != "filter-8" || f.log.Len() != 0 {
		t.Errorf("filters %v, log %q, want filter-8 and no warning", got, f.log)
	}
}

// The publication of 0.2.0 has nothing for sending, version 2 no bundle edge-gate:
// neither is served, and both are replaced at once by a new generation.
func TestPublicationOfAnOldVersionIsReplaced(t *testing.T) {
	f := newSendingFixture(t)
	first := f.publish()
	if wrote, err := f.p.Publish(context.Background(), f.now); err != nil || wrote {
		t.Fatalf("a current publication: wrote=%v err=%v", wrote, err)
	}
	for i := int64(1); i <= 2; i++ {
		f.exec("UPDATE desired_state_publication SET schema_version = $1", i)
		if _, err := f.p.Current(context.Background()); err == nil {
			t.Errorf("a publication of version %d is served", i)
		}
		if next := f.publish(); next.Generation != first.Generation+i {
			t.Errorf("generation %d after %d", next.Generation, first.Generation)
		}
	}
}

// The certificates for the role filter go into its bundle and not into the store's.
func TestFilterCertificates(t *testing.T) {
	f := newSendingFixture(t)
	ctx := context.Background()
	_, key := pkitest.CSR(t)
	_, err := pki.IssueForServer(ctx, f.st, f.p.Keyring, "mail-one", pki.PurposeGate, "store", key.Public(), f.now)
	filterMust(t, err)
	_, err = pki.IssueForServer(ctx, f.st, f.p.Keyring, "mail-one", pki.PurposeGate, "filter", key.Public(), f.now)
	filterMust(t, err)
	f.server("mail-three", []string{"store"}, 4)
	// Control does not issue this one before pklnx/nuntius#167.
	client, err := pki.ClientLeaf(pki.PurposeFilter, f.ids["mail-one"])
	filterMust(t, err)
	c, err := pki.Issue(f.p.Keyring.Anchor(pki.AnchorService), client, key.Public(), f.now)
	filterMust(t, err)
	spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	filterMust(t, f.st.PKIWrite(ctx, "fixture.certificate", func(ctx context.Context, tx *store.PKITx) (string, map[string]any, error) {
		return "mail-one", nil, tx.InsertCertificate(ctx, store.CertificateRow{Serial: c.SerialNumber.Bytes(), Anchor: "service", ServerID: f.ids["mail-one"], Purpose: "filter", SPKISHA256: spki[:], NotBefore: c.NotBefore, NotAfter: c.NotAfter, DER: c.Raw})
	}))
	pub := f.publish()
	if _, err := pub.Bundle(KindEdgeGate, f.ids["mail-three"], f.p.Keyring, f.now); !errors.Is(err, ErrConfiguration) {
		t.Errorf("the bundle edge-gate for a server without the role edge: %v", err)
	}
	p, raw := f.filter(pub)
	name := func(c Certificate) string {
		der, _ := base64.StdEncoding.DecodeString(c.LeafDER)
		leaf, err := x509.ParseCertificate(der)
		filterMust(t, err)
		return c.Purpose + "/" + c.Role + " " + strings.Join(leaf.DNSNames, ",")
	}
	var got []string
	for _, c := range p.Certificates {
		got = append(got, name(c))
	}
	if want := []string{"filter/filter ", "gate/filter mail-one.filter.nuntius.internal"}; !slices.Equal(got, want) {
		t.Errorf("certificates of the filter %q, want %q", got, want)
	}
	stored, err := pub.Bundle("store", f.ids["mail-one"], f.p.Keyring, f.now)
	filterMust(t, err)
	var e StoreEnvelope
	var s StorePayload
	filterMust(t, json.Unmarshal(stored, &e))
	filterMust(t, json.Unmarshal(e.Payload, &s))
	if len(s.Certificates) != 1 || name(s.Certificates[0]) != "gate/store mail-one.store.nuntius.internal" {
		t.Errorf("certificates of the store: %d", len(s.Certificates))
	}
	// The two certificates cannot stand for each other.
	swapped := changeFilter(t, raw, func(p *FilterPayload) {
		p.Certificates[0].LeafDER, p.Certificates[1].LeafDER = p.Certificates[1].LeafDER, p.Certificates[0].LeafDER
	})
	if _, err := DecodeFilter(swapped, pub.DeploymentID, f.ids["mail-one"], pub.Generation, f.now); err == nil {
		t.Error("a client certificate passes as that of the gate")
	}
}

// changeFilter is the bundle raw with a changed payload and matching sums.
func changeFilter(t *testing.T, raw []byte, change func(*FilterPayload)) []byte {
	t.Helper()
	var e FilterEnvelope
	var p FilterPayload
	filterMust(t, json.Unmarshal(raw, &e))
	filterMust(t, json.Unmarshal(e.Payload, &p))
	change(&p)
	payload, err := json.Marshal(p)
	filterMust(t, err)
	return sealFilter(t, e, p, payload)
}

func sealFilter(t *testing.T, e FilterEnvelope, p FilterPayload, payload []byte) []byte {
	t.Helper()
	entries := e.Counts.CRLEntries
	e.Payload, e.PayloadBytes, e.PayloadSHA256, e.Counts = payload, len(payload), digest(payload), p.counts(entries)
	out, err := json.Marshal(e)
	filterMust(t, err)
	return out
}

func TestFilterFormIsClosed(t *testing.T) {
	f := newSendingFixture(t)
	pub := f.publish()
	p, raw := f.filter(pub)
	decode := func(raw []byte) error {
		_, err := DecodeFilter(raw, pub.DeploymentID, f.ids["mail-one"], pub.Generation, f.now)
		return err
	}
	pemOf := func(key any) string {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		filterMust(t, err)
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	small, err := rsa.GenerateKey(rand.Reader, 3072)
	filterMust(t, err)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	filterMust(t, err)
	longKeys := func(p *FilterPayload) {
		first := p.DKIMKeys[0]
		p.Domains, p.DKIMKeys = p.Domains[:1], nil
		p.AliasDomains, p.TrustedSenders = nil, []TrustedSender{}
		for n := range store.MaxDKIMKeys + 1 {
			name := fmt.Sprintf("d%03d.example", n)
			p.AliasDomains = append(p.AliasDomains, FilterAliasDomain{name, p.Domains[0].ID, true, true})
			p.DKIMKeys = append(p.DKIMKeys, DKIMKey{name, first.Selector, first.PrivateKey})
		}
	}
	for name, tc := range map[string]struct {
		change func(*FilterPayload)
		ok     bool
	}{
		"unchanged":                  {func(*FilterPayload) {}, true},
		"no mail name yet":           {func(p *FilterPayload) { p.MailName = "" }, true},
		"no keys":                    {func(p *FilterPayload) { p.DKIMKeys = []DKIMKey{} }, true},
		"gate name of a store":       {func(p *FilterPayload) { p.GateName = "mail-one.store.nuntius.internal" }, false},
		"gate name without a server": {func(p *FilterPayload) { p.GateName = ".filter.nuntius.internal" }, false},
		"mail name with one label":   {func(p *FilterPayload) { p.MailName = "mail" }, false},
		"domains not sorted":         {func(p *FilterPayload) { slices.Reverse(p.Domains) }, false},
		"domain id 0":                {func(p *FilterPayload) { p.Domains[0].ID = 0 }, false},
		"domain name twice":          {func(p *FilterPayload) { p.Domains[1].Name = p.Domains[0].Name }, false},
		"domain name in capitals":    {func(p *FilterPayload) { p.Domains[1].Name = "Example.net" }, false},
		"alias domain is a domain":   {func(p *FilterPayload) { p.AliasDomains[0].Name = "example.net" }, false},
		"alias domain of nobody":     {func(p *FilterPayload) { p.AliasDomains[0].DomainID = 99 }, false},
		"alias domains not sorted": {func(p *FilterPayload) {
			p.AliasDomains = append(p.AliasDomains, FilterAliasDomain{"a.example", p.Domains[0].ID, true, false})
		}, false},
		"key of an unknown name":         {func(p *FilterPayload) { p.DKIMKeys[0].Domain = "example.com" }, false},
		"two keys of a name":             {func(p *FilterPayload) { p.DKIMKeys[1].Domain = p.DKIMKeys[0].Domain }, false},
		"keys not sorted":                {func(p *FilterPayload) { slices.Reverse(p.DKIMKeys) }, false},
		"selector with a dot":            {func(p *FilterPayload) { p.DKIMKeys[0].Selector = "a.b" }, false},
		"selector with 64 characters":    {func(p *FilterPayload) { p.DKIMKeys[0].Selector = strings.Repeat("a", 64) }, false},
		"selector with 63 characters":    {func(p *FilterPayload) { p.DKIMKeys[0].Selector = strings.Repeat("a", 63) }, true},
		"no key":                         {func(p *FilterPayload) { p.DKIMKeys[0].PrivateKey = "" }, false},
		"text before the key":            {func(p *FilterPayload) { p.DKIMKeys[0].PrivateKey = "x\n" + p.DKIMKeys[0].PrivateKey }, false},
		"text after the key":             {func(p *FilterPayload) { p.DKIMKeys[0].PrivateKey += "\n" }, false},
		"RSA key with 3072 bits":         {func(p *FilterPayload) { p.DKIMKeys[0].PrivateKey = pemOf(small) }, false},
		"EC key":                         {func(p *FilterPayload) { p.DKIMKeys[0].PrivateKey = pemOf(ec) }, false},
		"129 keys":                       {longKeys, false},
		"128 keys":                       {func(p *FilterPayload) { longKeys(p); p.DKIMKeys = p.DKIMKeys[1:] }, true},
		"outside alias of nobody":        {func(p *FilterPayload) { p.ExternalAliases[0].DomainID = 99 }, false},
		"outside alias twice":            {func(p *FilterPayload) { p.ExternalAliases[1] = p.ExternalAliases[0] }, false},
		"outside catch-all":              {func(p *FilterPayload) { p.ExternalAliases[0].LocalPart = "" }, false},
		"outside alias with a plus":      {func(p *FilterPayload) { p.ExternalAliases[0].LocalPart = "a+b" }, false},
		"trusted network twice":          {func(p *FilterPayload) { p.TrustedSenders[1] = p.TrustedSenders[0] }, false},
		"trusted network too large":      {func(p *FilterPayload) { p.TrustedSenders[0].Network = "10.0.0.0/15" }, false},
		"trusted IPv6 network too large": {func(p *FilterPayload) { p.TrustedSenders[1].Network = "2001:db8::/31" }, false},
		"trusted network with host bits": {func(p *FilterPayload) { p.TrustedSenders[0].Network = "192.0.2.1/24" }, false},
		"trusted sender of nobody":       {func(p *FilterPayload) { p.TrustedSenders[0].DomainID = 99 }, false},
		"no trust":                       {func(p *FilterPayload) { p.Trust = []Trust{} }, false},
		"another anchor":                 {func(p *FilterPayload) { p.Trust[0].Anchor = "agent" }, false},
	} {
		if err := decode(changeFilter(t, raw, tc.change)); (err == nil) != tc.ok {
			t.Errorf("%s: %v, want accepted: %v", name, err, tc.ok)
		}
	}

	// Every field of the payload must be there, once and with its type.
	var e FilterEnvelope
	filterMust(t, json.Unmarshal(raw, &e))
	type object = map[string]json.RawMessage
	var whole object
	filterMust(t, json.Unmarshal(e.Payload, &whole))
	marshal := func(v any) json.RawMessage {
		out, err := json.Marshal(v)
		filterMust(t, err)
		return out
	}
	// each edits the payload itself for "", or the first row of a list.
	each := func(list string, edit func(object) json.RawMessage) error {
		if list == "" {
			return decode(sealFilter(t, e, p, edit(maps.Clone(whole))))
		}
		var rows []json.RawMessage
		filterMust(t, json.Unmarshal(whole[list], &rows))
		var row object
		filterMust(t, json.Unmarshal(rows[0], &row))
		rows[0] = edit(row)
		changed := maps.Clone(whole)
		changed[list] = marshal(rows)
		return decode(sealFilter(t, e, p, marshal(changed)))
	}
	for list, typ := range map[string]reflect.Type{"": reflect.TypeFor[FilterPayload](), "domains": reflect.TypeFor[FilterDomain](), "alias_domains": reflect.TypeFor[FilterAliasDomain](),
		"dkim_keys": reflect.TypeFor[DKIMKey](), "external_aliases": reflect.TypeFor[ExternalAlias](), "trusted_senders": reflect.TypeFor[TrustedSender]()} {
		if err := each(list, func(o object) json.RawMessage { return marshal(o) }); err != nil {
			t.Errorf("%s without a change: %v", typ.Name(), err)
		}
		if each(list, func(o object) json.RawMessage { o["more"] = json.RawMessage("1"); return marshal(o) }) == nil {
			t.Errorf("accepted: %s with an unknown field", typ.Name())
		}
		for n := range typ.NumField() {
			field := typ.Field(n).Tag.Get("json")
			for what, edit := range map[string]func(object) json.RawMessage{
				"without":       func(o object) json.RawMessage { delete(o, field); return marshal(o) },
				"with null for": func(o object) json.RawMessage { o[field] = json.RawMessage("null"); return marshal(o) },
				"with two times": func(o object) json.RawMessage {
					return append([]byte(`{"`+field+`":`+string(o[field])+`,`), marshal(o)[1:]...)
				},
			} {
				if each(list, edit) == nil {
					t.Errorf("accepted: %s %s %s", typ.Name(), what, field)
				}
			}
		}
	}
	// The envelope names one server, one generation and one installation.
	for name, change := range map[string]func(*FilterEnvelope){
		"version": func(e *FilterEnvelope) { e.Version = 2 }, "deployment": func(e *FilterEnvelope) { e.DeploymentID = strings.Repeat("0", 32) },
		"server": func(e *FilterEnvelope) { e.ServerID++ }, "generation": func(e *FilterEnvelope) { e.Generation++ },
		"bytes": func(e *FilterEnvelope) { e.PayloadBytes++ }, "digest": func(e *FilterEnvelope) { e.PayloadSHA256 = strings.Repeat("0", 64) },
		"counts": func(e *FilterEnvelope) { e.Counts.DKIMKeys-- },
	} {
		other := e
		change(&other)
		out, err := json.Marshal(other)
		filterMust(t, err)
		if decode(out) == nil {
			t.Errorf("accepted: another %s", name)
		}
	}
	full := append(bytes.Clone(raw), bytes.Repeat([]byte{' '}, MaxFilterBytes-len(raw))...)
	if err := decode(full); err != nil {
		t.Errorf("8 MiB: %v", err)
	}
	if decode(append(full, ' ')) == nil {
		t.Error("accepted: more than 8 MiB")
	}
}

// A publication that control stored before it knew the networks that are never
// banned counts as one without any.
func TestStoredSourceWithoutBanAllowed(t *testing.T) {
	f := newSendingFixture(t)
	f.publish()
	f.exec("UPDATE desired_state_publication SET source = convert_to((convert_from(source, 'UTF8')::jsonb - 'ban_allowed')::text, 'UTF8')")
	raw, err := f.st.DesiredPublication(context.Background())
	filterMust(t, err)
	if bytes.Contains(raw.Source, []byte("ban_allowed")) {
		t.Fatal("the source still has the field")
	}
	pub, err := FromStored(raw, f.p.Keyring, f.now)
	filterMust(t, err)
	if e := f.edge(pub, "mail-two"); e.BanExempt == nil || len(e.BanExempt) != 0 {
		t.Errorf("never banned: %#v, want an empty list", e.BanExempt)
	}
}
