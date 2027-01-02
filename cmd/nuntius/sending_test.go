package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/config"
	"github.com/pklnx/nuntius/internal/desiredstate"
	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/secrets"
	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
)

// newSendingCLI is a database with the data of seedCLI and control's secrets.
func newSendingCLI(t *testing.T) *cliDB {
	t.Helper()
	c := newCLIDB(t)
	seedCLI(t, c)
	kek := filepath.Join(t.TempDir(), "kek")
	t.Setenv(config.EnvKEKFile, kek)
	if _, err := secrets.Bootstrap(context.Background(), c.st, secrets.Config{KEKFile: kek}); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *cliDB) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := c.conn.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// wantRecord is the DNS record of the domain's key, made from the stored public
// part without the command's code. The value has 410 characters.
func (c *cliDB) wantRecord(t *testing.T, domain, selector string) string {
	t.Helper()
	d, err := c.st.SendingDomain(context.Background(), domain)
	if err != nil {
		t.Fatal(err)
	}
	k := d.Key(selector)
	if k == nil {
		t.Fatalf("%s has no key %s", domain, selector)
	}
	v := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(k.Public)
	if len(v) != 410 {
		t.Fatalf("the value has %d characters, want 410", len(v))
	}
	return fmt.Sprintf("%s._domainkey.%s. IN TXT \"%s\" \"%s\"\n", selector, domain, v[:255], v[255:])
}

// warned runs args and wants exit 0, want on stdout and warning on stderr.
func (c *cliDB) warned(t *testing.T, want, warning string, args ...string) {
	t.Helper()
	code, out, stderr, msg := c.run(t, "", nil, args...)
	if code != 0 || out != want || stderr != warning {
		t.Errorf("%v: exit %d, error %q\nstdout: %s\nstderr: %s\nwant exit 0\nstdout: %s\nstderr: %s", args, code, msg, out, stderr, want, warning)
	}
}

// The way from no key to a domain that sends, a change of the key and its undoing,
// with every text. The texts are checked in full, so no output holds more than the
// public part.
func TestDKIMCommands(t *testing.T) {
	c := newSendingCLI(t)
	for _, domain := range []string{"example.org", "example.info"} {
		add := func(selector string) {
			t.Helper()
			code, out, stderr, msg := c.run(t, "", nil, "dkim", "add", strings.ToUpper(domain), "--selector", selector)
			want := fmt.Sprintf("key %[1]s made for %[2]s. Publish this record, wait until it is visible, then run: nuntius dkim activate %[2]s --selector %[1]s\n\n%[3]s",
				selector, domain, c.wantRecord(t, domain, selector))
			if code != 0 || out != want || stderr != "" {
				t.Errorf("dkim add: exit %d, %q, stderr %q\n%s\nwant:\n%s", code, msg, stderr, out, want)
			}
		}
		noKey := domain + " has no active DKIM key: run nuntius dkim add, publish the record and run nuntius dkim activate first"
		c.ok(t, domain+" has no DKIM key: run nuntius dkim add "+domain+"\n", "", "dkim", "show", domain)
		c.fail(t, exitFailed, noKey, "", "domain", "sending", "on", domain)
		add("one")
		c.fail(t, exitExists, domain+" already has a key one: choose another name with --selector", "", "dkim", "add", domain, "--selector", "one")
		c.fail(t, exitFailed, domain+" already has the new key one", "", "dkim", "add", domain, "--selector", "two")
		c.fail(t, exitFailed, noKey, "", "domain", "sending", "on", domain)
		c.ok(t, domain+" now signs with one.\nSending is still off. Next: nuntius domain sending on "+domain+"\n", "", "dkim", "activate", domain, "--selector", "one")
		c.ok(t, "sending is on for "+domain+"\n", "", "domain", "sending", "on", domain)
		list := "DOMAIN       GROUP  ACTIVE  SENDING\nexample.com  other  true    off\nexample.net  acme   true    off\nexample.org  acme   true    "
		c.ok(t, list+map[string]string{"example.org": "on", "example.info": "off"}[domain]+"\n", "", "domain", "list") // example.info is an alias domain
		c.ok(t, domain+" already signs with one: nothing changed.\n", "", "dkim", "activate", domain, "--selector", "one")
		add("two")
		c.ok(t, domain+" now signs with two. Keep the DNS record of one for 14 days, then run: nuntius dkim retire "+domain+" --selector one\n"+
			"To go back before that: nuntius dkim activate "+domain+" --selector one\n", "", "dkim", "activate", domain, "--selector", "two")
		today := time.Now().UTC().Format(time.DateOnly)
		c.fail(t, exitFailed, "one was in use until "+today, "", "dkim", "retire", domain, "--selector", "one")
		c.ok(t, domain+" now signs with one. Keep the DNS record of two for 14 days, then run: nuntius dkim retire "+domain+" --selector two\n"+
			"To go back before that: nuntius dkim activate "+domain+" --selector two\n"+
			"one is an older key: this record must still be published, or receivers do not accept the signature:\n\n"+c.wantRecord(t, domain, "one"), "",
			"dkim", "activate", domain, "--selector", "one")

		code, out, _, msg := c.run(t, "", nil, "dkim", "show", domain)
		table, records, _ := strings.Cut(out, "\n\n")
		lines := strings.Split(table, "\n")
		d, err := c.st.SendingDomain(context.Background(), domain)
		if err != nil {
			t.Fatal(err)
		}
		key := func(selector string) string { return store.DKIMSecretName(d.Key(selector).ID) }
		if code != 0 || len(lines) != 3 || strings.Join(strings.Fields(lines[0]), " ") != "SELECTOR STATE KEY MADE ACTIVE SINCE REPLACED" ||
			strings.Join(strings.Fields(lines[1])[:3], " ") != "one active "+key("one") || strings.Join(strings.Fields(lines[2])[:3], " ") != "two old "+key("two") ||
			records != c.wantRecord(t, domain, "one")+c.wantRecord(t, domain, "two") {
			t.Errorf("dkim show: exit %d, %q\n%s", code, msg, out)
		}

		c.fail(t, exitFailed, "one is the key in use: activate another one or switch sending off first", "", "dkim", "retire", domain, "--selector", "one", "--now")
		c.ok(t, "key two of "+domain+" deleted. Now remove its DNS record two._domainkey."+domain+"\n", "", "dkim", "retire", domain, "--selector", "two", "--now")
		c.ok(t, "sending is off for "+domain+"\n", "", "domain", "sending", "off", domain)
		c.ok(t, "key one of "+domain+" deleted. Mail signed with it can still be on its way: remove its DNS record one._domainkey."+domain+" after 14 days\n", "", "dkim", "retire", domain, "--selector", "one")
		c.fail(t, exitFailed, "one of "+domain, "", "dkim", "retire", domain, "--selector", "one")
	}

	before := time.Now().UTC().Format("20060102")
	code, out, _, msg := c.run(t, "", nil, "dkim", "add", "example.org")
	after := time.Now().UTC().Format("20060102")
	if code != 0 || (!strings.HasPrefix(out, "key n"+before+" made for example.org.") && !strings.HasPrefix(out, "key n"+after+" made for example.org.")) {
		t.Errorf("the default selector: exit %d, %q\n%s", code, msg, out)
	}

	for _, args := range [][]string{
		{"dkim", "add", "example"}, {"dkim", "add", "example.org", "--selector", "a.b"}, {"dkim", "add", "example.org", "--selector", ""},
		{"dkim", "activate", "example.org"}, {"dkim", "retire", "example.org"}, {"dkim", "show"},
		{"domain", "sending", "example.org", "on"}, {"domain", "sending", "yes", "example.org"},
	} {
		c.fail(t, exitUsage, "", "", args...)
	}
	c.fail(t, exitFailed, "nowhere.example", "", "dkim", "add", "nowhere.example")
	// Without the KEK there is no key, and the text says why.
	t.Setenv(config.EnvKEKFile, filepath.Join(t.TempDir(), "kek"))
	c.fail(t, exitFailed, "KEK", "", "dkim", "add", "example.net")
}

func TestDomainDNSCommand(t *testing.T) {
	ctx := context.Background()
	c := newSendingCLI(t)
	c.fail(t, exitFailed, "the mail name is not known: set NUNTIUS_HOSTNAME in .env and start nuntius again", "", "domain", "dns", "example.org")
	setName := func(name string) {
		t.Helper()
		if _, err := c.st.SetMailName(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	setName("mail.example.org")
	server := func(name string) string {
		return "; The mail server, once for all domains. Its name needs the A and AAAA records of the server,\n" +
			"; and the reverse name of these addresses (set at the server's provider) must be " + name + ".\n"
	}
	for _, domain := range []string{"example.org", "example.info"} {
		head := domain + ". IN MX 10 mail.example.org.\n" +
			"; If " + domain + " has an SPF record already, join the two: only one is allowed.\n" +
			domain + ". IN TXT \"v=spf1 mx ~all\"\n"
		tail := "_dmarc." + domain + ". IN TXT \"v=DMARC1; p=none\"\n" + server("mail.example.org") + "mail.example.org. IN TXT \"v=spf1 a -all\"\n"
		c.ok(t, head+"; No DKIM key yet: run nuntius dkim add "+domain+"\n"+tail, "", "domain", "dns", domain)
		for _, selector := range []string{"a", "b", "c"} {
			if code, _, _, msg := c.run(t, "", nil, "dkim", "add", domain, "--selector", selector); code != 0 {
				t.Fatal(msg)
			}
			if selector != "c" {
				if code, _, _, msg := c.run(t, "", nil, "dkim", "activate", domain, "--selector", selector); code != 0 {
					t.Fatal(msg)
				}
			}
		}
		// The new key, the one in use and the old one.
		c.ok(t, head+c.wantRecord(t, domain, "c")+c.wantRecord(t, domain, "b")+c.wantRecord(t, domain, "a")+tail, "", "domain", "dns", domain)
	}
	// A name has one SPF record, also when the domain is the mail server's name.
	setName("example.net")
	c.ok(t, "example.net. IN MX 10 example.net.\n"+
		"; If example.net has an SPF record already, join the two: only one is allowed.\n"+
		"example.net. IN TXT \"v=spf1 mx ~all\"\n"+
		"; No DKIM key yet: run nuntius dkim add example.net\n"+
		"_dmarc.example.net. IN TXT \"v=DMARC1; p=none\"\n"+server("example.net"), "", "domain", "dns", "example.net")
	c.fail(t, exitFailed, "nowhere.example", "", "domain", "dns", "nowhere.example")
}

func TestSendingOffNamesWaitingAliases(t *testing.T) {
	c := newSendingCLI(t)
	outside := func(local string) {
		t.Helper()
		c.ok(t, "mailbox "+local+"@example.org added on store store-a\n", hashSSHA512, "mailbox", "add", local+"@example.org", "--quota", "1", "--store", "store-a", "--password-hash-stdin")
		if code, _, _, msg := c.run(t, "", nil, "alias", "add", "to-"+local+"@example.org", "--target", local+"@example.org"); code != 0 {
			t.Fatal(msg)
		}
		c.exec(t, "INSERT INTO alias_external_targets (alias_id, address) SELECT id, 'a@b.example' FROM aliases WHERE local_part = $1", "to-"+local)
	}
	outside("ann")
	c.warned(t, "sending is off for example.org\n", "1 alias of example.org leads outside: its mail waits until sending is on again\n", "domain", "sending", "off", "example.org")
	outside("ben")
	c.warned(t, "sending is off for example.org\n", "2 aliases of example.org lead outside: their mail waits until sending is on again\n", "domain", "sending", "off", "example.org")
	c.warned(t, "sending is off for example.net\n", "", "domain", "sending", "off", "example.net")
	c.fail(t, exitFailed, "aliases lead to outside addresses at b.example: remove these targets first", "", "domain", "add", "b.example", "--group", "acme")
}

func TestSendingLimitCommands(t *testing.T) {
	c := newCLIDB(t)
	seedCLI(t, c)
	for _, local := range []string{"alice", "bob"} {
		c.ok(t, "mailbox "+local+"@example.org added on store store-a\n", hashSSHA512, "mailbox", "add", local+"@example.org", "--quota", "1", "--store", "store-a", "--password-hash-stdin")
	}
	show := func(hour, day, edge, half int) string {
		return fmt.Sprintf("The limits count recipients: a mail to 20 people counts as 20.\n\nmailbox, in an hour: %d\nmailbox, in a day: %d\n"+
			"all mailboxes of one edge, in an hour: %d (one mailbox gets at most %d of them)\n", hour, day, edge, half)
	}
	updated := func(hour, day, edge int) string {
		return fmt.Sprintf("sending limits updated: %d recipients in an hour and %d in a day for a mailbox, %d in an hour for all mailboxes of one edge\n", hour, day, edge)
	}
	warning := func(who string, counts, limit, edge int) string {
		return fmt.Sprintf("warning: for %s %d recipients in an hour count, not %d: one mailbox gets at most half of the edge's hour limit (%d). To allow more: nuntius sending-limit set --edge-hour <number>\n", who, counts, limit, edge)
	}
	const alice, set = "alice@example.org", "mailbox alice@example.org updated\n"
	c.ok(t, show(200, 1000, 2000, 1000), "", "sending-limit", "show")

	// Exactly half counts in full; one more warns and is stored all the same.
	c.warned(t, set, "", "mailbox", "set", alice, "--limit-hour", "1000")
	c.warned(t, set, warning(alice, 1000, 1001, 2000), "mailbox", "set", alice, "--limit-hour", "1001", "--limit-day", "5000")
	c.warned(t, set, "", "mailbox", "set", alice, "--limit-day", "6000")
	c.ok(t, show(200, 1000, 2000, 1000)+"\nMAILBOX            HOUR  DAY\nalice@example.org  1001  6000\n", "", "sending-limit", "show")
	c.warned(t, updated(200, 1000, 2002), "", "sending-limit", "set", "--edge-hour", "2002")
	// A lower limit for the edge also concerns the default and the other mailboxes.
	c.warned(t, updated(200, 1000, 300), warning("a mailbox without a limit of its own", 150, 200, 300)+warning(alice, 150, 1001, 300), "sending-limit", "set", "--edge-hour", "300")
	c.warned(t, updated(150, 1000, 300), warning(alice, 150, 1001, 300), "sending-limit", "set", "--mailbox-hour", "150")
	c.warned(t, set, "", "mailbox", "set", alice, "--limit-hour", "default")
	c.warned(t, updated(151, 1000, 300), warning("a mailbox without a limit of its own", 150, 151, 300), "sending-limit", "set", "--mailbox-hour", "151")
	c.ok(t, show(151, 1000, 300, 150)+"\nMAILBOX            HOUR     DAY\nalice@example.org  default  6000\n", "", "sending-limit", "show")
	c.warned(t, set, "", "mailbox", "set", alice, "--limit-day", "default")
	c.ok(t, show(151, 1000, 300, 150), "", "sending-limit", "show")

	c.fail(t, exitFailed, "the hour limit of a mailbox would be 151 and its day limit 100", "", "sending-limit", "set", "--mailbox-day", "100")
	c.fail(t, exitUsage, "--limit-hour 5 is higher than --limit-day 4", "", "mailbox", "set", alice, "--limit-hour", "5", "--limit-day", "4")
	c.fail(t, exitUsage, "needs at least one of", "", "sending-limit", "set")
	for _, bad := range []string{"0", "-1", "100001", "", "1.5", "+7", "007", "default", "unlimited"} {
		c.fail(t, exitUsage, "from 1 to 100000", "", "sending-limit", "set", "--edge-hour", bad)
		if bad != "default" {
			c.fail(t, exitUsage, "want default, or a number of recipients from 1 to 100000", "", "mailbox", "set", alice, "--limit-hour", bad)
		}
	}

	// A long list of mailboxes is cut.
	c.exec(t, `INSERT INTO mailboxes (domain_id, local_part, password_hash, quota_bytes, store_id, limit_hour)
		SELECT domain_id, 'm'||n, password_hash, 0, store_id, 500 FROM mailboxes, generate_series(1, 12) n WHERE local_part = 'alice'`)
	_, _, stderr, _ := c.run(t, "", nil, "sending-limit", "set", "--mailbox-hour", "100")
	if n := strings.Count(stderr, "not 500"); n != 10 || !strings.HasSuffix(stderr, "warning: the same holds for 2 more mailboxes: see nuntius sending-limit show\n") {
		t.Errorf("%d of 12 mailboxes named:\n%s", n, stderr)
	}
	for flag, want := range map[string]string{"limit-hour": "recipients in an hour", "limit-day": "recipients in a day; a mail to 20 people counts as 20"} {
		if usage := newMailboxSetCmd(options{}).Flags().Lookup(flag).Usage; !strings.Contains(usage, want) {
			t.Errorf("the help of --%s is %q, want %q in it", flag, usage, want)
		}
	}
}

// Aliases that lead outside: the commands, every refusal, and the SRS key that the
// first one makes.
func TestOutsideTargetCommands(t *testing.T) {
	c := newSendingCLI(t)
	srsKeys := func(want int) {
		t.Helper()
		var n int
		if err := c.conn.QueryRow(context.Background(), "SELECT count(*) FROM control_secrets WHERE name = 'srs'").Scan(&n); err != nil || n != want {
			t.Errorf("%d SRS keys (%v), want %d", n, err, want)
		}
	}
	c.ok(t, "mailbox ann@example.org added on store store-a\n", hashSSHA512, "mailbox", "add", "ann@example.org", "--quota", "1", "--store", "store-a", "--password-hash-stdin")
	const off = "sending is off for example.org: an alias can lead outside only when it is on"
	c.fail(t, exitFailed, off, "", "alias", "add", "team@example.org", "--add-external", "a@outside.example")
	c.ok(t, "alias info@example.org added (1 targets)\n", "", "alias", "add", "info@example.org", "--target", "ann@example.org")
	c.fail(t, exitFailed, off, "", "alias", "set", "info@example.org", "--add-external", "a@outside.example")
	srsKeys(0)
	for _, args := range [][]string{{"dkim", "add", "example.org", "--selector", "one"}, {"dkim", "activate", "example.org", "--selector", "one"}, {"domain", "sending", "on", "example.org"}} {
		if code, _, _, msg := c.run(t, "", nil, args...); code != 0 {
			t.Fatal(msg)
		}
	}
	c.ok(t, "alias team@example.org added (1 targets)\n", "", "alias", "add", "team@example.org", "--add-external", "O'Neil+News@Outside.example")
	srsKeys(1)
	c.ok(t, "alias info@example.org updated\n", "", "alias", "set", "info@example.org", "--add-external", "b@outside.example", "--add-external", "a@outside.example")
	srsKeys(1)
	c.ok(t, "ALIAS             TARGETS                                              ACTIVE\n"+
		"info@example.org  ann@example.org,a@outside.example,b@outside.example  true\n"+
		"team@example.org  o'neil+news@outside.example                          true\n", "", "alias", "list")
	c.fail(t, exitExists, "alias info@example.org already leads to a@outside.example", "", "alias", "set", "info@example.org", "--add-external", "a@outside.example")
	c.ok(t, "alias info@example.org updated\n", "", "alias", "set", "info@example.org", "--remove-external", "A@outside.example", "--remove-target", "ann@example.org")
	c.fail(t, exitFailed, "outside target a@outside.example: not found", "", "alias", "set", "info@example.org", "--remove-external", "a@outside.example")
	c.fail(t, exitFailed, "rule alias_without_target", "", "alias", "set", "info@example.org", "--remove-external", "b@outside.example")

	c.fail(t, exitFailed, "a catch-all cannot lead outside", "", "alias", "add", "@example.org", "--target", "ann@example.org", "--add-external", "a@outside.example")
	c.fail(t, exitFailed, "x@example.net is in a domain of this installation: use --target", "", "alias", "add", "more@example.org", "--add-external", "x@example.net")
	c.fail(t, exitFailed, "x@example.info is in a domain of this installation: use --add-target", "", "alias", "set", "info@example.org", "--add-external", "x@example.info")
	c.exec(t, "UPDATE mail_settings SET mail_name = 'mail.example.org'")
	c.fail(t, exitFailed, "x@mail.example.org is at the mail name of this installation", "", "alias", "set", "info@example.org", "--add-external", "x@mail.example.org")
	c.fail(t, exitUsage, `invalid outside address "-x@outside.example"`, "", "alias", "set", "info@example.org", "--add-external=-x@outside.example")
	c.fail(t, exitUsage, `invalid outside address "outside.example"`, "", "alias", "add", "more@example.org", "--add-external", "outside.example")
	// Without the KEK the key cannot be sealed, and nothing is added.
	t.Setenv(config.EnvKEKFile, filepath.Join(t.TempDir(), "kek"))
	c.fail(t, exitFailed, "KEK", "", "alias", "add", "more@example.org", "--add-external", "a@outside.example")
}

// A change of who can log in names the servers that do not get it.
func TestOutdatedServerWarnings(t *testing.T) {
	c := newSendingCLI(t)
	c.ok(t, "mailbox ann@example.org added on store store-a\n", hashSSHA512, "mailbox", "add", "ann@example.org", "--quota", "1", "--store", "store-a", "--password-hash-stdin")
	const updated = "mailbox ann@example.org updated\n"
	lock := []string{"mailbox", "set", "ann@example.org", "--state", "disabled"}
	c.ok(t, updated, "", lock...)
	c.exec(t, "INSERT INTO servers (name, roles, joined_at, removed_at) VALUES ('mail-two','{edge}',now(),NULL), ('mail-three','{edge}',now(),NULL), ('waiting','{edge}',NULL,NULL), ('gone','{edge}',now(),now()), ('good','{edge}',now(),NULL)")
	c.exec(t, "INSERT INTO agent_release SELECT id, CASE name WHEN 'mail-three' THEN 'unknown' ELSE '0.2.0' END, name = 'good', now() FROM servers WHERE name IN ('mail-two','mail-three','waiting','gone','good')")
	const warning = "warning: mail-three runs an unknown release and does not get this change: update it now\n" +
		"warning: mail-two still runs 0.2.0 and does not get this change: update it now\n"
	c.warned(t, updated, warning, lock...)
	for _, flag := range []string{"--imap=false", "--pop3=false", "--smtp=false"} {
		c.warned(t, updated, warning, "mailbox", "set", "ann@example.org", flag)
	}
	if code, _, stderr, msg := c.run(t, hashSSHA512, nil, "mailbox", "set", "ann@example.org", "--password-hash-stdin"); code != 0 || stderr != warning {
		t.Errorf("a new password: exit %d, %q, stderr %q", code, msg, stderr)
	}
	c.ok(t, updated, "", "mailbox", "set", "ann@example.org", "--quota", "2")
	if code, _, stderr, msg := c.run(t, "", nil, "server", "remove", "good"); code != 0 || !strings.HasSuffix(stderr, warning) {
		t.Errorf("server remove: exit %d, %q, stderr %q", code, msg, stderr)
	}
	code, out, _, msg := c.run(t, "", nil, "server", "list")
	if code != 0 {
		t.Fatal(msg)
	}
	for name, want := range map[string]string{"mail-two": " 0.2.0 (needs the update) ", "mail-three": " unknown (needs the update) ", "gone": " -  "} {
		if !slices.ContainsFunc(strings.Split(out, "\n"), func(l string) bool { return strings.HasPrefix(l, name+" ") && strings.Contains(l, want) }) {
			t.Errorf("server list: no line of %s with %q:\n%s", name, want, out)
		}
	}
	c.exec(t, "UPDATE agent_release SET release = '0.3.0', compatible = true")
	c.ok(t, updated, "", lock...)
}

func TestTrustedSenderCommands(t *testing.T) {
	c := newCLIDB(t)
	seedCLI(t, c)
	c.ok(t, "DOMAIN  NETWORK\n", "", "trusted-sender", "list")
	c.ok(t, "192.0.2.0/24 may now send mail as an address of example.org\n", "", "trusted-sender", "add", "Example.org", "192.0.2.0/24")
	c.ok(t, "2001:db8::1/128 may now send mail as an address of example.net\n", "", "trusted-sender", "add", "example.net", "2001:DB8:0::1")
	c.fail(t, exitExists, "192.0.2.0/24 is already a trusted sender for example.org", "", "trusted-sender", "add", "example.org", "192.0.2.0/24")
	c.ok(t, "DOMAIN       NETWORK\nexample.net  2001:db8::1/128\nexample.org  192.0.2.0/24\n", "", "trusted-sender", "list")
	c.ok(t, "DOMAIN       NETWORK\nexample.org  192.0.2.0/24\n", "", "trusted-sender", "list", "example.org")
	c.ok(t, "192.0.2.0/24 may no longer send mail as an address of example.org\n", "", "trusted-sender", "remove", "example.org", "192.0.2.0/24")
	c.fail(t, exitFailed, "192.0.2.0/24 for example.org", "", "trusted-sender", "remove", "example.org", "192.0.2.0/24")
	c.fail(t, exitFailed, "example.info is an alias domain", "", "trusted-sender", "add", "example.info", "192.0.2.0/24")
	c.fail(t, exitUsage, "do you mean 192.0.2.0/24?", "", "trusted-sender", "add", "example.org", "192.0.2.1/24")
	c.fail(t, exitUsage, "too large", "", "trusted-sender", "add", "example.org", "10.0.0.0/8")
}

// encodes tells whether the edge's file takes a value that put writes into it.
func encodes(put func(p *edgereplica.Payload, s string)) func(string) bool {
	return func(s string) bool {
		p := edgereplica.Payload{
			Groups: []edgereplica.Group{{ID: 1, Name: "acme"}}, Domains: []edgereplica.Domain{{ID: 1, GroupID: 1, Name: "example.org", Active: true}}, AliasDomains: []edgereplica.AliasDomain{},
			Stores:    []edgereplica.Store{{ID: 1, ServerID: 1, GateName: "store-a.store.nuntius.internal", State: "joining"}},
			Mailboxes: []edgereplica.Mailbox{{ID: 1, DomainID: 1, StoreID: 1, LocalPart: "ann", PasswordHash: hashSSHA512, State: "active"}},
			Aliases:   []edgereplica.Alias{}, SendAs: []edgereplica.SendAs{},
		}.WithoutSending()
		put(&p, s)
		return edgereplica.ValidateRows(p) == nil
	}
}

// What a command accepts, the database accepts, and the other way round, and the
// publication takes it.
func TestSendingValuesAgree(t *testing.T) {
	c := newCLIDB(t)
	ctx := context.Background()
	inDB := func(sql, value string) bool {
		var ok *bool
		err := c.conn.QueryRow(ctx, sql, value).Scan(&ok)
		return err == nil && ok != nil && *ok
	}
	for _, tc := range []struct {
		what, sql string
		command   func(string) bool
		// encoded is whether the edge's file takes the value.
		encoded func(string) bool
		values  map[string]bool
	}{
		{"outside address", "SELECT nuntius_is_external_address($1::text)", func(s string) bool { a, err := parseExternal([]string{s}); return err == nil && a[0] == s }, encodes(func(p *edgereplica.Payload, s string) {
			local := "team"
			p.Aliases = []edgereplica.Alias{{ID: 1, DomainID: 1, LocalPart: &local, Active: true, Targets: []int64{}}}
			p.ExternalTargets = []edgereplica.ExternalTarget{{AliasID: 1, Address: s}}
		}), map[string]bool{
			"name+word@outside.example": true, "a.b_c-d='x@outside.example": true, "=x@a.b": true, "_@a.b": true, strings.Repeat("a", 64) + "@a.b": true, strings.Repeat("a", 65) + "@a.b": false,
			"-x@a.b": false, ".x@a.b": false, "x.@a.b": false, "x..y@a.b": false, "X@a.b": false, "x@A.b": false, "@a.b": false, "x@b": false, "x@a.b@c.d": false, "x y@a.b": false, "x@a.b\n": false,
			`"x"@a.b`: false, "x%y@a.b": false, "ä@a.b": false, "": false, "x@192.0.2.1": false, "x@[192.0.2.1]": false,
		}},
		{"selector", "SELECT nuntius_is_label($1::text)", func(s string) bool { n, err := parseSelector(s); return err == nil && n == s }, nil, map[string]bool{
			"n20261226": true, "a": true, "a-b": true, strings.Repeat("a", 63): true, strings.Repeat("a", 64): false, "": false, "-a": false, "a-": false, "a.b": false, "A": false, "a_b": false, "ä": false,
		}},
		{"mail name", "SELECT nuntius_is_domain($1::text)", isDomain, encodes(func(p *edgereplica.Payload, s string) { p.MailName = s }), map[string]bool{
			"mail.example.org": true, "a.b": true, "xn--mller-kva.example": true, "mail": false, "": false, "mail.example.org.": false, "Mail.example.org": false, "192.0.2.1": false,
			"mail..example.org": false, "mail example.org": false, "mail.example.org\n": false, "_mail.example.org": false,
		}},
		{"network", "SELECT nuntius_is_trusted_network($1::text::cidr)", func(s string) bool { _, err := parseTrustedNetwork(s); return err == nil }, func(s string) bool {
			n, err := parseTrustedNetwork(s)
			_, ok := desiredstate.ValidTrustedNetwork(n.String())
			return err == nil && ok
		}, map[string]bool{
			"192.0.2.0/24": true, "10.1.0.0/16": true, "10.0.0.0/15": false, "0.0.0.0/0": false, "192.0.2.1": true, "192.0.2.1/24": false, "192.0.2.0/33": false,
			"2001:db8::/32": true, "2001:db8::/31": false, "::/0": false, "2001:db8::1": true, "2001:db8::1/64": false, "::ffff:192.0.2.0/120": false, "::ffff:192.0.2.1": false,
			"fe80::1%eth0": false, "": false, "example.org": false,
		}},
		{"limit", "SELECT $1::text::integer BETWEEN 1 AND 100000", func(s string) bool { _, err := parseLimit("x", s); return err == nil }, encodes(func(p *edgereplica.Payload, s string) {
			n, _ := strconv.Atoi(s)
			p.MailboxLimits = []edgereplica.MailboxLimit{{MailboxID: 1, Hour: &n}}
		}), map[string]bool{
			"1": true, "100000": true, "0": false, "100001": false, "-1": false, "": false, "x": false, "4294967297": false,
		}},
	} {
		for value, want := range tc.values {
			if command, db := tc.command(value), inDB(tc.sql, value); command != want || db != want {
				t.Errorf("%s %q: the command says %v, the database %v, want %v", tc.what, value, command, db, want)
			}
			// A value that the others accept must never stop the publication.
			if tc.encoded != nil && want && !tc.encoded(value) {
				t.Errorf("%s %q: the command and the database accept it, the publication does not", tc.what, value)
			}
		}
	}
}

func TestServerRolesCommand(t *testing.T) {
	c := newCLIDB(t)
	t.Setenv("NUNTIUS_MESH_PREFIXES", configureMesh)
	ctx := context.Background()
	keys := secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek")}
	t.Setenv(config.EnvKEKFile, keys.KEKFile)
	boot, err := secrets.Bootstrap(ctx, c.st, keys)
	if err != nil {
		t.Fatal(err)
	}
	for name, roles := range map[string][]string{"mail-one": {"control", "edge", "store"}, "mail-two": {"filter"}, "mail-old": {"edge"}} {
		if _, err := c.st.CreateServer(ctx, name, roles); err != nil {
			t.Fatal(err)
		}
	}
	c.exec(t, "UPDATE servers SET removed_at = now() WHERE name = 'mail-old'")
	c.fail(t, exitFailed, "mail-one does not have the role filter: run nuntius server roles mail-one --add filter first", "", "server", "configure", "mail-one", "--filter-gate-ipv4", "10.20.0.4")
	const next = "mail-one now has the roles control,edge,store,filter. Next: nuntius server configure mail-one --filter-gate-ipv4 <address of its filter gate>\n"
	c.ok(t, next, "", "server", "roles", "mail-one", "--add", "filter")
	c.ok(t, next, "", "server", "roles", "Mail-one", "--add", "filter")
	c.ok(t, "configured mail-one\n", "", "server", "configure", "mail-one", "--filter-gate-ipv4", "10.20.0.4", "--filter-gate-ipv6", "fd00:20::4")
	c.ok(t, "mail-one now has the roles control,edge,store,filter\n", "", "server", "roles", "mail-one", "--add", "filter")
	c.fail(t, exitExists, "another gate has the address fd00:20::4: every gate needs an address of its own", "", "server", "configure", "mail-two", "--filter-gate-ipv6", "fd00:20::4")
	c.fail(t, exitFailed, "the address of a filter gate must be inside the mesh (NUNTIUS_MESH_PREFIXES)", "", "server", "configure", "mail-two", "--filter-gate-ipv4", "192.0.2.4")
	c.fail(t, exitFailed, "the address of a filter gate must be inside the mesh (NUNTIUS_MESH_PREFIXES)", "", "server", "configure", "mail-two", "--filter-gate-ipv4", "fd00:20::5")
	_, key := pkitest.CSR(t)
	if _, err := pki.IssueForServer(ctx, c.st, boot.Keyring, "mail-one", pki.PurposeGate, "filter", key.Public(), time.Now()); err != nil {
		t.Fatal(err)
	}
	c.ok(t, "mail-one now has the roles control,edge,store: 1 certificates of the filter revoked\n", "", "server", "roles", "mail-one", "--remove", "filter")
	c.ok(t, "mail-one now has the roles control,edge,store: 0 certificates of the filter revoked\n", "", "server", "roles", "mail-one", "--remove", "filter")
	c.ok(t, "configured mail-two\n", "", "server", "configure", "mail-two", "--filter-gate-ipv4", "10.20.0.4", "--filter-gate-ipv6", "fd00:20::4")
	c.fail(t, exitFailed, "mail-two has only the role filter: use nuntius server remove mail-two", "", "server", "roles", "mail-two", "--remove", "filter")
	c.fail(t, exitFailed, "the server mail-old was removed", "", "server", "roles", "mail-old", "--add", "filter")
	for _, flag := range []string{"--add", "--remove"} {
		c.fail(t, exitUsage, "only the role filter can be added or removed", "", "server", "roles", "mail-one", flag, "store")
	}
	c.fail(t, exitUsage, "needs --add filter or --remove filter", "", "server", "roles", "mail-one")
	c.fail(t, exitUsage, "needs --add filter or --remove filter", "", "server", "roles", "mail-one", "--add", "filter", "--remove", "filter")

	// server list and migrate warn while an edge has joined and no filter that it can use.
	for _, tc := range []struct {
		sql  string
		want bool
	}{
		{"SELECT 1", false}, // no edge has joined
		{"UPDATE servers SET joined_at = now() WHERE name = 'mail-one'", true},
		{"UPDATE servers SET joined_at = now() WHERE name = 'mail-two'", false},
		{"UPDATE server_desired_config SET filter_gate_ipv4 = NULL", false},
		{"UPDATE server_desired_config SET filter_gate_ipv6 = NULL", true},
		{"UPDATE server_desired_config SET filter_gate_ipv4 = '10.8.0.60' WHERE server_id = (SELECT id FROM servers WHERE name = 'mail-two')", false},
		{"UPDATE servers SET removed_at = now() WHERE name = 'mail-two'", true},
		{"UPDATE servers SET removed_at = NULL WHERE name = 'mail-two'", false},
	} {
		c.exec(t, tc.sql)
		for _, args := range [][]string{{"server", "list"}, {"migrate"}} {
			code, _, stderr, msg := c.run(t, "", nil, args...)
			if code != 0 || strings.Contains(stderr, "so mail waits") != tc.want {
				t.Errorf("%s: %v: exit %d, %q, stderr %q; want a warning: %v", tc.sql, args, code, msg, stderr, tc.want)
			}
		}
	}
	for n := range store.MaxFilterServers - 1 {
		if _, err := c.st.CreateServer(ctx, "filter-"+strconv.Itoa(n), []string{"filter"}); err != nil {
			t.Fatal(err)
		}
	}
	c.fail(t, exitFailed, "there are already 8 servers with the role filter", "", "server", "roles", "mail-one", "--add", "filter")
}

func TestSRSRotateCommand(t *testing.T) {
	c := newSendingCLI(t)
	c.fail(t, exitFailed, "there is no SRS key yet: nuntius makes it with the first alias that leads outside", "", "srs", "rotate")
	c.exec(t, "INSERT INTO control_secrets (name, version, kek_id, sealed) VALUES ('srs', 1, decode(repeat('00',16),'hex'), decode(repeat('00',60),'hex'))")
	c.fail(t, exitFailed, "or use --now if the key was stolen", "", "srs", "rotate")
	c.exec(t, "UPDATE control_secrets SET created_at = now() - interval '22 days' WHERE name = 'srs'")
	c.ok(t, "new SRS key made. The key before still counts for mail on its way\n", "", "srs", "rotate")
	c.ok(t, "new SRS key made. Only this key counts: notices for forwards of the last 21 days do not come back\n", "", "srs", "rotate", "--now")
	var versions string
	if err := c.conn.QueryRow(context.Background(), "SELECT string_agg(version::text, ',') FROM control_secrets WHERE name = 'srs'").Scan(&versions); err != nil || versions != "3" {
		t.Errorf("SRS versions %q (%v), want 3", versions, err)
	}
}

// serve stores the mail name of the environment. An empty or a wrong one never
// stops it and never deletes the stored one.
func TestServeStoresTheMailName(t *testing.T) {
	ctx := context.Background()
	dbURL := storetest.NewUnmigrated(t)
	t.Setenv(config.EnvDatabaseURL, dbURL)
	start := func(name, wantStored, wantLevel, wantText string) {
		t.Helper()
		t.Setenv(config.EnvMailName, name)
		addr, stop, log := startServeLog(t)
		if code, body := getHealthz(t, addr); code != http.StatusOK {
			t.Errorf("%q: healthz %d %q", name, code, body)
		}
		if err := stop(); err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(ctx, dbURL)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		m, err := st.MailSettings(ctx)
		if err != nil || m.MailName != wantStored {
			t.Errorf("%q: stored %q (%v), want %q", name, m.MailName, err, wantStored)
		}
		lines := append(logLines(log.String(), "mail name"), logLines(log.String(), config.EnvMailName)...)
		if wantText == "" {
			if len(lines) != 0 {
				t.Errorf("%q: logged %q, want nothing", name, lines)
			}
			return
		}
		if len(lines) == 0 || !strings.Contains(lines[0], "level="+wantLevel) || !strings.Contains(lines[0], wantText) {
			t.Errorf("%q: logged %q, want %s with %q", name, lines, wantLevel, wantText)
		}
	}
	start("", "", "", "")
	start("mail", "", "ERROR", "is not a DNS name of two or more labels")
	start("Mail.example.org", "mail.example.org", "INFO", "mail name stored")
	start("mail.example.org", "mail.example.org", "", "")
	start("", "mail.example.org", "WARN", "the stored mail name stays")
	start("bad name.example", "mail.example.org", "ERROR", "is not a DNS name")
	start("mx.example.org", "mx.example.org", "WARN", "the mail name changes from mail.example.org to mx.example.org: notices for forwards of the last 21 days do not come back")

	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateGroup(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateDomain(ctx, "example.org", "acme"); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `INSERT INTO aliases (domain_id, local_part) SELECT id, 'out' FROM domains;
		INSERT INTO alias_external_targets (alias_id, address) SELECT id, 'a@b.example' FROM aliases`); err != nil {
		t.Fatal(err)
	}
	start("b.example", "mx.example.org", "ERROR", "aliases lead to outside addresses at b.example")
}

// The operator sees a broken DKIM key in the log of serve.
func TestServeLogsABrokenKey(t *testing.T) {
	ctx := context.Background()
	c := newCLIDB(t)
	c.ok(t, "group acme added\n", "", "group", "add", "acme")
	c.ok(t, "domain example.org added to group acme\n", "", "domain", "add", "example.org", "--group", "acme")
	cfg := secrets.Config{KEKFile: filepath.Join(t.TempDir(), "kek")}
	t.Setenv(config.EnvKEKFile, cfg.KEKFile)
	if _, err := secrets.Bootstrap(ctx, c.st, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := secrets.AddDKIMKey(ctx, c.st, cfg, "example.org", "one"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.st.ActivateDKIMKey(ctx, "example.org", "one", time.Now()); err != nil {
		t.Fatal(err)
	}
	c.exec(t, "UPDATE control_secrets SET sealed = set_byte(sealed, 40, get_byte(sealed, 40) # 1) WHERE name LIKE 'dkim/%'")
	_, stop, log := startServeLog(t)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if lines := logLines(log.String(), "a DKIM key does not open"); len(lines) == 0 {
		t.Errorf("serve logged no broken key:\n%s", log.String())
	}
}
