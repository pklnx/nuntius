package store_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/store"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

// SQL of the fixtures below. The sealed parts are zeros of the right length.

func sqlSecret(name string, version, public, sealed int) string {
	pub := "NULL"
	if public >= 0 {
		pub = fmt.Sprintf("decode(repeat('01',%d),'hex')", public)
	}
	return fmt.Sprintf(`INSERT INTO control_secrets (name, version, public, kek_id, sealed)
		VALUES ('%s', %d, %s, decode(repeat('00',16),'hex'), decode(repeat('00',%d),'hex'))`, name, version, pub, sealed)
}

// sqlKey is a key with its secret. owner is "domain_id" or "alias_domain_id".
func sqlKey(id int, owner string, ownerID int64, selector, state string) []string {
	activated, replaced := "NULL", "NULL"
	if state != "new" {
		activated = "now()"
	}
	if state == "old" {
		replaced = "now()"
	}
	return []string{
		sqlSecret(fmt.Sprintf("dkim/%d", id), 1, 1, 29),
		fmt.Sprintf(`INSERT INTO dkim_keys (id, %s, selector, state, activated_at, replaced_at) OVERRIDING SYSTEM VALUE
			VALUES (%d, %d, '%s', '%s', %s, %s)`, owner, id, ownerID, selector, state, activated, replaced),
	}
}

func stmts(parts ...any) []string {
	var out []string
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			out = append(out, v)
		case []string:
			out = append(out, v...)
		}
	}
	return out
}

const checkNow = "SET CONSTRAINTS ALL IMMEDIATE"

func aliasDomainID(t *testing.T, d *testDB, name string) (id int64) {
	t.Helper()
	must(t, d.conn.QueryRow(context.Background(), "SELECT id FROM alias_domains WHERE name = $1", name).Scan(&id))
	return id
}

// Every constraint and trigger of 00010 refuses with its name, and the nearest
// value that is allowed passes.
func TestSendingConstraints(t *testing.T) {
	d := newTestDB(t)
	f := seed(t, d)
	info := aliasDomainID(t, d, "example.info")
	org := func(id int, selector, state string) []string { return sqlKey(id, "domain_id", f.org, selector, state) }
	alias := func(id int, selector, state string) []string {
		return sqlKey(id, "alias_domain_id", info, selector, state)
	}
	var cases []ruleCase
	add := func(name, code, constraint string, parts ...any) {
		cases = append(cases, ruleCase{name: name, stmts: stmts(parts...), code: code, constraint: constraint})
	}
	pass := func(name string, parts ...any) { add(name, "", "", parts...) }

	// The shape of the sealed rows.
	for _, c := range []struct {
		name                    string
		version, public, sealed int
		ok                      bool
	}{
		{"dkim/1", 1, 1, 29, true},
		{"dkim/9223372036854775807", 1, 512, 2048, true},
		{"dkim/1", 2, 1, 29, false},
		{"dkim/1", 1, -1, 29, false},
		{"dkim/1", 1, 0, 29, false},
		{"dkim/1", 1, 513, 29, false},
		{"dkim/1", 1, 1, 28, false},
		{"dkim/1", 1, 1, 2049, false},
		{"dkim/0", 1, 1, 29, false},
		{"dkim/01", 1, 1, 29, false},
		{"dkim/x", 1, 1, 29, false},
		{"dkim/", 1, 1, 29, false},
		{"srs", 1, -1, 60, true},
		{"srs", 7, -1, 60, true},
		{"srs", 1, 1, 60, false},
		{"srs", 1, -1, 59, false},
		{"srs", 1, -1, 61, false},
	} {
		name := fmt.Sprintf("secret %s v%d public %d sealed %d", c.name, c.version, c.public, c.sealed)
		if c.ok {
			pass(name, sqlSecret(c.name, c.version, c.public, c.sealed))
		} else {
			add(name, "23514", "mail_secret_shape", sqlSecret(c.name, c.version, c.public, c.sealed))
		}
	}

	// dkim_keys.
	pass("keys in every state", org(1, "a", "new"), org(2, "b", "active"), org(3, "c", "old"), org(4, "d", "old"), alias(5, "a", "new"), alias(6, "b", "active"))
	add("two new keys", "23505", "dkim_keys_one_new", org(1, "a", "new"), org(2, "b", "new"))
	add("two active keys", "23505", "dkim_keys_one_active", org(1, "a", "active"), org(2, "b", "active"))
	add("two new keys of an alias domain", "23505", "dkim_keys_one_new", alias(1, "a", "new"), alias(2, "b", "new"))
	add("two active keys of an alias domain", "23505", "dkim_keys_one_active", alias(1, "a", "active"), alias(2, "b", "active"))
	add("selector twice", "23505", "dkim_keys_selector_key", org(1, "a", "old"), org(2, "a", "new"))
	add("selector twice for an alias domain", "23505", "dkim_keys_selector_key", alias(1, "a", "old"), alias(2, "a", "new"))
	pass("selector of 63 characters", org(1, strings.Repeat("a", 63), "new"))
	for _, s := range []string{"", "A", "a.b", "-a", "a_b", strings.Repeat("a", 64)} {
		add("selector "+s, "23514", "dkim_keys_selector_format", org(1, s, "new"))
	}
	add("unknown domain", "23503", "dkim_keys_domain_id_fkey", sqlKey(1, "domain_id", 999, "a", "new"), checkNow)
	add("unknown alias domain", "23503", "dkim_keys_alias_domain_id_fkey", sqlKey(1, "alias_domain_id", 999, "a", "new"), checkNow)
	row := func(columns, values string) string {
		return fmt.Sprintf("INSERT INTO dkim_keys (id, selector, %s) OVERRIDING SYSTEM VALUE VALUES (1, 'a', %s)", columns, values)
	}
	secret := sqlSecret("dkim/1", 1, 1, 29)
	add("no name", "23514", "dkim_keys_one_name", secret, row("domain_id", "NULL"))
	add("two names", "23514", "dkim_keys_one_name", secret, row("domain_id, alias_domain_id", fmt.Sprintf("%d, %d", f.org, info)))
	for _, c := range []struct{ state, activated, replaced string }{
		{"new", "now()", "NULL"}, {"new", "NULL", "now()"},
		{"active", "NULL", "NULL"}, {"active", "now()", "now()"},
		{"old", "now()", "NULL"}, {"old", "NULL", "now()"},
	} {
		add(fmt.Sprintf("state %s with %s, %s", c.state, c.activated, c.replaced), "23514", "dkim_keys_state_times", secret,
			row("domain_id, state, activated_at, replaced_at", fmt.Sprintf("%d, '%s', %s, %s", f.org, c.state, c.activated, c.replaced)))
	}
	add("unknown state", "23514", "dkim_keys_state_valid", secret, row("domain_id, state, activated_at", fmt.Sprintf("%d, 'gone', now()", f.org)))
	add("second version", "23514", "dkim_keys_secret_version_one", secret, row("domain_id, secret_version", fmt.Sprintf("%d, 2", f.org)))
	add("key without its secret", "23503", "dkim_keys_secret_fkey", row("domain_id", fmt.Sprint(f.org)), checkNow)
	add("secret of a key deleted", "23001", "dkim_keys_secret_fkey", org(1, "a", "new"), "DELETE FROM control_secrets WHERE name = 'dkim/1'")
	pass("key, then its secret deleted", org(1, "a", "new"), "DELETE FROM dkim_keys", "DELETE FROM control_secrets WHERE name = 'dkim/1'")
	for column, value := range map[string]string{"selector": "'b'", "created_at": "now() + interval '1 day'", "domain_id": fmt.Sprint(f.net), "alias_domain_id": fmt.Sprint(info)} {
		add("key changed: "+column, "23514", "dkim_keys_"+column+"_immutable", org(1, "a", "new"), "UPDATE dkim_keys SET "+column+" = "+value)
	}
	add("id changed", "428C9", "", org(1, "a", "new"), "UPDATE dkim_keys SET id = 2")
	pass("key activated", org(1, "a", "new"), "UPDATE dkim_keys SET state = 'active', activated_at = now()")

	// T10.
	on := fmt.Sprintf("UPDATE domains SET sending = true WHERE id = %d", f.org)
	onAlias := fmt.Sprintf("UPDATE alias_domains SET sending = true WHERE id = %d", info)
	pass("sending with an active key", org(1, "a", "active"), on, checkNow)
	pass("sending of an alias domain with an active key", alias(1, "a", "active"), onAlias, checkNow)
	add("sending without a key", "23514", "sending_without_key", on, checkNow)
	add("sending of an alias domain without a key", "23514", "sending_without_key", onAlias, checkNow)
	add("sending with a new and an old key", "23514", "sending_without_key", org(1, "a", "new"), org(2, "b", "old"), on, checkNow)
	add("sending with the key of the alias domain", "23514", "sending_without_key", alias(1, "a", "active"), on, checkNow)
	add("domain added with sending on", "23514", "sending_without_key",
		fmt.Sprintf("INSERT INTO domains (name, group_id, sending) VALUES ('new.example', %d, true)", f.acme), checkNow)
	add("last key deleted while sending", "23514", "sending_without_key", org(1, "a", "active"), on, checkNow, "DELETE FROM dkim_keys")
	add("last key of an alias domain deleted while sending", "23514", "sending_without_key", alias(1, "a", "active"), onAlias, checkNow, "DELETE FROM dkim_keys")
	add("last key replaced while sending", "23514", "sending_without_key", org(1, "a", "active"), on, checkNow, "UPDATE dkim_keys SET state = 'old', replaced_at = now()")
	pass("key replaced by another one while sending", org(1, "a", "active"), org(2, "b", "new"), on, checkNow, "SET CONSTRAINTS ALL DEFERRED",
		"UPDATE dkim_keys SET state = 'old', replaced_at = now() WHERE id = 1", "UPDATE dkim_keys SET state = 'active', activated_at = now() WHERE id = 2", checkNow)
	pass("key deleted with sending off", org(1, "a", "active"), "DELETE FROM dkim_keys", checkNow)

	// Own limits and the settings.
	limit := func(set string) string { return fmt.Sprintf("UPDATE mailboxes SET %s WHERE id = %d", set, f.alice) }
	for _, set := range []string{"limit_hour = 1", "limit_hour = 100000", "limit_day = 1", "limit_day = 100000", "limit_hour = 7, limit_day = 7", "limit_hour = NULL, limit_day = 3"} {
		pass(set, limit(set))
	}
	add("hour 0", "23514", "mailboxes_limit_hour_range", limit("limit_hour = 0"))
	add("hour too high", "23514", "mailboxes_limit_hour_range", limit("limit_hour = 100001"))
	add("day 0", "23514", "mailboxes_limit_day_range", limit("limit_day = 0"))
	add("day too high", "23514", "mailboxes_limit_day_range", limit("limit_day = 100001"))
	add("hour above day", "23514", "mailboxes_limit_order", limit("limit_hour = 8, limit_day = 7"))
	settings := func(set string) string { return "UPDATE mail_settings SET " + set }
	for _, set := range []string{"mailbox_hour = 1", "mailbox_day = 100000", "mailbox_hour = 100000, mailbox_day = 100000", "edge_hour = 1", "edge_hour = 100000",
		"mail_name = NULL", "mail_name = 'mail.example.org'"} {
		pass(set, settings(set))
	}
	add("default hour 0", "23514", "mail_settings_mailbox_hour_range", settings("mailbox_hour = 0"))
	add("default day too high", "23514", "mail_settings_mailbox_day_range", settings("mailbox_day = 100001"))
	add("edge hour 0", "23514", "mail_settings_edge_hour_range", settings("edge_hour = 0"))
	add("edge hour too high", "23514", "mail_settings_edge_hour_range", settings("edge_hour = 100001"))
	add("default hour above day", "23514", "mail_settings_limit_order", settings("mailbox_hour = 1001"))
	add("mail name of one label", "23514", "mail_settings_mail_name_format", settings("mail_name = 'mail'"))
	add("empty mail name", "23514", "mail_settings_mail_name_format", settings("mail_name = ''"))
	add("second settings", "23505", "mail_settings_pkey", "INSERT INTO mail_settings DEFAULT VALUES")
	add("settings with another key", "23514", "mail_settings_single", "INSERT INTO mail_settings (id) VALUES (false)")

	// Outside targets.
	external := func(alias int64, address string) string {
		return fmt.Sprintf("INSERT INTO alias_external_targets (alias_id, address) VALUES (%d, '%s')", alias, strings.ReplaceAll(address, "'", "''"))
	}
	long := strings.Repeat("a", 64)
	for _, a := range []string{"a@b.example", "name.last+word@b.example", "o'neil=x_1-@b.example", long + "@b.example", "a@" + labels(3, 60)} {
		pass("outside address "+a, external(f.sales, a))
	}
	for _, a := range []string{"", "@b.example", "a@b", "a", "A@b.example", "a@B.example", "-a@b.example", ".a@b.example", "a.@b.example", "a..b@b.example",
		"a b@b.example", "a@b@b.example", "ä@b.example", "a/b@b.example", "a@b.example\n", long + "a@b.example", "a@" + labels(3, 61), "a@192.0.2.1"} {
		add(fmt.Sprintf("outside address %q", a), "23514", "alias_external_targets_address_format", external(f.sales, a))
	}
	add("outside target twice", "23505", "alias_external_targets_pkey", external(f.sales, "a@b.example"), external(f.sales, "a@b.example"))
	add("outside target of an unknown alias", "23503", "alias_external_targets_alias_id_fkey", external(999, "a@b.example"))
	add("outside target of a catch-all", "23514", "external_catch_all", external(f.catchAll, "a@b.example"))
	add("outside target changed", "23514", "alias_external_targets_immutable", external(f.sales, "a@b.example"), "UPDATE alias_external_targets SET address = 'c@b.example'")
	local := fmt.Sprintf("DELETE FROM alias_targets WHERE alias_id = %d", f.solo)
	pass("last local target removed, an outside one left", external(f.solo, "a@b.example"), local, checkNow)
	add("last target removed", "23514", "alias_without_target", local, checkNow)
	add("both kinds removed", "23514", "alias_without_target", external(f.solo, "a@b.example"), local, "DELETE FROM alias_external_targets", checkNow)

	// Trusted senders.
	trusted := func(domain int64, network string) string {
		return fmt.Sprintf("INSERT INTO trusted_senders (domain_id, network) VALUES (%d, '%s')", domain, network)
	}
	for _, n := range []string{"10.1.0.0/16", "192.0.2.1/32", "2001:db8::/32", "2001:db8::1/128"} {
		pass("network "+n, trusted(f.org, n))
	}
	for _, n := range []string{"10.0.0.0/15", "0.0.0.0/0", "2001:db8::/31", "::/0", "::ffff:192.0.2.0/120", "::ffff:0:0/96"} {
		add("network "+n, "23514", "trusted_senders_network_size", trusted(f.org, n))
	}
	add("network with bits behind the mask", "22P02", "", trusted(f.org, "192.0.2.1/24"))
	add("network twice", "23505", "trusted_senders_pkey", trusted(f.org, "192.0.2.0/24"), trusted(f.org, "192.0.2.0/24"))
	add("network of an unknown domain", "23503", "trusted_senders_domain_id_fkey", trusted(999, "192.0.2.0/24"), checkNow)

	// The filter gate's addresses.
	gate := func(server int64, v4, v6 string) string {
		return fmt.Sprintf("INSERT INTO server_desired_config (server_id, filter_gate_ipv4, filter_gate_ipv6) VALUES (%d, %s, %s)", server, v4, v6)
	}
	pass("two filter gates", gate(f.srv1, "'192.0.2.1'", "'2001:db8::1'"), gate(f.srv2, "'192.0.2.2'", "'2001:db8::2'"))
	add("same IPv4", "23505", "server_desired_config_filter_gate_ipv4_key", gate(f.srv1, "'192.0.2.1'", "NULL"), gate(f.srv2, "'192.0.2.1'", "NULL"))
	add("same IPv6", "23505", "server_desired_config_filter_gate_ipv6_key", gate(f.srv1, "NULL", "'2001:db8::1'"), gate(f.srv2, "NULL", "'2001:db8::1'"))
	add("IPv6 as IPv4", "23514", "server_desired_config_filter_gate_ipv4_host", gate(f.srv1, "'2001:db8::1'", "NULL"))
	add("network as IPv4", "23514", "server_desired_config_filter_gate_ipv4_host", gate(f.srv1, "'192.0.2.0/24'", "NULL"))
	add("IPv4 as IPv6", "23514", "server_desired_config_filter_gate_ipv6_host", gate(f.srv1, "NULL", "'192.0.2.1'"))
	add("network as IPv6", "23514", "server_desired_config_filter_gate_ipv6_host", gate(f.srv1, "NULL", "'2001:db8::/64'"))

	// Releases and the new names of the reports.
	release := func(server int64, r string) string {
		return fmt.Sprintf("INSERT INTO agent_release (server_id, release, compatible, seen_at) VALUES (%d, '%s', false, now())", server, r)
	}
	pass("release", release(f.srv1, "0.2.0-rc.1"))
	pass("release of 32 characters", release(f.srv1, strings.Repeat("1", 32)))
	for _, r := range []string{"", strings.Repeat("1", 33), "0.2.0\x1b[31m", "V1", "1 2"} {
		add(fmt.Sprintf("release %q", r), "23514", "agent_release_release_format", release(f.srv1, r))
	}
	add("release of an unknown server", "23503", "agent_release_server_id_fkey", release(999, "0.2.0"), checkNow)
	add("two releases", "23505", "agent_release_pkey", release(f.srv1, "0.2.0"), release(f.srv1, "0.3.0"))
	for _, role := range []string{"filter", "edge-gate"} {
		pass("report of "+role, sqlReport(f.srv1, role))
	}
	add("report of an unknown role", "23514", "agent_status_role_check", sqlReport(f.srv1, "groupware"))
	for _, c := range []string{"filter-gate", "rspamd", "clamav", "olefy"} {
		pass("report of "+c, sqlReport(f.srv1, "filter"), sqlComponent(f.srv1, "filter", c))
	}
	add("report of an unknown component", "23514", "agent_component_status_component_check", sqlReport(f.srv1, "filter"), sqlComponent(f.srv1, "filter", "valkey"))

	runRuleCases(t, d.conn, cases)
}

func sqlReport(server int64, role string) string {
	return fmt.Sprintf(`INSERT INTO agent_status (server_id, role, received_at, generation, successful_generation, healthy, error_code, digest)
		VALUES (%d, '%s', now(), 1, 1, true, '', decode(repeat('00',32),'hex'))`, server, role)
}

func sqlComponent(server int64, role, component string) string {
	return fmt.Sprintf(`INSERT INTO agent_component_status (server_id, role, component, written_generation, applied_generation, local_counter, digest, healthy)
		VALUES (%d, '%s', '%s', 1, 1, 1, decode(repeat('00',32),'hex'), true)`, server, role, component)
}

// raceDeferred runs a and b in two transactions whose deferred checks overlap:
// a has passed its checks and is not committed when b runs. It returns b's
// result, and fails unless b had to wait for a.
func raceDeferred(t *testing.T, d *testDB, a, b string) error {
	t.Helper()
	ctx := context.Background()
	begin := func() pgx.Tx {
		tx, err := connect(t, d.url).Begin(ctx)
		must(t, err)
		return tx
	}
	txA, txB := begin(), begin()
	defer func() { _ = txA.Rollback(ctx) }()
	for _, s := range []string{a, checkNow} {
		_, err := txA.Exec(ctx, s)
		must(t, err)
	}
	done := make(chan error, 1)
	go func() {
		for _, s := range []string{b, checkNow} {
			if _, err := txB.Exec(ctx, s); err != nil {
				_ = txB.Rollback(ctx)
				done <- err
				return
			}
		}
		done <- txB.Commit(ctx)
	}()
	waitForLockWait(t, d.conn, done, b)
	must(t, txA.Commit(ctx))
	select {
	case err := <-done:
		return err
	case <-time.After(testwait.Limit(t)):
		t.Error("the second transaction still waits after the first one's commit")
		return nil
	}
}

// T10 and T6 hold when two transactions meet, in both orders.
func TestSendingRulesConcurrent(t *testing.T) {
	for _, alias := range []bool{false, true} {
		for _, keyFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("sending, alias domain %v, key goes first %v", alias, keyFirst), func(t *testing.T) {
				d := newTestDB(t)
				f := seed(t, d)
				table, owner, id := "domains", "domain_id", f.org
				if alias {
					table, owner, id = "alias_domains", "alias_domain_id", aliasDomainID(t, d, "example.info")
				}
				must(t, inTx(d.conn, true, sqlKey(1, owner, id, "a", "active")...))
				first, second := fmt.Sprintf("UPDATE %s SET sending = true WHERE id = %d", table, id), "DELETE FROM dkim_keys"
				if keyFirst {
					first, second = second, first
				}
				if code, constraint := pgRule(raceDeferred(t, d, first, second)); code != "23514" || constraint != "sending_without_key" {
					t.Errorf("the second one got %q %q, want sending_without_key", code, constraint)
				}
			})
		}
	}
	for _, localFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("last targets, the local one first %v", localFirst), func(t *testing.T) {
			d := newTestDB(t)
			f := seed(t, d)
			exec(t, d.conn, "INSERT INTO alias_external_targets (alias_id, address) VALUES ($1, 'a@b.example')", f.solo)
			first, second := "DELETE FROM alias_external_targets", fmt.Sprintf("DELETE FROM alias_targets WHERE alias_id = %d", f.solo)
			if localFirst {
				first, second = second, first
			}
			if code, constraint := pgRule(raceDeferred(t, d, first, second)); code != "23514" || constraint != "alias_without_target" {
				t.Errorf("the second one got %q %q, want alias_without_target", code, constraint)
			}
		})
	}
}

// Down goes back after 0.3.0 has published and reported, as long as it leaves
// nothing behind that 0.2.0 cannot hold. Up works again.
func TestSendingDownAfterUse(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	f := seed(t, d)
	exec(t, d.conn, desiredSchemaPublication)
	exec(t, d.conn, "UPDATE desired_state_publication SET schema_version = 2")
	exec(t, d.conn, "UPDATE desired_state_head SET published_revision = data_revision")
	exec(t, d.conn, sqlReport(f.srv1, "filter"))
	exec(t, d.conn, sqlComponent(f.srv1, "filter", "rspamd"))
	exec(t, d.conn, sqlReport(f.srv1, "store"))
	exec(t, d.conn, "INSERT INTO agent_release VALUES ($1, '0.2.0', false, now())", f.srv1)
	_, err := d.st.SetMailName(ctx, "mail.example.org")
	must(t, err)
	exec(t, d.conn, "UPDATE desired_state_head SET published_revision = data_revision")
	must(t, d.st.MigrateDownTo(ctx, 9))
	var version, reports int
	var current bool
	must(t, d.conn.QueryRow(ctx, `SELECT p.schema_version, h.published_revision = h.data_revision, (SELECT count(*) FROM agent_status)
		FROM desired_state_publication p, desired_state_head h`).Scan(&version, &current, &reports))
	if version != 1 || current || reports != 1 {
		t.Errorf("after Down: schema version %d, current %v, %d reports; want 1, false, 1", version, current, reports)
	}
	runRuleCases(t, d.conn, []ruleCase{
		{"0.2.0 has no version 2", one("UPDATE desired_state_publication SET schema_version = 2"), false, "23514", "desired_state_publication_schema_version_check"},
		{"0.2.0 has no filter report", one("%s", sqlReport(f.srv1, "filter")), false, "23514", "agent_status_role_check"},
		{"T6 as before", stmts(fmt.Sprintf("DELETE FROM alias_targets WHERE alias_id = %d", f.solo), checkNow), false, "23514", "alias_without_target"},
	})
	if _, err := d.st.Migrate(ctx); err != nil {
		t.Fatalf("up again: %v", err)
	}
}

// Down of 00012 leaves no version 3 behind and makes the older control publish again.
func TestEdgeGateBundleDownAfterUse(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	exec(t, d.conn, desiredSchemaPublication)
	exec(t, d.conn, "UPDATE desired_state_publication SET schema_version = 3")
	exec(t, d.conn, "UPDATE desired_state_head SET published_revision = data_revision")
	must(t, d.st.MigrateDownTo(ctx, 11))
	var version int
	var current bool
	must(t, d.conn.QueryRow(ctx, `SELECT p.schema_version, h.published_revision = h.data_revision FROM desired_state_publication p, desired_state_head h`).Scan(&version, &current))
	if version != 2 || current {
		t.Errorf("after Down: schema version %d, current %v; want 2, false", version, current)
	}
	runRuleCases(t, d.conn, []ruleCase{
		{"no version 3 before 00012", one("UPDATE desired_state_publication SET schema_version = 3"), false, "23514", "desired_state_publication_schema_version_check"},
	})
	if _, err := d.st.Migrate(ctx); err != nil {
		t.Fatalf("up again: %v", err)
	}
	exec(t, d.conn, "UPDATE desired_state_publication SET schema_version = 3")
}

// Down refuses, and changes nothing, while there is data that 0.2.0 cannot hold.
func TestSendingDownRefuses(t *testing.T) {
	certificate := func(purpose, name, valid, revoked string) string {
		return fmt.Sprintf(`INSERT INTO certificates (anchor, serial, server_id, purpose, dns_name, not_before, not_after, der, spki_sha256, revoked_at, revocation_reason)
			SELECT 'service', decode(repeat('0a',16),'hex'), id, '%s', '%s', now() - interval '20 days', now() + interval '%s', '\x01', decode(repeat('00',32),'hex'), %s FROM servers WHERE name = 'srv2'`, purpose, name, valid, revoked)
	}
	cases := []struct {
		name  string
		stmts []string
		want  string // "": Down works
	}{
		{"DKIM key", sqlKey(1, "domain_id", 1, "a", "new"), "DKIM keys exist"},
		{"sealed DKIM key without its row", one("%s", sqlSecret("dkim/1", 1, 1, 29)), "DKIM keys exist"},
		{"SRS key", one("%s", sqlSecret("srs", 1, -1, 60)), "an SRS key exists"},
		{"outside target", one("INSERT INTO alias_external_targets (alias_id, address) SELECT id, 'a@b.example' FROM aliases WHERE local_part = 'sales'"), "aliases lead outside"},
		{"trusted sender", one("INSERT INTO trusted_senders (domain_id, network) SELECT id, '192.0.2.0/24' FROM domains WHERE name = 'example.org'"), "trusted senders exist"},
		{"filter gate certificate", one("%s", certificate("gate", "srv2.filter.nuntius.internal", "1 day", "NULL, NULL")), "server srv2 has a valid certificate for its filter gate"},
		{"expired filter gate certificate", one("%s", certificate("gate", "srv2.filter.nuntius.internal", "-1 day", "NULL, NULL")), ""},
		{"revoked filter gate certificate", one("%s", certificate("gate", "srv2.filter.nuntius.internal", "1 day", "now(), 0")), ""},
		{"store gate certificate", one("%s", certificate("gate", "srv2.store.nuntius.internal", "1 day", "NULL, NULL")), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			d := newTestDB(t)
			f := seed(t, d)
			if tc.name == "DKIM key" {
				tc.stmts = sqlKey(1, "domain_id", f.org, "a", "new")
			}
			must(t, inTx(d.conn, true, tc.stmts...))
			must(t, d.st.MigrateDownTo(ctx, 10)) // the later ones always go
			before := schemaObjects(t, d.url)
			err := d.st.MigrateDownTo(ctx, 9)
			if tc.want == "" {
				must(t, err)
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Down: %v, want a refusal with %q", err, tc.want)
			}
			if diff := diffLists(before, schemaObjects(t, d.url)); diff != "" {
				t.Errorf("the refused Down changed the schema: %s", diff)
			}
		})
	}
}

// A database of 0.2.0 with data moves up with sending off and the defaults.
func TestSendingUpKeepsData(t *testing.T) {
	ctx := context.Background()
	d := &testDB{url: storetest.NewUnmigrated(t)}
	d.st, d.conn = open(t, d.url), connect(t, d.url)
	must(t, d.st.MigrateUpTo(ctx, 9))
	exec(t, d.conn, "INSERT INTO customer_groups (name) VALUES ('acme')")
	exec(t, d.conn, "INSERT INTO domains (name, group_id) SELECT 'example.org', id FROM customer_groups")
	_, err := d.st.Migrate(ctx)
	must(t, err)
	dom, err := d.st.SendingDomain(ctx, "example.org")
	must(t, err)
	m, err := d.st.MailSettings(ctx)
	must(t, err)
	if want := (store.MailSettings{Limits: store.SendingLimits{MailboxHour: 200, MailboxDay: 1000, EdgeHour: 2000}}); dom.Sending || len(dom.Keys) != 0 || m != want {
		t.Errorf("after the update: %+v, %+v; want sending off, no key and %+v", dom, m, want)
	}
}

// The rows load as pg_dump writes them: with an empty search_path, where a check
// finds only functions that are named with their schema.
func TestSendingRowsLoadFromADump(t *testing.T) {
	d := newTestDB(t)
	f := seed(t, d)
	must(t, inTx(d.conn, false,
		"SET LOCAL search_path = ''",
		"SET LOCAL session_replication_role = replica",
		strings.Replace(sqlSecret("dkim/1", 1, 1, 29), "INTO ", "INTO public.", 1),
		fmt.Sprintf("INSERT INTO public.dkim_keys (id, domain_id, selector) OVERRIDING SYSTEM VALUE VALUES (1, %d, 'a')", f.org),
		fmt.Sprintf("INSERT INTO public.alias_external_targets (alias_id, address) VALUES (%d, 'a@b.example')", f.sales),
		fmt.Sprintf("INSERT INTO public.trusted_senders (domain_id, network) VALUES (%d, '192.0.2.0/24')", f.org),
		"UPDATE public.mail_settings SET mail_name = 'mail.example.org'",
		fmt.Sprintf("INSERT INTO public.server_desired_config (server_id, filter_gate_ipv4) VALUES (%d, '192.0.2.1')", f.srv1),
		fmt.Sprintf("INSERT INTO public.agent_release (server_id, release, compatible, seen_at) VALUES (%d, '0.3.0', true, now())", f.srv1),
	))
}
