package store_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/pklnx/nuntius/internal/testwait"
)

// These SQL fixtures deliberately bypass the operator API: the database must
// reject invalid persistent state even when the caller has not validated it.
// Each candidate rolls back, so bounds need only one small reusable fixture.
const desiredSchemaServers = `INSERT INTO servers (id, name, roles) OVERRIDING SYSTEM VALUE
 VALUES (11, 'schema-one', '{store,edge}'), (12, 'schema-two', '{store,edge}');`

const desiredSchemaPublication = `INSERT INTO desired_state_publication
 (generation, source_revision, deployment_id, created_at, schema_version, source, public_material)
 VALUES (1, 0, '0123456789abcdef0123456789abcdef', now(), 1, '\x01', '\x02');`

const desiredSchemaStatus = desiredSchemaServers + `
 INSERT INTO agent_status (server_id, role, received_at, generation, healthy, error_code, digest)
 VALUES (11, 'store', now(), 1, false, '', decode(repeat('ab', 32), 'hex'));`

const desiredSchemaComponent = desiredSchemaStatus + `
 INSERT INTO agent_component_status (server_id, role, component, written_generation, local_counter, digest, healthy)
 VALUES (11, 'store', 'dovecot', 1, 1, decode(repeat('cd', 32), 'hex'), false);`

type desiredSchemaField struct {
	name       string
	assignment string
	accepted   []string
	rejected   []string
	code       string
}

func desiredSchemaStatement(t *testing.T, conn *pgx.Conn, setup, label, stmt, wantCode string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), testwait.Limit(t))
		defer stop()
		if err := tx.Rollback(cleanup); err != nil {
			t.Errorf("%s: rollback: %v", label, err)
		}
	}()
	if setup != "" {
		if _, err := tx.Exec(ctx, setup); err != nil {
			t.Fatalf("%s: fixture: %v", label, err)
		}
	}
	tag, err := tx.Exec(ctx, stmt)
	code, _ := pgRule(err)
	if code != wantCode || (wantCode == "" && err != nil) {
		t.Fatalf("%s: got %v (SQLSTATE %s), want %q", label, err, code, wantCode)
	}
	if wantCode == "" && tag.RowsAffected() == 0 {
		t.Fatalf("%s: accepted statement affected no row", label)
	}
}

func desiredSchemaFields(t *testing.T, d *testDB, table, setup string, fields []desiredSchemaField) {
	t.Helper()
	for _, f := range fields {
		for _, value := range f.accepted {
			desiredSchemaStatement(t, d.conn, setup, f.name+" accepts "+value,
				"UPDATE "+table+" SET "+fmt.Sprintf(f.assignment, value), "")
		}
		code := f.code
		if code == "" {
			code = "23514"
		}
		for _, value := range f.rejected {
			desiredSchemaStatement(t, d.conn, setup, f.name+" refuses "+value,
				"UPDATE "+table+" SET "+fmt.Sprintf(f.assignment, value), code)
		}
	}
}

func desiredSchemaNotNull(t *testing.T, d *testDB, table, setup string, columns ...string) {
	t.Helper()
	for _, column := range columns {
		desiredSchemaStatement(t, d.conn, setup, table+"."+column+" remains present",
			"UPDATE "+table+" SET "+column+" = "+column, "")
		desiredSchemaStatement(t, d.conn, setup, table+"."+column+" refuses NULL",
			"UPDATE "+table+" SET "+column+" = NULL", "23502")
	}
}

func TestDesiredStateSchemaHead(t *testing.T) {
	d := newTestDB(t)
	desiredSchemaFields(t, d, "desired_state_head", "", []desiredSchemaField{
		{"singleton", "id = %s", []string{"true"}, []string{"false"}, ""},
		{"data revision", "data_revision = %s", []string{"0", "9223372036854775807"}, []string{"-1"}, ""},
		{"published revision", "data_revision = 9223372036854775807, published_revision = %s", []string{"0", "9223372036854775807"}, []string{"-1"}, ""},
		{"published not ahead", "data_revision = 1, published_revision = %s", []string{"0", "1"}, []string{"2"}, ""},
		{"generation", "generation = %s, published_at = now()", []string{"1", "9223372036854775807"}, []string{"-1"}, ""},
		{"unpublished timestamp", "generation = 0, published_at = %s", []string{"NULL"}, []string{"now()"}, ""},
		{"published timestamp", "generation = 1, published_at = %s", []string{"now()"}, []string{"NULL"}, ""},
		{"generation representation", "generation = %s, published_at = now()", []string{"9223372036854775807"}, []string{"9223372036854775808"}, "22003"},
		{"revision representation", "data_revision = %s", []string{"9223372036854775807"}, []string{"9223372036854775808"}, "22003"},
	})
	desiredSchemaNotNull(t, d, "desired_state_head", "", "id", "data_revision", "published_revision", "generation")
	desiredSchemaStatement(t, d.conn, "DELETE FROM desired_state_head", "initial singleton", "INSERT INTO desired_state_head DEFAULT VALUES", "")
	desiredSchemaStatement(t, d.conn, "", "duplicate singleton", "INSERT INTO desired_state_head DEFAULT VALUES", "23505")
}

func TestDesiredStateSchemaPublication(t *testing.T) {
	d := newTestDB(t)
	desiredSchemaFields(t, d, "desired_state_publication", desiredSchemaPublication, []desiredSchemaField{
		{"singleton", "id = %s", []string{"true"}, []string{"false"}, ""},
		{"generation", "generation = %s", []string{"1", "9223372036854775807"}, []string{"0", "-1"}, ""},
		{"source revision", "source_revision = %s", []string{"0", "9223372036854775807"}, []string{"-1"}, ""},
		{"deployment identity", "deployment_id = %s", []string{"'0123456789abcdef0123456789abcdef'"}, []string{"''", "repeat('a',31)", "repeat('a',33)", "repeat('A',32)", "repeat('g',32)"}, ""},
		{"schema version", "schema_version = %s", []string{"1", "2", "3"}, []string{"0", "4", "-1"}, ""},
		{"source bytes", "source = repeat('s', %s)::bytea", []string{"1", "12582912"}, []string{"0", "12582913"}, ""},
		{"public material bytes", "public_material = repeat('m', %s)::bytea", []string{"1", "262144"}, []string{"0", "262145"}, ""},
		{"generation representation", "generation = %s", []string{"9223372036854775807"}, []string{"9223372036854775808"}, "22003"},
	})
	desiredSchemaNotNull(t, d, "desired_state_publication", desiredSchemaPublication,
		"id", "generation", "source_revision", "deployment_id", "created_at", "schema_version", "source", "public_material")
	desiredSchemaStatement(t, d.conn, "", "first publication", desiredSchemaPublication, "")
	desiredSchemaStatement(t, d.conn, desiredSchemaPublication, "duplicate publication", desiredSchemaPublication, "23505")
}

func TestDesiredStateSchemaMasterHash(t *testing.T) {
	d := newTestDB(t)
	// Syntactic placeholder only; no password is hashed or persisted by this test.
	hash := "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$" + strings.Repeat("A", 22) + "$" + strings.Repeat("B", 43)
	setup := `INSERT INTO control_secrets (name, version, kek_id, sealed)
 SELECT name, version, decode(repeat('00',16),'hex'), decode(repeat('00',28),'hex')
 FROM (VALUES ('store-master',1), ('store-master',2), ('other',1)) AS v(name,version);`
	insert := "INSERT INTO desired_master_hash (version, password_hash) VALUES (1, '" + hash + "');"
	setup += insert
	desiredSchemaFields(t, d, "desired_master_hash", setup, []desiredSchemaField{
		{"cache secret name", "name = %s", []string{"'store-master'"}, []string{"'other'"}, ""},
		{"cache version reference", "version = %s", []string{"1", "2"}, []string{"0", "3"}, "23503"},
		{"cache hash", "password_hash = %s", []string{"'" + hash + "'"}, []string{
			"'plain-placeholder'", "'" + strings.Replace(hash, "ARGON2ID", "SHA512-CRYPT", 1) + "'",
			"'" + strings.Replace(hash, "v=19", "v=16", 1) + "'", "'" + strings.Replace(hash, "m=65536", "m=65535", 1) + "'",
			"'" + strings.Replace(hash, "t=3", "t=2", 1) + "'", "'" + strings.Replace(hash, "p=1", "p=2", 1) + "'",
			"'" + strings.Replace(hash, strings.Repeat("A", 22), strings.Repeat("A", 21), 1) + "'",
			"'" + strings.Replace(hash, strings.Repeat("A", 22), strings.Repeat("A", 23), 1) + "'",
			"'" + hash[:len(hash)-1] + "'", "'" + hash + "B'", "'" + hash[:len(hash)-1] + "!'",
		}, ""},
	})
	desiredSchemaNotNull(t, d, "desired_master_hash", setup, "name", "version", "password_hash")
	desiredSchemaStatement(t, d.conn, strings.TrimSuffix(setup, insert), "first cached version", insert, "")
	desiredSchemaStatement(t, d.conn, setup, "only one cached master version", insert, "23505")
	desiredSchemaStatement(t, d.conn, setup, "unreferenced version may be deleted", "DELETE FROM control_secrets WHERE name='store-master' AND version=2", "")
	desiredSchemaStatement(t, d.conn, setup, "referenced version cannot be deleted", "DELETE FROM control_secrets WHERE name='store-master' AND version=1", "23503")
}

func TestDesiredStateSchemaConfig(t *testing.T) {
	d := newTestDB(t)
	setup := desiredSchemaServers + `INSERT INTO server_desired_config VALUES (11,'192.0.2.11');`
	desiredSchemaFields(t, d, "server_desired_config", setup, []desiredSchemaField{
		{"edge host address", "edge_gate_ipv4 = %s", []string{"NULL", "'192.0.2.12'", "'192.0.2.12/32'"}, []string{"'2001:db8::12'", "'2001:db8::/32'", "'192.0.2.0/24'"}, ""},
		{"server reference", "server_id = %s", []string{"12"}, []string{"999"}, "23503"},
		{"published identity marker", "edge_identity_published = %s", []string{"false", "true"}, nil, ""},
	})
	desiredSchemaNotNull(t, d, "server_desired_config", setup, "server_id", "edge_identity_published")
	desiredSchemaStatement(t, d.conn, setup, "distinct server/address", "INSERT INTO server_desired_config VALUES (12,'192.0.2.12')", "")
	desiredSchemaStatement(t, d.conn, setup, "duplicate server", "INSERT INTO server_desired_config VALUES (11,'192.0.2.12')", "23505")
	desiredSchemaStatement(t, d.conn, setup, "duplicate address", "INSERT INTO server_desired_config VALUES (12,'192.0.2.11')", "23505")
	desiredSchemaStatement(t, d.conn, desiredSchemaServers, "multiple unconfigured servers", "INSERT INTO server_desired_config VALUES (11,NULL),(12,NULL)", "")
}

func TestDesiredStateSchemaStatus(t *testing.T) {
	d := newTestDB(t)
	desiredSchemaFields(t, d, "agent_status", desiredSchemaStatus, []desiredSchemaField{
		{"role", "role = %s", []string{"'agent'", "'edge'", "'edge-dovecot'", "'store'"}, []string{"''", "'control'", "'STORE'"}, ""},
		{"generation", "generation = %s", []string{"1", "9223372036854775807"}, []string{"0", "-1"}, ""},
		{"successful generation", "generation=2, successful_generation = %s", []string{"NULL", "1", "2"}, []string{"0", "-1", "3"}, ""},
		{"successful generation representation", "generation=9223372036854775807, successful_generation = %s", []string{"9223372036854775807"}, []string{"9223372036854775808"}, "22003"},
		{"error code", "error_code = %s", []string{"''", "'configuration_incomplete'", "'publication_invalid'", "'apply_failed'", "'not_ready'", "'control_rollback'"}, []string{"'arbitrary log text'", "repeat('x',16384)"}, ""},
		{"digest", "digest = decode(repeat('ab',%s),'hex')", []string{"32"}, []string{"0", "31", "33"}, ""},
		{"server reference", "server_id = %s", []string{"12"}, []string{"999"}, "23503"},
	})
	desiredSchemaNotNull(t, d, "agent_status", desiredSchemaStatus, "server_id", "role", "received_at", "generation", "healthy", "error_code", "digest")
	insert := `INSERT INTO agent_status SELECT server_id, 'edge', received_at, generation, successful_generation, healthy, error_code, digest FROM agent_status`
	desiredSchemaStatement(t, d.conn, desiredSchemaStatus, "another bounded role", insert, "")
	desiredSchemaStatement(t, d.conn, desiredSchemaStatus, "duplicate role observation", strings.Replace(insert, "'edge'", "role", 1), "23505")
}

func TestDesiredStateSchemaComponents(t *testing.T) {
	d := newTestDB(t)
	desiredSchemaFields(t, d, "agent_component_status", desiredSchemaComponent, []desiredSchemaField{
		{"component", "component = %s", []string{"'agent'", "'edge'", "'store-gate'", "'edge-gate'", "'dovecot'", "'postfix'", "'unbound'", "'tls'"}, []string{"''", "'unknown'"}, ""},
		{"written generation", "written_generation = %s", []string{"1", "9223372036854775807"}, []string{"0", "-1"}, ""},
		{"applied generation", "written_generation=2, applied_generation = %s", []string{"NULL", "1", "2"}, []string{"0", "-1", "3"}, ""},
		{"applied generation representation", "written_generation=9223372036854775807, applied_generation = %s", []string{"9223372036854775807"}, []string{"9223372036854775808"}, "22003"},
		{"local counter", "local_counter = %s", []string{"1", "9223372036854775808", "9999999999999999999"}, []string{"0", "-1"}, ""},
		{"local counter representation", "local_counter = %s", []string{"9999999999999999999"}, []string{"10000000000000000000"}, "22003"},
		{"digest", "digest = decode(repeat('cd',%s),'hex')", []string{"32"}, []string{"0", "31", "33"}, ""},
		{"role reference", "role = %s", []string{"'store'"}, []string{"'edge'"}, "23503"},
		{"server reference", "server_id = %s", []string{"11"}, []string{"12", "999"}, "23503"},
	})
	desiredSchemaNotNull(t, d, "agent_component_status", desiredSchemaComponent, "server_id", "role", "component", "written_generation", "local_counter", "digest", "healthy")
	insert := `INSERT INTO agent_component_status SELECT server_id, role, 'postfix', written_generation, applied_generation, local_counter, digest, healthy FROM agent_component_status`
	desiredSchemaStatement(t, d.conn, desiredSchemaComponent, "distinct component", insert, "")
	desiredSchemaStatement(t, d.conn, desiredSchemaComponent, "duplicate component", strings.Replace(insert, "'postfix'", "component", 1), "23505")
}

func TestDesiredStateSchemaRoutes(t *testing.T) {
	d := newTestDB(t)
	setup := desiredSchemaServers + `INSERT INTO stores (server_id, gate_name) VALUES (11,'schema-one.store.nuntius.internal');`
	desiredSchemaFields(t, d, "stores", setup, []desiredSchemaField{
		{"joining route", "egress_port = %s", []string{"NULL", "4", "20000", "29996", "65532"}, []string{"1", "20001", "65533", "65534", "65535", "65536", "0", "-4"}, ""},
	})
}

func TestDesiredStateSchemaCascades(t *testing.T) {
	d := newTestDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	// Populate both servers. A role deletion must remove only its components;
	// deleting one server must not touch another server's observed/config state.
	statements := []string{
		desiredSchemaComponent,
		`INSERT INTO server_desired_config VALUES (11,'192.0.2.11'),(12,'192.0.2.12')`,
		`INSERT INTO agent_status SELECT 12, role, received_at, generation, successful_generation, healthy, error_code, digest FROM agent_status WHERE server_id=11`,
		`INSERT INTO agent_status SELECT 11, 'edge', received_at, generation, successful_generation, healthy, error_code, digest FROM agent_status WHERE server_id=11`,
		`INSERT INTO agent_component_status SELECT 12, role, component, written_generation, applied_generation, local_counter, digest, healthy FROM agent_component_status WHERE server_id=11`,
		`INSERT INTO agent_component_status SELECT 11, 'edge', component, written_generation, applied_generation, local_counter, digest, healthy FROM agent_component_status WHERE server_id=11`,
	}
	for _, sql := range statements {
		if _, err := d.conn.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	check := func(table string, want int) {
		t.Helper()
		var got int
		if err := d.conn.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&got); err != nil || got != want {
			t.Fatalf("%s rows=%d, want %d: %v", table, got, want, err)
		}
	}
	check("agent_status", 3)
	check("agent_component_status", 3)
	if _, err := d.conn.Exec(ctx, `DELETE FROM agent_status WHERE server_id=11 AND role='edge'`); err != nil {
		t.Fatal(err)
	}
	check("agent_status", 2)
	check("agent_component_status", 2)
	if _, err := d.conn.Exec(ctx, `DELETE FROM servers WHERE id=11`); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"servers", "agent_status", "agent_component_status", "server_desired_config"} {
		check(table, 1)
		column := "server_id"
		if table == "servers" {
			column = "id"
		}
		var id int64
		if err := d.conn.QueryRow(ctx, "SELECT "+column+" FROM "+table).Scan(&id); err != nil || id != 12 {
			t.Fatalf("%s surviving server=%d: %v", table, id, err)
		}
	}
}

// Roll back through 00006 even after later unrelated migrations are added.
func desiredSchemaDown(ctx context.Context, t *testing.T, d *testDB) []string {
	t.Helper()
	files := migrationFiles(t)
	for i := len(files) - 1; i >= 0; i-- {
		down, err := d.st.MigrateDown(ctx)
		if err != nil || down != files[i] {
			t.Fatalf("down=%s, want %s: %v", down, files[i], err)
		}
		if down == "00006_desired_state.sql" {
			return files[i:]
		}
	}
	t.Fatal("desired-state migration not found")
	return nil
}

func TestDesiredStateSchemaMigrationRoundTrip(t *testing.T) {
	d := newTestDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	for _, sql := range []string{
		desiredSchemaComponent, desiredSchemaPublication,
		`INSERT INTO server_desired_config VALUES (11,'192.0.2.11')`,
		`INSERT INTO stores (server_id,gate_name,egress_port) VALUES (11,'schema-one.store.nuntius.internal',65532)`,
		`UPDATE desired_state_head SET data_revision=2,published_revision=2,generation=1,published_at=now()`,
	} {
		if _, err := d.conn.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	wantApplied := desiredSchemaDown(ctx, t, d)
	for _, table := range []string{"desired_state_head", "desired_state_publication", "desired_master_hash", "server_desired_config", "agent_status", "agent_component_status"} {
		var absent bool
		if err := d.conn.QueryRow(ctx, "SELECT to_regclass($1) IS NULL", table).Scan(&absent); err != nil || !absent {
			t.Fatalf("down left %s: %v", table, err)
		}
	}
	if n := versionRows(t, d.url, 6); n != 0 {
		t.Fatalf("down retained %d migration version rows", n)
	}
	// Down removes the new block restriction, while preserving preexisting rows.
	desiredSchemaStatement(t, d.conn, "", "old schema permits unaligned route", "UPDATE stores SET egress_port=20001", "")
	var port int
	if err := d.conn.QueryRow(ctx, "SELECT egress_port FROM stores").Scan(&port); err != nil || port != 65532 {
		t.Fatalf("down changed preexisting route=%d: %v", port, err)
	}
	applied, err := d.st.Migrate(ctx)
	if err != nil || strings.Join(applied, " ") != strings.Join(wantApplied, " ") {
		t.Fatalf("up again=%v: %v", applied, err)
	}
	desiredSchemaStatement(t, d.conn, "", "restored schema rejects unaligned route", "UPDATE stores SET egress_port=20001", "23514")
	desiredSchemaStatement(t, d.conn, "", "restored schema retains largest aligned route", "UPDATE stores SET egress_port=65532", "")
	var initial bool
	if err := d.conn.QueryRow(ctx, `SELECT id AND data_revision=0 AND published_revision=0 AND generation=0 AND published_at IS NULL FROM desired_state_head`).Scan(&initial); err != nil || !initial {
		t.Fatalf("restored head not initialized: %v", err)
	}
	if n := versionRows(t, d.url, 6); n != 1 {
		t.Fatalf("up retained %d migration version rows", n)
	}
}

func TestDesiredStateSchemaRefusesExistingInvalidRoutes(t *testing.T) {
	// All were legal before 00006. No UPDATE or allocator runs as part of Up.
	for _, port := range []int{1, 20001, 65533, 65534, 65535} {
		d := newTestDB(t)
		ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
		wantApplied := desiredSchemaDown(ctx, t, d)
		_, err := d.conn.Exec(ctx, desiredSchemaServers)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		if _, err = d.conn.Exec(ctx, `INSERT INTO stores (server_id,gate_name,egress_port) VALUES (11,'unchanged-route.store.nuntius.internal',$1)`, port); err != nil {
			cancel()
			t.Fatal(err)
		}
		var before, after string
		if err = d.conn.QueryRow(ctx, "SELECT row_to_json(stores)::text FROM stores").Scan(&before); err != nil {
			cancel()
			t.Fatal(err)
		}
		_, err = d.st.Migrate(ctx)
		code, constraint := pgRule(err)
		if code != "23514" || constraint != "stores_egress_block" {
			cancel()
			t.Fatalf("port %d: migration got %v, want stores_egress_block refusal", port, err)
		}
		if strings.Contains(err.Error(), "unchanged-route") {
			cancel()
			t.Fatalf("port %d: diagnostic discloses stored row", port)
		}
		if err = d.conn.QueryRow(ctx, "SELECT row_to_json(stores)::text FROM stores").Scan(&after); err != nil || before != after {
			cancel()
			t.Fatalf("port %d changed on refused migration: %v", port, err)
		}
		var absent bool
		if err = d.conn.QueryRow(ctx, "SELECT to_regclass('desired_state_head') IS NULL").Scan(&absent); err != nil || !absent {
			cancel()
			t.Fatalf("port %d: failed migration left partial schema: %v", port, err)
		}
		if n := versionRows(t, d.url, 6); n != 0 {
			cancel()
			t.Fatalf("port %d: failed migration marked applied", port)
		}
		// An explicit fixture/operator correction, not a migration repair, permits
		// the same migration to succeed without leaving a poisoned schema/version.
		if _, err = d.conn.Exec(ctx, "UPDATE stores SET egress_port=20000"); err != nil {
			cancel()
			t.Fatal(err)
		}
		applied, err := d.st.Migrate(ctx)
		if err != nil || strings.Join(applied, " ") != strings.Join(wantApplied, " ") {
			cancel()
			t.Fatalf("port %d: corrected migration=%v: %v", port, applied, err)
		}
		cancel()
	}
}
