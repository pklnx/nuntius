package store_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/store"
)

const tlsSchemaSecrets = `INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES
 ('tls/edge',1,'\x01',decode(repeat('00',16),'hex'),decode(repeat('00',29),'hex')),
 ('acme/account',1,'\x01',decode(repeat('00',16),'hex'),decode(repeat('00',29),'hex')),
 ('acme/challenge',1,'\x01',decode(repeat('00',16),'hex'),decode(repeat('00',29),'hex'));`
const tlsSchemaProfile = `INSERT INTO public_tls_profile(mode,revision,epoch,tls_sequence,names) VALUES('imported',1,1,1,'{mail.example.org}');`
const tlsSchemaEdge = `INSERT INTO servers(id,name,roles,joined_at) OVERRIDING SYSTEM VALUE VALUES(11,'tls-schema','{edge}',now()); INSERT INTO public_tls_edge(server_id) VALUES(11);`
const tlsSchemaCertificate = `INSERT INTO public_tls_certificate(version,chain_pem,names,fingerprint,serial,not_before,not_after) VALUES(1,'\x01','{mail.example.org}',repeat('a',64),'01',now(),now()+interval '1 day');`
const tlsSchemaOrder = `INSERT INTO acme_order(revision,epoch,status,leaf_version,challenge_version,csr,csr_sha256,deadline,attempts) VALUES(1,1,'staged',1,1,'\x01',decode(repeat('00',32),'hex'),now()+interval '10 minutes',1);`
const tlsSchemaAccount = `INSERT INTO acme_account(issuer,kid,status,secret_version) VALUES('https://acme-v02.api.letsencrypt.org/directory','https://acme-v02.api.letsencrypt.org/acme/account/1','valid',1);`
const tlsSchemaStatus = `INSERT INTO public_tls_status(server_id,tls_sequence,content_id,state,conflict,challenge,observed_at) VALUES(11,1,repeat('a',64),'none','','none',now());`

func TestPublicTLSSchemaConstraints(t *testing.T) {
	d := newTestDB(t)
	desiredSchemaFields(t, d, "public_tls_profile", tlsSchemaProfile, []desiredSchemaField{
		{"singleton", "id=%s", []string{"true"}, []string{"false"}, ""},
		{"mode", "mode=%s", []string{"'imported'"}, []string{"'other'", "'acme'"}, ""},
		{"revision", "revision=%s", []string{"1", "9223372036854775807"}, []string{"0"}, ""},
		{"epoch", "epoch=%s", []string{"1", "9223372036854775807"}, []string{"0"}, ""},
		{"T", "tls_sequence=%s", []string{"1", "9223372036854775807"}, []string{"0"}, ""},
		{"names", "names=%s", []string{"'{mail.example.org}'", "ARRAY(SELECT 'mail'||i||'.example.org' FROM generate_series(1,10) i ORDER BY ('mail'||i||'.example.org') COLLATE \"C\")"}, []string{"'{}'", "array_fill('mail.example.org'::text,ARRAY[11])", "'{MAIL.example.org}'", "'{mail.local}'", "'{127.0.0.1}'", "'{mail.example.org,mail.example.org}'", "'{z.example.org,a.example.org}'", "ARRAY[NULL::text]", "ARRAY[repeat('a',254)]"}, ""},
		{"terms pair", "terms_url=%s", []string{"NULL"}, []string{"'https://terms.example.org/'"}, ""},
		{"active FK", "active_version=%s", []string{"NULL"}, []string{"99"}, "23503"},
		{"error", "last_error=%s", []string{"NULL", "'expired'", "'terms_changed'", "'account_refused'", "'certificate_refused'"}, []string{"'raw upstream secret'"}, ""},
		{"content version", "content_version=%s", []string{"0", "1"}, []string{"-1"}, ""},
		{"failures", "failures=%s", []string{"0", "2147483647"}, []string{"-1"}, ""},
		{"error name", "last_error='expired',last_error_name=%s", []string{"NULL", "'mail.example.org'"}, []string{"'raw text'", "'mail.local'"}, ""},
		{"error name alone", "last_error_name=%s", []string{"NULL"}, []string{"'mail.example.org'"}, ""},
		{"problem", "last_error='expired',last_problem=%s", []string{"NULL", "'urn:ietf:params:acme:error:rateLimited'", "repeat('a',128)"}, []string{"''", "'raw text'", "repeat('a',129)"}, ""},
		{"problem alone", "last_problem=%s", []string{"NULL"}, []string{"'dns'"}, ""},
		{"issued names", "last_issued_at=now(),last_issued_names=%s", []string{"'{mail.example.org}'"}, []string{"NULL", "'{}'", "'{mail.local}'"}, ""},
		{"issued time", "last_issued_names='{mail.example.org}',last_issued_at=%s", []string{"now()"}, []string{"NULL"}, ""},
	})
	setup := tlsSchemaProfile + `UPDATE public_tls_profile SET terms_url='https://terms.example.org/',agreed_at=now(),mode='acme';`
	desiredSchemaFields(t, d, "public_tls_profile", setup, []desiredSchemaField{
		{"terms URL bound", "terms_url=%s", []string{"repeat('a',2048)"}, []string{"''", "repeat('a',2049)", "NULL"}, ""},
		{"terms time", "agreed_at=%s", []string{"now()"}, []string{"NULL"}, ""},
	})
	desiredSchemaFields(t, d, "acme_account", tlsSchemaSecrets+tlsSchemaAccount, []desiredSchemaField{
		{"account singleton", "id=%s", []string{"true"}, []string{"false"}, ""},
		{"issuer", "issuer=%s", []string{"'https://acme-v02.api.letsencrypt.org/directory'"}, []string{"'https://other.example.org/'"}, ""},
		{"kid", "kid=%s", []string{"'https://acme-v02.api.letsencrypt.org/acme/account/1'"}, []string{"'https://other.example.org/1'", "'https://acme-v02.api.letsencrypt.org/a?token=x'", "repeat('a',2049)"}, ""},
		{"account status", "status=%s", []string{"'valid'", "'revoked'", "'deactivated'"}, []string{"'unknown'"}, ""},
		{"account name", "secret_name=%s", []string{"'acme/account'"}, []string{"'tls/edge'"}, ""},
		{"account FK", "secret_version=%s", []string{"1"}, []string{"2"}, "23503"},
	})
	desiredSchemaFields(t, d, "acme_order", tlsSchemaSecrets+tlsSchemaProfile+tlsSchemaOrder, []desiredSchemaField{
		{"order revision", "revision=%s", []string{"1"}, []string{"0"}, ""},
		{"order epoch", "epoch=%s", []string{"1"}, []string{"0"}, ""},
		{"order status", "status=%s", []string{"'pending'", "'uncertain'"}, []string{"'unknown'"}, ""},
		{"order URL", "order_url=%s", []string{"NULL", "'https://acme-v02.api.letsencrypt.org/acme/order/1'"}, []string{"'https://other.example.org/'", "repeat('x',2049)"}, ""},
		{"leaf name", "leaf_name=%s", []string{"'tls/edge'"}, []string{"'acme/account'"}, ""},
		{"challenge name", "challenge_name=%s", []string{"'acme/challenge'"}, []string{"'acme/account'"}, ""},
		{"leaf FK", "leaf_version=%s", []string{"1"}, []string{"2"}, "23503"},
		{"challenge FK", "challenge_version=%s", []string{"1"}, []string{"2"}, "23503"},
		{"CSR", "csr=%s", []string{"decode(repeat('00',8192),'hex')"}, []string{"'\\x'", "decode(repeat('00',8193),'hex')"}, ""},
		{"CSR hash", "csr_sha256=%s", []string{"decode(repeat('00',32),'hex')"}, []string{"'\\x01'"}, ""},
		{"challenges", "challenges=%s", []string{"'[]'", "'[{},{},{},{},{},{},{},{},{},{}]'"}, []string{"'{}'", "'[1,2,3,4,5,6,7,8,9,10,11]'", "jsonb_build_array(repeat('x',65536))"}, ""},
		{"chain", "chain_pem=%s", []string{"NULL", "'\\x01'", "decode(repeat('00',32768),'hex')"}, []string{"'\\x'", "decode(repeat('00',32769),'hex')"}, ""},
		{"attempts", "attempts=%s", []string{"1", "2147483647"}, []string{"0"}, ""},
		{"order profile FK", "profile_id=%s", []string{"true"}, []string{"false"}, "23503"},
	})
	setup = tlsSchemaProfile + tlsSchemaEdge + tlsSchemaStatus
	desiredSchemaFields(t, d, "public_tls_status", setup, []desiredSchemaField{
		{"status T", "tls_sequence=%s", []string{"0", "1"}, []string{"-1"}, ""},
		{"content ID", "content_id=%s", []string{"repeat('a',64)"}, []string{"repeat('a',63)", "NULL"}, ""},
		{"nothing accepted", "tls_sequence=0,content_id=NULL,state=%s", []string{"'unknown'"}, []string{"'none'", "'dropped'"}, ""},
		{"nothing accepted has no T", "content_id=NULL,state='unknown',tls_sequence=%s", []string{"0"}, []string{"1"}, ""},
		{"state", "state=%s", []string{"'certificate'", "'none'", "'not_assigned'", "'dropped'", "'unknown'"}, []string{"'raw text'"}, ""},
		{"conflict", "conflict=%s", []string{"''", "'control_rollback'", "'certificate_kept'"}, []string{"'raw text'"}, ""},
		{"challenge", "challenge_epoch=1,challenge_id=repeat('a',64),challenge=%s", []string{"'waiting'", "'ready'", "'no_responder'", "'expired'"}, []string{"'none'", "'raw text'"}, ""},
		{"challenge epoch", "challenge='ready',challenge_id=repeat('a',64),challenge_epoch=%s", []string{"1"}, []string{"0", "NULL"}, ""},
		{"challenge ID", "challenge='ready',challenge_epoch=1,challenge_id=%s", []string{"repeat('a',64)"}, []string{"'bad'", "NULL"}, ""},
		{"postfix version", "postfix_version=%s", []string{"NULL", "1"}, []string{"0"}, ""},
		{"dovecot version", "dovecot_version=%s", []string{"NULL", "1"}, []string{"0"}, ""},
		{"status FK", "server_id=%s", []string{"11"}, []string{"99"}, "23503"},
	})
	desiredSchemaFields(t, d, "public_tls_edge", tlsSchemaProfile+tlsSchemaEdge, []desiredSchemaField{
		{"edge drop", "dropped_sequence=1,dropped_at=%s", []string{"now()"}, []string{"NULL"}, ""},
		{"edge drop T", "dropped_at=now(),dropped_sequence=%s", []string{"1"}, []string{"NULL", "0"}, ""},
		{"no edge drop", "dropped_at=NULL,dropped_sequence=%s", []string{"NULL"}, []string{"1"}, ""},
		{"edge server FK", "server_id=%s", []string{"11"}, []string{"99"}, "23503"},
		{"edge profile FK", "profile_id=%s", []string{"true"}, []string{"false"}, "23503"},
	})
	// Immutable rows are tested on INSERT, since UPDATE/DELETE must always fail.
	for _, pair := range [][2]string{{"VALUES(1,", "VALUES(0,"}, {"'\\x01','{mail.example.org}'", "'\\x','{mail.example.org}'"}, {"'{mail.example.org}'", "'{}'"}, {"repeat('a',64)", "repeat('a',63)"}, {"'01',now()", "'',now()"}, {"now()+interval '1 day'", "now()-interval '1 day'"}} {
		desiredSchemaStatement(t, d.conn, tlsSchemaSecrets, "certificate positive", tlsSchemaCertificate, "")
		desiredSchemaStatement(t, d.conn, tlsSchemaSecrets, "certificate constraint", strings.Replace(tlsSchemaCertificate, pair[0], pair[1], 1), "23514")
	}
	desiredSchemaStatement(t, d.conn, tlsSchemaSecrets+tlsSchemaCertificate, "certificate immutable update", `UPDATE public_tls_certificate SET serial=serial`, "23514")
	desiredSchemaStatement(t, d.conn, tlsSchemaSecrets+tlsSchemaCertificate, "certificate immutable delete", `DELETE FROM public_tls_certificate`, "23514")
	desiredSchemaStatement(t, d.conn, tlsSchemaSecrets, "secret immutable update", `UPDATE control_secrets SET public=public`, "23514")
	desiredSchemaStatement(t, d.conn, tlsSchemaSecrets, "secret immutable delete", `DELETE FROM control_secrets`, "23514")
	for _, sealed := range []string{"28", "8221"} {
		desiredSchemaStatement(t, d.conn, "", "optional secret bound", fmt.Sprintf(`INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES('tls/edge',1,'\x01',decode(repeat('00',16),'hex'),decode(repeat('00',%s),'hex'))`, sealed), "23514")
	}
	desiredSchemaStatement(t, d.conn, tlsSchemaProfile, "profile primary key", tlsSchemaProfile, "23505")
	desiredSchemaStatement(t, d.conn, tlsSchemaSecrets+tlsSchemaAccount, "account primary key", tlsSchemaAccount, "23505")
	desiredSchemaStatement(t, d.conn, tlsSchemaSecrets+tlsSchemaProfile+tlsSchemaOrder, "order primary key", tlsSchemaOrder, "23505")
	desiredSchemaStatement(t, d.conn, tlsSchemaProfile+tlsSchemaEdge+tlsSchemaStatus, "status primary key", tlsSchemaStatus, "23505")

	desiredSchemaStatement(t, d.conn, tlsSchemaSecrets+tlsSchemaCertificate, "certificate primary key", tlsSchemaCertificate, "23505")
	desiredSchemaStatement(t, d.conn, tlsSchemaProfile+tlsSchemaEdge, "edge primary key", `INSERT INTO public_tls_edge(server_id) VALUES(11)`, "23505")
	desiredSchemaStatement(t, d.conn, "", "certificate FK", tlsSchemaCertificate, "23503")
	for _, pair := range [][2]string{{"'\\x01','{mail.example.org}'", "decode(repeat('00',65537),'hex'),'{mail.example.org}'"}, {"'01',now()", "repeat('a',129),now()"}, {"'{mail.example.org}'", "ARRAY[NULL::text]"}} {
		desiredSchemaStatement(t, d.conn, tlsSchemaSecrets, "certificate bound", strings.Replace(tlsSchemaCertificate, pair[0], pair[1], 1), "23514")
	}
	desiredSchemaStatement(t, d.conn, tlsSchemaSecrets, "certificate chain ceiling", strings.Replace(tlsSchemaCertificate, "'\\x01','{mail.example.org}'", "decode(repeat('00',65536),'hex'),'{mail.example.org}'", 1), "")
	desiredSchemaStatement(t, d.conn, tlsSchemaSecrets, "certificate secret name", `INSERT INTO public_tls_certificate(version,secret_name,chain_pem,names,fingerprint,serial,not_before,not_after) VALUES(1,'acme/account','\x01','{mail.example.org}',repeat('a',64),'01',now(),now()+interval '1 day')`, "23514")
	for _, public := range []string{"NULL", "'\\x'", "decode(repeat('00',1025),'hex')"} {
		desiredSchemaStatement(t, d.conn, "", "optional public bound", fmt.Sprintf(`INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES('tls/edge',1,%s,decode(repeat('00',16),'hex'),decode(repeat('00',29),'hex'))`, public), "23514")
	}
	desiredSchemaStatement(t, d.conn, "", "optional maximum fields", `INSERT INTO control_secrets(name,version,public,kek_id,sealed) VALUES('tls/edge',1,decode(repeat('00',1024),'hex'),decode(repeat('00',16),'hex'),decode(repeat('00',8220),'hex'))`, "")
	desiredSchemaNotNull(t, d, "public_tls_profile", tlsSchemaProfile, "mode", "revision", "epoch", "tls_sequence", "content_version", "failures", "names")
	desiredSchemaNotNull(t, d, "acme_account", tlsSchemaSecrets+tlsSchemaAccount, "issuer", "kid", "status", "secret_name", "secret_version")
	desiredSchemaNotNull(t, d, "acme_order", tlsSchemaSecrets+tlsSchemaProfile+tlsSchemaOrder, "revision", "epoch", "status", "leaf_name", "leaf_version", "challenge_name", "challenge_version", "csr", "csr_sha256", "challenges", "deadline", "attempts")
	desiredSchemaNotNull(t, d, "public_tls_status", setup, "server_id", "tls_sequence", "state", "conflict", "challenge", "observed_at")
}
func TestPublicTLSMigrationRollback(t *testing.T) {
	d := newTestDB(t)
	ctx := t.Context()
	if err := d.st.MigrateDownTo(ctx, 6); err != nil {
		t.Fatal(err)
	}
	if _, err := d.st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.conn.Exec(ctx, tlsSchemaProfile); err != nil {
		t.Fatal(err)
	}
	if err := d.st.MigrateDownTo(ctx, 6); err == nil {
		t.Fatal("rollback discarded configured profile")
	}
	var n int
	if err := d.conn.QueryRow(ctx, `SELECT count(*) FROM public_tls_profile`).Scan(&n); err != nil || n != 1 {
		t.Fatal("refusal lost state", err)
	}
	if _, err := d.conn.Exec(ctx, `DELETE FROM public_tls_profile`); err != nil {
		t.Fatal(err)
	}
	if err := d.st.MigrateDownTo(ctx, 6); err != nil {
		t.Fatal(err)
	}
	if _, err := d.st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	_ = store.LockClassDesiredState
}
