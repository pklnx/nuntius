-- Sending to the internet (pklnx/nuntius#159): DKIM keys, the switch, limits,
-- the mail name, trusted senders and the SRS key. Every write holds the
-- desired-state lock.

-- A domain or an alias domain; T1 keeps the names apart.
-- name: MailDomain :one
SELECT d.id, false AS is_alias, d.sending FROM domains d WHERE d.name = sqlc.arg(name)
UNION ALL
SELECT a.id, true AS is_alias, a.sending FROM alias_domains a WHERE a.name = sqlc.arg(name);

-- name: ListDKIMKeys :many
SELECT k.id, k.selector, k.state, k.created_at, k.activated_at, k.replaced_at, s.public
FROM dkim_keys k
JOIN control_secrets s ON s.name = k.secret_name AND s.version = k.secret_version
WHERE k.domain_id IS NOT DISTINCT FROM sqlc.narg(domain_id)::bigint
	AND k.alias_domain_id IS NOT DISTINCT FROM sqlc.narg(alias_domain_id)::bigint
ORDER BY array_position('{new,active,old}'::text[], k.state), k.replaced_at DESC, k.id;

-- name: CountDKIMKeys :one
SELECT count(*) FROM dkim_keys;

-- The id comes first, because the key is sealed under its name dkim/<id>.
-- name: NextDKIMKeyID :one
SELECT nextval(pg_get_serial_sequence('dkim_keys', 'id'))::bigint AS id;

-- name: InsertMailSecret :exec
INSERT INTO control_secrets (name, version, public, kek_id, sealed)
VALUES (sqlc.arg(name), sqlc.arg(version), sqlc.narg(public), sqlc.arg(kek_id), sqlc.arg(sealed));

-- name: InsertDKIMKey :exec
INSERT INTO dkim_keys (id, domain_id, alias_domain_id, selector) OVERRIDING SYSTEM VALUE
VALUES (sqlc.arg(id), sqlc.narg(domain_id), sqlc.narg(alias_domain_id), sqlc.arg(selector));

-- name: ReplaceDKIMKey :exec
UPDATE dkim_keys SET state = 'old', replaced_at = sqlc.arg(at_time)::timestamptz WHERE id = sqlc.arg(id);

-- name: ActivateDKIMKey :exec
UPDATE dkim_keys SET state = 'active', activated_at = sqlc.arg(at_time)::timestamptz, replaced_at = NULL WHERE id = sqlc.arg(id);

-- name: DeleteDKIMKey :exec
DELETE FROM dkim_keys WHERE id = sqlc.arg(id);

-- name: DeleteDKIMSecret :exec
DELETE FROM control_secrets WHERE name = 'dkim/' || sqlc.arg(id)::bigint::text;

-- name: SetDomainSending :exec
UPDATE domains SET sending = sqlc.arg(sending) WHERE id = sqlc.arg(id);

-- name: SetAliasDomainSending :exec
UPDATE alias_domains SET sending = sqlc.arg(sending) WHERE id = sqlc.arg(id);

-- name: CountExternalAliases :one
SELECT count(DISTINCT t.alias_id) FROM alias_external_targets t JOIN aliases a ON a.id = t.alias_id
WHERE a.domain_id = sqlc.arg(domain_id);

-- name: ExternalTargetAt :one
SELECT EXISTS (SELECT 1 FROM alias_external_targets WHERE split_part(address, '@', 2) = sqlc.arg(domain)::text);

-- name: MailSettings :one
SELECT mail_name, mailbox_hour, mailbox_day, edge_hour FROM mail_settings WHERE id;

-- name: SetMailName :exec
UPDATE mail_settings SET mail_name = sqlc.arg(mail_name)::text WHERE id;

-- name: SetSendingLimits :exec
UPDATE mail_settings SET mailbox_hour = sqlc.arg(mailbox_hour), mailbox_day = sqlc.arg(mailbox_day), edge_hour = sqlc.arg(edge_hour) WHERE id;

-- name: ListMailboxLimits :many
SELECT m.local_part, d.name AS domain_name, m.limit_hour, m.limit_day
FROM mailboxes m JOIN domains d ON d.id = m.domain_id
WHERE m.limit_hour IS NOT NULL OR m.limit_day IS NOT NULL
ORDER BY d.name COLLATE "C", m.local_part COLLATE "C";

-- name: InsertTrustedSender :exec
INSERT INTO trusted_senders (domain_id, network) VALUES (sqlc.arg(domain_id), sqlc.arg(network));

-- name: DeleteTrustedSender :execrows
DELETE FROM trusted_senders WHERE domain_id = sqlc.arg(domain_id) AND network = sqlc.arg(network);

-- name: CountTrustedSenders :one
SELECT count(*) FROM trusted_senders;

-- name: ListTrustedSenders :many
SELECT d.name AS domain_name, t.network
FROM trusted_senders t JOIN domains d ON d.id = t.domain_id
WHERE (sqlc.narg(domain_name)::text IS NULL OR d.name = sqlc.narg(domain_name))
ORDER BY d.name COLLATE "C", t.network;

-- name: LatestSRSKey :one
SELECT version, created_at FROM control_secrets WHERE name = 'srs' ORDER BY version DESC LIMIT 1;

-- name: DeleteSRSKeysBefore :execrows
DELETE FROM control_secrets WHERE name = 'srs' AND version < sqlc.arg(version);
