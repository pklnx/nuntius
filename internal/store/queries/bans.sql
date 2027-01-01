-- Bans and the networks that are never banned. Every write holds the lock of
-- the bans (LockClassBans). The time is the caller's.

-- name: CountActiveBans :one
SELECT count(*) AS total, count(*) FILTER (WHERE server_id = sqlc.arg(server_id)::bigint) AS of_server
FROM bans WHERE lifted_at IS NULL AND ends_at > sqlc.arg(at_time)::timestamptz;

-- name: BanReportKnown :one
SELECT EXISTS (SELECT 1 FROM bans WHERE server_id = sqlc.arg(server_id)::bigint AND report_id = sqlc.arg(report_id))::boolean AS known,
	EXISTS (SELECT 1 FROM ban_allowed_networks a WHERE sqlc.arg(network)::cidr <<= a.network)::boolean AS allowed;

-- name: LastBan :one
SELECT started_at, ends_at, lifted_at FROM bans WHERE network = sqlc.arg(network) ORDER BY id DESC LIMIT 1;

-- name: InsertBan :exec
INSERT INTO bans (server_id, report_id, network, protocol, guesses, started_at, ends_at)
VALUES (sqlc.arg(server_id)::bigint, sqlc.arg(report_id), sqlc.arg(network), sqlc.arg(protocol), sqlc.arg(guesses), sqlc.arg(started_at), sqlc.arg(ends_at));

-- Bans that ended long ago, and more than the last hundred thousand: no edge
-- can fill the disk.
-- name: PurgeBans :exec
DELETE FROM bans WHERE ends_at < sqlc.arg(before)::timestamptz
	OR (ends_at <= sqlc.arg(at_time)::timestamptz AND id <= (SELECT max(id) FROM bans) - 100000);

-- name: ActiveBans :many
SELECT network, ends_at FROM bans
WHERE lifted_at IS NULL AND ends_at > sqlc.arg(at_time)::timestamptz
ORDER BY ends_at DESC, id LIMIT sqlc.arg(max_rows);

-- A ban from the pages has no edge: control made it.
-- name: ListBans :many
SELECT b.network, b.started_at, b.ends_at, b.lifted_at, b.protocol, b.guesses, coalesce(s.name, 'control') AS edge
FROM bans b LEFT JOIN servers s ON s.id = b.server_id
WHERE sqlc.arg(with_past)::boolean OR (b.lifted_at IS NULL AND b.ends_at > sqlc.arg(at_time)::timestamptz)
ORDER BY b.started_at DESC, b.id DESC;

-- name: LiftBansOf :execrows
UPDATE bans SET lifted_at = sqlc.arg(at_time)::timestamptz
WHERE lifted_at IS NULL AND ends_at > sqlc.arg(at_time)::timestamptz AND network >>= sqlc.arg(network)::cidr;

-- name: LiftBansInside :execrows
UPDATE bans SET lifted_at = sqlc.arg(at_time)::timestamptz
WHERE lifted_at IS NULL AND ends_at > sqlc.arg(at_time)::timestamptz AND network <<= sqlc.arg(network)::cidr;

-- name: CountBanAllowed :one
SELECT count(*) FROM ban_allowed_networks;

-- name: InsertBanAllowed :exec
INSERT INTO ban_allowed_networks (network) VALUES (sqlc.arg(network));

-- name: DeleteBanAllowed :execrows
DELETE FROM ban_allowed_networks WHERE network = sqlc.arg(network);

-- name: ListBanAllowed :many
SELECT network FROM ban_allowed_networks ORDER BY network;
