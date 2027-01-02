-- Logins and sessions of the two pages (sessions.go). A session counts for 30 minutes after its last
-- use and for 12 hours in all; the same two limits stand in the queries that remove old ones.

-- name: AdminLogin :one
SELECT id, name, handle, password_hash::text AS password_hash, totp_kek_id, totp_sealed
FROM admins WHERE name = sqlc.arg(name) AND password_hash IS NOT NULL;

-- Takes a TOTP code: only if the password and the secret are still those that were checked, and only
-- a later step than the last one.
-- name: TakeAdminCode :execrows
UPDATE admins SET totp_step = sqlc.arg(step)::bigint
WHERE id = sqlc.arg(id) AND password_hash = sqlc.arg(password_hash)::text AND totp_sealed = sqlc.arg(totp_sealed)::bytea
	AND (totp_step IS NULL OR totp_step < sqlc.arg(step)::bigint);

-- name: InsertAdminSession :exec
INSERT INTO admin_sessions (token_hash, admin_id) VALUES (sqlc.arg(token_hash), sqlc.arg(admin_id));

-- The clock can go back, so a time never does (admin_sessions_times).
-- name: UseAdminSession :one
UPDATE admin_sessions s SET used_at = greatest(s.used_at, now()) FROM admins a
WHERE a.id = s.admin_id AND s.token_hash = sqlc.arg(token_hash)
	AND s.used_at > now() - interval '30 minutes' AND s.created_at > now() - interval '12 hours'
RETURNING a.name, (s.login_at > now() - interval '5 minutes')::boolean AS recent_login;

-- name: DeleteAdminSession :exec
DELETE FROM admin_sessions WHERE token_hash = sqlc.arg(token_hash);

-- Two logins at once do not wait for each other here.
-- name: DeleteOldAdminSessions :exec
DELETE FROM admin_sessions WHERE token_hash IN (SELECT token_hash FROM admin_sessions
	WHERE used_at <= now() - interval '30 minutes' OR created_at <= now() - interval '12 hours' FOR UPDATE SKIP LOCKED);

-- name: AdminOfLink :one
SELECT a.name, a.handle, l.expires_at FROM admin_links l JOIN admins a ON a.id = l.admin_id
WHERE l.secret_hash = sqlc.arg(secret_hash) AND l.expires_at > now();

-- name: UseAdminLink :execrows
DELETE FROM admin_links WHERE admin_id = sqlc.arg(admin_id) AND secret_hash = sqlc.arg(secret_hash) AND expires_at > now();

-- name: SetAdminPassword :exec
UPDATE admins SET password_hash = sqlc.arg(password_hash)::text, totp_kek_id = sqlc.arg(totp_kek_id)::bytea,
	totp_sealed = sqlc.arg(totp_sealed)::bytea, totp_step = sqlc.arg(totp_step)::bigint
WHERE id = sqlc.arg(id);

-- Whether the address is never banned, and until when its network is.
-- name: WebOrigin :one
SELECT EXISTS (SELECT 1 FROM ban_allowed_networks a WHERE sqlc.arg(client)::inet <<= a.network)::boolean AS allowed,
	(SELECT max(b.ends_at) FROM bans b WHERE b.network = sqlc.arg(network)::cidr AND b.lifted_at IS NULL AND b.ends_at > sqlc.arg(at_time)::timestamptz)::timestamptz AS banned_until;

-- name: CountWebBans :one
SELECT count(*) AS total, count(*) FILTER (WHERE server_id IS NULL) AS of_web
FROM bans WHERE lifted_at IS NULL AND ends_at > sqlc.arg(at_time)::timestamptz;

-- name: InsertWebBan :exec
INSERT INTO bans (report_id, network, protocol, guesses, started_at, ends_at)
VALUES (sqlc.arg(report_id), sqlc.arg(network), 'web', sqlc.arg(guesses), sqlc.arg(started_at), sqlc.arg(ends_at));
