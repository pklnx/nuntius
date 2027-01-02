-- Logins and sessions of the users' page (user_sessions.go), with the two limits of sessions.sql.

-- A locked mailbox, also by its domain, is as unknown as none.
-- name: UserLogin :one
SELECT m.id, m.password_hash FROM mailboxes m JOIN domains d ON d.id = m.domain_id
WHERE m.local_part = sqlc.arg(local_part) AND d.name = sqlc.arg(domain_name) AND m.state = 'active' AND d.active;

-- name: ShareMailbox :one
SELECT domain_id, password_hash, state FROM mailboxes WHERE id = sqlc.arg(id) FOR SHARE;

-- name: ShareDomain :one
SELECT active FROM domains WHERE id = sqlc.arg(id) FOR SHARE;

-- name: InsertUserSession :exec
INSERT INTO user_sessions (token_hash, mailbox_id) VALUES (sqlc.arg(token_hash), sqlc.arg(mailbox_id));

-- name: UseUserSession :one
UPDATE user_sessions s SET used_at = greatest(s.used_at, now()) FROM mailboxes m JOIN domains d ON d.id = m.domain_id
WHERE m.id = s.mailbox_id AND s.token_hash = sqlc.arg(token_hash)
	AND s.used_at > now() - interval '30 minutes' AND s.created_at > now() - interval '12 hours'
RETURNING m.local_part, d.name AS domain_name;

-- name: DeleteUserSession :exec
DELETE FROM user_sessions WHERE token_hash = sqlc.arg(token_hash);

-- name: DeleteOldUserSessions :exec
DELETE FROM user_sessions WHERE token_hash IN (SELECT token_hash FROM user_sessions
	WHERE used_at <= now() - interval '30 minutes' OR created_at <= now() - interval '12 hours' FOR UPDATE SKIP LOCKED);

-- name: ReplaceMailboxHash :execrows
UPDATE mailboxes SET password_hash = sqlc.arg(new_hash) WHERE id = sqlc.arg(id) AND password_hash = sqlc.arg(old_hash);
