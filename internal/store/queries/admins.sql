-- Administrators and the names of the pages. A writer takes the row of web_names first, then the one of
-- the administrator (locks.go).

-- name: WebNames :one
SELECT admin_name, user_name FROM web_names;

-- name: LockWebNames :one
SELECT admin_name, user_name FROM web_names FOR UPDATE;

-- Until the end of the transaction the names stay: a link or a passkey is made for the name of now.
-- name: ShareWebNames :one
SELECT admin_name, user_name FROM web_names FOR SHARE;

-- name: SetWebNames :exec
UPDATE web_names SET admin_name = sqlc.narg(admin_name), user_name = sqlc.narg(user_name);

-- Whether mail already has the name: the mail name, or a name in the mail certificate.
-- name: IsMailName :one
SELECT (EXISTS (SELECT 1 FROM mail_settings WHERE mail_name = sqlc.arg(name)::text)
	OR EXISTS (SELECT 1 FROM public_tls_profile WHERE sqlc.arg(name)::text = ANY (names)))::boolean;

-- name: InsertAdmin :one
INSERT INTO admins (name, handle) VALUES (sqlc.arg(name), sqlc.arg(handle)) RETURNING id;

-- name: LockAdmin :one
SELECT id, (password_hash IS NOT NULL)::boolean AS has_password FROM admins WHERE name = sqlc.arg(name) FOR UPDATE;

-- name: LockAdmins :many
SELECT id, name, (password_hash IS NOT NULL)::boolean AS has_password FROM admins ORDER BY id FOR UPDATE;

-- name: ListAdmins :many
SELECT a.name, (a.password_hash IS NOT NULL)::boolean AS has_password, a.created_at,
	(SELECT count(*) FROM admin_passkeys p WHERE p.admin_id = a.id) AS passkeys,
	l.expires_at AS link_expires_at
FROM admins a LEFT JOIN admin_links l ON l.admin_id = a.id
ORDER BY a.name;

-- name: DeleteAdmin :exec
DELETE FROM admins WHERE id = sqlc.arg(id);

-- name: ClearAdminPassword :exec
UPDATE admins SET password_hash = NULL, totp_kek_id = NULL, totp_sealed = NULL, totp_step = NULL WHERE id = sqlc.arg(id);

-- name: ReplaceAdminLink :one
INSERT INTO admin_links (admin_id, secret_hash) VALUES (sqlc.arg(admin_id), sqlc.arg(secret_hash))
ON CONFLICT (admin_id) DO UPDATE SET secret_hash = EXCLUDED.secret_hash, created_at = EXCLUDED.created_at, expires_at = EXCLUDED.expires_at
RETURNING expires_at;

-- name: DeletePasskeysOfAdmin :execrows
DELETE FROM admin_passkeys WHERE admin_id = sqlc.arg(admin_id);

-- name: DeleteSessionsOfAdmin :execrows
DELETE FROM admin_sessions WHERE admin_id = sqlc.arg(admin_id);

-- name: DeleteAdminPasskeys :execrows
DELETE FROM admin_passkeys;

-- name: DeleteAdminLinks :execrows
DELETE FROM admin_links;

-- name: DeleteAdminSessions :execrows
DELETE FROM admin_sessions;

-- name: DeleteUserSessions :execrows
DELETE FROM user_sessions;
