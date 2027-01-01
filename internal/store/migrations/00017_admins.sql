-- Administrators, their ways to log in, the sessions of the pages and the pages' two names
-- (pklnx/nuntius#219). No session, link or TOTP secret is here in clear: of a session and a link only
-- the SHA-256, and the TOTP secret is sealed with a key from the key-encryption key.

-- +goose Up

-- The names of the two pages. NULL: not set.
CREATE TABLE web_names (
	id boolean NOT NULL DEFAULT true
		CONSTRAINT web_names_pkey PRIMARY KEY
		CONSTRAINT web_names_single CHECK (id),
	admin_name text NULL
		CONSTRAINT web_names_admin_name_format CHECK (nuntius_is_domain(admin_name)),
	user_name text NULL
		CONSTRAINT web_names_user_name_format CHECK (nuntius_is_domain(user_name)),
	CONSTRAINT web_names_differ CHECK (admin_name <> user_name)
);
INSERT INTO web_names DEFAULT VALUES;

CREATE TABLE admins (
	id bigint GENERATED ALWAYS AS IDENTITY
		CONSTRAINT admins_pkey PRIMARY KEY,
	-- "admin:<name>" is the actor in audit_log, which takes 64 characters.
	name text NOT NULL
		CONSTRAINT admins_name_key UNIQUE
		CONSTRAINT admins_name_format CHECK (name ~ '^[a-z0-9]([a-z0-9._-]{0,56}[a-z0-9])?$'),
	-- Random: the user handle of the passkeys, and what the sealed TOTP secret is bound to. An id
	-- can come again after a restore.
	handle bytea NOT NULL
		CONSTRAINT admins_handle_key UNIQUE
		CONSTRAINT admins_handle_length CHECK (octet_length(handle) = 64),
	password_hash text NULL
		CONSTRAINT admins_password_hash_format CHECK (octet_length(password_hash) <= 512 AND password_hash ~ '^\{ARGON2ID\}[!-~]+$'),
	totp_kek_id bytea NULL
		CONSTRAINT admins_totp_kek_id_length CHECK (octet_length(totp_kek_id) = 16),
	-- nonce (12 bytes), a secret of 16 to 64 bytes, tag (16 bytes)
	totp_sealed bytea NULL
		CONSTRAINT admins_totp_sealed_length CHECK (octet_length(totp_sealed) BETWEEN 44 AND 92),
	-- The time step of the last code that was taken: only a later one counts, so a code works once.
	totp_step bigint NULL
		CONSTRAINT admins_totp_step_range CHECK (totp_step >= 0),
	created_at timestamptz NOT NULL DEFAULT now(),
	-- There is no password without a second factor.
	CONSTRAINT admins_password_with_totp CHECK (num_nulls(password_hash, totp_kek_id, totp_sealed) IN (0, 3)
		AND (totp_step IS NULL OR totp_sealed IS NOT NULL))
);

CREATE TABLE admin_passkeys (
	id bigint GENERATED ALWAYS AS IDENTITY
		CONSTRAINT admin_passkeys_pkey PRIMARY KEY,
	admin_id bigint NOT NULL
		CONSTRAINT admin_passkeys_admin_id_fkey REFERENCES admins ON DELETE CASCADE,
	-- At most 1,023 bytes (WebAuthn).
	credential_id bytea NOT NULL
		CONSTRAINT admin_passkeys_credential_id_key UNIQUE
		CONSTRAINT admin_passkeys_credential_id_length CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
	-- The name of the page that it was made for. It works for no other.
	rp_id text NOT NULL
		CONSTRAINT admin_passkeys_rp_id_format CHECK (nuntius_is_domain(rp_id)),
	-- The public key, the flags, the counter and the rest of the record, as the library writes it.
	credential jsonb NOT NULL
		CONSTRAINT admin_passkeys_credential_object CHECK (jsonb_typeof(credential) = 'object' AND octet_length(credential::text) <= 65536),
	-- What the administrator calls it.
	label text NOT NULL
		CONSTRAINT admin_passkeys_label_length CHECK (char_length(label) BETWEEN 1 AND 64),
	created_at timestamptz NOT NULL DEFAULT now(),
	used_at timestamptz NULL
);
CREATE INDEX admin_passkeys_admin_id ON admin_passkeys (admin_id);

-- At most one link for each administrator: a new one replaces the one before. Who uses it deletes its
-- row, so it works once.
CREATE TABLE admin_links (
	admin_id bigint NOT NULL
		CONSTRAINT admin_links_pkey PRIMARY KEY
		CONSTRAINT admin_links_admin_id_fkey REFERENCES admins ON DELETE CASCADE,
	-- SHA-256 of the 32 bytes that stand in the link, as base64url without padding.
	secret_hash bytea NOT NULL
		CONSTRAINT admin_links_secret_hash_key UNIQUE
		CONSTRAINT admin_links_secret_hash_length CHECK (octet_length(secret_hash) = 32),
	created_at timestamptz NOT NULL DEFAULT now(),
	expires_at timestamptz NOT NULL DEFAULT now() + interval '1 hour',
	CONSTRAINT admin_links_hour CHECK (expires_at > created_at AND expires_at <= created_at + interval '1 hour')
);

-- Administrators and users have a table each, so a session of one page is never one of the other.
CREATE TABLE admin_sessions (
	-- SHA-256 of the 32 random bytes in the cookie.
	token_hash bytea NOT NULL
		CONSTRAINT admin_sessions_pkey PRIMARY KEY
		CONSTRAINT admin_sessions_token_hash_length CHECK (octet_length(token_hash) = 32),
	admin_id bigint NOT NULL
		CONSTRAINT admin_sessions_admin_id_fkey REFERENCES admins ON DELETE CASCADE,
	-- The passkey of the login; NULL after one with password and TOTP. So no login can use a passkey
	-- that is gone, and the sessions of a passkey end with it.
	passkey_id bigint NULL
		CONSTRAINT admin_sessions_passkey_id_fkey REFERENCES admin_passkeys ON DELETE CASCADE,
	created_at timestamptz NOT NULL DEFAULT now(),
	used_at timestamptz NOT NULL DEFAULT now(),
	-- The last full login in this session: some changes need one that is not older than 5 minutes.
	login_at timestamptz NOT NULL DEFAULT now(),
	CONSTRAINT admin_sessions_times CHECK (used_at >= created_at AND login_at >= created_at)
);
CREATE INDEX admin_sessions_admin_id ON admin_sessions (admin_id);
CREATE INDEX admin_sessions_passkey_id ON admin_sessions (passkey_id);

CREATE TABLE user_sessions (
	token_hash bytea NOT NULL
		CONSTRAINT user_sessions_pkey PRIMARY KEY
		CONSTRAINT user_sessions_token_hash_length CHECK (octet_length(token_hash) = 32),
	mailbox_id bigint NOT NULL
		CONSTRAINT user_sessions_mailbox_id_fkey REFERENCES mailboxes ON DELETE CASCADE,
	created_at timestamptz NOT NULL DEFAULT now(),
	used_at timestamptz NOT NULL DEFAULT now(),
	CONSTRAINT user_sessions_times CHECK (used_at >= created_at)
);
CREATE INDEX user_sessions_mailbox_id ON user_sessions (mailbox_id);

-- A user's sessions end with every change of the password and when the mailbox or its domain is
-- locked, whoever does it. A login that runs at the same time must check the password hash and both
-- states again in the transaction that adds its session (internal/store/locks.go).
-- +goose StatementBegin
CREATE FUNCTION nuntius_end_sessions_of_mailbox() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
	DELETE FROM user_sessions WHERE mailbox_id = NEW.id;
	RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER mailboxes_end_sessions AFTER UPDATE ON mailboxes FOR EACH ROW
	WHEN (NEW.password_hash IS DISTINCT FROM OLD.password_hash OR (NEW.state <> 'active' AND OLD.state = 'active'))
	EXECUTE FUNCTION nuntius_end_sessions_of_mailbox();

-- +goose StatementBegin
CREATE FUNCTION nuntius_end_sessions_of_domain() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
	DELETE FROM user_sessions s USING mailboxes m WHERE m.id = s.mailbox_id AND m.domain_id = NEW.id;
	RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER domains_end_sessions AFTER UPDATE ON domains FOR EACH ROW
	WHEN (OLD.active AND NOT NEW.active)
	EXECUTE FUNCTION nuntius_end_sessions_of_domain();

-- Control bans the addresses that guess at the pages itself, so such a ban has no edge.
ALTER TABLE bans
	ALTER COLUMN server_id DROP NOT NULL,
	DROP CONSTRAINT bans_protocol_check,
	ADD CONSTRAINT bans_protocol_check CHECK (protocol IN ('imap', 'pop3', 'smtp', 'web')),
	ADD CONSTRAINT bans_web_has_no_edge CHECK ((protocol = 'web') = (server_id IS NULL));

-- +goose Down
-- The administrators are gone, and so are the bans from the pages.
DELETE FROM bans WHERE protocol = 'web';
ALTER TABLE bans
	DROP CONSTRAINT bans_web_has_no_edge,
	DROP CONSTRAINT bans_protocol_check,
	ADD CONSTRAINT bans_protocol_check CHECK (protocol IN ('imap', 'pop3', 'smtp')),
	ALTER COLUMN server_id SET NOT NULL;
DROP TRIGGER domains_end_sessions ON domains;
DROP FUNCTION nuntius_end_sessions_of_domain();
DROP TRIGGER mailboxes_end_sessions ON mailboxes;
DROP FUNCTION nuntius_end_sessions_of_mailbox();
DROP TABLE user_sessions;
DROP TABLE admin_sessions;
DROP TABLE admin_links;
DROP TABLE admin_passkeys;
DROP TABLE admins;
DROP TABLE web_names;
