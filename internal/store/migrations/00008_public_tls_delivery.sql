-- Public TLS delivery (#97, part 1 of #6): the version of the content ID, a
-- stored drop of an edge, what the ACME worker must remember, and the edges'
-- reports. T (tls_sequence) and the core generation G stay separate.
-- +goose Up
-- The terms URL carries the document's version, so its hash is gone; it was
-- never written. The pair check on it goes with the column.
ALTER TABLE public_tls_profile DROP COLUMN terms_sha256;
ALTER TABLE public_tls_profile DROP CONSTRAINT public_tls_profile_last_error_check;
ALTER TABLE public_tls_profile
    -- The formula version of the last raise of T; 0 is before the first.
    ADD COLUMN content_version integer NOT NULL DEFAULT 0 CHECK (content_version >= 0),
    ADD COLUMN failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    ADD COLUMN last_error_name text CHECK (last_error_name IS NULL OR public_tls_names_valid(ARRAY[last_error_name])),
    -- The CA's problem class, never its text.
    ADD COLUMN last_problem text CHECK (last_problem ~ '^[A-Za-z0-9:._-]{1,128}$'),
    ADD COLUMN last_issued_at timestamptz,
    ADD COLUMN last_issued_names text[] CHECK (last_issued_names IS NULL OR public_tls_names_valid(last_issued_names)),
    ADD CONSTRAINT public_tls_profile_terms_check CHECK ((terms_url IS NULL) = (agreed_at IS NULL)),
    ADD CONSTRAINT public_tls_profile_last_error_check CHECK (last_error IN ('dns_unavailable','issuer_unavailable','issuer_rate_limited','challenge_not_ready','authorization_failed','invalid_certificate','policy_refused','apply_failed','expired','control_rollback','terms_changed','account_refused','certificate_refused')),
    ADD CONSTRAINT public_tls_profile_error_detail_check CHECK (last_error IS NOT NULL OR (last_error_name IS NULL AND last_problem IS NULL)),
    ADD CONSTRAINT public_tls_profile_issued_check CHECK ((last_issued_at IS NULL) = (last_issued_names IS NULL));

ALTER TABLE acme_order ADD COLUMN chain_pem bytea CHECK (octet_length(chain_pem) BETWEEN 1 AND 32768);

-- A row with dropped_at is an edge whose certificate an operator took away. An
-- edge without a row is only not assigned, and keeps what it holds.
ALTER TABLE public_tls_edge ADD COLUMN dropped_at timestamptz;

-- Nothing ever wrote this table. It now belongs to the server, not to the
-- assignment: an edge that is not assigned must be able to say that it still
-- holds a certificate.
DROP TABLE public_tls_status;
CREATE TABLE public_tls_status (
    server_id bigint PRIMARY KEY REFERENCES servers(id),
    -- T and content ID of the last accepted answer; 0 and NULL without one.
    tls_sequence bigint NOT NULL CHECK (tls_sequence >= 0),
    content_id text CHECK (content_id ~ '^[0-9a-f]{64}$'),
    state text NOT NULL CHECK (state IN ('certificate','none','not_assigned','dropped','unknown')),
    conflict text NOT NULL CHECK (conflict IN ('','control_rollback','certificate_kept')),
    challenge text NOT NULL CHECK (challenge IN ('none','waiting','ready','no_responder','expired')),
    challenge_epoch bigint CHECK (challenge_epoch > 0),
    challenge_id text CHECK (challenge_id ~ '^[0-9a-f]{64}$'),
    postfix_version integer CHECK (postfix_version > 0),
    dovecot_version integer CHECK (dovecot_version > 0),
    observed_at timestamptz NOT NULL,
    CONSTRAINT public_tls_status_accepted_check CHECK (content_id IS NOT NULL OR (tls_sequence = 0 AND state = 'unknown')),
    CONSTRAINT public_tls_status_challenge_pair_check CHECK ((challenge = 'none') = (challenge_epoch IS NULL) AND (challenge = 'none') = (challenge_id IS NULL))
);

-- +goose Down
-- Refuse rollback rather than discard installed material or its config, as
-- 00007 does. Reports are observations only and go.
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM public_tls_profile) OR EXISTS (SELECT 1 FROM public_tls_certificate)
 OR EXISTS (SELECT 1 FROM acme_account) OR EXISTS (SELECT 1 FROM control_secrets WHERE name IN ('tls/edge','acme/account','acme/challenge')) THEN
  RAISE EXCEPTION 'public TLS state exists; migration rollback refused';
 END IF;
END $$;
-- +goose StatementEnd
DROP TABLE public_tls_status;
CREATE TABLE public_tls_status (
    server_id bigint PRIMARY KEY REFERENCES public_tls_edge(server_id) ON DELETE CASCADE,
    tls_sequence bigint NOT NULL CHECK (tls_sequence > 0),
    response_sha256 text NOT NULL CHECK (response_sha256 ~ '^[0-9a-f]{64}$'),
    order_epoch bigint CHECK (order_epoch > 0),
    challenge_sha256 text CHECK (challenge_sha256 ~ '^[0-9a-f]{64}$'),
    mail_sha256 text CHECK (mail_sha256 ~ '^[0-9a-f]{64}$'),
    outcome text NOT NULL CHECK (outcome IN ('pending','active','apply_failed','expired','control_rollback')),
    observed_at timestamptz NOT NULL
);
ALTER TABLE public_tls_edge DROP COLUMN dropped_at;
ALTER TABLE acme_order DROP COLUMN chain_pem;
ALTER TABLE public_tls_profile
    DROP CONSTRAINT public_tls_profile_issued_check,
    DROP CONSTRAINT public_tls_profile_error_detail_check,
    DROP CONSTRAINT public_tls_profile_last_error_check,
    DROP CONSTRAINT public_tls_profile_terms_check,
    DROP COLUMN last_issued_names,
    DROP COLUMN last_issued_at,
    DROP COLUMN last_problem,
    DROP COLUMN last_error_name,
    DROP COLUMN failures,
    DROP COLUMN content_version,
    ADD COLUMN terms_sha256 text CHECK (terms_sha256 ~ '^[0-9a-f]{64}$');
ALTER TABLE public_tls_profile
    ADD CONSTRAINT public_tls_profile_last_error_check CHECK (last_error IN ('dns_unavailable','issuer_unavailable','issuer_rate_limited','challenge_not_ready','authorization_failed','invalid_certificate','policy_refused','apply_failed','expired','control_rollback')),
    ADD CONSTRAINT public_tls_profile_check CHECK ((terms_url IS NULL AND terms_sha256 IS NULL AND agreed_at IS NULL) OR (terms_url IS NOT NULL AND terms_sha256 IS NOT NULL AND agreed_at IS NOT NULL));
