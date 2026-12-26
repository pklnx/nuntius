-- Data for sending to the internet (pklnx/nuntius#159): DKIM keys, the switch
-- for sending, outside targets of aliases, sending limits, trusted senders,
-- the mail name, and where a filter gate is reached. Private keys stay in
-- control_secrets, sealed; the tables here only point to them.
--
-- T6 now counts both kinds of alias targets. T10 and T11 are new.

-- +goose Up

-- An address outside this installation, in the form an edge accepts
-- (internal/edgereplica checks the same rule). No '-' at the start: a mail
-- program could read such an address as an option. The inner function has its
-- schema, because pg_dump loads the rows with an empty search_path.
-- +goose StatementBegin
CREATE FUNCTION nuntius_is_external_address(s text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
	SELECT char_length(s) <= 254
		AND s ~ '^[a-z0-9_+=''][a-z0-9._+=''-]{0,63}@[^@]+$'
		AND strpos(s, '..') = 0
		AND strpos(s, '.@') = 0
		AND public.nuntius_is_domain(split_part(s, '@', 2))
$$;
-- +goose StatementEnd

-- A network whose mail is trusted: IPv4 from /16, IPv6 from /32, and no IPv4
-- address in IPv6 form. The type cidr refuses bits behind the mask.
-- +goose StatementBegin
CREATE FUNCTION nuntius_is_trusted_network(n cidr) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
	SELECT CASE family(n)
		WHEN 4 THEN masklen(n) >= 16
		ELSE masklen(n) >= 32 AND NOT n <<= '::ffff:0:0/96'::cidr
	END
$$;
-- +goose StatementEnd

ALTER TABLE domains ADD COLUMN sending boolean NOT NULL DEFAULT false;
ALTER TABLE alias_domains ADD COLUMN sending boolean NOT NULL DEFAULT false;

-- Recipients in an hour and in a day; NULL is the default of mail_settings.
ALTER TABLE mailboxes
	ADD COLUMN limit_hour integer NULL
		CONSTRAINT mailboxes_limit_hour_range CHECK (limit_hour BETWEEN 1 AND 100000),
	ADD COLUMN limit_day integer NULL
		CONSTRAINT mailboxes_limit_day_range CHECK (limit_day BETWEEN 1 AND 100000),
	ADD CONSTRAINT mailboxes_limit_order CHECK (limit_hour <= limit_day);

CREATE TABLE mail_settings (
	id boolean PRIMARY KEY DEFAULT true
		CONSTRAINT mail_settings_single CHECK (id),
	mail_name text NULL
		CONSTRAINT mail_settings_mail_name_format CHECK (nuntius_is_domain(mail_name)),
	mailbox_hour integer NOT NULL DEFAULT 200
		CONSTRAINT mail_settings_mailbox_hour_range CHECK (mailbox_hour BETWEEN 1 AND 100000),
	mailbox_day integer NOT NULL DEFAULT 1000
		CONSTRAINT mail_settings_mailbox_day_range CHECK (mailbox_day BETWEEN 1 AND 100000),
	edge_hour integer NOT NULL DEFAULT 2000
		CONSTRAINT mail_settings_edge_hour_range CHECK (edge_hour BETWEEN 1 AND 100000),
	CONSTRAINT mail_settings_limit_order CHECK (mailbox_hour <= mailbox_day)
);
INSERT INTO mail_settings DEFAULT VALUES;

ALTER TABLE control_secrets ADD CONSTRAINT mail_secret_shape CHECK (
	CASE
		WHEN name LIKE 'dkim/%' THEN name ~ '^dkim/[1-9][0-9]{0,18}$' AND version = 1
			AND public IS NOT NULL AND octet_length(public) BETWEEN 1 AND 512
			AND octet_length(sealed) BETWEEN 29 AND 2048
		WHEN name = 'srs' THEN public IS NULL AND octet_length(sealed) = 60
		ELSE true
	END);

-- The key itself is the row dkim/<id> of control_secrets.
CREATE TABLE dkim_keys (
	id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	domain_id bigint NULL
		CONSTRAINT dkim_keys_domain_id_fkey REFERENCES domains ON DELETE RESTRICT,
	alias_domain_id bigint NULL
		CONSTRAINT dkim_keys_alias_domain_id_fkey REFERENCES alias_domains ON DELETE RESTRICT,
	selector text NOT NULL
		CONSTRAINT dkim_keys_selector_format CHECK (nuntius_is_label(selector)),
	state text NOT NULL DEFAULT 'new'
		CONSTRAINT dkim_keys_state_valid CHECK (state IN ('new', 'active', 'old')),
	created_at timestamptz NOT NULL DEFAULT now(),
	activated_at timestamptz NULL,
	replaced_at timestamptz NULL,
	secret_name text NOT NULL GENERATED ALWAYS AS ('dkim/' || id::text) STORED,
	secret_version integer NOT NULL DEFAULT 1
		CONSTRAINT dkim_keys_secret_version_one CHECK (secret_version = 1),
	CONSTRAINT dkim_keys_one_name CHECK (num_nonnulls(domain_id, alias_domain_id) = 1),
	CONSTRAINT dkim_keys_state_times CHECK (
		(activated_at IS NULL) = (state = 'new') AND (replaced_at IS NOT NULL) = (state = 'old')),
	CONSTRAINT dkim_keys_selector_key UNIQUE NULLS NOT DISTINCT (domain_id, alias_domain_id, selector),
	CONSTRAINT dkim_keys_secret_fkey FOREIGN KEY (secret_name, secret_version)
		REFERENCES control_secrets (name, version) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX dkim_keys_one_new ON dkim_keys (domain_id, alias_domain_id) NULLS NOT DISTINCT WHERE state = 'new';
CREATE UNIQUE INDEX dkim_keys_one_active ON dkim_keys (domain_id, alias_domain_id) NULLS NOT DISTINCT WHERE state = 'active';
CREATE INDEX dkim_keys_alias_domain_id_idx ON dkim_keys (alias_domain_id);
-- secret_name follows from the id.
CREATE TRIGGER dkim_keys_t9_immutable BEFORE UPDATE ON dkim_keys
	FOR EACH ROW EXECUTE FUNCTION nuntius_refuse_change('id', 'domain_id', 'alias_domain_id', 'selector', 'created_at');

-- T10: at commit, a name that may send has an active DKIM key. The name's row
-- is locked in a statement of its own before the key is looked up: a switch
-- and the removal of the key wait for each other, and the second one sees
-- what the first one committed. NO KEY UPDATE, because inserts that refer to
-- the name need not wait.
-- +goose StatementBegin
CREATE FUNCTION nuntius_t10_sending_key() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
	of_domain bigint;
	of_alias_domain bigint;
	switched_on boolean;
BEGIN
	PERFORM nuntius_require_read_committed();
	IF TG_TABLE_NAME = 'dkim_keys' THEN
		of_domain := OLD.domain_id;
		of_alias_domain := OLD.alias_domain_id;
	ELSIF TG_TABLE_NAME = 'domains' THEN
		of_domain := NEW.id;
	ELSE
		of_alias_domain := NEW.id;
	END IF;
	IF of_domain IS NOT NULL THEN
		SELECT sending INTO switched_on FROM domains WHERE id = of_domain FOR NO KEY UPDATE;
	ELSE
		SELECT sending INTO switched_on FROM alias_domains WHERE id = of_alias_domain FOR NO KEY UPDATE;
	END IF;
	IF switched_on IS NOT TRUE THEN
		RETURN NULL;
	END IF;
	PERFORM 1 FROM dkim_keys WHERE state = 'active'
		AND domain_id IS NOT DISTINCT FROM of_domain AND alias_domain_id IS NOT DISTINCT FROM of_alias_domain;
	IF NOT FOUND THEN
		RAISE EXCEPTION 'a domain that sends needs an active DKIM key'
			USING ERRCODE = '23514', CONSTRAINT = 'sending_without_key';
	END IF;
	RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER sending_without_key AFTER INSERT OR UPDATE OF sending ON domains
	DEFERRABLE INITIALLY DEFERRED
	FOR EACH ROW WHEN (NEW.sending) EXECUTE FUNCTION nuntius_t10_sending_key();
CREATE CONSTRAINT TRIGGER sending_without_key AFTER INSERT OR UPDATE OF sending ON alias_domains
	DEFERRABLE INITIALLY DEFERRED
	FOR EACH ROW WHEN (NEW.sending) EXECUTE FUNCTION nuntius_t10_sending_key();
CREATE CONSTRAINT TRIGGER sending_without_key AFTER UPDATE OF state OR DELETE ON dkim_keys
	DEFERRABLE INITIALLY DEFERRED
	FOR EACH ROW WHEN (OLD.state = 'active') EXECUTE FUNCTION nuntius_t10_sending_key();

-- Rows are inserted or deleted, never updated (T9), like alias_targets. That
-- an address is not one of this installation is a rule of the commands.
CREATE TABLE alias_external_targets (
	alias_id bigint NOT NULL
		CONSTRAINT alias_external_targets_alias_id_fkey REFERENCES aliases ON DELETE RESTRICT,
	address text NOT NULL
		CONSTRAINT alias_external_targets_address_format CHECK (nuntius_is_external_address(address)),
	created_at timestamptz NOT NULL DEFAULT now(),
	CONSTRAINT alias_external_targets_pkey PRIMARY KEY (alias_id, address)
);
CREATE TRIGGER alias_external_targets_t9_immutable BEFORE UPDATE ON alias_external_targets
	FOR EACH ROW EXECUTE FUNCTION nuntius_refuse_change();

-- T11: a catch-all does not lead outside: it would forward all spam.
-- +goose StatementBegin
CREATE FUNCTION nuntius_t11_external_catch_all() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
	of_alias text;
BEGIN
	SELECT local_part INTO of_alias FROM aliases WHERE id = NEW.alias_id;
	IF NOT FOUND THEN
		RAISE EXCEPTION 'the referenced row does not exist'
			USING ERRCODE = '23503', CONSTRAINT = 'alias_external_targets_alias_id_fkey';
	END IF;
	IF of_alias IS NULL THEN
		RAISE EXCEPTION 'a catch-all cannot lead outside'
			USING ERRCODE = '23514', CONSTRAINT = 'external_catch_all';
	END IF;
	RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER alias_external_targets_t11_catch_all BEFORE INSERT ON alias_external_targets
	FOR EACH ROW EXECUTE FUNCTION nuntius_t11_external_catch_all();

-- T6 counts the targets of both kinds; the rest is as in 00004.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION nuntius_t6_alias_has_target() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
	checked bigint;
BEGIN
	PERFORM nuntius_require_read_committed();
	IF TG_TABLE_NAME = 'aliases' THEN
		checked := NEW.id;
	ELSE
		checked := OLD.alias_id;
	END IF;
	PERFORM 1 FROM aliases WHERE id = checked FOR UPDATE;
	IF NOT FOUND THEN
		RETURN NULL;
	END IF;
	PERFORM 1 FROM alias_targets WHERE alias_id = checked
		UNION ALL SELECT 1 FROM alias_external_targets WHERE alias_id = checked;
	IF NOT FOUND THEN
		RAISE EXCEPTION 'an alias needs at least one target'
			USING ERRCODE = '23514', CONSTRAINT = 'alias_without_target';
	END IF;
	RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER alias_without_target AFTER DELETE ON alias_external_targets
	DEFERRABLE INITIALLY DEFERRED
	FOR EACH ROW EXECUTE FUNCTION nuntius_t6_alias_has_target();

CREATE TABLE trusted_senders (
	domain_id bigint NOT NULL
		CONSTRAINT trusted_senders_domain_id_fkey REFERENCES domains ON DELETE RESTRICT,
	network cidr NOT NULL
		CONSTRAINT trusted_senders_network_size CHECK (nuntius_is_trusted_network(network)),
	created_at timestamptz NOT NULL DEFAULT now(),
	CONSTRAINT trusted_senders_pkey PRIMARY KEY (domain_id, network)
);

ALTER TABLE server_desired_config
	ADD COLUMN filter_gate_ipv4 inet NULL
		CONSTRAINT server_desired_config_filter_gate_ipv4_key UNIQUE
		CONSTRAINT server_desired_config_filter_gate_ipv4_host CHECK (family(filter_gate_ipv4) = 4 AND masklen(filter_gate_ipv4) = 32),
	ADD COLUMN filter_gate_ipv6 inet NULL
		CONSTRAINT server_desired_config_filter_gate_ipv6_key UNIQUE
		CONSTRAINT server_desired_config_filter_gate_ipv6_host CHECK (family(filter_gate_ipv6) = 6 AND masklen(filter_gate_ipv6) = 128);

-- The release that a server's agent last named: an observation, never part of
-- the publication.
CREATE TABLE agent_release (
	server_id bigint PRIMARY KEY
		CONSTRAINT agent_release_server_id_fkey REFERENCES servers ON DELETE CASCADE,
	release text NOT NULL
		CONSTRAINT agent_release_release_format CHECK (release ~ '^[a-z0-9.-]{1,32}$'),
	compatible boolean NOT NULL,
	seen_at timestamptz NOT NULL
);

-- The names that the filter role reports with, and version 2 of the source.
ALTER TABLE agent_status DROP CONSTRAINT agent_status_role_check;
ALTER TABLE agent_status ADD CONSTRAINT agent_status_role_check
	CHECK (role IN ('agent','edge','edge-dovecot','store','filter','edge-gate'));
ALTER TABLE agent_component_status DROP CONSTRAINT agent_component_status_component_check;
ALTER TABLE agent_component_status ADD CONSTRAINT agent_component_status_component_check
	CHECK (component IN ('agent','edge','store-gate','edge-gate','dovecot','postfix','unbound','tls','filter-gate','rspamd','clamav','olefy'));
ALTER TABLE desired_state_publication DROP CONSTRAINT desired_state_publication_schema_version_check;
ALTER TABLE desired_state_publication ADD CONSTRAINT desired_state_publication_schema_version_check
	CHECK (schema_version IN (1, 2));

-- +goose Down
-- 0.2.0 refuses to start with a secret that it does not know, and it has no
-- place for outside targets and trusted senders, so with any of them this
-- refuses. Own limits, the mail name and the filter's addresses are dropped.
-- The lock (LockClassDesiredState) keeps every writer out until the commit.
-- +goose StatementBegin
DO $$
DECLARE
	gate record;
BEGIN
	PERFORM pg_advisory_xact_lock(9801, 0);
	IF EXISTS (SELECT 1 FROM dkim_keys) OR EXISTS (SELECT 1 FROM control_secrets WHERE name LIKE 'dkim/%') THEN
		RAISE EXCEPTION 'DKIM keys exist: the migration cannot be rolled back; restore the backup from before the update';
	END IF;
	IF EXISTS (SELECT 1 FROM control_secrets WHERE name = 'srs') THEN
		RAISE EXCEPTION 'an SRS key exists: the migration cannot be rolled back; restore the backup from before the update';
	END IF;
	IF EXISTS (SELECT 1 FROM alias_external_targets) THEN
		RAISE EXCEPTION 'aliases lead outside: remove their outside targets first, or restore the backup from before the update';
	END IF;
	IF EXISTS (SELECT 1 FROM trusted_senders) THEN
		RAISE EXCEPTION 'trusted senders exist: remove them first (nuntius trusted-sender list)';
	END IF;
	-- 0.2.0 takes every gate certificate for that of a store.
	SELECT s.name, max(c.not_after) AS not_after INTO gate
		FROM certificates c JOIN servers s ON s.id = c.server_id
		WHERE c.purpose = 'gate' AND c.dns_name LIKE '%.filter.nuntius.internal'
			AND c.revoked_at IS NULL AND c.not_after > now()
		GROUP BY s.name ORDER BY s.name LIMIT 1;
	IF FOUND THEN
		RAISE EXCEPTION 'server % has a valid certificate for its filter gate: run "nuntius server roles % --remove filter" and let the server join again ("nuntius server token % --rejoin"), or remove the server, or wait until %',
			gate.name, gate.name, gate.name, to_char(gate.not_after AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI "UTC"');
	END IF;
END $$;
-- +goose StatementEnd

DELETE FROM agent_component_status WHERE component IN ('filter-gate','rspamd','clamav','olefy');
DELETE FROM agent_status WHERE role IN ('filter','edge-gate');
DROP TABLE agent_release;
-- The stored publication counts as out of date, so 0.2.0 serves nothing from
-- it and makes a new one at its start.
UPDATE desired_state_publication SET schema_version = 1;
UPDATE desired_state_head SET data_revision = data_revision + 1;

ALTER TABLE desired_state_publication DROP CONSTRAINT desired_state_publication_schema_version_check;
ALTER TABLE desired_state_publication ADD CONSTRAINT desired_state_publication_schema_version_check
	CHECK (schema_version = 1);
ALTER TABLE agent_component_status DROP CONSTRAINT agent_component_status_component_check;
ALTER TABLE agent_component_status ADD CONSTRAINT agent_component_status_component_check
	CHECK (component IN ('agent','edge','store-gate','edge-gate','dovecot','postfix','unbound','tls'));
ALTER TABLE agent_status DROP CONSTRAINT agent_status_role_check;
ALTER TABLE agent_status ADD CONSTRAINT agent_status_role_check
	CHECK (role IN ('agent','edge','edge-dovecot','store'));
ALTER TABLE server_desired_config DROP COLUMN filter_gate_ipv6, DROP COLUMN filter_gate_ipv4;
DROP TABLE trusted_senders;
DROP TABLE alias_external_targets;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION nuntius_t6_alias_has_target() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
	checked bigint;
BEGIN
	PERFORM nuntius_require_read_committed();
	IF TG_TABLE_NAME = 'aliases' THEN
		checked := NEW.id;
	ELSE
		checked := OLD.alias_id;
	END IF;
	PERFORM 1 FROM aliases WHERE id = checked FOR UPDATE;
	IF NOT FOUND THEN
		RETURN NULL;
	END IF;
	PERFORM 1 FROM alias_targets WHERE alias_id = checked;
	IF NOT FOUND THEN
		RAISE EXCEPTION 'an alias needs at least one target'
			USING ERRCODE = '23514', CONSTRAINT = 'alias_without_target';
	END IF;
	RETURN NULL;
END
$$;
-- +goose StatementEnd
DROP FUNCTION nuntius_t11_external_catch_all();
DROP TRIGGER sending_without_key ON alias_domains;
DROP TRIGGER sending_without_key ON domains;
DROP TABLE dkim_keys;
DROP FUNCTION nuntius_t10_sending_key();
ALTER TABLE control_secrets DROP CONSTRAINT mail_secret_shape;
DROP TABLE mail_settings;
ALTER TABLE mailboxes DROP COLUMN limit_day, DROP COLUMN limit_hour;
ALTER TABLE alias_domains DROP COLUMN sending;
ALTER TABLE domains DROP COLUMN sending;
DROP FUNCTION nuntius_is_trusted_network(cidr);
DROP FUNCTION nuntius_is_external_address(text);
