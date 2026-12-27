-- Bans of addresses that guess passwords, of every edge, and the networks that
-- are never banned (pklnx/nuntius#161). No user name and no password is here.

-- +goose Up

CREATE TABLE bans (
	id bigint GENERATED ALWAYS AS IDENTITY
		CONSTRAINT bans_pkey PRIMARY KEY,
	server_id bigint NOT NULL
		CONSTRAINT bans_server_id_fkey REFERENCES servers ON DELETE CASCADE,
	-- The random id that the edge gave its ban: it counts once, however often
	-- the edge reports it.
	report_id text NOT NULL
		CONSTRAINT bans_report_id_format CHECK (report_id ~ '^[0-9a-f]{32}$'),
	network cidr NOT NULL
		CONSTRAINT bans_network_size CHECK (masklen(network) = CASE family(network) WHEN 4 THEN 32 ELSE 64 END),
	protocol text NOT NULL
		CONSTRAINT bans_protocol_check CHECK (protocol IN ('imap', 'pop3', 'smtp')),
	guesses integer NOT NULL
		CONSTRAINT bans_guesses_range CHECK (guesses BETWEEN 10 AND 100),
	started_at timestamptz NOT NULL,
	ends_at timestamptz NOT NULL,
	lifted_at timestamptz NULL,
	CONSTRAINT bans_length CHECK (ends_at > started_at AND ends_at - started_at <= interval '24 hours'),
	CONSTRAINT bans_report_key UNIQUE (server_id, report_id)
);
CREATE INDEX bans_ends_at ON bans (ends_at);
CREATE INDEX bans_network ON bans (network, id);

CREATE TABLE ban_allowed_networks (
	network cidr
		CONSTRAINT ban_allowed_networks_pkey PRIMARY KEY
		CONSTRAINT ban_allowed_networks_size CHECK (nuntius_is_trusted_network(network)),
	created_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
-- The networks that are never banned are part of the publication, so the stored
-- one counts as out of date. The lock is LockClassDesiredState.
SELECT pg_advisory_xact_lock(9801, 0);
DROP TABLE ban_allowed_networks;
DROP TABLE bans;
UPDATE desired_state_head SET data_revision = data_revision + 1;
