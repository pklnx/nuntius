-- The release of refused mail (pklnx/nuntius#167): one row for each mailbox that a mail
-- of the quarantine is to reach, and what became of it. An edge delivers it. The row
-- goes with the mail.

-- +goose Up

CREATE TABLE refused_mail_releases (
	mail_id bigint NOT NULL
		CONSTRAINT refused_mail_releases_mail_id_fkey REFERENCES refused_mails ON DELETE CASCADE,
	mailbox_id bigint NOT NULL
		CONSTRAINT refused_mail_releases_mailbox_id_fkey REFERENCES mailboxes ON DELETE CASCADE,
	-- unclear: the mail went out and nothing says that it did not arrive.
	state text NOT NULL DEFAULT 'waiting'
		CONSTRAINT refused_mail_releases_state_check CHECK (state IN ('waiting', 'sending', 'done', 'failed', 'unclear')),
	-- How often an edge took it, and how often it went out without an answer.
	tries integer NOT NULL DEFAULT 0
		CONSTRAINT refused_mail_releases_tries_range CHECK (tries >= 0),
	unknown integer NOT NULL DEFAULT 0
		CONSTRAINT refused_mail_releases_unknown_range CHECK (unknown BETWEEN 0 AND 2),
	ordered_at timestamptz NOT NULL,
	due_at timestamptz NOT NULL,
	-- Of the edge that delivers it now: who it is, the secret name of its try, until when
	-- it is its own, and whether it has got the last piece of the mail.
	server_id bigint NULL
		CONSTRAINT refused_mail_releases_server_id_fkey REFERENCES servers ON DELETE RESTRICT,
	claim bytea NULL
		CONSTRAINT refused_mail_releases_claim_length CHECK (octet_length(claim) = 16),
	lease_until timestamptz NULL,
	last_piece boolean NOT NULL DEFAULT false,
	-- The tries before: a late "it arrived" of one of them still counts.
	old_claims bytea[] NOT NULL DEFAULT '{}',
	ended_at timestamptz NULL,
	-- Why the last try did not reach the mailbox.
	error text NULL
		CONSTRAINT refused_mail_releases_error_check CHECK (error IN ('full', 'store', 'refused', 'edge', 'off', 'copy')),
	CONSTRAINT refused_mail_releases_pkey PRIMARY KEY (mail_id, mailbox_id),
	CONSTRAINT refused_mail_releases_claimed CHECK (
		(state = 'sending') = (claim IS NOT NULL)
		AND (state = 'sending') = (server_id IS NOT NULL)
		AND (state = 'sending') = (lease_until IS NOT NULL)
		AND (state = 'sending' OR NOT last_piece)),
	CONSTRAINT refused_mail_releases_ended CHECK ((state IN ('done', 'failed', 'unclear')) = (ended_at IS NOT NULL)),
	CONSTRAINT refused_mail_releases_failed CHECK (state <> 'failed' OR error IS NOT NULL)
);
CREATE INDEX refused_mail_releases_open ON refused_mail_releases (due_at) WHERE state IN ('waiting', 'sending');

-- +goose Down
DROP TABLE refused_mail_releases;
