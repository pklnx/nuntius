-- Mail that the filter refused, encrypted (pklnx/nuntius#164). Everything that
-- names a person is in details; what is in clear is needed for the deletion, the
-- limits and the list.

-- +goose Up

CREATE TABLE refused_mails (
	-- What the operator types.
	id bigint GENERATED ALWAYS AS IDENTITY
		CONSTRAINT refused_mails_pkey PRIMARY KEY,
	-- Bound into the encryption: an id can come again after a restore.
	uid bytea NOT NULL
		CONSTRAINT refused_mails_uid_key UNIQUE
		CONSTRAINT refused_mails_uid_length CHECK (octet_length(uid) = 16),
	kek_id bytea NOT NULL
		CONSTRAINT refused_mails_kek_id_length CHECK (octet_length(kek_id) = 16),
	received_at timestamptz NOT NULL,
	-- Of the mail, also when there is no copy.
	size bigint NOT NULL
		CONSTRAINT refused_mails_size_range CHECK (size >= 0),
	-- The filter that sent it. A server is only marked as removed, so its row
	-- stays.
	server_id bigint NOT NULL
		CONSTRAINT refused_mails_server_id_fkey REFERENCES servers ON DELETE RESTRICT,
	reason text NOT NULL
		CONSTRAINT refused_mails_reason_check CHECK (reason IN ('virus', 'spam', 'rule')),
	copy text NOT NULL
		CONSTRAINT refused_mails_copy_check CHECK (copy IN ('writing', 'kept', 'too_large', 'full', 'failed')),
	-- Sealed, at most 8 KiB before that.
	details bytea NOT NULL
		CONSTRAINT refused_mails_details_length CHECK (octet_length(details) BETWEEN 28 AND 8220)
);
CREATE INDEX refused_mails_received_at ON refused_mails (received_at);

CREATE TABLE refused_mail_pieces (
	mail_id bigint NOT NULL
		CONSTRAINT refused_mail_pieces_mail_id_fkey REFERENCES refused_mails ON DELETE CASCADE,
	n integer NOT NULL
		CONSTRAINT refused_mail_pieces_n_range CHECK (n >= 0),
	-- Sealed, at most 1 MiB before that.
	sealed bytea NOT NULL
		CONSTRAINT refused_mail_pieces_sealed_length CHECK (octet_length(sealed) BETWEEN 28 AND 1048604),
	CONSTRAINT refused_mail_pieces_pkey PRIMARY KEY (mail_id, n)
);
-- Encrypted bytes do not compress.
ALTER TABLE refused_mails ALTER COLUMN details SET STORAGE EXTERNAL;
ALTER TABLE refused_mail_pieces ALTER COLUMN sealed SET STORAGE EXTERNAL;

ALTER TABLE mail_settings ADD COLUMN refused_mail_days integer NOT NULL DEFAULT 30
	CONSTRAINT mail_settings_refused_mail_days_range CHECK (refused_mail_days BETWEEN 1 AND 90);

-- +goose Down
ALTER TABLE mail_settings DROP COLUMN refused_mail_days;
DROP TABLE refused_mail_pieces;
DROP TABLE refused_mails;
