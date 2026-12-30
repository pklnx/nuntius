-- How mail goes at each server with the role edge or filter, for `nuntius status`
-- (pklnx/nuntius#163): numbers and times, no address and no name of another server.

-- +goose Up

CREATE TABLE mail_status (
	-- One row for each server, always the last report.
	server_id bigint
		CONSTRAINT mail_status_pkey PRIMARY KEY
		CONSTRAINT mail_status_server_id_fkey REFERENCES servers ON DELETE CASCADE,
	reported_at timestamptz NOT NULL,
	-- The way of mail to the filter, and since when it is as it is.
	filter_open boolean NOT NULL,
	filter_since timestamptz NOT NULL,
	-- Of the signed data that the edge works with.
	data_at timestamptz NULL,
	-- When the edge's Postfix counted; without it there are no numbers.
	counted_at timestamptz NULL,
	-- For mailboxes here, for other servers, and without a reason yet.
	here_mails integer NOT NULL,
	here_oldest timestamptz NULL,
	outside_mails integer NOT NULL,
	outside_oldest timestamptz NULL,
	untried_mails integer NOT NULL,
	untried_oldest timestamptz NULL,
	-- Of the mail for other servers: how many got no connection, and to how many
	-- different servers there was none.
	no_connection integer NOT NULL,
	unreached_servers integer NOT NULL,
	CONSTRAINT mail_status_here_mails CHECK (here_mails >= 0 AND (here_mails > 0) = (here_oldest IS NOT NULL)),
	CONSTRAINT mail_status_outside_mails CHECK (outside_mails >= 0 AND (outside_mails > 0) = (outside_oldest IS NOT NULL)),
	CONSTRAINT mail_status_untried_mails CHECK (untried_mails >= 0 AND (untried_mails > 0) = (untried_oldest IS NOT NULL)),
	CONSTRAINT mail_status_no_connection_range CHECK (no_connection BETWEEN 0 AND outside_mails),
	CONSTRAINT mail_status_unreached_servers CHECK (unreached_servers >= 0 AND (no_connection = 0 OR unreached_servers > 0)),
	CONSTRAINT mail_status_counted CHECK (counted_at IS NOT NULL OR here_mails + outside_mails + untried_mails + unreached_servers = 0)
);

-- +goose Down
DROP TABLE mail_status;
