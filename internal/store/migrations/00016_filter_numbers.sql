-- Numbers of the filter in `nuntius status` (pklnx/nuntius#165): how old the virus signatures are,
-- how many mails it has learned, and what the block lists of others say about our questions. No
-- address, and nothing about a single mail.

-- +goose Up

ALTER TABLE mail_status
	-- When rspamd wrote its numbers; without it there are none.
	ADD COLUMN checked_at timestamptz NULL,
	ADD COLUMN learned_spam integer NULL,
	ADD COLUMN learned_normal integer NULL,
	-- Since when filter-valkey does not answer.
	ADD COLUMN valkey_down_since timestamptz NULL,
	-- The block lists that are on, those that refuse our questions, and those without an answer.
	ADD COLUMN lists text[] NULL,
	ADD COLUMN lists_refused text[] NULL,
	ADD COLUMN lists_silent text[] NULL,
	-- When clamd was asked, and what it says about its signatures: their number and when they were
	-- made, or 0 and nothing if it names none; whether the newest ones do not load; and whether the filter
	-- is so new that none were fetched yet.
	ADD COLUMN signatures_at timestamptz NULL,
	ADD COLUMN signatures_number integer NULL,
	ADD COLUMN signatures_made timestamptz NULL,
	ADD COLUMN signatures_fail boolean NULL,
	ADD COLUMN signatures_first_day boolean NULL,
	ADD CONSTRAINT mail_status_checked CHECK (num_nulls(checked_at, learned_spam, learned_normal, lists, lists_refused, lists_silent) IN (0, 6)
		AND (valkey_down_since IS NULL OR checked_at IS NOT NULL)),
	ADD CONSTRAINT mail_status_learned CHECK (learned_spam >= 0 AND learned_normal >= 0),
	ADD CONSTRAINT mail_status_lists CHECK (lists_refused <@ lists AND lists_silent <@ lists AND NOT lists_refused && lists_silent),
	ADD CONSTRAINT mail_status_signatures CHECK (num_nulls(signatures_at, signatures_number, signatures_fail, signatures_first_day) IN (0, 4)
		AND coalesce(signatures_number, 0) >= 0 AND (coalesce(signatures_number, 0) > 0) = (signatures_made IS NOT NULL));

-- +goose Down
ALTER TABLE mail_status
	DROP COLUMN checked_at,
	DROP COLUMN learned_spam,
	DROP COLUMN learned_normal,
	DROP COLUMN valkey_down_since,
	DROP COLUMN lists,
	DROP COLUMN lists_refused,
	DROP COLUMN lists_silent,
	DROP COLUMN signatures_at,
	DROP COLUMN signatures_number,
	DROP COLUMN signatures_made,
	DROP COLUMN signatures_fail,
	DROP COLUMN signatures_first_day;
