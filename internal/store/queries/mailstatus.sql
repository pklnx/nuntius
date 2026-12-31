-- What the servers say about their mail (`nuntius status`). The time is the caller's.

-- filter_since stays while filter_open does.
-- name: UpsertMailStatus :exec
INSERT INTO mail_status AS m (server_id, reported_at, filter_open, filter_since, data_at, counted_at,
	here_mails, here_oldest, outside_mails, outside_oldest, untried_mails, untried_oldest, no_connection, unreached_servers,
	checked_at, learned_spam, learned_normal, valkey_down_since, lists, lists_refused, lists_silent, signatures_at, signatures_number, signatures_made, signatures_fail, signatures_first_day)
VALUES (sqlc.arg(server_id), sqlc.arg(reported_at), sqlc.arg(filter_open), sqlc.arg(reported_at), sqlc.narg(data_at), sqlc.narg(counted_at),
	sqlc.arg(here_mails), sqlc.narg(here_oldest), sqlc.arg(outside_mails), sqlc.narg(outside_oldest), sqlc.arg(untried_mails), sqlc.narg(untried_oldest), sqlc.arg(no_connection), sqlc.arg(unreached_servers),
	sqlc.narg(checked_at), sqlc.narg(learned_spam), sqlc.narg(learned_normal), sqlc.narg(valkey_down_since), sqlc.narg(lists), sqlc.narg(lists_refused), sqlc.narg(lists_silent), sqlc.narg(signatures_at), sqlc.narg(signatures_number), sqlc.narg(signatures_made), sqlc.narg(signatures_fail), sqlc.narg(signatures_first_day))
ON CONFLICT ON CONSTRAINT mail_status_pkey DO UPDATE SET
	reported_at = EXCLUDED.reported_at,
	filter_open = EXCLUDED.filter_open,
	filter_since = CASE WHEN m.filter_open = EXCLUDED.filter_open THEN m.filter_since ELSE EXCLUDED.filter_since END,
	data_at = EXCLUDED.data_at,
	counted_at = EXCLUDED.counted_at,
	here_mails = EXCLUDED.here_mails, here_oldest = EXCLUDED.here_oldest,
	outside_mails = EXCLUDED.outside_mails, outside_oldest = EXCLUDED.outside_oldest,
	untried_mails = EXCLUDED.untried_mails, untried_oldest = EXCLUDED.untried_oldest,
	no_connection = EXCLUDED.no_connection, unreached_servers = EXCLUDED.unreached_servers,
	checked_at = EXCLUDED.checked_at, learned_spam = EXCLUDED.learned_spam, learned_normal = EXCLUDED.learned_normal, valkey_down_since = EXCLUDED.valkey_down_since,
	lists = EXCLUDED.lists, lists_refused = EXCLUDED.lists_refused, lists_silent = EXCLUDED.lists_silent,
	signatures_at = EXCLUDED.signatures_at, signatures_number = EXCLUDED.signatures_number, signatures_made = EXCLUDED.signatures_made, signatures_fail = EXCLUDED.signatures_fail,
	signatures_first_day = EXCLUDED.signatures_first_day;

-- Every server that takes part in mail, also one that has not reported yet.
-- name: ListMailStatus :many
SELECT s.name, s.roles, (m.server_id IS NOT NULL)::boolean AS reported, m.reported_at, m.filter_open, m.filter_since, m.data_at, m.counted_at,
	m.here_mails, m.here_oldest, m.outside_mails, m.outside_oldest, m.untried_mails, m.untried_oldest, m.no_connection, m.unreached_servers,
	m.checked_at, m.learned_spam, m.learned_normal, m.valkey_down_since, m.lists, m.lists_refused, m.lists_silent, m.signatures_at, m.signatures_number, m.signatures_made, m.signatures_fail, m.signatures_first_day
FROM servers s LEFT JOIN mail_status m ON m.server_id = s.id
WHERE s.joined_at IS NOT NULL AND s.removed_at IS NULL AND s.roles && '{edge,filter}'::text[]
ORDER BY s.name COLLATE "C";
