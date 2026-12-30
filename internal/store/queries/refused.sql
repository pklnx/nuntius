-- Refused mails (pklnx/nuntius#164). The time is the caller's.

-- What the limits count. Dead rows take space until a VACUUM, so they count as
-- well; one row of a TOAST table holds up to 2 KiB. A copy without pieces takes
-- none: the backup left it out.
-- name: RefusedMailUse :one
SELECT count(*) AS mails,
	coalesce(sum(m.size) FILTER (WHERE m.copy = 'writing'
		OR m.copy = 'kept' AND EXISTS (SELECT 1 FROM refused_mail_pieces p WHERE p.mail_id = m.id)), 0)::bigint AS bytes,
	(SELECT coalesce(pg_stat_get_dead_tuples(c.reltoastrelid), 0) * 2048
		FROM pg_catalog.pg_class c WHERE c.oid = 'refused_mail_pieces'::regclass)::bigint AS dead
FROM refused_mails m;

-- name: InsertRefusedMail :one
INSERT INTO refused_mails (uid, kek_id, received_at, size, server_id, reason, copy, details)
VALUES (sqlc.arg(uid), sqlc.arg(kek_id), sqlc.arg(received_at), sqlc.arg(size), sqlc.arg(server_id), sqlc.arg(reason), sqlc.arg(copy), sqlc.arg(details))
RETURNING id;

-- name: InsertRefusedMailPiece :exec
INSERT INTO refused_mail_pieces (mail_id, n, sealed) VALUES (sqlc.arg(mail_id), sqlc.arg(n), sqlc.arg(sealed));

-- Only a row that is still being written: the clean-up may have given it up.
-- name: FinishRefusedMail :execrows
UPDATE refused_mails SET copy = sqlc.arg(copy) WHERE id = sqlc.arg(id) AND copy = 'writing';

-- Without it the dead rows of a broken upload would count only seconds later.
-- name: FlushStatistics :exec
SELECT pg_stat_force_next_flush();

-- name: FailUnfinishedRefusedMails :execrows
UPDATE refused_mails SET copy = 'failed'
WHERE copy = 'writing' AND received_at NOT BETWEEN sqlc.arg(after)::timestamptz AND sqlc.arg(before)::timestamptz;

-- name: RefusedMailDays :one
SELECT refused_mail_days FROM mail_settings WHERE id;

-- name: SetRefusedMailDays :exec
UPDATE mail_settings SET refused_mail_days = sqlc.arg(days) WHERE id;

-- name: RefusedMail :one
SELECT m.id, m.uid, m.kek_id, m.received_at, m.size, m.server_id, s.name AS server, m.reason, m.copy, m.details,
	(SELECT count(*) FROM refused_mail_pieces p WHERE p.mail_id = m.id) AS pieces
FROM refused_mails m JOIN servers s ON s.id = m.server_id
WHERE m.id = sqlc.arg(id);

-- name: RefusedMailPiece :one
SELECT sealed FROM refused_mail_pieces WHERE mail_id = sqlc.arg(mail_id) AND n = sqlc.arg(n);

-- name: CountRefusedMailCopies :many
SELECT copy, count(*) AS mails FROM refused_mails GROUP BY copy;

-- name: CountRefusedMails :one
SELECT count(*) FROM refused_mails
WHERE copy <> 'writing' AND received_at < sqlc.arg(before)::timestamptz AND (sqlc.arg(reason)::text = '' OR reason = sqlc.arg(reason)::text);

-- name: DeleteRefusedMails :execrows
DELETE FROM refused_mails WHERE id IN (
	SELECT id FROM refused_mails
	WHERE copy <> 'writing' AND received_at < sqlc.arg(before)::timestamptz AND (sqlc.arg(reason)::text = '' OR reason = sqlc.arg(reason)::text)
	ORDER BY id LIMIT sqlc.arg(max_rows)
);

-- name: DeleteRefusedMail :execrows
DELETE FROM refused_mails WHERE id = sqlc.arg(id) AND copy <> 'writing';
