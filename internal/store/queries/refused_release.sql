-- The release of refused mail (pklnx/nuntius#167). The time is the caller's.

-- Before every row of a release its mail is locked, so orders, tries and reports for one
-- mail take turns, and a deletion comes before or after them.
-- name: LockRefusedMail :one
SELECT copy FROM refused_mails WHERE id = sqlc.arg(id) FOR NO KEY UPDATE;

-- name: CountOpenReleases :one
SELECT count(*) FROM refused_mail_releases WHERE state IN ('waiting', 'sending');

-- name: ListReleases :many
SELECT r.mailbox_id, (m.local_part || '@' || d.name)::text AS address, r.state, r.tries, r.unknown, r.ordered_at, r.due_at, r.lease_until, r.ended_at, r.error
FROM refused_mail_releases r JOIN mailboxes m ON m.id = r.mailbox_id JOIN domains d ON d.id = m.domain_id
WHERE r.mail_id = sqlc.arg(mail_id)
ORDER BY address;

-- A row that is open stays as it is, so an order never makes a second delivery of one
-- that is on its way. One that has ended begins again; with forget it knows nothing of
-- the tries before, not even a late report.
-- name: OrderRelease :execrows
INSERT INTO refused_mail_releases (mail_id, mailbox_id, ordered_at, due_at)
VALUES (sqlc.arg(mail_id), sqlc.arg(mailbox_id), sqlc.arg(now), sqlc.arg(now))
ON CONFLICT (mail_id, mailbox_id) DO UPDATE
SET state = 'waiting', tries = 0, unknown = 0, ordered_at = excluded.ordered_at, due_at = excluded.due_at, ended_at = NULL, error = NULL,
	old_claims = CASE WHEN sqlc.arg(forget)::boolean THEN '{}' ELSE refused_mail_releases.old_claims END
WHERE refused_mail_releases.state IN ('done', 'failed', 'unclear');

-- The mails of which an edge has a try that is over.
-- name: ExpiredReleases :many
SELECT DISTINCT mail_id FROM refused_mail_releases WHERE state = 'sending' AND lease_until <= sqlc.arg(now) ORDER BY mail_id LIMIT 20;

-- The mail that waits longest.
-- name: DueRelease :one
SELECT mail_id FROM refused_mail_releases
WHERE state = 'waiting' AND due_at <= sqlc.arg(now) ORDER BY due_at, mail_id LIMIT 1;

-- A mailbox that was switched off after the order gets nothing.
-- name: EndReleasesOfClosedMailboxes :execrows
UPDATE refused_mail_releases r SET state = CASE WHEN r.unknown > 0 THEN 'unclear' ELSE 'failed' END, error = 'off', ended_at = sqlc.arg(now)
FROM mailboxes m JOIN domains d ON d.id = m.domain_id
WHERE r.mail_id = sqlc.arg(mail_id) AND r.state = 'waiting' AND m.id = r.mailbox_id AND NOT (m.state = 'active' AND d.active);

-- name: ClaimReleases :execrows
UPDATE refused_mail_releases
SET state = 'sending', tries = tries + 1, server_id = sqlc.arg(server_id), claim = sqlc.arg(claim), lease_until = sqlc.arg(lease_until), last_piece = false
WHERE mail_id = sqlc.arg(mail_id) AND state = 'waiting' AND due_at <= sqlc.arg(now);

-- name: ClaimedMailboxes :many
SELECT r.mailbox_id, (m.local_part || '@' || d.name)::text AS address
FROM refused_mail_releases r JOIN mailboxes m ON m.id = r.mailbox_id JOIN domains d ON d.id = m.domain_id
WHERE r.claim = sqlc.arg(claim) ORDER BY address;

-- Only the edge that has the try, and only as long as it has it.
-- name: ClaimedMail :one
SELECT mail_id FROM refused_mail_releases
WHERE claim = sqlc.arg(claim) AND server_id = sqlc.arg(server_id) AND lease_until > sqlc.arg(now) LIMIT 1;

-- name: MarkLastPiece :exec
UPDATE refused_mail_releases SET last_piece = true WHERE claim = sqlc.arg(claim);

-- The mail of a try, also of one that is over.
-- name: MailOfClaim :one
SELECT mail_id FROM refused_mail_releases
WHERE claim = sqlc.arg(claim)::bytea OR sqlc.arg(claim)::bytea = ANY (old_claims) LIMIT 1;

-- name: ReleaseOfClaim :many
SELECT mailbox_id, state, tries, unknown, claim, last_piece, coalesce(sqlc.arg(claim)::bytea = claim, false)::boolean AS current
FROM refused_mail_releases
WHERE mail_id = sqlc.arg(mail_id) AND (claim = sqlc.arg(claim)::bytea OR sqlc.arg(claim)::bytea = ANY (old_claims));

-- name: ExpiredClaims :many
SELECT mailbox_id, tries, unknown, claim, last_piece
FROM refused_mail_releases WHERE mail_id = sqlc.arg(mail_id) AND state = 'sending' AND lease_until <= sqlc.arg(now);

-- What became of a try. Without a time for the next one the row has ended.
-- name: EndTry :exec
UPDATE refused_mail_releases
SET state = sqlc.arg(state), unknown = sqlc.arg(unknown), error = sqlc.narg(error), due_at = coalesce(sqlc.narg(due_at)::timestamptz, due_at), ended_at = sqlc.narg(ended_at),
	old_claims = CASE WHEN claim IS NULL THEN old_claims ELSE array_append(old_claims, claim) END,
	server_id = NULL, claim = NULL, lease_until = NULL, last_piece = false
WHERE mail_id = sqlc.arg(mail_id) AND mailbox_id = sqlc.arg(mailbox_id);

-- The copy cannot be read, so no try can help.
-- name: FailReleasesOfMail :exec
UPDATE refused_mail_releases
SET state = CASE WHEN unknown > 0 OR last_piece THEN 'unclear' ELSE 'failed' END, error = 'copy', ended_at = sqlc.arg(now),
	old_claims = CASE WHEN claim IS NULL THEN old_claims ELSE array_append(old_claims, claim) END,
	server_id = NULL, claim = NULL, lease_until = NULL, last_piece = false
WHERE mail_id = sqlc.arg(mail_id) AND state IN ('waiting', 'sending');

-- Whom an address leads to (internal/edgereplica, Directory).
-- name: RecipientDomain :one
SELECT d.id, d.name, (d.active AND a.active)::boolean AS active FROM domains d
JOIN (SELECT x.id AS domain_id, true AS active FROM domains x WHERE x.name = sqlc.arg(name)
	UNION ALL SELECT y.domain_id, y.active FROM alias_domains y WHERE y.name = sqlc.arg(name)) a ON a.domain_id = d.id
LIMIT 1;

-- name: RecipientMailbox :one
SELECT id FROM mailboxes WHERE domain_id = sqlc.arg(domain_id) AND local_part = sqlc.arg(local_part);

-- name: RecipientAlias :one
SELECT id, active FROM aliases WHERE domain_id = sqlc.arg(domain_id) AND local_part IS NOT DISTINCT FROM sqlc.narg(local_part);

-- name: ActiveMailboxes :many
SELECT m.id, (m.local_part || '@' || d.name)::text AS address FROM mailboxes m JOIN domains d ON d.id = m.domain_id
WHERE m.state = 'active' AND d.active
	AND (m.id = sqlc.arg(mailbox_id) OR m.id IN (SELECT t.mailbox_id FROM alias_targets t WHERE t.alias_id = sqlc.arg(alias_id)));

-- name: OutsideTargets :many
SELECT address FROM alias_external_targets WHERE alias_id = sqlc.arg(alias_id) ORDER BY address;

-- The servers whose filter has no certificate for the quarantine: they refuse mail, but
-- no copy of it arrives.
-- name: FiltersWithoutQuarantine :many
SELECT s.name FROM servers s
WHERE s.removed_at IS NULL AND 'filter' = ANY (s.roles)
	AND EXISTS (SELECT 1 FROM certificates c WHERE c.server_id = s.id AND c.purpose = 'agent')
	AND NOT EXISTS (SELECT 1 FROM certificates c WHERE c.server_id = s.id AND c.purpose = 'filter'
		AND c.revoked_at IS NULL AND c.not_after > sqlc.arg(now)::timestamptz)
ORDER BY s.name;
