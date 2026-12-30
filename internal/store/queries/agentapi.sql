-- Agent reads and observational reports do not dirty source state. A short
-- transaction holds the server row before selecting publication or writing status.
-- name: AgentCRLs :many
SELECT anchor, number, this_update, next_update,
 CASE WHEN octet_length(der) <= 32768 THEN der ELSE NULL END::bytea AS der
FROM anchor_crls ORDER BY anchor LIMIT 5;

-- name: AgentCurrentCertificate :one
SELECT CASE WHEN octet_length(der) <= 4096 THEN der ELSE NULL END::bytea AS der
FROM certificates
WHERE server_id = sqlc.arg(server_id) AND purpose = sqlc.arg(purpose)
 AND spki_sha256 = sqlc.arg(spki_sha256) AND revoked_at IS NULL
 AND not_before <= sqlc.arg(at_time) AND not_after > sqlc.arg(at_time)
ORDER BY not_before DESC, serial DESC LIMIT 1;

-- name: ServerStoreJoining :one
SELECT EXISTS (SELECT 1 FROM stores WHERE server_id = sqlc.arg(server_id) AND state = 'joining');

-- A server that joins again starts its counters again: its old reports, with
-- their components (ON DELETE CASCADE), would refuse every new one.
-- name: DeleteAgentStatus :exec
DELETE FROM agent_status WHERE server_id = sqlc.arg(server_id);

-- What a server reported for a role that it loses now.
-- name: DeleteAgentRoleStatus :exec
DELETE FROM agent_status WHERE server_id = sqlc.arg(server_id) AND role = sqlc.arg(role);

-- StoreActivationEvidence reads everything an activation relies on in one
-- statement, so in one snapshot. applied_generation counts only in a component
-- row that is healthy itself. Active stores are counted as the publication
-- counts them: those of removed servers do not matter.
-- name: StoreActivationEvidence :one
SELECT h.generation,
 (h.generation > 0 AND h.data_revision = h.published_revision)::boolean AS current,
 EXISTS (SELECT 1 FROM agent_status a
  WHERE a.server_id = sqlc.arg(server_id) AND a.role = 'store'
   AND a.healthy AND a.error_code = '' AND a.generation = h.generation) AS healthy,
 (SELECT count(*) FROM agent_component_status c
  WHERE c.server_id = sqlc.arg(server_id) AND c.role = 'store' AND c.component IN ('store-gate', 'dovecot')
   AND c.healthy AND c.written_generation = h.generation AND c.applied_generation = h.generation) AS components,
 (SELECT count(*) FROM stores s JOIN servers sv ON sv.id = s.server_id
  WHERE s.state = 'active' AND sv.removed_at IS NULL) AS active_stores
FROM desired_state_head h WHERE h.id;

-- What a server's agent runs: an observation, never source data.
-- name: RecordAgentRelease :exec
INSERT INTO agent_release (server_id, release, compatible, seen_at)
VALUES (sqlc.arg(server_id), sqlc.arg(release), sqlc.arg(compatible), sqlc.arg(seen_at))
ON CONFLICT (server_id) DO UPDATE SET release = excluded.release, compatible = excluded.compatible, seen_at = excluded.seen_at;

-- name: ListAgentReleases :many
SELECT server_id, release, compatible, seen_at FROM agent_release;

-- The joined servers that get no change before their update.
-- name: OutdatedServers :many
SELECT s.name, r.release FROM servers s JOIN agent_release r ON r.server_id = s.id
WHERE NOT r.compatible AND s.joined_at IS NOT NULL AND s.removed_at IS NULL
ORDER BY s.name COLLATE "C";
