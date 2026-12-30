-- name: DirtyDesiredState :execrows
UPDATE desired_state_head SET data_revision = data_revision + 1 WHERE id AND data_revision < 9223372036854775807;

-- name: NotifyDesiredState :exec
NOTIFY nuntius_desired_state;

-- name: DesiredServerConfig :one
SELECT server_id,edge_gate_ipv4,edge_identity_published FROM server_desired_config WHERE server_id=$1;

-- name: SetDesiredServerConfig :exec
INSERT INTO server_desired_config(server_id,edge_gate_ipv4) VALUES($1,$2) ON CONFLICT(server_id) DO UPDATE SET edge_gate_ipv4=excluded.edge_gate_ipv4;

-- NULL keeps an address.
-- name: SetFilterGate :exec
INSERT INTO server_desired_config(server_id,filter_gate_ipv4,filter_gate_ipv6) VALUES(sqlc.arg(server_id),sqlc.narg(v4)::inet,sqlc.narg(v6)::inet)
ON CONFLICT(server_id) DO UPDATE SET filter_gate_ipv4=coalesce(excluded.filter_gate_ipv4,server_desired_config.filter_gate_ipv4),
	filter_gate_ipv6=coalesce(excluded.filter_gate_ipv6,server_desired_config.filter_gate_ipv6);

-- name: ClearFilterGate :exec
UPDATE server_desired_config c SET filter_gate_ipv4=NULL,filter_gate_ipv6=NULL WHERE c.server_id=sqlc.arg(server_id);

-- name: FilterGate :one
SELECT c.filter_gate_ipv4,c.filter_gate_ipv6 FROM server_desired_config c WHERE c.server_id=sqlc.arg(server_id);

-- Whether an edge has joined and no filter gate that it could use.
-- name: EdgeWithoutFilter :one
SELECT (EXISTS (SELECT 1 FROM servers s WHERE 'edge'=ANY(s.roles) AND s.joined_at IS NOT NULL AND s.removed_at IS NULL)
	AND NOT EXISTS (SELECT 1 FROM servers s JOIN server_desired_config c ON c.server_id=s.id
		WHERE 'filter'=ANY(s.roles) AND s.joined_at IS NOT NULL AND s.removed_at IS NULL
			AND (c.filter_gate_ipv4 IS NOT NULL OR c.filter_gate_ipv6 IS NOT NULL)))::boolean AS waits;

-- Whether another gate, also one of the same server, has the address.
-- name: ConflictingFilterAddress :one
SELECT (EXISTS (SELECT 1 FROM stores s WHERE s.gate_ipv4=sqlc.arg(address)::inet OR s.gate_ipv6=sqlc.arg(address)::inet)
	OR EXISTS (SELECT 1 FROM server_desired_config c WHERE c.edge_gate_ipv4=sqlc.arg(address)::inet
		OR c.server_id<>sqlc.arg(server_id) AND (c.filter_gate_ipv4=sqlc.arg(address)::inet OR c.filter_gate_ipv6=sqlc.arg(address)::inet)))::boolean AS conflict;

-- name: LockServerStores :many
SELECT id,server_id,gate_name,gate_ipv4,gate_ipv6,egress_port,state,created_at FROM stores WHERE server_id=$1 ORDER BY id FOR UPDATE;

-- name: AllocateEgressPort :one
SELECT min(p)::integer AS port FROM generate_series(20000,29996,4) p WHERE NOT EXISTS (SELECT 1 FROM stores WHERE egress_port=p);

-- name: ConflictingStoreAddress :one
SELECT (EXISTS (SELECT 1 FROM stores s WHERE s.server_id<>sqlc.arg(server_id) AND (s.gate_ipv4=sqlc.narg(v4)::inet OR s.gate_ipv6=sqlc.narg(v6)::inet))
	OR EXISTS (SELECT 1 FROM server_desired_config c WHERE c.filter_gate_ipv4=sqlc.narg(v4)::inet OR c.filter_gate_ipv6=sqlc.narg(v6)::inet))::boolean AS conflict;

-- The rows that a publication carries (internal/desiredstate, recordCount),
-- without the entries of the revocation lists.
-- name: CountPublishedRows :one
SELECT (SELECT count(*) FROM mailboxes)::bigint AS mailboxes,
	(SELECT count(*) FROM aliases)::bigint AS aliases,
	((SELECT count(*) FROM customer_groups) + (SELECT count(*) FROM domains) + (SELECT count(*) FROM alias_domains)
		+ (SELECT count(*) FROM alias_targets) + (SELECT count(*) FROM alias_external_targets) + (SELECT count(*) FROM send_as)
		+ (SELECT count(*) FROM servers) + (SELECT count(*) FROM stores))::bigint AS others;

-- name: CountAliasTargets :one
SELECT ((SELECT count(*) FROM alias_targets t WHERE t.alias_id = sqlc.arg(alias_id))
	+ (SELECT count(*) FROM alias_external_targets e WHERE e.alias_id = sqlc.arg(alias_id)))::bigint AS targets;

-- name: AliasesAboveTargets :many
SELECT a.local_part, d.name AS domain_name, count(*) AS targets
FROM (SELECT alias_id FROM alias_targets UNION ALL SELECT alias_id FROM alias_external_targets) t
JOIN aliases a ON a.id = t.alias_id
JOIN domains d ON d.id = a.domain_id
GROUP BY a.id, a.local_part, d.name
HAVING count(*) > sqlc.arg(max_targets)::bigint
ORDER BY d.name COLLATE "C", a.local_part COLLATE "C" NULLS FIRST
LIMIT 10;

-- name: PublicationHead :one
SELECT published_at, (generation > 0 AND data_revision = published_revision)::boolean AS current
FROM desired_state_head WHERE id;
