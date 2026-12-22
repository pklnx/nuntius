-- name: DirtyDesiredState :execrows
UPDATE desired_state_head SET data_revision = data_revision + 1 WHERE id AND data_revision < 9223372036854775807;

-- name: NotifyDesiredState :exec
NOTIFY nuntius_desired_state;

-- name: DesiredServerConfig :one
SELECT server_id,edge_gate_ipv4,edge_identity_published FROM server_desired_config WHERE server_id=$1;

-- name: SetDesiredServerConfig :exec
INSERT INTO server_desired_config(server_id,edge_gate_ipv4) VALUES($1,$2) ON CONFLICT(server_id) DO UPDATE SET edge_gate_ipv4=excluded.edge_gate_ipv4;

-- name: LockServerStores :many
SELECT id,server_id,gate_name,gate_ipv4,gate_ipv6,egress_port,state,created_at FROM stores WHERE server_id=$1 ORDER BY id FOR UPDATE;

-- name: AllocateEgressPort :one
SELECT min(p)::integer AS port FROM generate_series(20000,29996,4) p WHERE NOT EXISTS (SELECT 1 FROM stores WHERE egress_port=p);

-- name: ConflictingStoreAddress :one
SELECT EXISTS (SELECT 1 FROM stores WHERE server_id<>sqlc.arg(server_id) AND (gate_ipv4=sqlc.narg(v4)::inet OR gate_ipv6=sqlc.narg(v6)::inet));
