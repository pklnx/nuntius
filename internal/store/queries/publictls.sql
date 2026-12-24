-- Exact selected versions, never the highest staged secret.
-- name: PublicTLSSecret :one
SELECT name, version, public, kek_id, sealed FROM control_secrets
WHERE name = sqlc.arg(name) AND version = sqlc.arg(version);

-- name: PublicTLSNextVersion :one
SELECT COALESCE(max(version), 0)::integer FROM control_secrets WHERE name = sqlc.arg(name);

-- The assigned edges. A removed server keeps its row but is no recipient, or
-- every later import would be refused.
-- name: PublicTLSEdges :many
SELECT e.server_id FROM public_tls_edge e JOIN servers s ON s.id = e.server_id
WHERE e.dropped_at IS NULL AND s.removed_at IS NULL ORDER BY e.server_id LIMIT 65;

-- The edges whose certificate an operator took away.
-- name: PublicTLSDroppedEdges :many
SELECT e.server_id, e.dropped_sequence::bigint AS dropped_sequence FROM public_tls_edge e JOIN servers s ON s.id = e.server_id
WHERE e.dropped_at IS NOT NULL AND s.removed_at IS NULL ORDER BY e.server_id LIMIT 65;

-- `server remove` changes the two lists above outside tlsWrite, so it raises T
-- itself. It holds the source lock, as every writer of this state does. An
-- exhausted T never holds back a removal.
-- name: RaisePublicTLSForRemovedServer :exec
UPDATE public_tls_profile SET tls_sequence = tls_sequence + 1
WHERE tls_sequence < 9223372036854775807
AND EXISTS (SELECT 1 FROM public_tls_edge WHERE server_id = sqlc.arg(server_id));

-- tlsWrite refuses an exhausted T before it writes anything; serve's start must
-- not fail on one.
-- name: RaisePublicTLS :exec
UPDATE public_tls_profile SET tls_sequence = tls_sequence + 1, content_version = sqlc.arg(content_version)
WHERE tls_sequence < 9223372036854775807;
