-- The T of an operator's drop (pklnx/nuntius#100, part 4 of #6). An edge obeys a
-- drop only if it is newer than its certificate: a restored database can hold a
-- drop that the operator had already taken back.
-- +goose Up
ALTER TABLE public_tls_edge ADD COLUMN dropped_sequence bigint CHECK (dropped_sequence > 0);
-- Until now no edge fetched a certificate, so for an older drop any T is right.
UPDATE public_tls_edge SET dropped_sequence = (SELECT tls_sequence FROM public_tls_profile) WHERE dropped_at IS NOT NULL;
ALTER TABLE public_tls_edge ADD CONSTRAINT public_tls_edge_drop_check CHECK ((dropped_at IS NULL) = (dropped_sequence IS NULL));

-- +goose Down
ALTER TABLE public_tls_edge DROP CONSTRAINT public_tls_edge_drop_check;
ALTER TABLE public_tls_edge DROP COLUMN dropped_sequence;
