-- Version 3 of the stored source has the bundle edge-gate (pklnx/nuntius#160).
-- control replaces a publication of an older version at its start, so the agents
-- never get a new kind at a generation that they know.

-- +goose Up
ALTER TABLE desired_state_publication DROP CONSTRAINT desired_state_publication_schema_version_check;
ALTER TABLE desired_state_publication ADD CONSTRAINT desired_state_publication_schema_version_check
	CHECK (schema_version IN (1, 2, 3));

-- +goose Down
-- The older release makes a new publication at its start: the stored one counts as
-- out of date. LockClassDesiredState keeps every writer out until the commit.
SELECT pg_advisory_xact_lock(9801, 0);
UPDATE desired_state_publication SET schema_version = 2 WHERE schema_version = 3;
UPDATE desired_state_head SET data_revision = data_revision + 1;
ALTER TABLE desired_state_publication DROP CONSTRAINT desired_state_publication_schema_version_check;
ALTER TABLE desired_state_publication ADD CONSTRAINT desired_state_publication_schema_version_check
	CHECK (schema_version IN (1, 2));
