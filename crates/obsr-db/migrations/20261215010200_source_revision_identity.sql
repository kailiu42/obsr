-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY source_revision_identity before retrying.
CREATE UNIQUE INDEX CONCURRENTLY source_revision_identity ON source_revisions (package_id, id);
