SET LOCAL lock_timeout = '5s';

-- Drain readers that hold a table lock across the separate count and page
-- statements. Catalog name lookup can change between them, even at repeatable read.
LOCK TABLE projects, packages IN ACCESS EXCLUSIVE MODE;

DO $$
DECLARE
    shadow record;
BEGIN
    FOR shadow IN
        SELECT * FROM (VALUES ('projects_search_fts_v2_idx', 'projects'),
                              ('packages_search_fts_v2_idx', 'packages')) AS s(idx, tbl)
    LOOP
        IF NOT EXISTS (
            SELECT FROM pg_index i
            WHERE i.indexrelid = to_regclass(shadow.idx)
              AND i.indrelid = to_regclass(shadow.tbl)
              AND i.indisready AND i.indisvalid AND i.indislive
              AND EXISTS (
                  SELECT FROM pg_depend d
                  WHERE d.classid = 'pg_class'::regclass AND d.objid = i.indexrelid
                    AND d.refclassid = 'pg_proc'::regclass
                    AND d.refobjid = 'search_lexemes_v2(text)'::regprocedure
              )
        ) THEN
            RAISE EXCEPTION 'FTS shadow index % is not usable', shadow.idx;
        END IF;
    END LOOP;
END
$$;

-- Expressions and SQL function bodies refer to OIDs, not names. Keep each
-- index attached to the implementation that populated it until it is dropped.
ALTER INDEX projects_search_fts_idx RENAME TO projects_search_fts_old_idx;
ALTER INDEX packages_search_fts_idx RENAME TO packages_search_fts_old_idx;
ALTER FUNCTION search_lexemes(text) RENAME TO search_lexemes_old;
ALTER FUNCTION search_vectors(text) RENAME TO search_vectors_old;

ALTER INDEX projects_search_fts_v2_idx RENAME TO projects_search_fts_idx;
ALTER INDEX packages_search_fts_v2_idx RENAME TO packages_search_fts_idx;
ALTER FUNCTION search_lexemes_v2(text) RENAME TO search_lexemes;
ALTER FUNCTION search_vectors_v2(text) RENAME TO search_vectors;
