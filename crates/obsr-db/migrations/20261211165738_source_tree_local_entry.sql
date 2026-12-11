SET LOCAL lock_timeout = '5s';

-- /LOCAL carries the unexpanded link tree's lsrcmd5 (BSSrcrep::addmeta_link).
ALTER TABLE source_tree_entries
    DROP CONSTRAINT source_tree_entries_kind_ck,
    ADD CONSTRAINT source_tree_entries_kind_ck CHECK (
        (name IN ('/LINK', '/LOCAL', '/SERVICE', '/LSERVICE', '/LXSERVICE')
            AND sha256 IS NULL AND size IS NULL)
        OR (name <> '' AND name NOT LIKE '%/%' AND sha256 IS NOT NULL AND size IS NOT NULL)
    ) NOT VALID;
