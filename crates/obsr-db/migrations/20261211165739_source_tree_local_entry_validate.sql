SET LOCAL lock_timeout = '5s';

ALTER TABLE source_tree_entries VALIDATE CONSTRAINT source_tree_entries_kind_ck;
