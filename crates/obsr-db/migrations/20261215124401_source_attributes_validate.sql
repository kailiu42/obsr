SET LOCAL lock_timeout = '5s';

ALTER TABLE meta_revision_files VALIDATE CONSTRAINT meta_revision_files_name_ck;
