SET LOCAL lock_timeout = '5s';

ALTER TABLE binaries VALIDATE CONSTRAINT binaries_origin_check;
