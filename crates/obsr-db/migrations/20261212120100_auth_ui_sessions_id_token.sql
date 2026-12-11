SET LOCAL lock_timeout = '5s';

ALTER TABLE ui_sessions ADD COLUMN id_token_sealed bytea;
