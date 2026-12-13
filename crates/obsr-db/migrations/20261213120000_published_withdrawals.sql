SET LOCAL lock_timeout = '5s';

CREATE SEQUENCE published_withdrawal_seq AS bigint;

CREATE TABLE published_withdrawals (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    package_name text COLLATE "C",
    full_generation bigint NOT NULL,
    seq bigint NOT NULL DEFAULT nextval('published_withdrawal_seq'),
    applied boolean NOT NULL DEFAULT false,
    withdrawn_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT published_withdrawals_key UNIQUE NULLS NOT DISTINCT (repository_id, arch, package_name),
    CONSTRAINT published_withdrawals_repository_fkey FOREIGN KEY (repository_id)
        REFERENCES repositories (id) ON DELETE CASCADE,
    CONSTRAINT published_withdrawals_arch_fkey FOREIGN KEY (arch) REFERENCES architectures (name),
    CONSTRAINT published_withdrawals_generation_check CHECK (full_generation >= 0),
    CONSTRAINT published_withdrawals_seq_check CHECK (seq > 0)
);

ALTER SEQUENCE published_withdrawal_seq OWNED BY published_withdrawals.seq;
