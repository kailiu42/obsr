SET LOCAL lock_timeout = '5s';

CREATE TABLE workers (
    worker_id text COLLATE "C" NOT NULL,
    auth_subject text COLLATE "C" NOT NULL,
    pool text COLLATE "C" NOT NULL,
    host_arch text COLLATE "C" NOT NULL,
    build_arches text[] COLLATE "C" NOT NULL,
    hardware jsonb,
    sandbox text NOT NULL,
    host_labels text[] COLLATE "C" NOT NULL,
    linux jsonb,
    worker_version text NOT NULL,
    protocol_revision bigint NOT NULL,
    slots bigint NOT NULL,
    disabled_at timestamptz,
    disabled_reason text,
    first_seen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    registered_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT workers_pkey PRIMARY KEY (worker_id),
    CONSTRAINT workers_id_check CHECK (worker_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'),
    CONSTRAINT workers_subject_check CHECK (auth_subject <> ''),
    CONSTRAINT workers_revision_check CHECK (protocol_revision BETWEEN 0 AND 4294967295),
    CONSTRAINT workers_slots_check CHECK (slots BETWEEN 0 AND 4294967295),
    CONSTRAINT workers_disabled_check CHECK (disabled_reason IS NULL OR disabled_at IS NOT NULL)
);
