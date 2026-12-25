SET LOCAL lock_timeout = '5s';

CREATE TABLE hashequiv_unihashes (
    domain_id bigint NOT NULL REFERENCES yocto_domains (id),
    method text COLLATE "C" NOT NULL CHECK (method <> ''),
    taskhash text COLLATE "C" NOT NULL CHECK (taskhash <> ''),
    unihash text COLLATE "C" NOT NULL CHECK (unihash <> ''),
    last_used_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (domain_id, method, taskhash)
);

CREATE INDEX hashequiv_unihashes_prune_idx
    ON hashequiv_unihashes (domain_id, last_used_at, method, taskhash);
CREATE INDEX hashequiv_unihashes_lookup_idx ON hashequiv_unihashes (domain_id, unihash);

CREATE TABLE hashequiv_outhashes (
    id bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    domain_id bigint NOT NULL,
    method text COLLATE "C" NOT NULL,
    taskhash text COLLATE "C" NOT NULL,
    outhash text COLLATE "C" NOT NULL CHECK (outhash <> ''),
    source jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (domain_id, method, taskhash, outhash),
    FOREIGN KEY (domain_id, method, taskhash)
        REFERENCES hashequiv_unihashes (domain_id, method, taskhash) ON DELETE CASCADE
);

CREATE INDEX hashequiv_outhashes_lookup_idx
    ON hashequiv_outhashes (domain_id, method, outhash, created_at, id);

-- Published package versions depend on these rows. They are not cache entries.
CREATE TABLE yocto_pr_values (
    domain_id bigint NOT NULL REFERENCES yocto_domains (id),
    version text COLLATE "C" NOT NULL CHECK (version <> ''),
    pkgarch text COLLATE "C" NOT NULL CHECK (pkgarch <> ''),
    checksum text COLLATE "C" NOT NULL CHECK (checksum <> ''),
    value bigint NOT NULL CHECK (value >= 0),
    PRIMARY KEY (domain_id, version, pkgarch, checksum),
    UNIQUE (domain_id, version, pkgarch, value)
);
