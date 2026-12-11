SET LOCAL lock_timeout = '5s';

CREATE TABLE storage_shards (
    id bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL,
    name text COLLATE "C" NOT NULL,
    internal_url text NOT NULL,
    external_url text NOT NULL,
    is_default boolean NOT NULL DEFAULT false,
    CONSTRAINT storage_shards_pkey PRIMARY KEY (id),
    CONSTRAINT storage_shards_kind_check CHECK (kind IN ('src', 'repo')),
    CONSTRAINT storage_shards_kind_name_key UNIQUE (kind, name),
    CONSTRAINT storage_shards_id_kind_key UNIQUE (id, kind)
);

CREATE UNIQUE INDEX storage_shards_default_key ON storage_shards (kind) WHERE is_default;

CREATE TABLE storage_shard_rules (
    kind text NOT NULL,
    position bigint NOT NULL,
    match text NOT NULL,
    pattern text COLLATE "C" NOT NULL,
    shard_id bigint NOT NULL,
    CONSTRAINT storage_shard_rules_pkey PRIMARY KEY (kind, position),
    CONSTRAINT storage_shard_rules_position_check CHECK (position >= 0),
    CONSTRAINT storage_shard_rules_match_check CHECK (match IN ('prefix', 'regex')),
    CONSTRAINT storage_shard_rules_shard_kind_fkey
        FOREIGN KEY (shard_id, kind) REFERENCES storage_shards (id, kind)
);
