SET LOCAL lock_timeout = '5s';

CREATE TABLE mcp_upload_sessions (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_id       bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tool             text NOT NULL,
    action           text NOT NULL,
    target_digest    bytea NOT NULL CHECK (octet_length(target_digest) = 32),
    size             bigint NOT NULL CHECK (size > 0),
    sha256           bytea NOT NULL CHECK (octet_length(sha256) = 32),
    received         bigint NOT NULL DEFAULT 0 CHECK (received BETWEEN 0 AND size),
    state            text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'completing', 'completed')),
    claim_attempt    int NOT NULL DEFAULT 0 CHECK (claim_attempt >= 0),
    completing_until timestamptz,
    result           jsonb,
    created_at       timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL CHECK (expires_at > created_at),
    CHECK ((state = 'completing') = (completing_until IS NOT NULL)),
    CHECK ((state = 'completed') = (result IS NOT NULL)),
    CHECK (state = 'open' OR received = size)
);

CREATE INDEX mcp_upload_sessions_expires_idx ON mcp_upload_sessions (expires_at);
CREATE INDEX mcp_upload_sessions_active_subject_idx ON mcp_upload_sessions (subject_id)
    WHERE state <> 'completed';

CREATE TABLE mcp_upload_chunks (
    upload_id uuid NOT NULL REFERENCES mcp_upload_sessions(id) ON DELETE CASCADE,
    "offset"  bigint NOT NULL CHECK ("offset" >= 0),
    len       int NOT NULL CHECK (len BETWEEN 1 AND 49152),
    sha256    bytea NOT NULL CHECK (octet_length(sha256) = 32),
    data      bytea NOT NULL CHECK (octet_length(data) = len),
    PRIMARY KEY (upload_id, "offset")
);

CREATE TABLE mcp_confirmations (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_id  bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tool        text NOT NULL,
    action      text NOT NULL,
    digest      bytea NOT NULL CHECK (octet_length(digest) = 32),
    created_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL CHECK (expires_at > created_at),
    consumed_at timestamptz
);

CREATE INDEX mcp_confirmations_expires_idx ON mcp_confirmations (expires_at);
