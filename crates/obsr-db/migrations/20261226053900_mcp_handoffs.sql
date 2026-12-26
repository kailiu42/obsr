SET LOCAL lock_timeout = '5s';

CREATE TABLE mcp_handoffs (
    id            uuid PRIMARY KEY,
    subject_id    bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose       text NOT NULL CHECK (purpose IN ('trigger', 'token_create')),
    tool          text NOT NULL,
    action        text NOT NULL,
    digest        bytea NOT NULL CHECK (octet_length(digest) = 32),
    summary       jsonb NOT NULL CONSTRAINT mcp_handoffs_summary_check
                     CHECK (jsonb_typeof(summary) = 'object' AND octet_length(summary::text) <= 4096),
    token_id      bigint REFERENCES trigger_tokens(id) ON DELETE CASCADE,
    state         text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'authorized', 'consumed')),
    created_at    timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL CHECK (expires_at > created_at),
    authorized_at timestamptz,
    consumed_at   timestamptz,
    CHECK ((state = 'pending') = (authorized_at IS NULL)),
    CHECK ((state = 'consumed') = (consumed_at IS NOT NULL)),
    CHECK (CASE purpose WHEN 'trigger' THEN token_id IS NOT NULL
                        ELSE (state = 'pending') = (token_id IS NULL) END)
);

CREATE INDEX mcp_handoffs_expires_idx ON mcp_handoffs (expires_at);
CREATE INDEX mcp_handoffs_open_subject_idx ON mcp_handoffs (subject_id) WHERE state <> 'consumed';
CREATE INDEX mcp_handoffs_token_idx ON mcp_handoffs (token_id) WHERE token_id IS NOT NULL;
