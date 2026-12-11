SET LOCAL lock_timeout = '5s';

CREATE TABLE ui_sessions (
    id_hash bytea CONSTRAINT ui_sessions_pkey PRIMARY KEY,
    user_id bigint NOT NULL,
    csrf_secret bytea NOT NULL,
    refresh_token_sealed bytea,
    access_expires_at timestamptz NOT NULL,
    idp_sid text COLLATE "C",
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    last_seen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL,
    CONSTRAINT ui_sessions_id_hash_length CHECK (octet_length(id_hash) = 32),
    CONSTRAINT ui_sessions_user_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX ui_sessions_user_idx ON ui_sessions (user_id);
CREATE INDEX ui_sessions_expiry_idx ON ui_sessions (expires_at, id_hash);
CREATE INDEX ui_sessions_idp_sid_idx ON ui_sessions (idp_sid) WHERE idp_sid IS NOT NULL;

CREATE TABLE ui_login_requests (
    state_hash bytea CONSTRAINT ui_login_requests_pkey PRIMARY KEY,
    pkce_verifier_sealed bytea NOT NULL,
    nonce text COLLATE "C" NOT NULL,
    return_to text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL,
    CONSTRAINT ui_login_requests_state_hash_length CHECK (octet_length(state_hash) = 32)
);

CREATE INDEX ui_login_requests_expiry_idx ON ui_login_requests (expires_at, state_hash);
