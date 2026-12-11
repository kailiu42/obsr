SET LOCAL lock_timeout = '5s';

CREATE TABLE users (
    id bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT users_pkey PRIMARY KEY,
    login text COLLATE "C" NOT NULL CONSTRAINT users_login_key UNIQUE,
    realname text,
    email text COLLATE obsr_ci,
    suspended_at timestamptz
);

CREATE INDEX users_email_idx ON users (email);

CREATE FUNCTION users_reject_login_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'user login is immutable'
        USING ERRCODE = '23514', CONSTRAINT = 'users_login_immutable';
END;
$$;

CREATE TRIGGER users_login_immutable
BEFORE UPDATE ON users FOR EACH ROW
WHEN (OLD.login IS DISTINCT FROM NEW.login)
EXECUTE FUNCTION users_reject_login_change();

CREATE TABLE user_identities (
    issuer text COLLATE "C" NOT NULL,
    subject text COLLATE "C" NOT NULL,
    user_id bigint NOT NULL,
    CONSTRAINT user_identities_pkey PRIMARY KEY (issuer, subject),
    CONSTRAINT user_identities_user_issuer_key UNIQUE (user_id, issuer),
    CONSTRAINT user_identities_user_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE user_global_roles (
    user_id bigint NOT NULL,
    role text COLLATE "C" NOT NULL,
    CONSTRAINT user_global_roles_pkey PRIMARY KEY (user_id, role),
    CONSTRAINT user_global_roles_user_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT user_global_roles_role_check CHECK (role IN ('Admin', 'Staff', 'Moderator'))
);

CREATE TABLE groups (
    id bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT groups_pkey PRIMARY KEY,
    title text COLLATE obsr_ci NOT NULL CONSTRAINT groups_title_key UNIQUE,
    email text COLLATE obsr_ci
);

CREATE TABLE group_members (
    user_id bigint NOT NULL,
    group_id bigint NOT NULL,
    CONSTRAINT group_members_pkey PRIMARY KEY (user_id, group_id),
    CONSTRAINT group_members_user_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT group_members_group_fkey FOREIGN KEY (group_id) REFERENCES groups (id) ON DELETE CASCADE
);

CREATE INDEX group_members_group_idx ON group_members (group_id, user_id);
