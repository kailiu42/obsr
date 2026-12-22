SET LOCAL lock_timeout = '5s';

CREATE TABLE yocto_domains (
    id bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT yocto_domains_pk PRIMARY KEY,
    name text COLLATE "C" NOT NULL CONSTRAINT yocto_domains_name_key UNIQUE,
    parent_id bigint CONSTRAINT yocto_domains_parent_fk
        REFERENCES yocto_domains (id) ON DELETE RESTRICT,
    quota_bytes bigint CONSTRAINT yocto_domains_quota_ck CHECK (quota_bytes > 0),
    CONSTRAINT yocto_domains_no_self_parent_ck CHECK (parent_id <> id)
);

CREATE INDEX yocto_domains_parent_idx ON yocto_domains (parent_id);

CREATE FUNCTION check_yocto_domain_parent() RETURNS trigger LANGUAGE plpgsql VOLATILE AS $$
BEGIN
    IF TG_OP = 'INSERT' AND NEW.parent_id IS NULL THEN
        RETURN NULL;
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE feature_not_supported USING
            CONSTRAINT = 'yocto_domains_read_committed',
            MESSAGE = 'domain parent changes require read committed';
    END IF;

    -- Serialize graph edits. The separate query below takes a fresh snapshot after
    -- the lock, so it sees any edges committed by the prior holder.
    PERFORM pg_advisory_xact_lock(hashtextextended('obsr:yocto:domain-parents', 0));
    IF NEW.parent_id IS NOT NULL AND EXISTS (
        WITH RECURSIVE lineage(id, parent_id) AS (
            SELECT id, parent_id FROM yocto_domains WHERE id = NEW.parent_id
            UNION ALL
            SELECT d.id, d.parent_id
            FROM yocto_domains d JOIN lineage l ON d.id = l.parent_id
        ) CYCLE id SET is_cycle USING path
        SELECT FROM lineage WHERE id = NEW.id OR is_cycle
    ) THEN
        RAISE check_violation USING
            CONSTRAINT = 'yocto_domains_acyclic',
            MESSAGE = 'domain parent would create or join a cycle';
    END IF;
    RETURN NULL;
END
$$;

CREATE TRIGGER yocto_domains_acyclic
    AFTER INSERT OR UPDATE OF parent_id, id ON yocto_domains
    FOR EACH ROW EXECUTE FUNCTION check_yocto_domain_parent();

CREATE TABLE scm_credentials (
    id bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT scm_credentials_pk PRIMARY KEY,
    name text COLLATE "C" NOT NULL CONSTRAINT scm_credentials_name_key UNIQUE,
    host text COLLATE "C" NOT NULL,
    port integer NOT NULL CONSTRAINT scm_credentials_port_ck CHECK (port BETWEEN 1 AND 65535),
    path_prefix text COLLATE "C" NOT NULL
);

CREATE TABLE scm_credential_grants (
    credential_id bigint NOT NULL CONSTRAINT scm_credential_grants_credential_fk
        REFERENCES scm_credentials (id) ON DELETE CASCADE,
    project_id bigint CONSTRAINT scm_credential_grants_project_fk
        REFERENCES projects (id) ON DELETE CASCADE,
    domain_id bigint CONSTRAINT scm_credential_grants_domain_fk
        REFERENCES yocto_domains (id) ON DELETE CASCADE,
    CONSTRAINT scm_credential_grants_target_ck CHECK ((project_id IS NULL) <> (domain_id IS NULL)),
    CONSTRAINT scm_credential_grants_target_key UNIQUE NULLS NOT DISTINCT
        (credential_id, project_id, domain_id)
);

CREATE INDEX scm_credential_grants_project_idx ON scm_credential_grants (project_id)
    WHERE project_id IS NOT NULL;
CREATE INDEX scm_credential_grants_domain_idx ON scm_credential_grants (domain_id)
    WHERE domain_id IS NOT NULL;
