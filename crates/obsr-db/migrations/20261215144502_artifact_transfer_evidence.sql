SET LOCAL lock_timeout = '5s';

-- Binary IDs can survive multiple settlements. Scope each observation to the
-- generation actually committed by its target, not to the current index.
CREATE TABLE artifact_transfer_files (
    transfer_id bigint NOT NULL,
    position integer NOT NULL,
    repository_id bigint NOT NULL CHECK (repository_id > 0),
    arch text COLLATE "C" NOT NULL,
    producer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    binary_id bigint NOT NULL CHECK (binary_id > 0),
    filename text COLLATE "C" NOT NULL,
    sha256 text COLLATE "C" NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size bigint NOT NULL CHECK (size >= 0),
    input_position integer NOT NULL CHECK (input_position >= 0),
    input_binary_id bigint NOT NULL CHECK (input_binary_id > 0),
    job_id bigint CHECK (job_id > 0),
    job_attempt integer CHECK (job_attempt > 0),
    upstream_transfer_id bigint,
    upstream_position integer,
    PRIMARY KEY (transfer_id, position, binary_id),
    UNIQUE (binary_id, repository_id, arch, producer, generation),
    FOREIGN KEY (transfer_id, position) REFERENCES artifact_transfer_targets (transfer_id, position),
    FOREIGN KEY (upstream_transfer_id, upstream_position, input_binary_id)
        REFERENCES artifact_transfer_files (transfer_id, position, binary_id),
    CHECK ((job_id IS NULL) = (job_attempt IS NULL)),
    CHECK ((upstream_transfer_id IS NULL) = (upstream_position IS NULL))
);

CREATE INDEX artifact_transfer_files_upstream_idx
    ON artifact_transfer_files (upstream_transfer_id, upstream_position, input_binary_id)
    WHERE upstream_transfer_id IS NOT NULL;

-- The old receipt records the final file, its size, and the input ID, but
-- not the job. Recover the latter only if an exact immutable ID still has
-- an attestation or row, never from a job selected by current producer name.
WITH legacy AS (
    SELECT d.transfer_id, d.position, d.repository_id, d.arch, d.producer, d.generation,
           f.binary_id, f.filename, f.sha256, out.size, out.binary_id AS input_binary_id,
           ip.position::integer AS input_position, src.input,
           sf.filename AS input_filename, sf.sha256 AS input_sha256
    FROM artifact_transfer_targets d
    JOIN artifact_transfers t ON t.id = d.transfer_id AND t.state = 'committed'
    CROSS JOIN LATERAL jsonb_to_recordset(d.files) AS f(binary_id bigint, filename text, sha256 text)
    JOIN LATERAL jsonb_to_recordset(d.receipt->'files')
        AS out(binary_id bigint, filename text, sha256 text, size bigint)
        ON (out.filename, out.sha256) = (f.filename, f.sha256)
    CROSS JOIN LATERAL jsonb_array_elements_text(t.plan->'targets'->d.position->'inputs')
        AS ip(position)
    CROSS JOIN LATERAL (SELECT t.plan->'inputs'->(ip.position::integer) AS input) src
    JOIN LATERAL jsonb_to_recordset(src.input->'files')
        AS sf(binary_id bigint, filename text, sha256 text) ON sf.binary_id = out.binary_id
)
INSERT INTO artifact_transfer_files (
    transfer_id, position, repository_id, arch, producer, generation,
    binary_id, filename, sha256, size, input_position, input_binary_id, job_id, job_attempt
)
SELECT l.transfer_id, l.position, l.repository_id, l.arch, l.producer, l.generation,
       l.binary_id, l.filename, l.sha256, l.size, l.input_position, l.input_binary_id,
       COALESCE(b.job_id, i.job_id, p.job_id), COALESCE(b.job_attempt, i.job_attempt, p.job_attempt)
FROM legacy l
LEFT JOIN binaries b ON b.id = l.binary_id
    AND (b.repository_id, b.arch, b.package_name, b.filename, b.sha256, b.size)
        = (l.repository_id, l.arch, l.producer, l.filename, l.sha256, l.size)
LEFT JOIN binaries i ON i.id = l.input_binary_id
    AND (i.repository_id, i.arch, i.package_name, i.filename, i.sha256)
        = ((l.input->>'repository_id')::bigint, l.input->>'arch', l.input->>'producer',
           l.input_filename, l.input_sha256)
LEFT JOIN binary_provenance p ON p.binary_id = l.input_binary_id
    AND (p.repository_id, p.arch, p.producer, p.package_id, p.sha256)
        = ((l.input->>'repository_id')::bigint, l.input->>'arch', l.input->>'producer',
           (l.input->>'package_id')::bigint, l.input_sha256);

-- Resolve the receipt that actually supplied this file at the pinned input
-- snapshot. A later receipt can reuse its binary ID without being its source.
WITH links AS (
    SELECT f.transfer_id, f.position, f.binary_id, u.transfer_id AS upstream_id,
           u.position AS upstream_position
    FROM artifact_transfer_files f
    JOIN artifact_transfers t ON t.id = f.transfer_id
    CROSS JOIN LATERAL (SELECT t.plan->'inputs'->f.input_position AS input) src
    JOIN LATERAL (
        SELECT u.transfer_id, u.position, u.filename, u.sha256
        FROM artifact_transfer_files u
        WHERE u.binary_id = f.input_binary_id
          AND u.repository_id = (src.input->>'repository_id')::bigint
          AND u.arch = src.input->>'arch' AND u.producer = src.input->>'producer'
          AND u.generation <= (src.input->>'generation')::bigint
        ORDER BY u.generation DESC LIMIT 1
    ) u ON true
    JOIN artifact_transfer_targets d ON (d.transfer_id, d.position) = (u.transfer_id, u.position)
        AND (d.package_id, d.revision_id)
            = ((src.input->>'package_id')::bigint, (src.input->>'revision_id')::bigint)
    JOIN LATERAL jsonb_to_recordset(src.input->'files')
        AS sf(binary_id bigint, filename text, sha256 text)
        ON (sf.binary_id, sf.filename, sf.sha256) = (f.input_binary_id, u.filename, u.sha256)
)
UPDATE artifact_transfer_files f
SET upstream_transfer_id = l.upstream_id, upstream_position = l.upstream_position
FROM links l
WHERE (f.transfer_id, f.position, f.binary_id) = (l.transfer_id, l.position, l.binary_id);

-- Descendants inherit the job but retain their own receipt and final bytes.
WITH RECURSIVE origins(transfer_id, position, binary_id, job_id, job_attempt) AS (
    SELECT transfer_id, position, binary_id, job_id, job_attempt
    FROM artifact_transfer_files WHERE job_id IS NOT NULL
    UNION ALL
    SELECT f.transfer_id, f.position, f.binary_id, o.job_id, o.job_attempt
    FROM origins o
    JOIN artifact_transfer_files f
      ON (f.upstream_transfer_id, f.upstream_position, f.input_binary_id)
         = (o.transfer_id, o.position, o.binary_id)
    WHERE f.job_id IS NULL
)
UPDATE artifact_transfer_files f SET job_id = o.job_id, job_attempt = o.job_attempt
FROM origins o
WHERE (f.transfer_id, f.position, f.binary_id) = (o.transfer_id, o.position, o.binary_id)
  AND f.job_id IS NULL;

DROP INDEX artifact_transfer_targets_origin;
