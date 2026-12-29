SET LOCAL lock_timeout = '5s';

-- Earlier settlements also marked empty replacements as fileless. Only a
-- surviving job that proves Unchanged can keep the promotion exemption.
UPDATE scc_slot s
SET promotion_no_files = false
WHERE s.promotion_no_files
  AND NOT EXISTS (
      SELECT FROM build_jobs j
      WHERE (j.id, j.repository_id, j.arch, j.scc_generation, j.package_name)
          = (s.job_id, s.repository_id, s.arch, s.generation, s.member)
        AND j.result = 'unchanged'
  );

-- Current freezes survive normal retention of the originating runs and views.
CREATE TABLE scc_frozen_member (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    member text COLLATE "C" NOT NULL CHECK (member <> ''),
    generation bigint NOT NULL,
    source_run_id bigint NOT NULL CHECK (source_run_id > 0),
    wave smallint NOT NULL CHECK (wave BETWEEN 1 AND 16),
    state text NOT NULL CHECK (state IN ('held', 'discarded', 'graph_changed', 'failed')),
    diagnostic jsonb,
    PRIMARY KEY (repository_id, arch, member),
    FOREIGN KEY (repository_id, arch, generation)
        REFERENCES scc_generation (repository_id, arch, id) ON DELETE CASCADE
);

CREATE INDEX scc_frozen_member_generation_idx ON scc_frozen_member (generation);
CREATE INDEX scc_frozen_member_held_run_idx ON scc_frozen_member (source_run_id)
    WHERE state = 'held';

-- Pick the last surviving member assignment under the target writer lock.
-- Reconcile can install a new run in an older generation, so generation alone
-- does not order assignments. Filter out nonfreezing states only afterwards.
WITH latest AS (
    SELECT DISTINCT ON (repository_id, arch, member)
        repository_id, arch, member, generation, run_id
    FROM scc_member
    ORDER BY repository_id, arch, member, run_id DESC
)
INSERT INTO scc_frozen_member
    (repository_id, arch, member, generation, source_run_id, wave, state, diagnostic)
SELECT m.repository_id, m.arch, m.member, m.generation, r.id, r.wave, r.state, r.diagnostic
FROM latest m
JOIN scc_run r ON r.id = m.run_id
JOIN scc_generation g ON g.id = m.generation
JOIN repository_architectures a ON (a.repository_id, a.arch) = (m.repository_id, m.arch)
JOIN repositories repo ON repo.id = m.repository_id
JOIN projects p ON p.id = repo.project_id
LEFT JOIN scc_project_policy s ON s.project_id = p.id
WHERE r.state IN ('held', 'discarded', 'graph_changed', 'failed')
  AND p.deleted_at IS NULL
  AND g.effective_policy_revision = COALESCE(s.effective_revision, 0);
