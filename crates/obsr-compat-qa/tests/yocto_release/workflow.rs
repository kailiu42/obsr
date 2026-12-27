//! Cross-check the CLI, visible Web UI and actual executor observations for one Git update.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, ensure};
use serde::Deserialize;

const COMPILE: &str = "do_compile";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Workflow {
    pub(super) composition: String,
    pub(super) repository: String,
    pub(super) arch: String,
    pub(super) backend: String,
    pub(super) baseline_commit: String,
    pub(super) changed_commit: String,
    pub(super) baseline_generation: u64,
    pub(super) generation: u64,
    pub(super) layer: String,
    leaf: String,
    image: String,
    recipe_path: String,
    changed_path: String,
    changed_parents: Vec<String>,
    changed_files: Vec<GitChange>,
    before: Build,
    after: Build,
    cli: Cli,
    browser: Browser,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitChange {
    status: String,
    path: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cli {
    config_before_sha256: String,
    config_after_sha256: String,
    baseline_sync: String,
    changed_sync: String,
    before_plan: Plan,
    after_plan: Plan,
    why_plan_id: u64,
    root: String,
    direct_causes: u64,
    compile_diff_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    repository: String,
    arch: String,
    requested_generation: u64,
    state: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Build {
    plan_id: u64,
    generation: u64,
    source_commit: String,
    context_digest: String,
    leaf_signature: String,
    compile_signature: String,
    artifact_results: BTreeMap<String, UnitResult>,
    dispatched_jobs: usize,
    waves: Vec<Wave>,
    jobs: Vec<Job>,
    attempts: Vec<Attempt>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wave {
    plan_id: u64,
    generation: u64,
    source_commit: String,
    context_digest: String,
    dispatched_jobs: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnitResult {
    code: String,
    log_bytes: u64,
    log_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    plan_id: u64,
    job_id: u64,
    attempt: u32,
    state: String,
    mode: Mode,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Batch,
    Precise,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    plan_id: u64,
    job_id: u64,
    attempt: u32,
    backend: String,
    exit_code: i32,
    log_complete: bool,
    log_bytes: u64,
    log_sha256: String,
    compile_starts: Vec<CompileStart>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompileStart {
    unit: String,
    signature: String,
    setscene: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Browser {
    before: Attribution,
    after: Attribution,
    changed_root: Attribution,
    compile_diff_sha256: String,
    graph: Graph,
    progress: Vec<Progress>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attribution {
    composition: String,
    repository: String,
    arch: String,
    plan_id: u64,
    generation: u64,
    unit: String,
    layer: String,
    recipe_path: String,
    source_commit: String,
    signature: String,
    root: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Graph {
    dependency: String,
    expanded_dependency: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    plan_id: u64,
    generation: u64,
    job_id: u64,
    attempt: u32,
    unit: String,
    completed: u64,
    total: u64,
}

impl Workflow {
    pub(super) fn has_origin(
        &self,
        changed: bool,
        plan_id: u64,
        job_id: u64,
        attempt: u64,
    ) -> bool {
        let build = if changed { &self.after } else { &self.before };
        build.jobs.iter().any(|job| {
            job.plan_id == plan_id
                && job.job_id == job_id
                && u64::from(job.attempt) == attempt
                && job.state == "done"
        })
    }

    pub(super) fn has_image_origin(
        &self,
        changed: bool,
        plan_id: u64,
        job_id: u64,
        attempt: u64,
    ) -> bool {
        self.has_origin(changed, plan_id, job_id, attempt)
            && (!changed
                || self.after.precise_root().is_none_or(|root| {
                    self.after
                        .wave(plan_id)
                        .is_some_and(|wave| wave.generation > root.generation)
                }))
    }

    pub(super) fn verify(&self) -> Result<()> {
        ensure!(
            [
                &self.composition,
                &self.repository,
                &self.arch,
                &self.layer,
                &self.leaf,
                &self.image,
            ]
            .into_iter()
            .all(|value| !value.is_empty() && !value.chars().any(char::is_whitespace))
                && self.layer != self.composition
                && self.leaf != self.image
                && matches!(self.backend.as_str(), "kvm" | "podman"),
            "invalid workflow target or fixture identifiers"
        );
        ensure!(
            git_commit(&self.baseline_commit)
                && git_commit(&self.changed_commit)
                && self.baseline_commit.len() == self.changed_commit.len()
                && self.baseline_commit != self.changed_commit
                && matches!(
                    self.changed_parents.as_slice(),
                    [parent] if parent == &self.baseline_commit
                ),
            "expected one direct Git child"
        );
        ensure!(
            layer_path(&self.changed_path)
                && layer_path(&self.recipe_path)
                && self.recipe_path.rsplit_once('/').map(|(dir, _)| dir)
                    == self.changed_path.rsplit_once('/').map(|(dir, _)| dir)
                && matches!(
                    self.changed_files.as_slice(),
                    [change] if change.status == "M" && change.path == self.changed_path
                ),
            "expected one content-only edit in the leaf recipe directory"
        );
        ensure!(
            self.baseline_generation > 0
                && self.generation > self.baseline_generation
                && self.after.plan_id != self.before.plan_id
                && self.browser.changed_root.signature != self.before.leaf_signature
                && self.after.compile_signature != self.before.compile_signature,
            "installed plan, leaf signature and compile signature must move"
        );
        self.cli.verify(self)?;
        self.before
            .verify(self, self.baseline_generation, &self.baseline_commit, false)?;
        self.after
            .verify(self, self.generation, &self.changed_commit, true)?;
        ensure!(
            self.before.jobs.iter().all(|before| self
                .after
                .jobs
                .iter()
                .all(|after| before.job_id != after.job_id)),
            "baseline and changed builds reused a job"
        );
        self.browser.verify(self)
    }
}

impl Cli {
    fn verify(&self, workflow: &Workflow) -> Result<()> {
        ensure!(
            sha256(&self.config_before_sha256)
                && self.config_after_sha256 == self.config_before_sha256,
            "osc yocto config was absent or changed"
        );
        ensure!(
            self.baseline_sync == "idle" && self.changed_sync == "idle",
            "osc yocto sync --wait did not complete"
        );
        for (plan, generation) in [
            (&self.before_plan, workflow.baseline_generation),
            (&self.after_plan, workflow.generation),
        ] {
            ensure!(
                plan.repository == workflow.repository
                    && plan.arch == workflow.arch
                    && (1..=generation).contains(&plan.requested_generation)
                    && plan.state == "complete",
                "osc yocto plan --wait did not complete at or beyond the requested generation"
            );
        }
        ensure!(
            self.root == workflow.leaf
                && self.direct_causes > 0
                && sha256(&self.compile_diff_sha256),
            "osc yocto why did not attribute the leaf and expose its {COMPILE} difference"
        );
        Ok(())
    }
}

impl Build {
    fn wave(&self, plan_id: u64) -> Option<&Wave> {
        self.waves.iter().find(|wave| wave.plan_id == plan_id)
    }

    fn precise_root(&self) -> Option<&Wave> {
        self.waves.first().filter(|wave| {
            self.jobs
                .iter()
                .any(|job| job.plan_id == wave.plan_id && job.mode == Mode::Precise)
        })
    }

    fn verify(
        &self,
        workflow: &Workflow,
        generation: u64,
        commit: &str,
        incremental: bool,
    ) -> Result<()> {
        ensure!(
            self.plan_id > 0
                && self.generation == generation
                && self.source_commit == commit
                && sha256(&self.context_digest)
                && sha256(&self.leaf_signature)
                && task_signature(&self.compile_signature),
            "build identity or signatures do not match the installed source generation"
        );
        ensure!(
            self.artifact_results.len() == 2
                && [&workflow.leaf, &workflow.image].into_iter().all(|unit| {
                    self.artifact_results.get(unit).is_some_and(|result| {
                        result.code == "succeeded"
                            && result.log_bytes > 0
                            && sha256(&result.log_sha256)
                    })
                }),
            "generation {generation}: leaf/image results or archived build logs are incomplete"
        );
        ensure!(
            self.dispatched_jobs > 0
                && self.jobs.len() == self.dispatched_jobs
                && self.attempts.len() == self.dispatched_jobs,
            "generation {generation}: dispatch inventory and attempt logs disagree"
        );
        let mut previous = if incremental {
            (workflow.baseline_generation, workflow.before.plan_id)
        } else {
            (0, 0)
        };
        let mut inventory = BTreeMap::new();
        for wave in &self.waves {
            ensure!(
                wave.source_commit == commit && wave.context_digest == self.context_digest,
                "generation {}: wave used a different source commit or planning context",
                wave.generation
            );
            ensure!(
                wave.generation > previous.0
                    && wave.plan_id > previous.1
                    && wave.generation <= generation
                    && wave.plan_id <= self.plan_id
                    && (wave.generation == generation) == (wave.plan_id == self.plan_id)
                    && wave.dispatched_jobs > 0,
                "generation {}: wave does not advance the verified plan history",
                wave.generation
            );
            previous = (wave.generation, wave.plan_id);
            inventory.insert(wave.plan_id, wave.dispatched_jobs);
        }
        let mut jobs = BTreeMap::new();
        for job in &self.jobs {
            // The public wave inventory shows the latest attempt; do not let a retry
            // hide earlier compile starts from the incremental assertion.
            let remaining = inventory.get_mut(&job.plan_id).filter(|count| **count > 0);
            ensure!(
                remaining.is_some()
                    && job.job_id > 0
                    && job.attempt == 1
                    && job.state == "done"
                    && jobs
                        .insert(job.job_id, (job.plan_id, job.attempt))
                        .is_none(),
                "generation {generation}: dispatched job was from another plan, did not import, \
                 retried or was duplicated"
            );
            if let Some(count) = remaining {
                *count -= 1;
            }
        }
        ensure!(
            inventory.into_values().all(|count| count == 0),
            "generation {generation}: dispatch inventory omitted jobs from a verified wave"
        );
        let mut leaf_compiled_in = BTreeSet::new();
        for attempt in &self.attempts {
            ensure!(
                jobs.remove(&attempt.job_id) == Some((attempt.plan_id, attempt.attempt))
                    && attempt.backend == workflow.backend
                    && attempt.exit_code == 0
                    && attempt.log_complete
                    && attempt.log_bytes > 0
                    && sha256(&attempt.log_sha256),
                "generation {generation}: missing, unmatched, or unsuccessful executor log"
            );
            for start in &attempt.compile_starts {
                ensure!(
                    !start.unit.is_empty() && task_signature(&start.signature),
                    "generation {generation}: malformed compile start"
                );
                if start.setscene {
                    continue;
                }
                if start.unit == workflow.leaf {
                    ensure!(
                        start.signature == self.compile_signature,
                        "generation {generation}: leaf compiled a different task signature"
                    );
                    leaf_compiled_in.insert(attempt.plan_id);
                } else {
                    ensure!(
                        !incremental,
                        "generation {generation}: an unrelated ordinary {COMPILE} started"
                    );
                }
            }
        }
        ensure!(
            !leaf_compiled_in.is_empty(),
            "generation {generation}: no actual ordinary leaf {COMPILE} start"
        );
        if incremental && let Some(root) = self.precise_root() {
            ensure!(
                leaf_compiled_in.contains(&root.plan_id) && self.waves.len() > 1,
                "precise build did not compile the changed leaf before replanning"
            );
        }
        Ok(())
    }
}

impl Browser {
    fn verify(&self, workflow: &Workflow) -> Result<()> {
        let check = |attribution: &Attribution, build: &Build, id, generation| {
            ensure!(
                attribution.composition == workflow.composition
                    && attribution.repository == workflow.repository
                    && attribution.arch == workflow.arch
                    && attribution.plan_id == id
                    && attribution.generation == generation
                    && attribution.unit == workflow.leaf
                    && attribution.layer == workflow.layer
                    && attribution.recipe_path == workflow.recipe_path
                    && attribution.source_commit == build.source_commit
                    && sha256(&attribution.signature),
                "browser attribution disagrees with installed build source, target or signature"
            );
            Ok(())
        };
        check(
            &self.before,
            &workflow.before,
            workflow.before.plan_id,
            workflow.baseline_generation,
        )?;
        check(
            &self.after,
            &workflow.after,
            workflow.after.plan_id,
            workflow.generation,
        )?;
        ensure!(
            self.before.signature == workflow.before.leaf_signature
                && self.after.signature == workflow.after.leaf_signature,
            "browser terminal signature disagrees with the installed plan"
        );
        let root = workflow
            .after
            .waves
            .first()
            .ok_or_else(|| anyhow::anyhow!("no changed wave"))?;
        check(
            &self.changed_root,
            &workflow.after,
            root.plan_id,
            root.generation,
        )?;
        ensure!(
            self.changed_root.root == workflow.leaf
                && workflow.cli.why_plan_id == root.plan_id
                && self.compile_diff_sha256 == workflow.cli.compile_diff_sha256,
            "browser root or {COMPILE} difference disagrees with osc"
        );
        ensure!(
            !self.graph.dependency.is_empty()
                && !self.graph.expanded_dependency.is_empty()
                && self.graph.dependency != workflow.leaf
                && self.graph.expanded_dependency != workflow.leaf
                && self.graph.expanded_dependency != self.graph.dependency,
            "browser did not show a leaf dependency and a newly expanded dependency"
        );
        self.verify_progress(workflow)
    }

    fn verify_progress(&self, workflow: &Workflow) -> Result<()> {
        let mut positions = BTreeMap::new();
        let mut advanced = false;
        for point in &self.progress {
            ensure!(
                workflow
                    .after
                    .wave(point.plan_id)
                    .is_some_and(|wave| { wave.generation == point.generation })
                    && (point.unit == workflow.leaf || point.unit == workflow.image)
                    && point.total > 0
                    && point.completed <= point.total
                    && workflow.after.jobs.iter().any(|job| {
                        job.plan_id == point.plan_id
                            && job.job_id == point.job_id
                            && job.attempt == point.attempt
                    }),
                "browser progress was not from a changed leaf or image build attempt"
            );
            let key = (
                point.plan_id,
                point.job_id,
                point.attempt,
                point.unit.as_str(),
            );
            if let Some((completed, total)) = positions.insert(key, (point.completed, point.total))
            {
                ensure!(
                    point.completed >= completed && point.total == total,
                    "browser progress regressed or changed task total within an attempt"
                );
                advanced |= point.completed > completed;
            }
        }
        ensure!(
            advanced,
            "browser did not observe live task progress advance"
        );
        Ok(())
    }
}

fn layer_path(path: &str) -> bool {
    path.split('/')
        .all(|part| !matches!(part, "" | "." | ".." | ".git") && !part.contains(char::is_control))
}

fn git_commit(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && lower_hex(value)
}

fn task_signature(value: &str) -> bool {
    git_commit(value) || (value.len() == 32 && lower_hex(value))
}

fn sha256(value: &str) -> bool {
    value.len() == 64 && lower_hex(value)
}

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use serde_json::json;

    use super::{Attempt, CompileStart, Job, Mode, Wave, Workflow};

    fn fixture() -> Result<Workflow> {
        let digest = "d".repeat(64);
        let capture = |generation, plan, job, source, signature, task_signature| {
            json!({
                "plan_id": plan,
                "generation": generation,
                "source_commit": source,
                "context_digest": digest,
                "leaf_signature": signature,
                "compile_signature": task_signature,
                "artifact_results": {
                    "leaf": { "code": "succeeded", "log_bytes": 219, "log_sha256": digest },
                    "image": { "code": "succeeded", "log_bytes": 984, "log_sha256": digest },
                },
                "dispatched_jobs": 1,
                "waves": [{
                    "plan_id": plan, "generation": generation, "source_commit": source,
                    "context_digest": digest, "dispatched_jobs": 1,
                }],
                "jobs": [{
                    "plan_id": plan, "job_id": job, "attempt": 1, "state": "done", "mode": "batch",
                }],
                "attempts": [{
                    "plan_id": plan, "job_id": job, "attempt": 1, "backend": "kvm",
                    "exit_code": 0, "log_complete": true, "log_bytes": 281, "log_sha256": digest,
                    "compile_starts": [{ "unit": "leaf", "signature": task_signature, "setscene": false }],
                }],
            })
        };
        let attribution = |plan, generation, commit, signature, root| {
            json!({
                "composition": "Composition", "repository": "images", "arch": "x86_64",
                "plan_id": plan, "generation": generation, "unit": "leaf", "layer": "Layer",
                "recipe_path": "recipes/leaf/leaf.bb", "source_commit": commit,
                "signature": signature, "root": root,
            })
        };
        let plan = |generation| {
            json!({
                "repository": "images", "arch": "x86_64", "requested_generation": generation,
                "state": "complete",
            })
        };
        let point = |completed| {
            json!({
                "plan_id": 26, "job_id": 19, "attempt": 1, "unit": "leaf",
                "generation": 8, "completed": completed, "total": 12,
            })
        };
        let parent = "a".repeat(40);
        let child = "b".repeat(40);
        let old_signature = "1".repeat(64);
        let new_signature = "2".repeat(64);
        let old_task = "3".repeat(64);
        let new_task = "4".repeat(64);
        Ok(serde_json::from_value(json!({
            "composition": "Composition", "repository": "images", "arch": "x86_64",
            "backend": "kvm", "layer": "Layer", "leaf": "leaf", "image": "image",
            "recipe_path": "recipes/leaf/leaf.bb", "changed_path": "recipes/leaf/marker.inc",
            "baseline_commit": parent, "changed_commit": child, "changed_parents": [parent],
            "baseline_generation": 6, "generation": 8,
            "changed_files": [{ "status": "M", "path": "recipes/leaf/marker.inc" }],
            "before": capture(6, 25, 18, &parent, &old_signature, &old_task),
            "after": capture(8, 26, 19, &child, &new_signature, &new_task),
            "cli": {
                "config_before_sha256": digest, "config_after_sha256": digest,
                "baseline_sync": "idle", "changed_sync": "idle",
                "before_plan": plan(6), "after_plan": plan(8),
                "why_plan_id": 26, "root": "leaf", "direct_causes": 1, "compile_diff_sha256": digest,
            },
            "browser": {
                "before": attribution(25, 6, &parent, &old_signature, "Not recorded"),
                "after": attribution(26, 8, &child, &new_signature, "Not recorded"),
                "changed_root": attribution(26, 8, &child, &new_signature, "leaf"),
                "compile_diff_sha256": digest,
                "graph": { "dependency": "zlib", "expanded_dependency": "libc" },
                "progress": [point(3), point(6)],
            },
        }))?)
    }

    fn precise_fixture() -> Result<Workflow> {
        let mut workflow = fixture()?;
        let build = &mut workflow.after;
        build.jobs[0].mode = Mode::Precise;
        build.waves.push(Wave {
            plan_id: 27,
            generation: 9,
            source_commit: build.source_commit.clone(),
            context_digest: build.context_digest.clone(),
            dispatched_jobs: 1,
        });
        build.jobs.push(Job {
            plan_id: 27,
            job_id: 20,
            attempt: 1,
            state: "done".into(),
            mode: Mode::Precise,
        });
        build.attempts.push(Attempt {
            plan_id: 27,
            job_id: 20,
            attempt: 1,
            backend: workflow.backend.clone(),
            exit_code: 0,
            log_complete: true,
            log_bytes: 301,
            log_sha256: "c".repeat(64),
            compile_starts: vec![],
        });
        build.dispatched_jobs = 2;
        // The receipt followed the automatic leaf plan. A final, no-job plan
        // then converged, so neither the leaf nor the image used that plan ID.
        workflow.cli.after_plan.requested_generation = 9;
        build.plan_id = 28;
        build.generation = 10;
        workflow.generation = 10;
        workflow.browser.after.plan_id = 28;
        workflow.browser.after.generation = 10;
        let point = &mut workflow.browser.progress[1];
        point.plan_id = 27;
        point.generation = 9;
        point.job_id = 20;
        point.unit.clone_from(&workflow.image);
        Ok(workflow)
    }

    #[test]
    fn precise_image_publishes_from_a_later_wave_not_the_terminal_plan() -> Result<()> {
        let mut workflow = precise_fixture()?;
        let later_progress = &workflow.browser.progress[1];
        workflow.browser.progress.push(super::Progress {
            completed: 10,
            unit: later_progress.unit.clone(),
            ..*later_progress
        });
        workflow.verify()?;
        assert!(workflow.has_image_origin(true, 27, 20, 1));
        assert!(!workflow.has_image_origin(true, 26, 19, 1));
        assert!(!workflow.has_image_origin(true, 28, 20, 1));
        Ok(())
    }

    #[test]
    fn precise_history_rejects_other_commits_and_non_advancing_waves() -> Result<()> {
        let mut workflow = precise_fixture()?;
        workflow.after.waves[1].source_commit = workflow.baseline_commit.clone();
        let error = workflow
            .verify()
            .expect_err("unrelated source wave accepted");
        assert!(error.to_string().contains("different source commit"));
        workflow.after.waves[1].source_commit = workflow.changed_commit.clone();
        workflow.after.waves[1].generation = workflow.after.waves[0].generation;
        let error = workflow.verify().expect_err("non-advancing wave accepted");
        assert!(error.to_string().contains("does not advance"));
        Ok(())
    }

    #[test]
    fn workflow_accepts_newer_installed_generations_for_the_submitted_commits() -> Result<()> {
        let mut workflow = fixture()?;
        workflow.cli.before_plan.requested_generation = 5;
        workflow.cli.after_plan.requested_generation = 7;
        workflow.verify()?;

        workflow.cli.after_plan.requested_generation = workflow.generation + 1;
        let error = workflow
            .verify()
            .expect_err("older installed plan accepted");
        assert!(error.to_string().contains("requested generation"));
        Ok(())
    }

    #[test]
    fn workflow_rejects_a_newer_installed_generation_for_another_commit() -> Result<()> {
        let mut workflow = fixture()?;
        workflow.cli.after_plan.requested_generation = 7;
        workflow.after.source_commit = "c".repeat(40);
        workflow
            .browser
            .after
            .source_commit
            .clone_from(&workflow.after.source_commit);
        let error = workflow.verify().expect_err("wrong source commit accepted");
        assert!(error.to_string().contains("installed source generation"));
        Ok(())
    }

    #[test]
    fn workflow_rejects_correlated_attempts_from_a_different_plan() -> Result<()> {
        let mut workflow = fixture()?;
        let prior_plan = workflow.before.plan_id;
        workflow.after.jobs[0].plan_id = prior_plan;
        workflow.after.attempts[0].plan_id = prior_plan;
        for point in &mut workflow.browser.progress {
            point.plan_id = prior_plan;
        }
        let error = workflow.verify().expect_err("wrong dispatch plan accepted");
        assert!(
            error
                .to_string()
                .contains("dispatched job was from another plan")
        );
        Ok(())
    }

    #[test]
    fn workflow_rejects_a_completed_plan_without_all_attempt_logs() -> Result<()> {
        let mut workflow = fixture()?;
        workflow.verify()?;
        workflow.after.attempts.clear();
        let error = workflow
            .verify()
            .expect_err("missing executor log accepted");
        assert!(
            error
                .to_string()
                .contains("dispatch inventory and attempt logs")
        );
        Ok(())
    }

    #[test]
    fn workflow_distinguishes_cache_restores_from_unrelated_compiles() -> Result<()> {
        let mut workflow = fixture()?;
        let starts = &mut workflow.after.attempts[0].compile_starts;
        starts.push(CompileStart {
            unit: "unrelated".to_owned(),
            signature: "5".repeat(64),
            setscene: true,
        });
        workflow.verify()?;
        workflow.after.attempts[0].compile_starts[1].setscene = false;
        let error = workflow.verify().expect_err("unrelated compile accepted");
        assert!(error.to_string().contains("unrelated ordinary do_compile"));
        Ok(())
    }

    #[test]
    fn workflow_rejects_progress_from_an_unrelated_attempt() -> Result<()> {
        let mut workflow = fixture()?;
        workflow.browser.progress[1].job_id = workflow.before.jobs[0].job_id;
        let error = workflow.verify().expect_err("unrelated progress accepted");
        assert!(
            error
                .to_string()
                .contains("changed leaf or image build attempt")
        );
        Ok(())
    }
}
