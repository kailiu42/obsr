//! Materialize scheduling requests inside the fenced target transaction.
use std::num::NonZeroU32;

use crate::{
    buildinfo,
    core::score::dispatch_score,
    meta::JobMeta,
    sources::{Prepared, recipe_format},
};
use anyhow::{Context, Result, anyhow};
use md5::{Digest, Md5};
use obsr_buildrecipe::prjconf::{BuildConfig, RepositoryFormat};
use obsr_db::build::{
    SchedulerEpoch, Target,
    history::next_bcnt,
    jobs::{NewBuildJob, PgBuildJobs},
};
use obsr_model::{
    types::{JobId, MultibuildName, Prp, SrcMd5},
    xml::{self, BuildInfo},
};
use sqlx::PgTransaction;

// BSSched/BuildJob.pm:1341. The source suffix does not count towards the limit.
fn job_name(prp: &Prp, package: &MultibuildName, source: &SrcMd5) -> String {
    let mut stem = format!("{}::{}::{}", prp.project(), prp.repository(), package);
    if stem.len() > 200 {
        let pkg = if package.as_str().len() > 160 {
            format!(
                ":{:032x}",
                u128::from_be_bytes(Md5::digest(package.as_str()).into())
            )
        } else {
            package.to_string()
        };
        stem = format!(
            ":{:032x}::{pkg}",
            u128::from_be_bytes(Md5::digest(prp.to_string()).into())
        );
    }
    format!("{stem}-{source}")
}

#[derive(Default)]
pub(super) struct QueuedConfig {
    text: String,
    max_jobs: Option<NonZeroU32>,
}

impl QueuedConfig {
    pub(super) fn new(text: String, parsed: &BuildConfig) -> Self {
        // The worker treats a bare maxjobs flag as 1 and ignores values that
        // don't parse as positive u32s.
        let max_jobs = parsed
            .buildflag(b"maxjobs")
            .and_then(|flag| std::str::from_utf8(flag.as_bytes()).ok()?.parse().ok());
        Self { text, max_jobs }
    }
}

pub(crate) struct Writer<'a> {
    pub epoch: &'a SchedulerEpoch,
    pub target: &'a Target,
    pub prepared: &'a Prepared,
    pub config: &'a QueuedConfig,
    pub sign: bool,
    pub now: i64,
}
impl Writer<'_> {
    pub async fn enqueue(
        &self,
        tx: &mut PgTransaction<'_>,
        name: &MultibuildName,
        info: &mut BuildInfo,
        meta: &JobMeta,
        reason: &str,
    ) -> Result<JobId> {
        let package = &self.prepared.packages[name];
        // The checker has already locked the prepared source project and base package.
        let producer_id = package.producer_id()?;
        let srcmd5 = info
            .srcmd5
            .as_ref()
            .context("recipe has no source digest")?;
        let job = job_name(self.prepared.target.prp(), name, srcmd5);
        let versrel = info.versrel.as_deref().context("recipe has no versrel")?;
        let bcnt = next_bcnt(tx, self.target, name, versrel).await?;
        let count = u64::try_from(bcnt)?;
        info.bcnt = Some(count);
        info.job = Some(job.clone());
        info.reason = Some(reason.to_owned());
        info.readytime = Some(self.now.try_into()?);
        let recipe = package
            .recipe
            .as_ref()
            .expect("an enqueued job has a parsed recipe");
        info.release = Some(
            buildinfo::release(
                &self.prepared.config,
                recipe.kind,
                buildinfo::version_revision(package),
                count,
            )
            .map_err(|e| anyhow!(e))?,
        );
        // Attach the potentially large configuration only to jobs
        // selected for dispatch, not every parsed recipe in the target.
        info.config = Some(self.config.text.clone());
        if package.has_expanded_service()
            && &package.origin_project != self.prepared.target.project()
        {
            // Keep the target project attribute for binaries/results. The
            // project element names the owner of the pinned source tree.
            info.legacy_project = Some(package.origin_project.clone());
        }
        let buildinfo = xml::to_string(info)?;
        info.config = None;
        let id = PgBuildJobs
            .create_with_producer(
                tx,
                self.epoch,
                NewBuildJob {
                    recipe_type: recipe_format(recipe.kind).map(RepositoryFormat::recipe),
                    recipe_max_jobs: self.config.max_jobs,
                    target: self.target,
                    package_name: name,
                    job_name: &job,
                    srcmd5,
                    verifymd5: info.verifymd5.as_ref(),
                    rev: info.rev.as_ref(),
                    versrel,
                    bcnt,
                    reason: Some(reason),
                    buildinfo: &buildinfo,
                    meta: &meta.text,
                    meta_md5: &meta.md5,
                    constraints: None,
                    sign: self.sign,
                    dispatch_score: dispatch_score(0, 0, reason == "source change", 0, 0),
                },
                producer_id,
            )
            .await?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maxjobs_accepts_only_positive_worker_flag_values() {
        for (directive, expected) in [
            ("", None),
            ("maxjobs", Some(1)),
            ("maxjobs:+7", Some(7)),
            ("maxjobs:0", None),
            ("maxjobs:-1", None),
            ("maxjobs:not-a-number", None),
            ("maxjobs:4294967295", Some(u32::MAX)),
            ("maxjobs:4294967296", None),
        ] {
            let text = format!("Type: spec\nBuildFlags: {directive}\n");
            let parsed = obsr_buildrecipe::prjconf::read_config(b"x86_64", text.as_bytes());
            let queued = QueuedConfig::new(text, &parsed);
            assert_eq!(
                queued.max_jobs.map(NonZeroU32::get),
                expected,
                "{directive}"
            );
        }
    }

    #[test]
    fn shorten_only_long_stems() {
        let source = "0123456789abcdef0123456789abcdef".parse().expect("digest");
        let prp = "Build/standard".parse().expect("prp");
        let name = "hello".parse().expect("package");
        assert_eq!(
            job_name(&prp, &name, &source),
            format!("Build::standard::hello-{source}")
        );
        let long: MultibuildName = "a".repeat(190).parse().expect("long name");
        assert_eq!(
            job_name(&prp, &long, &source),
            format!(
                ":3d61f9056202aaa59149525e409df5a5:::54d1e41ebac5db7886f01ab0afb65b17-{source}"
            )
        );
    }
}
