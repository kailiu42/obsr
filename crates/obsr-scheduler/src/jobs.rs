//! Materialize scheduling requests inside the fenced target transaction.
use std::{fmt::Write as _, io, num::NonZeroU32};

use crate::{
    buildinfo,
    core::{flags, score::dispatch_score},
    expand::is_boot_package,
    meta::JobMeta,
    sources::{Prepared, PreparedPackage, recipe_format},
};
use anyhow::{Context, Result, anyhow};
use md5::{Digest, Md5};
use obsr_buildrecipe::prjconf::{BuildConfig, RepositoryFormat};
use obsr_db::build::{
    SchedulerEpoch,
    history::next_bcnt,
    jobs::{NewBuildJob, PgBuildJobs},
    scc::ledger::{self, Dispatched, Guard},
    scheduling::{SchedulingTarget, load_check_rules},
};
use obsr_model::{
    scc::{ArtifactRef, ViewRevision},
    types::{JobId, MultibuildName, ProjectName, Prp, RevSpec, SrcMd5},
    xml::{
        self, BuildInfo,
        buildinfo::{BuildDependency, BuildPath},
    },
};
use serde::Serialize;
use sha2::Sha256;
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

#[derive(Default, PartialEq, Eq)]
pub(super) struct QueuedConfig {
    digest: [u8; 32],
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
        Self {
            digest: Sha256::digest(text.as_bytes()).into(),
            text,
            max_jobs,
        }
    }

    pub(super) fn fingerprint(
        &self,
        info: &BuildInfo,
        package: &PreparedPackage,
        format: RepositoryFormat,
        sign: bool,
    ) -> Result<String> {
        self.input_fingerprint(info, &package.origin_project, format, sign)
    }

    fn input_fingerprint(
        &self,
        info: &BuildInfo,
        source_project: &ProjectName,
        format: RepositoryFormat,
        sign: bool,
    ) -> Result<String> {
        // Hash only worker/build inputs. Keep out enqueue-time fields and
        // observations such as the last build's subpackages or queue fanout.
        // Recipe checks are execution-only and must not refresh a queued job.
        let inputs = QueuedInputs {
            source_project,
            srcmd5: info.srcmd5.as_ref(),
            verifymd5: info.verifymd5.as_ref(),
            revision: info.rev.as_ref(),
            recipe_format: format.recipe(),
            recipe_file: info.file.as_deref(),
            versrel: info.versrel.as_deref(),
            constraints: &info.recipe_constraints,
            debuginfo: info.debuginfo,
            nouseforbuild: info.nouseforbuild,
            paths: &info.paths,
            // The full ordered records include install flags, binary identity
            // and private object digest annotations.
            dependencies: &info.build_dependencies,
            sign,
        };
        let mut writer = HashWriter(Sha256::new());
        writer.0.update(self.digest);
        if info
            .arch
            .as_ref()
            .is_some_and(|arch| arch.as_str() == "x86_64")
            && info.package.as_ref().is_some_and(is_boot_package)
        {
            // Older jobs fingerprinted the pins but did not persist them in XML.
            writer.0.update(b"\0persisted-rebuild-pins\0");
        }
        serde_json::to_writer(&mut writer, &inputs)?;
        let mut fingerprint = String::with_capacity(67);
        fingerprint.push_str("v1:");
        for byte in writer.0.finalize() {
            write!(fingerprint, "{byte:02x}").expect("writing to String cannot fail");
        }
        Ok(fingerprint)
    }
}

#[derive(Serialize)]
struct QueuedInputs<'a> {
    source_project: &'a ProjectName,
    srcmd5: Option<&'a SrcMd5>,
    verifymd5: Option<&'a SrcMd5>,
    revision: Option<&'a RevSpec>,
    recipe_format: &'a str,
    recipe_file: Option<&'a str>,
    versrel: Option<&'a str>,
    constraints: &'a [String],
    debuginfo: Option<bool>,
    nouseforbuild: Option<bool>,
    paths: &'a [BuildPath],
    dependencies: &'a [BuildDependency],
    sign: bool,
}

struct HashWriter(Sha256);

impl io::Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) struct Writer<'a> {
    pub epoch: &'a SchedulerEpoch,
    pub target: &'a SchedulingTarget,
    pub prepared: &'a Prepared,
    pub config: &'a QueuedConfig,
    pub sign: bool,
    pub now: i64,
}

pub(super) struct BoundedJob<'a> {
    pub guard: Guard,
    pub input_view: Option<ViewRevision>,
    pub actual: &'a ArtifactRef,
}

impl Writer<'_> {
    pub async fn enqueue(
        &self,
        tx: &mut PgTransaction<'_>,
        name: &MultibuildName,
        info: &mut BuildInfo,
        meta: &JobMeta,
        reason: &str,
        bounded: Option<BoundedJob<'_>>,
    ) -> Result<(JobId, Option<ledger::RunVersion>)> {
        let package = &self.prepared.packages[name];
        // The checker has already locked the prepared source project and base package.
        let producer_id = package.producer_id()?;
        let srcmd5 = info
            .srcmd5
            .as_ref()
            .context("recipe has no source digest")?;
        let job = job_name(self.prepared.target.prp(), name, srcmd5);
        let versrel = info.versrel.as_deref().context("recipe has no versrel")?;
        let bcnt = next_bcnt(tx, &self.target.target, name, versrel).await?;
        let count = u64::try_from(bcnt)?;
        info.bcnt = Some(count);
        info.job = Some(job.clone());
        info.reason = Some(reason.to_owned());
        info.readytime = Some(self.now.try_into()?);
        let rules = load_check_rules(tx, self.target.project_id, Some(producer_id)).await?;
        info.check = Some(flags::check(
            &self.prepared.target,
            &rules.project,
            &rules.package,
        ));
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
        let job = NewBuildJob {
            recipe_type: recipe_format(recipe.kind).map(RepositoryFormat::recipe),
            recipe_max_jobs: self.config.max_jobs,
            target: &self.target.target,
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
            sign: self.sign,
            dispatch_score: dispatch_score(0, 0, reason == "source change", 0, 0),
        };
        if let Some(bounded) = bounded {
            let result = ledger::dispatch(
                tx,
                self.epoch,
                bounded.guard,
                ledger::Dispatch {
                    job,
                    producer_id,
                    actual: bounded.actual,
                    input_view: bounded.input_view,
                },
            )
            .await?;
            return Ok(match result {
                Dispatched::New(id, version) => (id, Some(version)),
                Dispatched::Existing(id) => (id, None),
            });
        }
        let id = PgBuildJobs
            .create_with_producer(tx, self.epoch, job, producer_id)
            .await?;
        Ok((id, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_tracks_worker_inputs_not_queue_metadata() -> Result<()> {
        fn config(text: &str) -> QueuedConfig {
            let parsed = obsr_buildrecipe::prjconf::read_config(b"x86_64", text.as_bytes());
            QueuedConfig::new(text.to_owned(), &parsed)
        }

        let old = config("Type: spec\nPreinstall: base\n");
        let new = config("Type: spec\nPreinstall: base other\n");
        let project = "Base".parse()?;
        let format = RepositoryFormat::Rpm;
        let mut info = BuildInfo::default();
        info.srcmd5 = Some("0123456789abcdef0123456789abcdef".parse()?);
        let mut dep = BuildDependency::default();
        dep.name = Some("base".to_owned());
        dep.preinstall = Some(true);
        let mut other = BuildDependency::default();
        other.name = Some("other".to_owned());
        info.build_dependencies = vec![dep, other];

        let before = old.input_fingerprint(&info, &project, format, false)?;
        info.bcnt = Some(3);
        info.needed = Some(30);
        info.readytime = Some(100);
        info.release = Some("1.3".to_owned());
        info.job = Some("Base::standard::pkg".to_owned());
        info.reason = Some("rebuild".to_owned());
        info.check = Some(false);
        assert_eq!(
            old.input_fingerprint(&info, &project, format, false)?,
            before
        );
        assert_ne!(
            new.input_fingerprint(&info, &project, format, false)?,
            before
        );
        assert_ne!(
            old.input_fingerprint(&info, &project, format, true)?,
            before
        );
        info.build_dependencies.swap(0, 1);
        assert_ne!(
            old.input_fingerprint(&info, &project, format, false)?,
            before
        );
        info.build_dependencies.swap(0, 1);
        info.build_dependencies[0].vminstall = Some(true);
        assert_ne!(
            old.input_fingerprint(&info, &project, format, false)?,
            before
        );
        Ok(())
    }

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
