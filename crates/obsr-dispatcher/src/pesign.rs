//! Prepares and validates the single durable RPM repackage phase.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use md5::{Digest as _, Md5 as Md5Digest};
use obsr_buildrecipe::{
    prjconf::{self, RepositoryFormat},
    recipe::RecipeType,
};
use obsr_db::build::jobs::{BuildJobRepository, DispatchInputs, JobAttempt, JobLease, PgBuildJobs};
use obsr_db::build::workers::WorkerHello;
use obsr_db::sign::{
    BuildFollowup, FollowupError, FollowupFile, FollowupManifest, PgBuildFollowups,
};
use obsr_model::types::{BuildOutcome, ExecutionClass, FileName, Md5, SrcMd5};
use obsr_model::xml::{self, BuildInfo};
use obsr_storage_client::ShardId;
use obsr_storage_client::v1::CommitRequest;
use tonic::Status;

use crate::{Gateway, capability, unavailable};

const CAPABILITY: &str = "pesign-followup-v1";
const MANIFEST_READ_TTL: Duration = Duration::from_secs(60);

pub(crate) fn capable(worker: &WorkerHello) -> bool {
    worker.execution_class == Some(ExecutionClass::Kvm)
        && worker.sandbox == "kvm"
        && worker.capabilities.contains(CAPABILITY)
}

pub(crate) fn original_rpm(info: &BuildInfo) -> bool {
    let spec = info
        .file
        .as_deref()
        .filter(|name| !name.is_empty())
        .or(info.specfile.as_deref())
        .is_some_and(|name| {
            RecipeType::from_recipe_name(name.as_bytes()) == Some(RecipeType::Spec)
        });
    spec && info.config.as_deref().is_none_or(|text| {
        capability::build_arch(info).is_ok_and(|arch| {
            let config = prjconf::read_config(arch.as_str().as_bytes(), text.as_bytes());
            config.parse_error.is_none()
                && matches!(
                    prjconf::effective_format(&config),
                    Ok(RepositoryFormat::Rpm)
                )
        })
    })
}

pub(crate) async fn for_attempt(
    g: &Gateway,
    job: JobAttempt,
) -> Result<Option<BuildFollowup>, Status> {
    if job.attempt.get() <= 1 {
        return Ok(None);
    }
    PgBuildFollowups::new(&g.0.db)
        .get(job.id)
        .await
        .map(|followup| followup.filter(|value| value.source_attempt < job.attempt))
        .map_err(followup_error)
}

pub(crate) async fn prepare_offer(
    g: &Gateway,
    worker: &WorkerHello,
    lease: JobLease,
    buildinfo: &mut String,
) -> Result<bool, Status> {
    if for_attempt(g, lease.job).await?.is_none() {
        return Ok(false);
    }
    if !capable(worker) {
        return Err(Status::failed_precondition(
            "worker cannot repackage pesign RPMs",
        ));
    }
    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    let inputs = PgBuildJobs
        .dispatch_inputs(&mut conn, lease.job.id)
        .await
        .map_err(unavailable)?
        .filter(|inputs| inputs.job == lease.job)
        .ok_or_else(fenced)?;
    drop(conn);
    require_policy(g, &inputs)?;

    let (followup, digests) =
        read_sources(g, lease, inputs.repo_shard_id, &worker.worker_id).await?;
    let mut info: BuildInfo =
        xml::from_str(buildinfo).map_err(|_| Status::internal("invalid job buildinfo"))?;
    annotate(&mut info, followup.recipe, followup.step, &digests)?;
    *buildinfo = xml::to_string(&info).map_err(unavailable)?;
    Ok(true)
}

pub(crate) fn require_policy(g: &Gateway, inputs: &DispatchInputs) -> Result<(), Status> {
    if !g
        .0
        .settings
        .pesign
        .allows(inputs.prpa.project().as_str(), inputs.package_name.as_str())
    {
        return Err(Status::permission_denied(
            "pesign policy no longer allows this build",
        ));
    }
    Ok(())
}

fn annotate(
    info: &mut BuildInfo,
    recipe: String,
    step: i32,
    digests: &BTreeMap<FileName, Md5>,
) -> Result<(), Status> {
    info.verifymd5 = Some(verification_digest(digests)?);
    info.followupfile = Some(recipe.try_into().map_err(unavailable)?);
    info.followupsteps = Some(u64::try_from(step).map_err(unavailable)?);
    Ok(())
}

pub(crate) async fn read_sources(
    g: &Gateway,
    lease: JobLease,
    shard: i64,
    worker: &str,
) -> Result<(BuildFollowup, BTreeMap<FileName, Md5>), Status> {
    let repo = PgBuildFollowups::new(&g.0.db);
    let read = repo
        .acquire_read(&lease, MANIFEST_READ_TTL)
        .await
        .map_err(followup_error)?
        .ok_or_else(fenced)?;

    let result = async {
        if read.followup.source_attempt >= lease.job.attempt {
            return Err(fenced());
        }
        let token = capability::followup_metadata_token(g, worker, lease, read.read_deadline)?;
        let mut digests =
            g.0.committer
                .followup_metadata(ShardId(shard), lease.job, &token)
                .await?;
        digests.retain(|name, _| !diagnostic(name.as_str()));
        let mut files = source_files(&read.followup.manifest);
        if files.clone().count() != digests.len()
            || files.any(|(name, _)| !digests.contains_key(name))
        {
            return Err(Status::failed_precondition(
                "pesign source digests do not match the manifest",
            ));
        }
        Ok(digests)
    }
    .await;
    let released = repo
        .release_read(read.reader_id)
        .await
        .map_err(followup_error);
    Ok((
        read.followup,
        result.and_then(|digests| released.map(|()| digests))?,
    ))
}

fn verification_digest(digests: &BTreeMap<FileName, Md5>) -> Result<SrcMd5, Status> {
    let mut revision = Md5Digest::new();
    for (name, md5) in digests {
        // The worker uses the OBS MD5 listing in bytewise basename order.
        revision.update(md5.as_str());
        revision.update(b"  ");
        revision.update(name.as_str());
        revision.update(b"\n");
    }
    format!("{:032x}", u128::from_be_bytes(revision.finalize().into()))
        .parse()
        .map_err(unavailable)
}

pub(crate) fn source_files(
    manifest: &FollowupManifest,
) -> impl Iterator<Item = (&str, &FollowupFile)> + Clone {
    manifest
        .originals
        .iter()
        .chain(&manifest.signatures)
        .filter_map(|file| {
            let name = basename(&file.name);
            (!diagnostic(name)).then_some((name, file))
        })
}

fn basename(name: &str) -> &str {
    name.rsplit_once('/').map_or(name, |(_, name)| name)
}

fn diagnostic(name: &str) -> bool {
    matches!(name, "logfile" | "meta")
}

pub(crate) fn validate_final(
    manifest: &FollowupManifest,
    result: &CommitRequest,
) -> Result<(), Status> {
    let invalid = || Status::invalid_argument("invalid pesign repackage result");
    if !matches!(
        result.outcome,
        BuildOutcome::Succeeded | BuildOutcome::Failed | BuildOutcome::BadHost
    ) {
        return Err(invalid());
    }
    let mut expected: BTreeSet<_> = manifest
        .originals
        .iter()
        .map(|file| basename(&file.name))
        .filter(|name| name.ends_with(".rpm"))
        .collect();
    for file in &result.files {
        let name = file.name.as_str();
        if name.contains('/')
            || name.ends_with(".spec")
            || name.ends_with(".rsasign")
            || name.ends_with(".sig")
            || name.ends_with(".sign")
            || other_package(name)
        {
            return Err(invalid());
        }
        if name.ends_with(".rpm")
            && (result.outcome != BuildOutcome::Succeeded || !expected.remove(name))
        {
            return Err(invalid());
        }
    }
    if result.outcome == BuildOutcome::Succeeded && !expected.is_empty() {
        return Err(Status::invalid_argument(
            "pesign result is missing original RPM basenames",
        ));
    }
    Ok(())
}

fn other_package(name: &str) -> bool {
    [
        ".deb", ".ddeb", ".udeb", ".dsc", ".apk", ".ipk", ".snap", ".drpm", ".pkg.tar",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
        || name
            .rsplit_once('.')
            .is_some_and(|(stem, _)| stem.ends_with(".pkg.tar"))
}

fn fenced() -> Status {
    Status::failed_precondition("pesign follow-up is no longer authorized by this lease")
}

fn followup_error(error: FollowupError) -> Status {
    match error {
        FollowupError::Fenced => fenced(),
        error => unavailable(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matching;
    use obsr_model::types::LeaseId;
    use obsr_proto::worker::v1 as wire;
    use obsr_storage_client::v1::CommitFile;

    fn file(name: &str) -> FollowupFile {
        FollowupFile {
            name: name.into(),
            volume_ref: format!("attempt/{name}"),
            size: 1,
            sha256: "a".repeat(64).parse().expect("valid SHA-256"),
        }
    }

    fn manifest() -> FollowupManifest {
        FollowupManifest {
            version: 1,
            originals: [
                "rpms/kernel.rpm",
                "rpms/kernel.src.rpm",
                "logfile",
                "meta",
                "other/pesign-repackage.spec",
                "other/kernel.cpio.rsasign",
            ]
            .map(file)
            .into(),
            signatures: vec![file("signed/kernel.cpio.rsasign.sig")],
        }
    }

    fn result(outcome: BuildOutcome, names: &[&str]) -> CommitRequest {
        CommitRequest {
            lease_id: LeaseId::new(1),
            outcome,
            files: names
                .iter()
                .map(|name| CommitFile {
                    name: (*name).into(),
                    size: 1,
                    sha256: "a".repeat(64).parse().expect("valid SHA-256"),
                    md5: "a".repeat(32).parse().expect("valid MD5"),
                })
                .collect(),
            telemetry: None,
            resolution: None,
            yocto_output: None,
        }
    }

    #[test]
    fn source_view_flattens_basenames_without_replaying_old_log_or_meta() {
        assert_eq!(
            source_files(&manifest())
                .map(|(name, _)| name.to_owned())
                .collect::<Vec<_>>(),
            [
                "kernel.rpm",
                "kernel.src.rpm",
                "pesign-repackage.spec",
                "kernel.cpio.rsasign",
                "kernel.cpio.rsasign.sig"
            ]
        );
    }

    #[test]
    fn offer_requires_explicit_pesign_on_kvm() {
        let mut hello = wire::Hello {
            worker_id: "test-worker".into(),
            protocol_revision: 2,
            sandbox: "kvm".into(),
            execution_class: wire::ExecutionClass::Kvm.into(),
            hostarch: "x86_64".into(),
            buildarch: vec!["x86_64".into()],
            slots: 1,
            ..wire::Hello::default()
        };
        let eligible =
            |hello: &wire::Hello| capable(&matching::profile(hello).expect("valid hello"));
        assert!(!eligible(&hello));
        hello.capabilities.push(CAPABILITY.to_owned());
        assert!(eligible(&hello));
        hello.execution_class = wire::ExecutionClass::Kata.into();
        assert!(!eligible(&hello));
        hello.execution_class = wire::ExecutionClass::Kvm.into();
        hello.protocol_revision = 1;
        assert!(!eligible(&hello));
    }

    #[test]
    fn followup_sets_source_verification_without_losing_startup_rpm_pins() -> anyhow::Result<()> {
        let original: BuildInfo = xml::from_str(
            r#"<buildinfo project="Kernel" repository="standard" package="kernel">
                <arch>x86_64</arch>
                <file>kernel.spec</file>
                <path project="Repo:Far" repository="standard"/>
                <bdep name="obs-service-tar" preinstall="1" arch="noarch"
                    project="Repo:Far" repository="standard" repoarch="x86_64"
                    package="obs-service-tar" binary="obs-service-tar#1.rpm"
                    hdrmd5="5d41402abc4b2a76b9719d911017c592"
                    annotation="obsr-buildtime-rpm-sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"/>
                <bdep name="xz" vminstall="1" arch="x86_64"
                    project="Repo:Far" repository="standard" repoarch="x86_64"
                    package="xz" binary="xz-5.4-1.x86_64.rpm"
                    hdrmd5="fedcba9876543210fedcba9876543210"
                    annotation="obsr-buildtime-rpm-sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/>
                <bdep name="rpm"/>
                <bdep name="container:image" annotation="container-metadata"/>
            </buildinfo>"#,
        )?;
        let mut info = original.clone();
        let digests = BTreeMap::from([
            ("kernel.cpio.rsasign.sig".parse()?, "c".repeat(32).parse()?),
            ("kernel.rpm".parse()?, "b".repeat(32).parse()?),
            ("pesign-repackage.spec".parse()?, "a".repeat(32).parse()?),
        ]);
        annotate(&mut info, "pesign-repackage.spec".into(), 1, &digests)?;
        // The offer path serializes the annotated info before exact input
        // validation; all binary dependencies must survive that handoff.
        let mut info: BuildInfo = xml::from_str(&xml::to_string(&info)?)?;
        assert_eq!(
            info.followupfile.take().expect("offer recipe").as_str(),
            "pesign-repackage.spec"
        );
        assert_eq!(info.followupsteps.take(), Some(1));
        let expected = Md5Digest::digest(
            b"cccccccccccccccccccccccccccccccc  kernel.cpio.rsasign.sig\n\
              bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  kernel.rpm\n\
              aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  pesign-repackage.spec\n",
        );
        assert_eq!(
            info.verifymd5.take().expect("offer source hash").as_str(),
            format!("{:032x}", u128::from_be_bytes(expected.into()))
        );
        assert_eq!(info, original);
        Ok(())
    }

    #[test]
    fn final_success_requires_exact_original_rpm_basenames_and_no_intermediates() {
        let manifest = manifest();
        let valid = ["logfile", "meta", "kernel.rpm", "kernel.src.rpm"];
        assert!(validate_final(&manifest, &result(BuildOutcome::Succeeded, &valid)).is_ok());
        assert!(validate_final(&manifest, &result(BuildOutcome::Succeeded, &valid[..3])).is_err());
        for extra in [
            "kernel.rpm",
            "unexpected.rpm",
            "unexpected.apk",
            "other/kernel.cpio.rsasign",
            "kernel.cpio.rsasign",
            "kernel.cpio.rsasign.sig",
            "pesign-repackage.spec",
            "other/rpmlint.log",
            "kernel.rpm.sig",
        ] {
            let names = [valid.as_slice(), &[extra]].concat();
            assert!(
                validate_final(&manifest, &result(BuildOutcome::Succeeded, &names)).is_err(),
                "{extra}"
            );
        }
        for outcome in [BuildOutcome::Unchanged, BuildOutcome::GenBuildReqs] {
            assert!(validate_final(&manifest, &result(outcome, &["logfile"])).is_err());
        }
        for outcome in [BuildOutcome::Failed, BuildOutcome::BadHost] {
            assert!(validate_final(&manifest, &result(outcome, &["logfile"])).is_ok());
        }
        assert!(validate_final(&manifest, &result(BuildOutcome::Failed, &valid)).is_err());
    }
}
