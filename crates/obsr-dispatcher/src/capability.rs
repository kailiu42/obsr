//! Issuance and authorization of capabilities for worker job RPCs.

use std::{collections::HashSet, fs};

use anyhow::Context as _;
use obsr_config::components::DispatcherConfig;
use obsr_db::build::{
    jobs::{BuildJobRepository, BuildJobState, DispatchInputs, JobAttempt, JobLease, PgBuildJobs},
    workers::{PgWorkers, Worker, WorkerRepository},
};
use obsr_db::yocto::results::{self, YoctoJobUnit};
use obsr_model::{
    types::{Arch, JobId, LeaseId, ProjectName, Prp, SrcMd5},
    xml::{
        self, BuildInfo,
        buildinfo::{BuildDependency, BuildPath},
    },
    yocto::YoctoExecution,
};
use obsr_proto::{
    capability::{
        CAPABILITY_METADATA_KEY, CapabilityKeyring, CapabilitySigner, VerifiedCapability,
    },
    worker::v1::{BinaryGrant, CapabilityClaims, CommitResultRequest, SourceGrant},
    yocto::grant_claims,
};
use time::OffsetDateTime;
use tonic::{Status, metadata::MetadataMap};

use crate::{Gateway, auth, lease, unavailable};

// The v1 token allows 256 grants in total, one of which is the source revision.
const MAX_BINARY_GRANTS: usize = 255;

/// A verified capability and its authorized, current job attempt.
#[derive(Debug)]
pub struct Authorized {
    /// Current durable routing and buildinfo for the attempt.
    pub inputs: DispatchInputs,
    /// Cryptographically verified access grants.
    pub capability: VerifiedCapability,
}

impl Authorized {
    pub(crate) fn live_lease(&self) -> Result<JobLease, Status> {
        let lease_id = self
            .inputs
            .lease_id
            .ok_or_else(|| Status::failed_precondition("job lease is no longer current"))?;
        Ok(JobLease {
            job: self.inputs.job,
            lease_id,
        })
    }
}

/// Loads the signing key and verification keyring and checks they agree.
///
/// # Errors
///
/// Returns an error if a configured key cannot be read, is invalid, or the
/// keyring cannot verify tokens from the configured signing key.
pub fn load(config: &DispatcherConfig) -> anyhow::Result<(CapabilitySigner, CapabilityKeyring)> {
    let config = &config.dispatcher.capability;
    let signer = CapabilitySigner::from_pkcs8_pem(&config.signing_kid, config.signing_key.expose())
        .context("load worker capability signing key")?;
    let mut entries = Vec::with_capacity(config.verification_keys.len());
    for key in &config.verification_keys {
        let pem = fs::read_to_string(&key.public_key_file)
            .with_context(|| format!("read worker capability key {:?}", key.kid))?;
        entries.push((key.kid.as_str(), pem));
    }
    let keys =
        CapabilityKeyring::from_pem_entries(entries).context("load worker capability keys")?;
    let probe = signer.issue(&CapabilityClaims {
        job_id: 1,
        attempt: 1,
        lease_id: 1,
        worker_id: "dispatcher-key-check".to_owned(),
        issued_at: 1,
        not_after: 2,
        ..CapabilityClaims::default()
    })?;
    keys.verify(probe.as_str(), 1)
        .context("verify worker capability with configured signing key id")?;
    Ok((signer, keys))
}

// Retain only the grants between renewals, not the potentially multi-MiB XML.
pub(crate) struct Grants(CapabilityClaims);

impl Grants {
    pub(crate) fn new(
        g: &Gateway,
        worker: &str,
        lease: JobLease,
        deadline: OffsetDateTime,
        buildinfo: &str,
        project_boot_capable: bool,
        followup: bool,
    ) -> Result<Self, Status> {
        let buildinfo: BuildInfo =
            xml::from_str(buildinfo).map_err(|_| Status::internal("invalid job buildinfo"))?;
        if !followup
            && (buildinfo.followupfile.is_some()
                || buildinfo.followupsteps.is_some_and(|step| step != 0))
        {
            return Err(Status::failed_precondition(
                "build has no authorized follow-up",
            ));
        }
        let mut claims = claims(
            worker,
            lease,
            g.0.clock.now(),
            deadline,
            &buildinfo,
            project_boot_capable,
        )?;
        if followup {
            claims.sources.clear();
        }
        Ok(Self(claims))
    }

    pub(crate) fn yocto(
        g: &Gateway,
        worker: &str,
        lease: JobLease,
        deadline: OffsetDateTime,
        execution: &YoctoExecution,
    ) -> Result<Self, Status> {
        let issued_at = unix_seconds(g.0.clock.now())?;
        Ok(Self(grant_claims(
            execution,
            u64::try_from(lease.job.id.get())
                .map_err(|_| Status::internal("job ID is out of range"))?,
            lease.job.attempt.get(),
            lease.lease_id.get(),
            worker.to_owned(),
            issued_at,
            lease::not_after(issued_at, unix_seconds(deadline)?),
        )))
    }

    pub(crate) fn renew(
        &mut self,
        now: OffsetDateTime,
        deadline: OffsetDateTime,
    ) -> Result<(), Status> {
        self.0.issued_at = unix_seconds(now)?;
        self.0.not_after = lease::not_after(self.0.issued_at, unix_seconds(deadline)?);
        Ok(())
    }

    pub(crate) fn issue(&self, g: &Gateway) -> Result<String, Status> {
        g.0.signer
            .issue(&self.0)
            .map(|token| token.into_string())
            .map_err(|_| Status::internal("could not issue job capability"))
    }
}

pub(crate) fn followup_metadata_token(
    g: &Gateway,
    worker: &str,
    lease: JobLease,
    deadline: OffsetDateTime,
) -> Result<String, Status> {
    let issued_at = unix_seconds(g.0.clock.now())?;
    let not_after = unix_seconds(deadline)?.min(issued_at.saturating_add(60));
    if not_after <= issued_at {
        return Err(Status::failed_precondition(
            "pesign read reservation expired",
        ));
    }
    g.0.signer
        .issue(&CapabilityClaims {
            job_id: u64::try_from(lease.job.id.get())
                .map_err(|_| Status::internal("job ID is out of range"))?,
            attempt: lease.job.attempt.get(),
            lease_id: lease.lease_id.get(),
            worker_id: worker.to_owned(),
            issued_at,
            not_after,
            ..CapabilityClaims::default()
        })
        .map(|token| token.into_string())
        .map_err(|_| Status::internal("could not issue pesign read capability"))
}

pub(crate) async fn authorize(
    g: &Gateway,
    identity: &auth::Identity,
    metadata: &MetadataMap,
    job: u64,
    attempt: u32,
) -> Result<Authorized, Status> {
    let capability = verified_job(g, metadata, job, attempt)?;
    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    ensure_worker(
        identity,
        PgWorkers
            .get(&mut conn, capability.worker_id())
            .await
            .map_err(unavailable)?,
    )?;
    let stale = || Status::failed_precondition("job attempt is no longer current");
    let id = JobId::new(i64::try_from(job).map_err(|_| stale())?);
    let inputs = PgBuildJobs
        .dispatch_inputs(&mut conn, id)
        .await
        .map_err(unavailable)?
        .filter(|inputs| inputs.job.attempt.get() == attempt)
        .ok_or_else(stale)?;
    ensure_live_lease(&capability, job, attempt, inputs.state, inputs.lease_id)?;
    Ok(Authorized { inputs, capability })
}

/// Authorizes staging on either kind of live job without giving typed jobs package access.
pub(crate) async fn authorize_upload(
    g: &Gateway,
    metadata: &MetadataMap,
    job: u64,
    attempt: u32,
) -> Result<(JobAttempt, i64, u64), Status> {
    let identity = g.0.auth.authenticate(metadata).await?;
    let (capability, job, shard) =
        authorize_active_attempt(g, &identity, metadata, job, attempt).await?;
    Ok((job, shard, capability.not_after()))
}

pub(crate) async fn authorize_active_attempt(
    g: &Gateway,
    identity: &auth::Identity,
    metadata: &MetadataMap,
    job: u64,
    attempt: u32,
) -> Result<(VerifiedCapability, JobAttempt, i64), Status> {
    let capability = verified_job(g, metadata, job, attempt)?;
    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    ensure_worker(
        identity,
        PgWorkers
            .get(&mut conn, capability.worker_id())
            .await
            .map_err(unavailable)?,
    )?;
    let stale = || Status::failed_precondition("job attempt is no longer current");
    let id = JobId::new(i64::try_from(job).map_err(|_| stale())?);
    let (current, shard, state, lease_id) = if let Some(assignment) = PgBuildJobs
        .dispatch_inputs(&mut conn, id)
        .await
        .map_err(unavailable)?
    {
        (
            assignment.job,
            assignment.repo_shard_id,
            assignment.state,
            assignment.lease_id,
        )
    } else {
        let assignment = PgBuildJobs
            .yocto_job(&mut conn, id)
            .await
            .map_err(unavailable)?
            .ok_or_else(stale)?;
        (
            assignment.job,
            assignment.repo_shard_id,
            assignment.state,
            assignment.lease_id,
        )
    };
    if current.attempt.get() != attempt {
        return Err(stale());
    }
    ensure_live_lease(&capability, job, attempt, state, lease_id)?;
    Ok((capability, current, shard))
}

pub(crate) enum CommitTarget {
    Package(DispatchInputs),
    Yocto {
        job: JobAttempt,
        shard: i64,
        arch: Arch,
        units: Vec<YoctoJobUnit>,
    },
}

/// Selects the result path by durable job kind, even if the runner reported no output.
pub(crate) async fn authorize_commit(
    g: &Gateway,
    metadata: &MetadataMap,
    request: &CommitResultRequest,
) -> Result<(VerifiedCapability, CommitTarget), Status> {
    let (job, attempt, lease_id) = (request.job_id, request.attempt, request.lease_id);
    let identity = g.0.auth.authenticate(metadata).await?;
    let capability = verified_job(g, metadata, job, attempt)?;
    let stale = || Status::failed_precondition("job attempt is no longer current");

    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    ensure_worker(
        &identity,
        PgWorkers
            .get(&mut conn, capability.worker_id())
            .await
            .map_err(unavailable)?,
    )?;
    let id = JobId::new(i64::try_from(job).map_err(|_| stale())?);
    if let Some(inputs) = PgBuildJobs
        .dispatch_inputs(&mut conn, id)
        .await
        .map_err(unavailable)?
    {
        if request.yocto_output.is_some() {
            return Err(Status::permission_denied(
                "result lease does not grant Yocto submission",
            ));
        }
        if inputs.job.attempt.get() != attempt {
            return Err(stale());
        }
        return Ok((capability, CommitTarget::Package(inputs)));
    }
    let assignment = PgBuildJobs
        .yocto_job(&mut conn, id)
        .await
        .map_err(unavailable)?
        .ok_or_else(stale)?;
    capability
        .ensure_lease(job, attempt, lease_id)
        .map_err(|_| stale())?;
    let live = is_live(assignment.state) && assignment.lease_id == Some(LeaseId::new(lease_id));
    let committed = assignment.committed_lease_id == Some(LeaseId::new(lease_id));
    if assignment.job.attempt.get() != attempt || !(live || committed) {
        return Err(stale());
    }
    let units = if request.yocto_output.is_some() {
        results::job_units(&mut conn, id)
            .await
            .map_err(unavailable)?
    } else {
        Vec::new()
    };
    Ok((
        capability,
        CommitTarget::Yocto {
            job: assignment.job,
            shard: assignment.repo_shard_id,
            arch: assignment.target.arch,
            units,
        },
    ))
}

fn is_live(state: BuildJobState) -> bool {
    matches!(state, BuildJobState::Dispatched | BuildJobState::Building)
}

fn ensure_live_lease(
    capability: &VerifiedCapability,
    job: u64,
    attempt: u32,
    state: BuildJobState,
    lease_id: Option<LeaseId>,
) -> Result<(), Status> {
    let fenced = || Status::failed_precondition("job lease is no longer current");
    let lease = lease_id.filter(|_| is_live(state)).ok_or_else(fenced)?;
    capability
        .ensure_lease(job, attempt, lease.get())
        .map_err(|_| fenced())
}

fn verified_job(
    g: &Gateway,
    metadata: &MetadataMap,
    job: u64,
    attempt: u32,
) -> Result<VerifiedCapability, Status> {
    let rejected = || Status::unauthenticated("valid job capability required");
    let raw = auth::metadata_value(metadata, CAPABILITY_METADATA_KEY).ok_or_else(rejected)?;
    let now = unix_seconds(g.0.clock.now())?;
    let capability = g.0.keys.verify(raw, now).map_err(|_| rejected())?;
    capability
        .ensure_job(job, attempt)
        .map_err(|_| Status::permission_denied("capability does not grant this access"))?;
    Ok(capability)
}

fn ensure_worker(identity: &auth::Identity, worker: Option<Worker>) -> Result<(), Status> {
    if worker.is_some_and(|worker| worker.auth_subject == identity.subject) {
        Ok(())
    } else {
        Err(Status::permission_denied(
            "capability does not grant this access",
        ))
    }
}

pub(crate) fn unix_seconds(date: OffsetDateTime) -> Result<u64, Status> {
    u64::try_from(date.unix_timestamp())
        .map_err(|_| Status::internal("job capability time is out of range"))
}

fn claims(
    worker: &str,
    lease: JobLease,
    issued_at: OffsetDateTime,
    deadline: OffsetDateTime,
    buildinfo: &BuildInfo,
    project_boot_capable: bool,
) -> Result<CapabilityClaims, Status> {
    let issued_at = unix_seconds(issued_at)?;
    let not_after = lease::not_after(issued_at, unix_seconds(deadline)?);
    let (project, package, srcmd5) = source(buildinfo)?;
    Ok(CapabilityClaims {
        job_id: u64::try_from(lease.job.id.get())
            .map_err(|_| Status::internal("job ID is out of range"))?,
        attempt: lease.job.attempt.get(),
        lease_id: lease.lease_id.get(),
        worker_id: worker.to_owned(),
        issued_at,
        not_after,
        sources: vec![SourceGrant {
            project: project.as_str().to_owned(),
            package: package.to_owned(),
            srcmd5: srcmd5.as_str().to_owned(),
        }],
        binaries: binary_grants(buildinfo)?,
        project_boot_capable,
        ..CapabilityClaims::default()
    })
}

pub(crate) fn source(buildinfo: &BuildInfo) -> Result<(&ProjectName, &str, &SrcMd5), Status> {
    // With both spellings present, the project attribute is the build
    // destination; the project element can pin an inherited source owner.
    let project = buildinfo
        .legacy_project
        .as_ref()
        .or(buildinfo.project.as_ref())
        .ok_or_else(|| Status::internal("buildinfo requires a source project"))?;
    let package = buildinfo
        .package
        .as_ref()
        .or(buildinfo.legacy_package.as_ref())
        .ok_or_else(|| Status::internal("buildinfo requires a source package"))?
        .as_str();
    let checksum = buildinfo
        .srcmd5
        .as_ref()
        .ok_or_else(|| Status::internal("buildinfo requires a source revision"))?;
    // Generated names contain a colon but do not denote multibuild flavors.
    let package = match package.split_once(':') {
        Some((base, _)) if !matches!(base, "_product" | "_patchinfo") => base,
        _ => package,
    };
    Ok((project, package, checksum))
}

pub(crate) fn build_arch(buildinfo: &BuildInfo) -> Result<&Arch, Status> {
    buildinfo
        .arch
        .as_ref()
        .or(buildinfo.legacy_arch.as_ref())
        .ok_or_else(|| Status::internal("buildinfo requires a build architecture"))
}

pub(crate) fn path(buildinfo: &BuildInfo) -> impl Iterator<Item = Prp> + '_ {
    buildinfo.paths.iter().filter_map(path_repository)
}

fn path_repository(entry: &BuildPath) -> Option<Prp> {
    let project = entry.project.as_deref()?;
    if project == "_obsrepositories" {
        return None;
    }
    Some(Prp::new(
        project.parse().ok()?,
        entry.repository.as_deref()?.parse().ok()?,
    ))
}

pub(crate) fn is_binary_dependency(dependency: &BuildDependency) -> bool {
    !dependency
        .repoarch
        .as_ref()
        .is_some_and(|arch| arch.as_str() == "src")
        && !dependency
            .name
            .as_deref()
            .is_some_and(|name| name.starts_with("container:"))
}

fn binary_grants(buildinfo: &BuildInfo) -> Result<Vec<BinaryGrant>, Status> {
    let arch = build_arch(buildinfo)?;
    let paths: Vec<_> = path(buildinfo).collect();
    let mut binaries = Vec::new();
    let mut seen: HashSet<(&str, &str, &str)> = HashSet::new();
    let mut append = |grant| {
        if seen.insert(grant) {
            if binaries.len() == MAX_BINARY_GRANTS {
                return Err(Status::internal(
                    "buildinfo exceeds the job capability grant limit",
                ));
            }
            let (project, repository, arch) = grant;
            binaries.push(BinaryGrant {
                project: project.to_owned(),
                repository: repository.to_owned(),
                arch: arch.to_owned(),
            });
        }
        Ok(())
    };
    for prp in &paths {
        append((
            prp.project().as_str(),
            prp.repository().as_str(),
            arch.as_str(),
        ))?;
    }
    let mut path_arches = HashSet::from([arch]);
    for dep in buildinfo
        .build_dependencies
        .iter()
        .filter(|dep| is_binary_dependency(dep))
    {
        let repoarch = dep.repoarch.as_ref().unwrap_or(arch);
        if let Some((project, repository)) = dep.project.as_ref().zip(dep.repository.as_ref()) {
            append((project.as_str(), repository.as_str(), repoarch.as_str()))?;
        } else if path_arches.insert(repoarch) {
            for prp in &paths {
                append((
                    prp.project().as_str(),
                    prp.repository().as_str(),
                    repoarch.as_str(),
                ))?;
            }
        }
    }
    Ok(binaries)
}

/// Returns deterministic Ed25519 test keys. Never configure them in a deployment.
#[cfg(any(test, feature = "testing"))]
pub fn test_keys() -> (CapabilitySigner, CapabilityKeyring) {
    let private_pem = concat!(
        "-----BEGIN ",
        "PRIVATE KEY-----\n",
        "MC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n",
        "-----END ",
        "PRIVATE KEY-----\n",
    );
    let public_pem = concat!(
        "-----BEGIN PUBLIC KEY-----\n",
        "MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\n",
        "-----END PUBLIC KEY-----\n",
    );
    (
        CapabilitySigner::from_pkcs8_pem("test", private_pem).expect("test signing key"),
        CapabilityKeyring::from_pem_entries([("test", public_pem)]).expect("test verification key"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fmt::Write as _;

    use obsr_proto::capability::StorageAccess;
    use tonic::Code;

    const NOW: u64 = 1_700_000_000;
    const REVISION: &str = "a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4";

    fn fixture_claims(xml: &str) -> Result<CapabilityClaims, Status> {
        let buildinfo = xml::from_str(xml).expect("parse buildinfo fixture");
        let lease = JobLease::from_wire(17, 3, 42).expect("fixture lease");
        let now = OffsetDateTime::from_unix_timestamp(NOW.cast_signed()).expect("fixture clock");
        let deadline = now + time::Duration::seconds(300);
        claims("worker-1", lease, now, deadline, &buildinfo, false)
    }

    #[test]
    fn capability_grants_only_the_build_sources_and_repository_origins() {
        let claims = fixture_claims(&format!(
            r#"<buildinfo project="Target" package="source:flavor">
                <arch>x86_64</arch><srcmd5>{REVISION}</srcmd5>
                <path project="Base" repository="tools"/>
                <path project="More" repository="standard"/>
                <path project="_obsrepositories" repository=""/>
                <bdep name="direct" project="Pinned" repository="packages" arch="noarch"/>
                <bdep name="cross-direct" project="Specific" repository="cross" repoarch="aarch64"/>
                <bdep name="cross-fallback" repoarch="aarch64"/>
                <bdep name="extra-source" project="Extra" repository="src" repoarch="src"/>
                <bdep name="container:skip" project="Container" repository="images"/>
            </buildinfo>"#
        ))
        .expect("buildinfo authorizes the inputs");
        let (signer, keys) = test_keys();
        let signed = signer.issue(&claims).expect("sign fixture");
        let verified = keys.verify(signed.as_str(), NOW).expect("verify fixture");
        assert_eq!(verified.worker_id(), "worker-1");
        assert!(verified.ensure_lease(17, 3, 42).is_ok());
        assert!(verified.ensure_lease(17, 3, 43).is_err());
        assert!(
            verified
                .authorize(&StorageAccess::ReadSource {
                    project: "Target",
                    package: "source",
                    srcmd5: REVISION,
                })
                .is_ok()
        );
        for (package, srcmd5) in [("source:flavor", REVISION), ("source", "other")] {
            assert!(
                verified
                    .authorize(&StorageAccess::ReadSource {
                        project: "Target",
                        package,
                        srcmd5,
                    })
                    .is_err()
            );
        }
        for (project, repository, arch, allowed) in [
            ("Base", "tools", "x86_64", true),
            ("More", "standard", "x86_64", true),
            ("Base", "tools", "aarch64", true),
            ("More", "standard", "aarch64", true),
            ("Pinned", "packages", "x86_64", true),
            ("Pinned", "packages", "noarch", false),
            ("Specific", "cross", "aarch64", true),
            ("Specific", "cross", "x86_64", false),
            ("Specific", "unrelated", "aarch64", false),
            ("Extra", "src", "src", false),
            ("Container", "images", "x86_64", false),
        ] {
            let result = verified.authorize(&StorageAccess::ReadBinary {
                project,
                repository,
                arch,
            });
            assert_eq!(result.is_ok(), allowed, "{project}/{repository}/{arch}");
        }
        // A 300-second lease gets 60 seconds of input access slack plus the verifier's skew.
        assert!(keys.verify(signed.as_str(), NOW + 390).is_ok());
        assert!(keys.verify(signed.as_str(), NOW + 391).is_err());
    }

    #[test]
    fn generated_package_colons_do_not_remove_the_source_suffix() {
        let claims = fixture_claims(&format!(
            r#"<buildinfo project="Target" package="_product:generated" arch="x86_64">
                <srcmd5>{REVISION}</srcmd5>
            </buildinfo>"#
        ))
        .expect("generated source buildinfo");
        assert_eq!(claims.sources[0].package, "_product:generated");
    }

    #[test]
    fn only_distinct_repositories_count_against_the_grant_limit() {
        let mut xml = format!(
            r#"<buildinfo project="Target" package="source" arch="x86_64">
                <srcmd5>{REVISION}</srcmd5>"#
        );
        for i in 0..255 {
            write!(xml, r#"<path project="Base" repository="repo{i}"/>"#)
                .expect("append repository fixture");
        }
        xml.push_str(r#"<bdep name="provided" project="Base" repository="repo0"/>"#);
        let mut fits = xml.clone();
        fits.push_str("</buildinfo>");
        assert_eq!(
            fixture_claims(&fits)
                .expect("255 unique binaries plus source")
                .binaries
                .len(),
            255
        );

        xml.push_str(r#"<path project="Other" repository="extra"/></buildinfo>"#);
        assert_eq!(
            fixture_claims(&xml)
                .expect_err("a distinct grant must not be dropped")
                .code(),
            Code::Internal
        );
    }
}
