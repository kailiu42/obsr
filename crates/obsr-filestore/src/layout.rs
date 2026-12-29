//! Relative paths shared by services accessing a repository volume.

use std::fmt::Display;

use obsr_model::types::{Arch, Attempt, JobId, MultibuildName, Producer};

use crate::{StoreError, VolumePath};

pub(crate) const PACKAGE_SUCCESS_JOB: &str = ".success-job";
pub(crate) const PACKAGE_SUCCESS_TRANSFER: &str = ".success-transfer";
/// Directory of an armed stable SCC projection under a target's journal root.
pub const SCC_PROMOTION_DIRECTORY: &str = "scc-promotion";

/// Builds paths for worker uploads, sealed attempts, and repository build views.
///
/// This is a lexical layout only. [`crate::Volume`] mediates filesystem access.
/// Repository views use the persisted repository ID, not project or repository
/// names, so a recreated repository cannot reuse the old view's path.
#[derive(Debug)]
pub struct RepoLayout;

impl RepoLayout {
    pub(crate) fn build_arch(repository_id: i64, arch: &Arch) -> Result<VolumePath, StoreError> {
        VolumePath::from_owned(format!("build/{repository_id}/{arch}"))
    }

    /// Returns the incoming staging directory for a job attempt.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn incoming_attempt(job: JobId, attempt: Attempt) -> Result<VolumePath, StoreError> {
        attempt_path("incoming", job, attempt, "")
    }

    /// Returns an incoming file path, allowing a slash-separated result name.
    ///
    /// This checks volume path syntax, not worker protocol naming rules.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] for an invalid relative name.
    pub fn incoming_file(
        job: JobId,
        attempt: Attempt,
        name: &str,
    ) -> Result<VolumePath, StoreError> {
        attempt_path("incoming", job, attempt, format_args!("/{name}"))
    }

    /// Returns the sealed directory for a job attempt.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn job_attempt(job: JobId, attempt: Attempt) -> Result<VolumePath, StoreError> {
        attempt_path("jobs", job, attempt, "")
    }

    /// Returns the manifest path for a sealed job attempt.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn job_manifest(job: JobId, attempt: Attempt) -> Result<VolumePath, StoreError> {
        attempt_path("jobs", job, attempt, "/manifest.json")
    }

    /// Returns the files directory for a sealed job attempt.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn job_files(job: JobId, attempt: Attempt) -> Result<VolumePath, StoreError> {
        attempt_path("jobs", job, attempt, "/files")
    }

    /// Returns a sealed file path, allowing a slash-separated result name.
    ///
    /// This checks volume path syntax, not worker protocol naming rules.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] for an invalid relative name.
    pub fn job_file(job: JobId, attempt: Attempt, name: &str) -> Result<VolumePath, StoreError> {
        attempt_path("jobs", job, attempt, format_args!("/files/{name}"))
    }

    /// Returns the private directory for one signing attempt of a sealed build attempt.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] for a nonpositive signing attempt.
    pub fn signed_attempt(
        job: JobId,
        attempt: Attempt,
        sign_attempt: i32,
    ) -> Result<VolumePath, StoreError> {
        signed_path(job, attempt, sign_attempt, "")
    }

    /// Returns an output path scoped to one signing attempt, never to the worker files.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] for a nonpositive signing attempt or
    /// an invalid relative output name.
    pub fn signed_file(
        job: JobId,
        attempt: Attempt,
        sign_attempt: i32,
        name: &str,
    ) -> Result<VolumePath, StoreError> {
        signed_path(job, attempt, sign_attempt, format_args!("/{name}"))
    }

    /// Returns the current result directory for a plain or flavored build package.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn package(
        repository_id: i64,
        arch: &Arch,
        package: &MultibuildName,
    ) -> Result<VolumePath, StoreError> {
        build_path(repository_id, arch, package)
    }

    /// Returns the current artifact directory for a build package or repository uploads.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn producer(
        repository_id: i64,
        arch: &Arch,
        producer: &Producer,
    ) -> Result<VolumePath, StoreError> {
        build_path(repository_id, arch, producer.as_str())
    }

    /// Returns the private staging root for uncommitted repository uploads.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn repository_staging() -> Result<VolumePath, StoreError> {
        VolumePath::from_owned("repository-staging".into())
    }

    /// Returns the logfile in the current package view.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn package_logfile(
        repository_id: i64,
        arch: &Arch,
        package: &MultibuildName,
    ) -> Result<VolumePath, StoreError> {
        build_path(repository_id, arch, format_args!("{package}/logfile"))
    }

    /// Returns the `.job` marker for the attempt materialized in the package view.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn package_job(
        repository_id: i64,
        arch: &Arch,
        package: &MultibuildName,
    ) -> Result<VolumePath, StoreError> {
        build_path(repository_id, arch, format_args!("{package}/.job"))
    }

    /// Returns the marker for the attempt that produced the view's binaries.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn package_success_job(
        repository_id: i64,
        arch: &Arch,
        package: &MultibuildName,
    ) -> Result<VolumePath, StoreError> {
        build_path(
            repository_id,
            arch,
            format_args!("{package}/{PACKAGE_SUCCESS_JOB}"),
        )
    }

    /// Returns the directory of binaries exposed to subsequent builds.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn full(repository_id: i64, arch: &Arch) -> Result<VolumePath, StoreError> {
        build_path(repository_id, arch, ":full")
    }

    /// Returns the solver cache's path.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn full_solv(repository_id: i64, arch: &Arch) -> Result<VolumePath, StoreError> {
        build_path(repository_id, arch, ":full.solv")
    }

    /// Returns the path of the generation marker for the solver cache.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn full_generation(repository_id: i64, arch: &Arch) -> Result<VolumePath, StoreError> {
        build_path(repository_id, arch, ":full.gen")
    }

    /// Returns the path of a package's on-volume build metadata.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn meta(
        repository_id: i64,
        arch: &Arch,
        package: &MultibuildName,
    ) -> Result<VolumePath, StoreError> {
        build_path(repository_id, arch, format_args!(":meta/{package}"))
    }

    /// Returns the on-volume metadata path for the last successful build of a package.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn success_meta(
        repository_id: i64,
        arch: &Arch,
        package: &MultibuildName,
    ) -> Result<VolumePath, StoreError> {
        build_path(repository_id, arch, format_args!(":meta.success/{package}"))
    }

    /// Returns the archived logfile path for the last successful build of a package.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn success_log(
        repository_id: i64,
        arch: &Arch,
        package: &MultibuildName,
    ) -> Result<VolumePath, StoreError> {
        build_path(
            repository_id,
            arch,
            format_args!(":logfiles.success/{package}"),
        )
    }

    /// Returns the archived logfile path for the last failed build of a package.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn failure_log(
        repository_id: i64,
        arch: &Arch,
        package: &MultibuildName,
    ) -> Result<VolumePath, StoreError> {
        build_path(
            repository_id,
            arch,
            format_args!(":logfiles.fail/{package}"),
        )
    }

    /// Returns the path of a package's generated build requirements.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn genbuildreqs(
        repository_id: i64,
        arch: &Arch,
        package: &MultibuildName,
    ) -> Result<VolumePath, StoreError> {
        build_path(repository_id, arch, format_args!(":genbuildreqs/{package}"))
    }

    /// Returns the private root for Yocto results awaiting plan confirmation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn yocto_retained(repository_id: i64, arch: &Arch) -> Result<VolumePath, StoreError> {
        build_path(repository_id, arch, ":yocto-retained")
    }

    /// Returns a retained unit's private artifact tree.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn yocto_retained_unit(
        repository_id: i64,
        arch: &Arch,
        job: JobId,
        attempt: Attempt,
        unit: &MultibuildName,
    ) -> Result<VolumePath, StoreError> {
        build_path(
            repository_id,
            arch,
            format_args!(":yocto-retained/{job}.{attempt}/{unit}"),
        )
    }

    /// Returns the import preparation directory for a repository and architecture.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the path is invalid.
    pub fn tmp(repository_id: i64, arch: &Arch) -> Result<VolumePath, StoreError> {
        build_path(repository_id, arch, ":tmp")
    }
}

fn attempt_path(
    tree: &str,
    job: JobId,
    attempt: Attempt,
    suffix: impl Display,
) -> Result<VolumePath, StoreError> {
    VolumePath::from_owned(format!("{tree}/{job}/{attempt}{suffix}"))
}

fn signed_path(
    job: JobId,
    attempt: Attempt,
    sign_attempt: i32,
    suffix: impl Display,
) -> Result<VolumePath, StoreError> {
    if sign_attempt <= 0 {
        return Err(StoreError::InvalidPath);
    }
    attempt_path(
        "jobs",
        job,
        attempt,
        format_args!("/signed/{sign_attempt}{suffix}"),
    )
}

fn build_path(
    repository_id: i64,
    arch: &Arch,
    suffix: impl Display,
) -> Result<VolumePath, StoreError> {
    VolumePath::from_owned(format!("build/{repository_id}/{arch}/{suffix}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_outputs_cannot_escape_their_attempt() {
        let job = JobId::new(42);
        let attempt = Attempt::new(2);
        for name in [
            "",
            "/file.sig",
            "../1/file.sig",
            "nested/../../files/file.sig",
        ] {
            assert!(
                matches!(
                    RepoLayout::signed_file(job, attempt, 3, name),
                    Err(StoreError::InvalidPath)
                ),
                "{name:?} escaped the attempt"
            );
        }
        for sign_attempt in [-1, 0] {
            assert!(matches!(
                RepoLayout::signed_attempt(job, attempt, sign_attempt),
                Err(StoreError::InvalidPath)
            ));
        }
    }
}
