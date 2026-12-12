use std::{error::Error, fs, os::unix::fs::symlink};

use obsr_filestore::{StoreError, Volume, VolumeIdentity, VolumeOptions, layout::RepoLayout};
use obsr_model::types::{Arch, Attempt, JobId, MultibuildName, Producer};
use tempfile::TempDir;

#[test]
fn staging_and_sealed_paths_keep_attempts_and_manifest_separate() -> Result<(), StoreError> {
    let job = JobId::new(601);
    let attempt = Attempt::new(3);
    let name = "debug/payload.rpm";

    for (path, expected) in [
        (
            RepoLayout::incoming_attempt(job, attempt)?,
            "incoming/601/3",
        ),
        (
            RepoLayout::incoming_file(job, attempt, name)?,
            "incoming/601/3/debug/payload.rpm",
        ),
        (RepoLayout::job_attempt(job, attempt)?, "jobs/601/3"),
        (
            RepoLayout::job_manifest(job, attempt)?,
            "jobs/601/3/manifest.json",
        ),
        (RepoLayout::job_files(job, attempt)?, "jobs/601/3/files"),
        (
            RepoLayout::job_file(job, attempt, name)?,
            "jobs/601/3/files/debug/payload.rpm",
        ),
        (
            RepoLayout::job_file(job, attempt, "manifest.json")?,
            "jobs/601/3/files/manifest.json",
        ),
    ] {
        assert_eq!(path.as_str(), expected);
    }
    Ok(())
}

#[test]
fn build_view_keeps_flavored_packages_and_reserved_siblings_distinct() -> Result<(), Box<dyn Error>>
{
    let repository_id = 721;
    let arch: Arch = "aarch64".parse()?;
    let package: MultibuildName = "pkg:debug".parse()?;

    for (path, expected) in [
        (
            RepoLayout::package(repository_id, &arch, &package)?,
            "build/721/aarch64/pkg:debug",
        ),
        (
            RepoLayout::package_logfile(repository_id, &arch, &package)?,
            "build/721/aarch64/pkg:debug/logfile",
        ),
        (
            RepoLayout::package_job(repository_id, &arch, &package)?,
            "build/721/aarch64/pkg:debug/.job",
        ),
        (
            RepoLayout::full(repository_id, &arch)?,
            "build/721/aarch64/:full",
        ),
        (
            RepoLayout::full_solv(repository_id, &arch)?,
            "build/721/aarch64/:full.solv",
        ),
        (
            RepoLayout::full_generation(repository_id, &arch)?,
            "build/721/aarch64/:full.gen",
        ),
        (
            RepoLayout::meta(repository_id, &arch, &package)?,
            "build/721/aarch64/:meta/pkg:debug",
        ),
        (
            RepoLayout::success_meta(repository_id, &arch, &package)?,
            "build/721/aarch64/:meta.success/pkg:debug",
        ),
        (
            RepoLayout::success_log(repository_id, &arch, &package)?,
            "build/721/aarch64/:logfiles.success/pkg:debug",
        ),
        (
            RepoLayout::failure_log(repository_id, &arch, &package)?,
            "build/721/aarch64/:logfiles.fail/pkg:debug",
        ),
        (
            RepoLayout::genbuildreqs(repository_id, &arch, &package)?,
            "build/721/aarch64/:genbuildreqs/pkg:debug",
        ),
        (
            RepoLayout::tmp(repository_id, &arch)?,
            "build/721/aarch64/:tmp",
        ),
    ] {
        assert_eq!(path.as_str(), expected);
        let build_component = path
            .as_str()
            .split('/')
            .nth(3)
            .expect("first component inside the build view");
        if build_component.starts_with(':') {
            assert!(
                build_component.parse::<MultibuildName>().is_err(),
                "{build_component} must not be usable as a package directory"
            );
        }
    }
    Ok(())
}

#[test]
fn upload_view_has_a_reserved_producer_and_separate_staging() -> Result<(), Box<dyn Error>> {
    let repository_id = 721;
    let arch: Arch = "aarch64".parse()?;
    let package: MultibuildName = "pkg:debug".parse()?;
    assert_eq!(
        RepoLayout::producer(repository_id, &arch, &Producer::from(package.clone()))?,
        RepoLayout::package(repository_id, &arch, &package)?
    );
    assert_eq!(
        RepoLayout::producer(repository_id, &arch, &Producer::Volatile)?.as_str(),
        "build/721/aarch64/_volatile"
    );
    assert_eq!(
        RepoLayout::repository_staging()?.as_str(),
        "repository-staging"
    );
    assert!("_volatile".parse::<MultibuildName>().is_err());
    Ok(())
}

#[test]
fn result_names_cannot_escape_their_attempt_directory() {
    let job = JobId::new(601);
    let attempt = Attempt::new(3);
    let long_segment = "x".repeat(256);
    for name in [
        "",
        "/file",
        "../manifest.json",
        "x/../file",
        "x/./file",
        "x//file",
        "x/",
        "x\0file",
        &long_segment,
    ] {
        assert!(
            matches!(
                RepoLayout::incoming_file(job, attempt, name),
                Err(StoreError::InvalidPath)
            ),
            "incoming accepted {name:?}"
        );
        assert!(
            matches!(
                RepoLayout::job_file(job, attempt, name),
                Err(StoreError::InvalidPath)
            ),
            "sealed jobs accepted {name:?}"
        );
    }
}

#[tokio::test]
async fn a_nested_result_cannot_read_or_write_through_a_symlink() -> Result<(), Box<dyn Error>> {
    let root = TempDir::new()?;
    let outside = TempDir::new()?;
    let name = "payload.rpm";
    fs::write(outside.path().join(name), b"outside")?;
    let volume = Volume::open(
        root.path(),
        VolumeIdentity::new("repository", 721),
        VolumeOptions::default(),
    )
    .await?;
    let job = JobId::new(601);
    let attempt = Attempt::new(3);
    let incoming = root
        .path()
        .join(RepoLayout::incoming_attempt(job, attempt)?.as_str());
    fs::create_dir_all(&incoming)?;
    symlink(outside.path(), incoming.join("debug"))?;

    let target = RepoLayout::incoming_file(job, attempt, "debug/payload.rpm")?;
    assert!(matches!(
        volume.open_object(&target).await,
        Err(StoreError::UnexpectedEntry)
    ));
    let mut writer = volume.writer().await?;
    writer.write_chunk(b"inside").await?;
    assert!(matches!(
        writer.commit_replace(&target).await,
        Err(StoreError::UnexpectedEntry)
    ));
    assert_eq!(fs::read(outside.path().join(name))?, b"outside");
    Ok(())
}
