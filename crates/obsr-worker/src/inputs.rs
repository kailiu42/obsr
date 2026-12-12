use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    fs::{self, File, Permissions},
    io,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
};

use md5::{Digest as _, Md5};
use obsr_model::{types::FileName, xml::BuildInfo};
use obsr_proto::{
    capability::CapabilityToken,
    worker::v1::{JobOutcome, ResolveInputsResponse, SourceInput},
};
use obsr_storage_client::worker::{ConflictKind, DataPlaneError, InputFile};
use tokio::sync::watch;

use crate::{
    Runtime,
    cache::{BinaryFile, detach_artifact, digest_eq, digest_reader, disk},
};

const SOURCES: &str = ".build-srcdir";
const PACKAGES: &str = ".pkgs";

/// A failed input preparation; messages are safe for the build log.
#[derive(Debug, thiserror::Error)]
pub(crate) enum InputError {
    #[error("{0}")]
    Manifest(&'static str),
    #[error(transparent)]
    Storage(#[from] DataPlaneError),
}

impl From<io::Error> for InputError {
    fn from(error: io::Error) -> Self {
        DataPlaneError::Io(error).into()
    }
}

impl InputError {
    pub(crate) fn outcome(&self) -> Option<JobOutcome> {
        match self {
            Self::Manifest(_) => Some(JobOutcome::Failed),
            Self::Storage(error) => classify(error),
        }
    }

    pub(crate) fn unauthorized(&self) -> bool {
        matches!(self, Self::Storage(DataPlaneError::Unauthorized))
    }
}

/// Maps exhausted data-plane errors; fencing and rejected credentials use the lease path.
pub(crate) fn classify(error: &DataPlaneError) -> Option<JobOutcome> {
    use DataPlaneError as Error;
    match error {
        Error::Unauthorized | Error::Conflict(ConflictKind::Fenced) => None,
        Error::DigestMismatch
        | Error::Io(_)
        | Error::Configuration
        | Error::UntrustedUrl
        | Error::UploadExpired => Some(JobOutcome::Badhost),
        error if error.is_retryable() => Some(JobOutcome::Badhost),
        _ => Some(JobOutcome::Failed),
    }
}

/// Stages the verified source tree and packages under a slot's build root.
///
/// A rejected credential leaves neither directory published, so a caller can wait
/// for a new capability and retry preparation in the same root.
pub(crate) async fn prepare(
    runtime: &Runtime,
    root: &Path,
    info: &BuildInfo,
    resolved: &ResolveInputsResponse,
    cap: &watch::Receiver<CapabilityToken>,
) -> Result<BTreeMap<String, PathBuf>, InputError> {
    let sources = Source::check_manifest(info, &resolved.sources)?;
    let binaries = binaries(info, resolved)?;
    let root = if root.is_absolute() {
        Cow::Borrowed(root)
    } else {
        Cow::Owned(tokio::fs::canonicalize(root).await?)
    };
    let stage = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(root.as_ref())?;
    let staged_sources = stage.path().join(SOURCES);
    let staged_packages = stage.path().join(PACKAGES);
    fs::create_dir(&staged_sources)?;
    fs::create_dir(&staged_packages)?;

    for source in sources {
        let path = staged_sources.join(&source.record.name);
        let outcome = runtime.plane.download(&source.input, cap, &path).await?;
        metrics::counter!("obsr_worker_download_bytes_total").increment(outcome.size);
        verify_source(path, &source.record.md5).await?;
    }

    let packages = root.join(PACKAGES);
    let mut paths = BTreeMap::new();
    for (index, binary) in binaries.into_iter().enumerate() {
        // Different dependencies can have the same package basename. Preserve
        // the basename and its format suffix without letting one replace the other.
        let index = index.to_string();
        let staged = staged_packages.join(&index);
        fs::create_dir(&staged)?;
        runtime
            .cache
            .materialize(
                &runtime.plane,
                cap,
                &binary,
                &staged.join(binary.filename()),
            )
            .await?;
        paths.insert(
            binary.name().to_owned(),
            packages.join(index).join(binary.filename()),
        );
    }

    fs::rename(staged_sources, root.join(SOURCES))?;
    fs::rename(staged_packages, packages)?;
    Ok(paths)
}

/// Gives archives that obs-build exposes their own inodes before it can link them into the build.
pub(crate) async fn isolate_packages(packages: &BTreeMap<String, PathBuf>) -> io::Result<()> {
    if packages.is_empty() {
        return Ok(());
    }
    let paths: Vec<_> = packages.values().cloned().collect();
    disk(move || {
        for path in paths {
            detach_artifact(&path)?;
        }
        Ok(())
    })
    .await
}

async fn verify_source(path: PathBuf, expected: &str) -> Result<(), InputError> {
    let digest = disk(move || {
        let (digest, _) = digest_reader::<Md5>(File::open(path)?, |_| Ok(()))?;
        Ok(digest)
    })
    .await?;
    if digest_eq(&digest, expected) {
        Ok(())
    } else {
        Err(InputError::Manifest(
            "source file MD5 differs from the input manifest",
        ))
    }
}

struct Source<'a> {
    record: &'a SourceInput,
    input: InputFile,
}

impl<'a> Source<'a> {
    fn check_manifest(
        info: &BuildInfo,
        sources: &'a [SourceInput],
    ) -> Result<Vec<Self>, InputError> {
        let mut inputs = Vec::with_capacity(sources.len());
        for record in sources {
            check_filename(&record.name)?;
            obsr_model::types::Md5::try_from(record.md5.as_str())
                .map_err(|_| InputError::Manifest("invalid source file MD5"))?;
            inputs.push(Self {
                record,
                input: InputFile::try_from(record)?,
            });
        }
        inputs.sort_unstable_by_key(|source| source.record.name.as_str());
        if inputs
            .windows(2)
            .any(|pair| pair[0].record.name == pair[1].record.name)
        {
            return Err(InputError::Manifest("duplicate source filename"));
        }
        if info.file.is_some() || info.specfile.is_some() {
            let recipe = crate::executor::recipe_name(info)
                .map_err(|_| InputError::Manifest("invalid build recipe name"))?;
            if inputs
                .binary_search_by(|source| source.record.name.as_str().cmp(recipe))
                .is_err()
            {
                return Err(InputError::Manifest(
                    "build recipe is missing from the source manifest",
                ));
            }
        }
        let mut revision = Md5::new();
        for source in &inputs {
            // Upstream bs_worker getsources: bytewise filename order, and
            // exactly two spaces between the hex digest and filename.
            revision.update(source.record.md5.as_bytes());
            revision.update(b"  ");
            revision.update(source.record.name.as_bytes());
            revision.update(b"\n");
        }
        let expected =
            info.verifymd5
                .as_ref()
                .or(info.srcmd5.as_ref())
                .ok_or(InputError::Manifest(
                    "buildinfo lacks a source verification checksum",
                ))?;
        if !digest_eq(&revision.finalize(), expected.as_str()) {
            return Err(InputError::Manifest(
                "source verification checksum differs from buildinfo",
            ));
        }
        Ok(inputs)
    }
}

fn binaries<'a>(
    info: &BuildInfo,
    resolved: &'a ResolveInputsResponse,
) -> Result<Vec<BinaryFile<'a>>, InputError> {
    let mut expected = HashMap::with_capacity(info.build_dependencies.len());
    for dependency in &info.build_dependencies {
        if dependency
            .repoarch
            .as_ref()
            .is_some_and(|arch| arch.as_str() == "src")
        {
            return Err(InputError::Manifest(
                "extra source dependencies are not supported",
            ));
        }
        let name = dependency
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .ok_or(InputError::Manifest("build dependency lacks a name"))?;
        let checksum = dependency
            .hdrmd5
            .as_ref()
            .ok_or(InputError::Manifest("build dependency lacks a header MD5"))?;
        if expected.insert(name, checksum).is_some() {
            return Err(InputError::Manifest("duplicate build dependency name"));
        }
    }
    let mut binaries = Vec::with_capacity(resolved.binaries.len());
    for binary in &resolved.binaries {
        let checksum = expected
            .remove(binary.name.as_str())
            .ok_or(InputError::Manifest(
                "unexpected or duplicate resolved binary",
            ))?;
        if binary.hdrmd5 != checksum.as_str() {
            return Err(InputError::Manifest(
                "resolved binary header MD5 differs from buildinfo",
            ));
        }
        check_filename(&binary.filename)?;
        binaries.push(BinaryFile::try_from(binary)?);
    }
    if !expected.is_empty() {
        return Err(InputError::Manifest(
            "resolved inputs are missing a build dependency",
        ));
    }
    Ok(binaries)
}

fn check_filename(name: &str) -> Result<(), DataPlaneError> {
    if name.len() > 255 {
        return Err(DataPlaneError::InvalidName);
    }
    FileName::try_from(name)
        .map(drop)
        .map_err(|_| DataPlaneError::InvalidName)
}

#[cfg(test)]
mod tests {
    use obsr_proto::worker::v1::BinaryInput;

    use super::*;

    const ALPHA_MD5: &str = "2c1743a391305fbf367df8e4f069f9f9";
    const OMEGA_MD5: &str = "c6d6bd7ebf806f43c76acc3681703b81";
    const SOURCE_LIST_MD5: &str = "2627ed8fae70e0381083903ae7c2256b";
    const UNSORTED_MD5: &str = "7b3634fd387db2e47e865041a4a9098b";
    const ALPHA_SHA256: &str = "8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8";
    const OMEGA_SHA256: &str = "304b4a90a76a1cbe4c112e074b30e75181f54df43d60f883597457844293b341";

    fn source(name: &str, md5: &str, sha256: &str) -> SourceInput {
        SourceInput {
            name: name.to_owned(),
            md5: md5.to_owned(),
            sha256: sha256.to_owned(),
            size: 5,
            url: "https://storage.example/opaque".to_owned(),
        }
    }

    #[test]
    fn verifies_the_upstream_source_list_in_filename_order() {
        let mut info = BuildInfo::default();
        info.srcmd5 = Some(SOURCE_LIST_MD5.try_into().expect("valid source revision"));
        let entries = [
            source("z.tar", OMEGA_MD5, OMEGA_SHA256),
            source("a.spec", ALPHA_MD5, ALPHA_SHA256),
        ];
        assert!(
            Source::check_manifest(&info, &entries).is_ok(),
            "falls back to srcmd5"
        );
        info.verifymd5 = Some(
            UNSORTED_MD5
                .try_into()
                .expect("valid but incorrect checksum"),
        );
        assert!(
            matches!(
                Source::check_manifest(&info, &entries),
                Err(InputError::Manifest(_))
            ),
            "verifymd5, when present, takes precedence and must describe the sorted list"
        );

        let mut repeated = entries.clone();
        repeated[0].name = repeated[1].name.clone();
        assert!(matches!(
            Source::check_manifest(&info, &repeated),
            Err(InputError::Manifest("duplicate source filename"))
        ));
        let mut escaped = entries;
        escaped[0].name = "../escape".to_owned();
        assert!(matches!(
            Source::check_manifest(&info, &escaped),
            Err(InputError::Storage(DataPlaneError::InvalidName))
        ));
    }

    #[test]
    fn rejects_a_source_revision_that_does_not_contain_its_build_recipe() {
        let mut info = BuildInfo::default();
        info.verifymd5 = Some(SOURCE_LIST_MD5.try_into().expect("valid source list"));
        info.file = Some(String::new());
        info.specfile = Some("a.spec".to_owned());
        let entries = [
            source("z.tar", OMEGA_MD5, OMEGA_SHA256),
            source("a.spec", ALPHA_MD5, ALPHA_SHA256),
        ];
        assert!(Source::check_manifest(&info, &entries).is_ok());
        info.file = Some("missing.spec".to_owned());
        assert!(matches!(
            Source::check_manifest(&info, &entries),
            Err(InputError::Manifest(
                "build recipe is missing from the source manifest"
            ))
        ));
    }

    #[tokio::test]
    async fn source_md5_is_checked_against_the_actual_bytes() {
        let directory = tempfile::tempdir().expect("source staging directory");
        let downloaded = directory.path().join("a.spec");
        fs::write(&downloaded, b"alpha").expect("source bytes");
        verify_source(downloaded.clone(), ALPHA_MD5)
            .await
            .expect("correct MD5");
        let error = verify_source(downloaded, OMEGA_MD5)
            .await
            .expect_err("wrong MD5");
        assert_eq!(error.outcome(), Some(JobOutcome::Failed));
    }

    #[test]
    fn matches_binary_names_and_header_digests_one_to_one() {
        let mut info = BuildInfo::default();
        let mut dependency = obsr_model::xml::buildinfo::BuildDependency::default();
        dependency.name = Some("example".to_owned());
        dependency.hdrmd5 = Some(ALPHA_MD5.try_into().expect("pinned header digest"));
        info.build_dependencies.push(dependency);
        let resolved = BinaryInput {
            name: "example".to_owned(),
            filename: "example-1.0-1.x86_64.rpm".to_owned(),
            hdrmd5: ALPHA_MD5.to_owned(),
            sha256: ALPHA_SHA256.to_owned(),
            size: 5,
            url: "https://storage.example/opaque".to_owned(),
            ..BinaryInput::default()
        };
        let mut manifest = ResolveInputsResponse {
            sources: Vec::new(),
            binaries: vec![resolved.clone()],
        };
        assert!(binaries(&info, &manifest).is_ok());
        manifest.binaries[0].hdrmd5 = OMEGA_MD5.to_owned();
        assert!(matches!(
            binaries(&info, &manifest),
            Err(InputError::Manifest(
                "resolved binary header MD5 differs from buildinfo"
            ))
        ));
        manifest.binaries = vec![resolved.clone(), resolved];
        assert!(matches!(
            binaries(&info, &manifest),
            Err(InputError::Manifest(
                "unexpected or duplicate resolved binary"
            ))
        ));
        manifest.binaries.clear();
        assert!(matches!(
            binaries(&info, &manifest),
            Err(InputError::Manifest(
                "resolved inputs are missing a build dependency"
            ))
        ));
    }

    #[test]
    fn maps_data_plane_errors_to_lease_handling_or_job_outcomes() {
        use DataPlaneError as Error;
        for (error, outcome) in [
            (Error::Unauthorized, None),
            (Error::Conflict(ConflictKind::Fenced), None),
            (Error::Transport, Some(JobOutcome::Badhost)),
            (Error::Timeout, Some(JobOutcome::Badhost)),
            (Error::Unstable, Some(JobOutcome::Badhost)),
            (
                Error::Status {
                    status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
                    retry_after: None,
                },
                Some(JobOutcome::Badhost),
            ),
            (
                Error::Status {
                    status: reqwest::StatusCode::BAD_REQUEST,
                    retry_after: None,
                },
                Some(JobOutcome::Failed),
            ),
            (Error::DigestMismatch, Some(JobOutcome::Badhost)),
            (
                Error::Io(io::ErrorKind::StorageFull.into()),
                Some(JobOutcome::Badhost),
            ),
            (Error::Configuration, Some(JobOutcome::Badhost)),
            (Error::UntrustedUrl, Some(JobOutcome::Badhost)),
            (Error::NotFound, Some(JobOutcome::Failed)),
            (Error::Forbidden, Some(JobOutcome::Failed)),
            (Error::TooLarge, Some(JobOutcome::Failed)),
            (Error::InvalidName, Some(JobOutcome::Failed)),
            (Error::Protocol, Some(JobOutcome::Failed)),
        ] {
            assert_eq!(classify(&error), outcome, "{error}");
        }
        assert!(InputError::from(Error::Unauthorized).unauthorized());
        assert!(!InputError::from(Error::Conflict(ConflictKind::Fenced)).unauthorized());
    }
}
