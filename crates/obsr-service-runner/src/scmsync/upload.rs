//! Verify the bridge receipt and submit only complete SCM results to srcstore.

use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use md5::Md5;
use obsr_db::source::scm::queue::ScmFailure;
use obsr_model::{
    scm::CommitSha,
    types::{FileName, Sha256 as Sha256Hex},
};
use obsr_storage_client::{
    ClientError, RunnerClient, ScmsyncUploadError, ShardId,
    v1::{
        scmsync::{
            MAX_SCMSYNC_JSON_BYTES, ScmsyncFile, ScmsyncManifest, ScmsyncMissing, ScmsyncOutput,
            ScmsyncPackage, ScmsyncProject, ScmsyncRejection,
        },
        services::ServiceFailure,
    },
};
use sha2::{Digest, Sha256};
use tokio::{io::AsyncReadExt, time::timeout};
use tokio_util::io::ReaderStream;

use crate::{
    archive::{self, ArchiveLimits},
    transfer::StepTransfer,
};

use super::wire::{
    BridgeFailure, BridgeFile, BridgeResult, BridgeScope, RESULT_BYTES, RESULT_NAME, payload_name,
};

const INFO: &str = "_service_info";
const OBSINFO: &str = "_scmsync.obsinfo";
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Verified result tied to the lifetime of the private output directory.
pub(crate) struct Output {
    transfer: StepTransfer,
    verified: Verified,
}

#[derive(Debug)]
enum Verified {
    Package(Package),
    Project(ScmsyncProject),
}

#[derive(Debug)]
struct Package {
    result: ScmsyncPackage,
    // Order is the order of `result.files`, with `_service_info` omitted.
    payload_indices: Vec<usize>,
}

/// Attempt-fenced route for all requests made by one submission.
#[derive(Clone, Copy)]
pub(crate) struct Route {
    pub(crate) shard: ShardId,
    pub(crate) source: i64,
    pub(crate) attempt: i32,
}

#[derive(Debug)]
pub(crate) enum SubmitError {
    /// A finish request may already have settled this attempt.
    Ambiguous,
    /// Srcstore explicitly rejected the request.
    Rejected(ScmsyncRejection),
    /// Failure known not to have settled this attempt.
    Storage,
}

impl Output {
    /// Accepts only a completed transfer. Limits count bridge files, not the receipt.
    pub(crate) fn read(
        transfer: StepTransfer,
        scope: BridgeScope,
        limits: &ArchiveLimits,
        max_file_bytes: u64,
        only_build: &[String],
    ) -> Result<Self, ScmFailure> {
        if !transfer.complete() {
            return Err(match transfer.failure() {
                Some(ServiceFailure::Limit) => ScmFailure::LimitExceeded,
                Some(ServiceFailure::Infrastructure) => ScmFailure::Storage,
                _ => ScmFailure::InvalidResult,
            });
        }
        let verified = read_output(
            transfer.output_path(),
            scope,
            limits,
            max_file_bytes,
            only_build,
        )?;
        Ok(Self { transfer, verified })
    }

    /// Sends a verified result without blindly retrying an ambiguous finish.
    pub(crate) async fn submit(
        self,
        client: &RunnerClient,
        route: Route,
        finish_timeout: Duration,
    ) -> Result<(), SubmitError> {
        match self.verified {
            Verified::Package(package) => {
                package
                    .submit(self.transfer.output_path(), client, route, finish_timeout)
                    .await
            }
            Verified::Project(result) => timeout(
                finish_timeout,
                client.finish_scmsync_project(route.shard, route.source, route.attempt, &result),
            )
            .await
            .map_err(|_| SubmitError::Ambiguous)?
            .map_err(finish_error),
        }
    }
}

impl Package {
    async fn submit(
        mut self,
        path: &Path,
        client: &RunnerClient,
        route: Route,
        finish_timeout: Duration,
    ) -> Result<(), SubmitError> {
        let Route {
            shard,
            source,
            attempt,
        } = route;
        let manifest = ScmsyncManifest {
            files: std::mem::take(&mut self.result.files),
        };
        let missing = timeout(
            IO_TIMEOUT,
            client.negotiate_scmsync(shard, source, attempt, &manifest),
        )
        .await
        .map_err(|_| SubmitError::Storage)?
        .map_err(transfer_error)?;
        self.result.files = manifest.files;
        self.upload_missing(path, client, route, missing).await?;

        let finish = || client.finish_scmsync_package(shard, source, attempt, &self.result);
        match timeout(finish_timeout, finish())
            .await
            .map_err(|_| SubmitError::Ambiguous)?
        {
            Ok(()) => Ok(()),
            Err(ScmsyncUploadError::Missing(missing)) => {
                // A blob may have disappeared since negotiation; srcstore has not settled.
                self.upload_missing(path, client, route, missing).await?;
                timeout(finish_timeout, finish())
                    .await
                    .map_err(|_| SubmitError::Ambiguous)?
                    .map_err(finish_error)
            }
            Err(error) => Err(finish_error(error)),
        }
    }

    async fn upload_missing(
        &self,
        path: &Path,
        client: &RunnerClient,
        route: Route,
        ScmsyncMissing { mut missing }: ScmsyncMissing,
    ) -> Result<(), SubmitError> {
        if missing.is_empty() {
            return Ok(());
        }
        let files: HashMap<_, _> = self
            .result
            .files
            .iter()
            .zip(self.payload_indices.iter().copied())
            .map(|(file, index)| (file.name.as_str(), (file, index)))
            .collect();
        missing.sort_unstable();
        if missing.windows(2).any(|pair| pair[0] == pair[1])
            || !missing.iter().all(|name| files.contains_key(name.as_str()))
        {
            return Err(SubmitError::Storage);
        }
        for name in missing {
            let (file, index) = files[name.as_str()];
            let payload = tokio::fs::File::open(path.join(payload_name(index)))
                .await
                .map_err(|_| SubmitError::Storage)?;
            timeout(
                IO_TIMEOUT,
                client.upload_scmsync_file(
                    route.shard,
                    route.source,
                    route.attempt,
                    file,
                    ReaderStream::new(payload.take(file.size)),
                ),
            )
            .await
            .map_err(|_| SubmitError::Storage)?
            .map_err(transfer_error)?;
        }
        Ok(())
    }
}

fn transfer_error(error: ScmsyncUploadError) -> SubmitError {
    match error {
        ScmsyncUploadError::Rejected(rejection) => SubmitError::Rejected(rejection),
        _ => SubmitError::Storage,
    }
}

fn finish_error(error: ScmsyncUploadError) -> SubmitError {
    match error {
        ScmsyncUploadError::Rejected(rejection) => SubmitError::Rejected(rejection),
        ScmsyncUploadError::Missing(_)
        | ScmsyncUploadError::Client(
            ClientError::Routing(_)
            | ClientError::Route(_)
            | ClientError::ServiceToken(_)
            | ClientError::Misdirected
            | ClientError::RequestTooLarge
            | ClientError::Encode(_),
        ) => SubmitError::Storage,
        _ => SubmitError::Ambiguous,
    }
}

fn read_output(
    path: &Path,
    scope: BridgeScope,
    limits: &ArchiveLimits,
    max_file_bytes: u64,
    only_build: &[String],
) -> Result<Verified, ScmFailure> {
    let receipt = archive::regular_file(&path.join(RESULT_NAME)).map_err(invalid)?;
    let size = receipt.metadata().map_err(invalid)?.len();
    if size > RESULT_BYTES {
        return Err(ScmFailure::LimitExceeded);
    }
    let receipt = serde_json::from_slice(&read_bytes(receipt, size)?).map_err(invalid)?;
    let (commit, files) = match receipt {
        BridgeResult::Failed(failure) => {
            check_members(path, 0)?;
            return Err(bridge_failure(failure));
        }
        BridgeResult::Completed { commit, files } => (commit, files),
    };
    if files.len() > limits.files {
        return Err(ScmFailure::LimitExceeded);
    }
    check_members(path, files.len())?;
    let mut remaining = limits.bytes;
    let mut names = HashSet::with_capacity(files.len());
    for file in &files {
        if file.name.is_empty()
            || file.name.len() > 255
            || matches!(file.name.as_str(), "." | "..")
            || file.name.contains(['/', '\0'])
        {
            return Err(ScmFailure::UnsafePath);
        }
        if !names.insert(file.name.as_str()) {
            return Err(ScmFailure::InvalidResult);
        }
        if file.size > max_file_bytes {
            return Err(ScmFailure::LimitExceeded);
        }
        remaining = remaining
            .checked_sub(file.size)
            .ok_or(ScmFailure::LimitExceeded)?;
    }
    match scope {
        BridgeScope::Package => prepare_package(path, commit, files).map(Verified::Package),
        BridgeScope::Project => {
            check_project_shape(&names, only_build)?;
            prepare_project(path, commit, files).map(Verified::Project)
        }
    }
}

fn check_members(path: &Path, payload_count: usize) -> Result<(), ScmFailure> {
    let mut remaining = payload_count + 1;
    for entry in fs::read_dir(path).map_err(invalid)? {
        if !entry
            .map_err(invalid)?
            .file_type()
            .map_err(invalid)?
            .is_file()
        {
            return Err(ScmFailure::InvalidResult);
        }
        remaining = remaining.checked_sub(1).ok_or(ScmFailure::InvalidResult)?;
    }
    // The count plus opening every expected index excludes any unlisted member.
    if remaining != 0 {
        return Err(ScmFailure::InvalidResult);
    }
    Ok(())
}

fn open_payload(path: &Path, index: usize, size: u64) -> Result<File, ScmFailure> {
    let file = archive::regular_file(&path.join(payload_name(index))).map_err(invalid)?;
    if file.metadata().map_err(invalid)?.len() != size {
        return Err(ScmFailure::InvalidResult);
    }
    Ok(file)
}

fn read_bytes(file: File, size: u64) -> Result<Vec<u8>, ScmFailure> {
    let capacity = usize::try_from(size).map_err(|_| ScmFailure::LimitExceeded)?;
    let mut bytes = Vec::with_capacity(capacity);
    file.take(size + 1)
        .read_to_end(&mut bytes)
        .map_err(invalid)?;
    if bytes.len() != capacity {
        return Err(ScmFailure::InvalidResult);
    }
    Ok(bytes)
}

fn prepare_package(
    path: &Path,
    commit: CommitSha,
    files: Vec<BridgeFile>,
) -> Result<Package, ScmFailure> {
    let mut manifest = Vec::with_capacity(files.len());
    let mut payload_indices = Vec::with_capacity(files.len());
    let mut info = None;
    let mut buf = [0; 64 * 1024];
    for (index, BridgeFile { name, size, sha256 }) in files.into_iter().enumerate() {
        let mut file = open_payload(path, index, size)?;
        if name == INFO {
            if size > 65 {
                return Err(ScmFailure::InvalidResult);
            }
            let bytes = read_bytes(file, size)?;
            check_sha(Sha256::digest(&bytes).into(), &sha256)?;
            let mut text = String::from_utf8(bytes).map_err(invalid)?;
            // Upstream uses a Git object ID here, which may be a subtree, not the ref SHA.
            if text.pop() != Some('\n')
                || !matches!(text.len(), 40 | 64)
                || !text
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            {
                return Err(ScmFailure::InvalidResult);
            }
            info = Some(text);
            continue;
        }
        let name = package_name(name)?;
        let mut md5 = Md5::new();
        let mut sha = Sha256::new();
        let mut left = size;
        while left != 0 {
            let count = left.min(buf.len() as u64) as usize;
            file.read_exact(&mut buf[..count]).map_err(invalid)?;
            md5.update(&buf[..count]);
            sha.update(&buf[..count]);
            left -= count as u64;
        }
        check_sha(sha.finalize().into(), &sha256)?;
        manifest.push(ScmsyncFile {
            name,
            md5: hex::encode(md5.finalize())
                .try_into()
                .expect("MD5 produces a 32-digit hex checksum"),
            sha256,
            size,
        });
        payload_indices.push(index);
    }
    let info = info.ok_or(ScmFailure::InvalidResult)?;
    Ok(Package {
        result: ScmsyncPackage {
            commit,
            info: Some(info),
            files: manifest,
        },
        payload_indices,
    })
}

fn package_name(name: String) -> Result<FileName, ScmFailure> {
    // The canonical storage basename includes a 32-digit MD5 and a separator.
    if name.len() > 255 - 33
        || matches!(name.as_str(), "_link" | "_meta" | "_serviceerror")
        || name.starts_with("_service:")
        || name.starts_with("_service_")
    {
        return Err(ScmFailure::UnsafePath);
    }
    name.try_into().map_err(|_| ScmFailure::UnsafePath)
}

fn check_project_shape(names: &HashSet<&str>, only_build: &[String]) -> Result<(), ScmFailure> {
    const XML: u8 = 1;
    const INFO: u8 = 2;
    const LINK: u8 = 4;

    let mut packages = HashMap::<&str, u8>::new();
    for &name in names {
        if matches!(name, "_config" | OBSINFO) {
            continue;
        }
        let (package, ext) = name.rsplit_once('.').ok_or(ScmFailure::InvalidResult)?;
        *packages.entry(package).or_default() |= match ext {
            "xml" => XML,
            "info" => INFO,
            "link" => LINK,
            _ => return Err(ScmFailure::InvalidResult),
        };
    }
    for (package, outputs) in packages {
        let selected = only_build.is_empty() || only_build.iter().any(|item| item == package);
        // The bridge emits .info before applying `onlybuild` to .xml.
        let complete = if selected {
            [XML | INFO, XML | LINK].contains(&outputs)
        } else {
            outputs == INFO
        };
        if !complete {
            return Err(ScmFailure::InvalidResult);
        }
    }
    Ok(())
}

fn prepare_project(
    path: &Path,
    commit: CommitSha,
    files: Vec<BridgeFile>,
) -> Result<ScmsyncProject, ScmFailure> {
    // Count exactly the JSON framing, including escaped filenames, before allocating
    // any base64. Padded standard base64 needs no JSON escaping.
    let mut result = ScmsyncProject {
        commit,
        files: Vec::with_capacity(files.len()),
    };
    let mut evidence = Vec::with_capacity(files.len());
    let mut remaining = MAX_SCMSYNC_JSON_BYTES;
    for BridgeFile { name, size, sha256 } in files {
        let encoded = size
            .div_ceil(3)
            .checked_mul(4)
            .and_then(|size| usize::try_from(size).ok())
            .ok_or(ScmFailure::LimitExceeded)?;
        remaining = remaining
            .checked_sub(encoded)
            .ok_or(ScmFailure::LimitExceeded)?;
        result.files.push(ScmsyncOutput {
            name,
            data: String::new(),
        });
        evidence.push((size, sha256));
    }
    serde_json::to_writer(JsonBudget(remaining), &result).map_err(|error| {
        if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            ScmFailure::LimitExceeded
        } else {
            ScmFailure::InvalidResult
        }
    })?;
    for (index, (output, (size, sha256))) in result.files.iter_mut().zip(evidence).enumerate() {
        let bytes = read_bytes(open_payload(path, index, size)?, size)?;
        check_sha(Sha256::digest(&bytes).into(), &sha256)?;
        output.data = STANDARD.encode(bytes);
    }
    Ok(result)
}

struct JsonBudget(usize);

impl Write for JsonBudget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or(io::ErrorKind::FileTooLarge)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check_sha(actual: [u8; 32], expected: &Sha256Hex) -> Result<(), ScmFailure> {
    let mut digest = [0; 32];
    hex::decode_to_slice(expected.as_str(), &mut digest).map_err(invalid)?;
    if actual != digest {
        return Err(ScmFailure::InvalidResult);
    }
    Ok(())
}

fn invalid(_: impl std::fmt::Display) -> ScmFailure {
    ScmFailure::InvalidResult
}

fn bridge_failure(failure: BridgeFailure) -> ScmFailure {
    match failure {
        BridgeFailure::FetchRejected => ScmFailure::FetchRejected,
        BridgeFailure::FetchFailed => ScmFailure::FetchFailed,
        BridgeFailure::AccessDenied => ScmFailure::AccessDenied,
        BridgeFailure::RefNotFound => ScmFailure::RefNotFound,
        BridgeFailure::SshUnsupported => ScmFailure::SshUnsupported,
        BridgeFailure::UnsafePath => ScmFailure::UnsafePath,
        BridgeFailure::LimitExceeded => ScmFailure::LimitExceeded,
        BridgeFailure::InvalidResult => ScmFailure::InvalidResult,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "0123456789012345678901234567890123456789";
    const LIMITS: ArchiveLimits = ArchiveLimits {
        bytes: 1 << 30,
        files: 4,
        allow_old: false,
    };

    fn stage(path: &Path, entries: &[(&str, &[u8])]) {
        let files = entries
            .iter()
            .enumerate()
            .map(|(index, &(name, data))| {
                fs::write(path.join(payload_name(index)), data).expect("write payload");
                BridgeFile {
                    name: name.to_owned(),
                    size: data.len() as u64,
                    sha256: hex::encode(Sha256::digest(data)).parse().expect("digest"),
                }
            })
            .collect();
        let receipt = BridgeResult::Completed {
            commit: COMMIT.parse().expect("commit"),
            files,
        };
        write_receipt(path, &receipt);
    }

    fn write_receipt(path: &Path, receipt: &BridgeResult) {
        serde_json::to_writer(
            File::create(path.join(RESULT_NAME)).expect("receipt"),
            receipt,
        )
        .expect("write receipt");
    }

    fn read(
        path: &Path,
        scope: BridgeScope,
        only_build: &[String],
    ) -> Result<Verified, ScmFailure> {
        read_output(path, scope, &LIMITS, LIMITS.bytes, only_build)
    }

    #[test]
    fn package_info_is_revision_metadata_and_service_is_an_ordinary_source() {
        let dir = tempfile::tempdir().expect("temporary output");
        let info = format!("{}\n", "a".repeat(40));
        stage(dir.path(), &[(INFO, info.as_bytes()), ("_service", b"abc")]);
        let Verified::Package(package) =
            read(dir.path(), BridgeScope::Package, &[]).expect("verified output")
        else {
            panic!("expected package result");
        };
        assert_eq!(package.result.commit.as_str(), COMMIT);
        assert_eq!(package.result.info.as_deref(), Some(info.trim_end()));
        let [entry] = package.result.files.as_slice() else {
            panic!("expected exactly the ordinary source file");
        };
        assert_eq!(entry.name.as_str(), "_service");
        assert_eq!(entry.md5.as_str(), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn package_rejects_same_size_payload_with_wrong_digest() {
        let dir = tempfile::tempdir().expect("temporary output");
        let info = format!("{COMMIT}\n");
        stage(dir.path(), &[(INFO, info.as_bytes()), ("source", b"abc")]);
        fs::write(dir.path().join(payload_name(1)), b"xyz").expect("replace payload");
        assert_eq!(
            read(dir.path(), BridgeScope::Package, &[]).unwrap_err(),
            ScmFailure::InvalidResult
        );
    }

    #[test]
    fn receiver_enforces_per_file_limit_even_if_archive_fits() {
        let dir = tempfile::tempdir().expect("temporary output");
        stage(dir.path(), &[("_config", b"config")]);
        assert_eq!(
            read_output(dir.path(), BridgeScope::Project, &LIMITS, 5, &[]).unwrap_err(),
            ScmFailure::LimitExceeded
        );
    }

    #[test]
    fn project_rejects_unlisted_or_substituted_archive_members() {
        let dir = tempfile::tempdir().expect("temporary output");
        stage(dir.path(), &[("_config", b"config")]);
        fs::write(dir.path().join("extra"), "").expect("unlisted member");
        assert_eq!(
            read(dir.path(), BridgeScope::Project, &[]).unwrap_err(),
            ScmFailure::InvalidResult
        );
        fs::remove_file(dir.path().join(payload_name(0))).expect("remove listed member");
        assert_eq!(
            read(dir.path(), BridgeScope::Project, &[]).unwrap_err(),
            ScmFailure::InvalidResult
        );
    }

    #[test]
    fn project_orphan_info_requires_an_excluding_selector() {
        let dir = tempfile::tempdir().expect("temporary output");
        stage(dir.path(), &[("one.info", b"info")]);
        for only_build in [vec![], vec!["one".to_owned()]] {
            assert_eq!(
                read(dir.path(), BridgeScope::Project, &only_build).unwrap_err(),
                ScmFailure::InvalidResult
            );
        }
        stage(
            dir.path(),
            &[
                ("one.info", b"info"),
                ("two.xml", b"<package/>"),
                ("two.link", b"<link/>"),
            ],
        );
        let Verified::Project(project) =
            read(dir.path(), BridgeScope::Project, &["two".to_owned()])
                .expect("complete selected result")
        else {
            panic!("expected project result");
        };
        let [info, meta, link] = project.files.as_slice() else {
            panic!("expected complete output including excluded package info");
        };
        assert_eq!(info.name, "one.info");
        assert_eq!(meta.decode(10).expect("metadata"), b"<package/>");
        assert_eq!(link.decode(10).expect("link"), b"<link/>");
    }

    #[test]
    fn project_rejects_oversized_json_before_reading_payload() {
        let dir = tempfile::tempdir().expect("temporary output");
        // Base64 by itself would fill the cap; the JSON envelope cannot also fit.
        let size = (MAX_SCMSYNC_JSON_BYTES / 4 * 3) as u64;
        write_receipt(
            dir.path(),
            &BridgeResult::Completed {
                commit: COMMIT.parse().expect("commit"),
                files: vec![BridgeFile {
                    name: "_config".to_owned(),
                    size,
                    sha256: hex::encode(Sha256::digest(b"")).parse().expect("digest"),
                }],
            },
        );
        File::create(dir.path().join(payload_name(0)))
            .expect("sparse payload")
            .set_len(size)
            .expect("size");
        assert_eq!(
            read(dir.path(), BridgeScope::Project, &[]).unwrap_err(),
            ScmFailure::LimitExceeded
        );
    }

    #[test]
    fn malformed_or_truncated_receipt_cannot_publish_an_empty_project() {
        let dir = tempfile::tempdir().expect("temporary output");
        for receipt in [
            r#"{"completed":{"commit":"1234567","files":[]}}"#,
            r#"{"completed":{"commit":"0123456789012345678901234567890123456789"}}"#,
            r#"{"completed":{"commit":"0123456789012345678901234567890123456789","files":[],"partial":true}}"#,
        ] {
            fs::write(dir.path().join(RESULT_NAME), receipt).expect("receipt");
            assert_eq!(
                read(dir.path(), BridgeScope::Project, &[]).unwrap_err(),
                ScmFailure::InvalidResult
            );
        }
    }
}
