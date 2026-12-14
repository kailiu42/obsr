use std::collections::BTreeMap;
use std::io::{self, Read, Take};
use std::sync::Arc;

use anyhow::Result;
use obsr_db::build::binaries::BinaryFile;
use obsr_db::build::jobs::{BuildImport, ResultFile};
use obsr_db::build::{BuildError, describe_target};
use obsr_db::sign::{
    PgSigningKeys, PublicSigningKey, SignedFile, SignedFormat, SigningKeyRepository as _,
};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectReader, Volume, VolumePath};
use obsr_proto::dataplane::validate_result_name;
use obsr_storage_client::sign::openpgp::verify_binary_detached;
use sha2::{Digest as _, Sha256};
use sqlx::PgTransaction;
use time::OffsetDateTime;
use tonic::Code;

use crate::headers::{binary_suffix, lower_hex};

use super::extract::{InvalidResult, basename, binary, catalogued, checked_file, stage_file};
use super::journal::read_prefix;

// A single RSA OpenPGP packet takes far less space; never buffer an unbounded sidecar.
const MAX_SIGNATURE_SIZE: u64 = 16 * 1024;

pub(super) fn format(name: &str) -> Option<SignedFormat> {
    match binary_suffix(name)?.1 {
        "pkg.tar.gz" | "pkg.tar.xz" | "pkg.tar.zst" => Some(SignedFormat::Arch),
        "apk" => Some(SignedFormat::Apk),
        _ => None,
    }
}

pub(super) async fn stage(
    volume: &Volume,
    tx: &mut PgTransaction<'_>,
    view: &VolumePath,
    import: &BuildImport,
    originals: &BTreeMap<&str, &ResultFile>,
) -> Result<Vec<BinaryFile>> {
    // A Worker cannot submit a purported signature, even if its package is
    // absent or the sidecar sits under an unrelated result subdirectory.
    if originals
        .keys()
        .any(|name| name.strip_suffix(".sig").and_then(format).is_some())
    {
        return Err(InvalidResult("worker manifest contains a reserved package sidecar").into());
    }
    let Some(expected) = originals.keys().find_map(|name| format(name)) else {
        return Ok(Vec::new());
    };
    let outputs = import
        .signed_outputs(expected)
        .map_err(|error| match error {
            BuildError::InvalidSignedOutputs(reason) => InvalidResult(reason).into(),
            error => anyhow::Error::new(error),
        })?;
    if outputs.format == SignedFormat::Apk {
        // The DB contract requires an exact same-name replacement. Until APK
        // v2 verification exists, neither the replacement nor the original is trusted.
        return Err(InvalidResult("APK v2 replacement verification is not supported").into());
    }

    let target = describe_target(tx, &import.target)
        .await?
        .ok_or(InvalidResult("signed result target no longer exists"))?;
    let fingerprint = import
        .key_fingerprint
        .as_deref()
        .ok_or(InvalidResult("missing key fingerprint"))?;
    let key = PgSigningKeys
        .resolve(tx, target.prpa.project())
        .await?
        .filter(|key| {
            key.fingerprint.eq_ignore_ascii_case(fingerprint)
                && key
                    .expires_at
                    .is_none_or(|at| at > OffsetDateTime::now_utc())
        })
        .ok_or(InvalidResult(
            "winning signature does not use the active project key",
        ))?;

    let key = Arc::new(key);
    let mut files = Vec::with_capacity(originals.len() + outputs.files.len());
    for signed in &outputs.files {
        let source_name = basename(&signed.source_name);
        let name = basename(&signed.name);
        let original = originals
            .get(source_name)
            .ok_or(InvalidResult("missing signed source"))?;
        if !catalogued(source_name) || validate_result_name(&signed.name).is_err() {
            return Err(InvalidResult("invalid signed output name").into());
        }
        let source_path = view.join(source_name).map_err(checked_file)?;
        let signature_path = view.join(name).map_err(checked_file)?;
        stage_file(volume, import.job, &signed.source_name, &source_path).await?;
        let input = RepoLayout::signed_file(
            import.job.id,
            import.job.attempt,
            outputs.sign_attempt,
            &signed.name,
        )
        .map_err(checked_file)?;
        volume
            .link_replace(&input, &signature_path)
            .await
            .map_err(checked_file)?;

        let source = volume
            .open_object(&source_path)
            .await
            .map_err(checked_file)?;
        let signature = volume
            .open_object(&signature_path)
            .await
            .map_err(checked_file)?;
        if source.len() != original.size {
            return Err(InvalidResult("signed source size differs from worker manifest").into());
        }
        let source_mtime = source.mtime().into();
        let signature_mtime = signature.mtime().into();
        let signature = read_signature(signature, signed).await?;
        let source_sha256 = verify(source, signature, Arc::clone(&key)).await?;
        if original.sha256.as_str() != lower_hex(&source_sha256) {
            return Err(InvalidResult("signed source digest differs from worker manifest").into());
        }
        files.push(binary(
            import.job,
            source_name,
            original.sha256.clone(),
            original.size,
            source_mtime,
        )?);
        files.push(binary(
            import.job,
            name,
            signed.sha256.clone(),
            signed.size,
            signature_mtime,
        )?);
    }
    Ok(files)
}

async fn read_signature(object: ObjectReader, signed: &SignedFile) -> Result<Vec<u8>> {
    let size = object.len();
    if size != signed.size || size == 0 || size > MAX_SIGNATURE_SIZE {
        return Err(InvalidResult("invalid signed sidecar size").into());
    }
    let signature = read_prefix(object, size).await?;
    if signed.sha256.as_str() != lower_hex(&Sha256::digest(&signature)) {
        return Err(InvalidResult("signed sidecar digest mismatch").into());
    }
    Ok(signature)
}

async fn verify(
    source: ObjectReader,
    signature: Vec<u8>,
    key: Arc<PublicSigningKey>,
) -> Result<[u8; 32]> {
    // The verifier reads the private staged inode. Hash the Worker bytes in
    // that same pass, rather than rereading the package or hashing its path.
    let len = source.len();
    tokio::task::spawn_blocking(move || {
        let mut input = DigestReader {
            file: source.into_file().take(len),
            digest: Sha256::new(),
        };
        verify_binary_detached(&mut input, &signature, &key.public_key, &key.fingerprint).map_err(
            |error| {
                if error.code() == Code::Internal {
                    anyhow::Error::new(error)
                } else {
                    InvalidResult("invalid winning Arch detached signature").into()
                }
            },
        )?;
        if input.file.limit() != 0 {
            return Err(InvalidResult("signed source is shorter than its recorded size").into());
        }
        Ok(input.digest.finalize().into())
    })
    .await?
}

struct DigestReader<R> {
    file: Take<R>,
    digest: Sha256,
}

impl<R: Read> Read for DigestReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        self.digest.update(&buf[..n]);
        Ok(n)
    }
}
