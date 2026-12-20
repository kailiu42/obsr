use std::collections::BTreeMap;
use std::io::{self, Read, Take};
use std::sync::Arc;

use anyhow::Result;
use obsr_db::build::binaries::BinaryFile;
use obsr_db::build::jobs::{BuildImport, ResultFile};
use obsr_db::build::{BuildError, describe_target};
use obsr_db::sign::{
    PgSigningKeys, PublicSigningKey, SignedFile, SignedFormat, SignedOutputs,
    SigningKeyRepository as _,
};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectReader, Volume, VolumePath};
use obsr_proto::dataplane::validate_result_name;
use obsr_storage_client::sign::apk::ApkPublicKey;
use obsr_storage_client::sign::openpgp::verify_binary_detached;
use sha2::{Digest as _, Sha256};
use sqlx::PgTransaction;
use time::OffsetDateTime;
use tonic::Code;

use crate::headers::{binary_suffix, lower_hex};
use crate::signing::apk::{self, Apk};

use super::extract::{
    InvalidResult, basename, binary, catalogued, checked_file, sealed_file, stage_file,
};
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
    // The DB validates all APK and Arch mappings, but RPM and Debian inputs
    // have no per-package winning output and are not covered by that check.
    if outputs.format == SignedFormat::Apk
        && originals.keys().any(|name| {
            matches!(binary_suffix(name), Some((_, "rpm" | "deb")))
                || name.ends_with(".ddeb")
                || name.ends_with(".dsc")
        })
    {
        return Err(InvalidResult("mixed package formats in the worker manifest").into());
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

    if outputs.format == SignedFormat::Apk {
        return stage_apk(volume, view, import, originals, outputs, &key).await;
    }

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

async fn stage_apk(
    volume: &Volume,
    view: &VolumePath,
    import: &BuildImport,
    originals: &BTreeMap<&str, &ResultFile>,
    outputs: &SignedOutputs,
    key: &PublicSigningKey,
) -> Result<Vec<BinaryFile>> {
    let key = Arc::new(
        ApkPublicKey::from_armored(&key.public_key, &key.fingerprint)
            .map_err(|_| InvalidResult("invalid active project key for APK"))?,
    );
    let mut files = Vec::with_capacity(outputs.files.len());
    for signed in &outputs.files {
        let name = basename(&signed.name);
        let original = originals
            .get(name)
            .ok_or(InvalidResult("missing signed source"))?;
        if !catalogued(name) {
            return Err(InvalidResult("invalid signed output name").into());
        }
        let source_path = sealed_file(import.job, &original.name)?;
        let source = volume
            .open_object(&source_path)
            .await
            .map_err(checked_file)?;
        if source.len() != original.size {
            return Err(InvalidResult("signed source size differs from worker manifest").into());
        }

        // The original never enters the package view. Stage only the exact
        // winning replacement, then verify the inode the view will publish.
        let input = RepoLayout::signed_file(
            import.job.id,
            import.job.attempt,
            outputs.sign_attempt,
            &signed.name,
        )
        .map_err(checked_file)?;
        let dest = view.join(name).map_err(checked_file)?;
        volume
            .link_replace(&input, &dest)
            .await
            .map_err(checked_file)?;
        let winner = volume.open_object(&dest).await.map_err(checked_file)?;
        if winner.len() != signed.size {
            return Err(InvalidResult("signed APK size differs from winning manifest").into());
        }
        let mtime = winner.mtime().into();
        let source_sha256 = original.sha256.clone();
        let winner_sha256 = signed.sha256.clone();
        let key = Arc::clone(&key);
        let winner_sha256 = tokio::task::spawn_blocking(move || {
            let original = inspect_apk(source, "invalid sealed APK")?;
            if source_sha256.as_str() != lower_hex(&original.sha256) {
                return Err(
                    InvalidResult("signed source digest differs from worker manifest").into(),
                );
            }
            let winner = inspect_apk(winner, "invalid winning APK")?;
            if winner_sha256.as_str() != lower_hex(&winner.sha256) {
                return Err(
                    InvalidResult("signed APK digest differs from winning manifest").into(),
                );
            }
            if !winner.same_payload(&original) {
                return Err(InvalidResult("signed APK changed its control or data member").into());
            }
            winner
                .verify(&key)
                .map_err(|_| InvalidResult("invalid winning APK signature"))?;
            Ok::<_, anyhow::Error>(winner_sha256)
        })
        .await??;
        files.push(binary(import.job, name, winner_sha256, signed.size, mtime)?);
    }
    Ok(files)
}

fn inspect_apk(object: ObjectReader, reason: &'static str) -> Result<Apk> {
    let size = object.len();
    // Also expose one byte beyond the recorded bound so a length change
    // cannot turn a trailing byte into an apparent EOF.
    let apk =
        apk::inspect(object.into_file().take(size.saturating_add(1))).map_err(
            |error| match error.kind() {
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
                    anyhow::Error::new(error).context(InvalidResult(reason))
                }
                _ => anyhow::Error::new(error),
            },
        )?;
    if apk.size != size {
        return Err(InvalidResult("APK length differs from its recorded size").into());
    }
    Ok(apk)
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
