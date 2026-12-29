// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::BTreeSet;

use md5::{Digest, Md5};
use obsr_proto::{builder::v1, dataplane::validate_result_name};

use super::{ValidationError, checked_span};

pub(super) enum ProjectMaterial {
    Certificate,
    PublicKey,
}

impl ProjectMaterial {
    pub(super) fn for_name(name: &str) -> Option<Self> {
        match name {
            "_projectcert.crt" => Some(Self::Certificate),
            "_pubkey" => Some(Self::PublicKey),
            _ => None,
        }
    }
}

pub(super) fn has_project_material_origin(source: &v1::Source) -> bool {
    source.origin.as_ref().is_some_and(|origin| {
        *origin
            == v1::InputOrigin {
                kind: v1::InputOriginKind::InternalObs as i32,
                ..Default::default()
            }
    })
}

pub(super) fn is_flat_basename(name: &[u8]) -> bool {
    !matches!(name, b"" | b"." | b"..") && !name.iter().any(|byte| matches!(byte, b'/' | b'\\'))
}

pub(super) fn is_debian_orig_signature(name: &str) -> bool {
    let Some((stem, compression)) = name
        .strip_suffix(".asc")
        .and_then(|signature| signature.rsplit_once(".tar."))
    else {
        return false;
    };
    matches!(compression, "gz" | "bz2" | "xz" | "lzma" | "zst")
        && (stem
            .strip_suffix(".orig")
            .is_some_and(|base| !base.is_empty())
            || stem.rsplit_once(".orig-").is_some_and(|(base, component)| {
                !base.is_empty()
                    && !component.is_empty()
                    && component
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }))
}

/// Check a flat output basename before creating or receiving an output file.
///
/// # Errors
/// Rejects paths, unsafe or reserved names, and signatures other than Debian
/// upstream archive signatures. The format-specific verifier checks declarations.
pub fn validate_output_name(name: &str) -> Result<(), ValidationError> {
    if !is_flat_basename(name.as_bytes())
        || matches!(name, "logfile" | "meta" | "_buildenv" | "_statistics")
        || name.ends_with(".sig")
        || (name.ends_with(".asc") && !is_debian_orig_signature(name))
        || validate_result_name(name).is_err()
    {
        return Err(ValidationError::Manifest("unsafe or reserved filename"));
    }
    Ok(())
}

pub(crate) fn optional_empty_pesign_handoff(name: &str) -> bool {
    name.ends_with("rpmlintrc") || name == "pesign-spec-macros"
}

/// Validate a successful result manifest before verifying any file bytes.
///
/// # Errors
/// Rejects unsafe/duplicate names, duplicate or zero IDs, bad digest sizes,
/// unknown roles, missing or empty main packages, and limit overruns.
pub fn validate_manifest(
    manifest: &v1::Manifest,
    max_bytes: u64,
    max_files: u32,
) -> Result<(), ValidationError> {
    if manifest.files.len() > max_files as usize {
        return Err(ValidationError::Limit("output files"));
    }
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut total = 0;
    let mut has_main = false;
    for entry in &manifest.files {
        validate_output_name(&entry.relative_name)?;
        if !insert_entry_id(entry.id, |id| ids.insert(id))
            || !names.insert(entry.relative_name.as_str())
        {
            return Err(ValidationError::Manifest("zero or duplicate entry ID/name"));
        }
        if entry.sha256.len() != 32 || entry.md5.len() != 16 {
            return Err(ValidationError::Manifest("digest length"));
        }
        match v1::FileRole::try_from(entry.role) {
            Ok(v1::FileRole::MainPackage) if entry.size_bytes > 0 => has_main = true,
            Ok(v1::FileRole::MainPackage) => {
                return Err(ValidationError::Manifest("empty main package"));
            }
            Ok(v1::FileRole::Package | v1::FileRole::SourcePackage | v1::FileRole::Auxiliary) => {}
            Ok(v1::FileRole::Unspecified) | Err(_) => {
                return Err(ValidationError::Manifest("unknown output role"));
            }
        }
        total = checked_span(total, entry.size_bytes, max_bytes)
            .ok_or(ValidationError::Limit("output bytes"))?;
    }
    if !has_main {
        return Err(ValidationError::Manifest("missing main package"));
    }
    Ok(())
}

pub(super) fn insert_entry_id(id: u64, insert: impl FnOnce(u64) -> bool) -> bool {
    id != 0 && insert(id)
}

#[cfg(test)]
#[test]
fn unsafe_paths_do_not_become_output_or_source_names() {
    for name in [
        "/demo",
        "../demo",
        "..",
        "a/b",
        "a\\b",
        "_buildenv",
        "_statistics",
        "logfile",
        "meta",
    ] {
        assert!(validate_output_name(name).is_err(), "accepted {name}");
    }
    for name in ["_service:gen:..", "_service:gen:/demo", "_service::demo"] {
        assert!(
            super::validate::source_basename(name).is_err(),
            "accepted {name}"
        );
    }
}

pub(super) fn verify_source_manifest(inputs: &v1::BuildInputs) -> Result<(), ValidationError> {
    let Some(pin) = inputs
        .verifymd5
        .as_deref()
        .or(inputs.srcmd5.as_deref())
        .filter(|pin| pin.len() == 32)
    else {
        return Ok(());
    };
    let mut expected = [0; 16];
    hex::decode_to_slice(pin, &mut expected)
        .map_err(|_| ValidationError::Invalid("source manifest pin"))?;
    let sources = inputs
        .sources
        .as_ref()
        .ok_or(ValidationError::Invalid("source manifest list"))?;
    // The worker supplies this material separately from the published snapshot.
    // Object and per-file digests are still checked during materialization.
    let mut sorted: Vec<_> = sources
        .entries
        .iter()
        .filter(|source| {
            ProjectMaterial::for_name(&source.name).is_none()
                || !has_project_material_origin(source)
        })
        .collect();
    sorted.sort_unstable_by_key(|source| source.name.as_str());
    let mut digest = Md5::new();
    for source in sorted {
        let bytes = source
            .md5
            .as_deref()
            .ok_or(ValidationError::Invalid("missing source manifest file MD5"))?;
        let mut file_pin = [0; 32];
        hex::encode_to_slice(bytes, &mut file_pin)
            .map_err(|_| ValidationError::Invalid("source file MD5"))?;
        digest.update(file_pin);
        // The compatibility listing uses wire filenames, not stripped staging names.
        digest.update(b"  ");
        digest.update(source.name.as_bytes());
        digest.update(b"\n");
    }
    let actual: [u8; 16] = digest.finalize().into();
    if actual != expected {
        return Err(ValidationError::SourceManifest);
    }
    Ok(())
}
