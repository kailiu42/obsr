use std::collections::HashSet;

use obsr_db::sign::{PESIGN_REPACKAGE_RECIPE, SignedFormat};
use obsr_model::types::FileName;
use obsr_proto::dataplane::validate_result_name;
use obsr_storage_client::v1::CommitFile;

use crate::headers::{binary_suffix, is_arch_package};

use super::steps::{StepError, unsupported};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Artifact {
    Rpm,
    Arch,
    Apk,
    Debian,
    Unsupported,
    Unsigned,
}

impl Artifact {
    pub(super) fn rpm_dispatchable(self) -> bool {
        matches!(self, Self::Rpm | Self::Debian | Self::Unsigned)
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Batch {
    Embedded,
    Pesign,
    Private { format: SignedFormat, count: usize },
}

pub(super) const ARCH_SIGNATURE_SUFFIX: &str = ".sig";
pub(super) const PESIGN_REQUEST_SUFFIX: &str = ".cpio.rsasign";
pub(crate) const PESIGN_MD5_METADATA: &str = "pesign-md5.json";

pub(super) fn batch(files: &[CommitFile]) -> Result<Batch, StepError> {
    if files.iter().any(|file| pesign_marker(basename(&file.name))) {
        validate_pesign(files)?;
        return Ok(Batch::Pesign);
    }
    let mut names = HashSet::with_capacity(files.len());
    let mut package_format = None;
    let mut count = 0;
    for file in files {
        let path = &file.name;
        let name = basename(path);
        if !names.insert(name) {
            return Err(StepError::permanent(format!(
                "duplicate basename {name} in the sealed manifest"
            )));
        }
        let format = signing_input(path)?;
        if format == Artifact::Unsigned {
            continue;
        }
        if package_format.is_some_and(|first| first != format) {
            return Err(StepError::permanent(format!(
                "mixed package formats in the sealed manifest: {name}"
            )));
        }
        package_format = Some(format);
        count += 1;
    }
    Ok(match package_format {
        Some(Artifact::Arch) => Batch::Private {
            format: SignedFormat::Arch,
            count,
        },
        Some(Artifact::Apk) => Batch::Private {
            format: SignedFormat::Apk,
            count,
        },
        _ => Batch::Embedded,
    })
}

fn materialized(name: &str) -> &str {
    if name.starts_with("_service:") {
        return name.rsplit(':').next().unwrap_or_default();
    }
    name
}

pub(crate) fn pesign_marker(path: &str) -> bool {
    let name = materialized(basename(path));
    name == PESIGN_REPACKAGE_RECIPE || name.ends_with(".rsasign") || name.ends_with(".rsasign.sig")
}

fn mixed_pesign(name: &str) -> bool {
    [
        ".deb", ".ddeb", ".udeb", ".dsc", ".apk", ".ipk", ".snap", ".drpm", ".pkg.tar",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
        || name
            .rsplit_once('.')
            .is_some_and(|(stem, _)| stem.ends_with(".pkg.tar"))
}

fn validate_pesign(files: &[CommitFile]) -> Result<(), StepError> {
    let mut names = HashSet::with_capacity(files.len());
    let mut recipe = false;
    let mut binary = false;
    let mut request = false;
    for file in files {
        let raw = basename(&file.name);
        let name = materialized(raw);
        if FileName::try_from(name).is_err()
            || !names.insert(name)
            || name == "_projectcert.crt"
            || name == PESIGN_MD5_METADATA
            || [".key", ".p12", ".pfx", ".pkcs8"]
                .iter()
                .any(|ext| name.ends_with(ext))
            || mixed_pesign(name)
        {
            return Err(StepError::permanent(format!(
                "invalid pesign input name: {raw}"
            )));
        }
        if name.ends_with(".spec") || name.ends_with(".rpm") || pesign_marker(name) {
            if name != raw || file.size == 0 {
                return Err(StepError::permanent(format!(
                    "empty or service-prefixed pesign input: {raw}"
                )));
            }
            if let Some(stem) = name.strip_suffix(PESIGN_REQUEST_SUFFIX) {
                if stem.is_empty() || validate_result_name(&format!("{name}.sig")).is_err() {
                    return Err(unsupported(&file.name));
                }
                request = true;
            } else if name == PESIGN_REPACKAGE_RECIPE {
                recipe = true;
            } else if name.ends_with(".rpm") {
                binary |= !name.ends_with(".src.rpm") && !name.ends_with(".nosrc.rpm");
            } else {
                return Err(unsupported(&file.name));
            }
        } else {
            signing_input(name)?;
        }
    }
    if !(recipe && binary && request) {
        return Err(StepError::permanent(
            "pesign requires a recipe, binary RPM and request archive",
        ));
    }
    Ok(())
}

pub(super) fn final_artifact(name: &str) -> Result<Artifact, StepError> {
    let name = materialized(basename(name));
    if pesign_marker(name)
        || name.ends_with(".spec")
        || name.ends_with(".sig")
        || name.ends_with(".sign")
        || mixed_pesign(name)
        || name == "_projectcert.crt"
        || name == PESIGN_MD5_METADATA
    {
        return Err(StepError::permanent("unexpected pesign follow-up artifact"));
    }
    signing_input(name)
}

pub(super) fn signing_input(path: &str) -> Result<Artifact, StepError> {
    let name = basename(path);
    if name
        .strip_suffix(ARCH_SIGNATURE_SUFFIX)
        .and_then(binary_suffix)
        .is_some_and(|(_, suffix)| is_arch_package(suffix) || suffix == "apk")
    {
        return Err(StepError::permanent(format!(
            "worker result contains a reserved package sidecar: {name}"
        )));
    }
    let format = classify(name);
    if format == Artifact::Unsupported {
        return Err(unsupported(path));
    }
    if format == Artifact::Arch {
        validate_result_name(&format!("{path}{ARCH_SIGNATURE_SUFFIX}"))
            .map_err(|_| StepError::permanent("Arch signature name exceeds result limits"))?;
    }
    Ok(format)
}

pub(super) fn classify(path: &str) -> Artifact {
    let name = basename(path);
    match binary_suffix(name) {
        Some((_, "rpm")) => return Artifact::Rpm,
        Some((_, "deb")) => return Artifact::Debian,
        None if name.ends_with(".ddeb") || name.ends_with(".dsc") => return Artifact::Debian,
        Some((_, "apk")) => return Artifact::Apk,
        Some((_, suffix)) if is_arch_package(suffix) => return Artifact::Arch,
        _ => {}
    }
    if [
        ".drpm",
        ".iso",
        ".sha256",
        ".sha512",
        ".AppImage",
        ".appx",
        ".helminfo",
        ".rsasign",
        "_slsa_provenance.json",
        ".kiwitree_tosign",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
        || name
            .rsplit_once("pkg.tar.")
            .is_some_and(|(stem, compression)| {
                (stem.is_empty() || stem.ends_with('.')) && !compression.is_empty()
            })
    {
        Artifact::Unsupported
    } else {
        Artifact::Unsigned
    }
}

pub(super) fn basename(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Artifact, classify};

    proptest! {
        #[test]
        fn embedded_signatures_require_rpm_basenames(path in any::<String>()) {
            if classify(&path) == Artifact::Rpm {
                prop_assert!(path.ends_with(".rpm"), "signed {path:?} without an RPM suffix");
            }
        }

        #[test]
        fn classifies_nested_rpms_and_sidecars(
            package in "[a-zA-Z0-9_./-]{1,128}",
            rpm_suffix in prop::sample::select(vec![".rpm", ".src.rpm", ".nosrc.rpm"]),
            sidecar in prop::sample::select(vec![
                ".drpm", ".iso", ".sha256", ".sha512", ".pkg.tar.bz2", ".AppImage", ".appx",
                ".helminfo", ".rsasign", "_slsa_provenance.json", ".kiwitree_tosign"
            ]),
        ) {
            prop_assert_eq!(classify(&format!("{package}{rpm_suffix}")), Artifact::Rpm);
            prop_assert_eq!(classify(&format!("{package}{sidecar}")), Artifact::Unsupported);
            prop_assert_eq!(classify(&format!("{package}.rpm/logfile")), Artifact::Unsigned);
        }
    }

    #[test]
    fn arch_formats_never_enter_the_embedded_signer() {
        for suffix in [".pkg.tar.gz", ".pkg.tar.xz", ".pkg.tar.zst"] {
            let artifact = classify(&format!("results/package{suffix}"));
            assert_eq!(artifact, Artifact::Arch);
            assert!(!artifact.rpm_dispatchable());
        }
        assert_eq!(classify("package.apk"), Artifact::Apk);
        assert!(!Artifact::Apk.rpm_dispatchable());
        assert_eq!(classify("package.deb"), Artifact::Debian);
        assert!(classify("package.deb").rpm_dispatchable());
    }
}
