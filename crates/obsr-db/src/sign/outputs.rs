//! The artifacts recorded by the winning signing attempt.

use std::collections::HashMap;

use obsr_model::types::Sha256;
use serde::{Deserialize, Serialize};

use crate::build::jobs::ResultFile;

/// The package format determines how signed files augment the worker manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignedFormat {
    /// Add a detached `.sig` alongside each original package.
    Arch,
    /// Replace each original package with a signed file at the same logical path.
    Apk,
}

impl SignedFormat {
    pub(crate) fn for_name(name: &str) -> Option<Self> {
        if name.ends_with(".apk") {
            Some(Self::Apk)
        } else if [".pkg.tar.gz", ".pkg.tar.xz", ".pkg.tar.zst"]
            .into_iter()
            .any(|suffix| name.ends_with(suffix))
        {
            Some(Self::Arch)
        } else {
            None
        }
    }
}

/// A signed artifact and the original worker file from which it was produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedFile {
    /// Original relative path in the committed worker manifest.
    pub source_name: String,
    /// SHA-256 of the original worker file.
    pub source_sha256: Sha256,
    /// Signed output's relative path, scoped to the signing attempt.
    pub name: String,
    /// Size of the signed output, in bytes.
    pub size: u64,
    /// SHA-256 of the signed output.
    pub sha256: Sha256,
}

/// A versioned manifest of the package artifacts produced by one signing attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOutputs {
    /// Schema version; the supported version is 1.
    pub version: u8,
    /// How the files relate to the original packages.
    pub format: SignedFormat,
    /// The signing task's attempt number, not the build attempt.
    pub sign_attempt: i32,
    /// One signed output per package requiring signing.
    pub files: Vec<SignedFile>,
}

impl SignedOutputs {
    pub(crate) fn requires_signing(manifest: &[ResultFile]) -> bool {
        manifest
            .iter()
            .any(|file| SignedFormat::for_name(basename(&file.name)).is_some())
    }

    pub(crate) fn validate(
        &self,
        manifest: &[ResultFile],
        attempt: i32,
    ) -> Result<(), &'static str> {
        self.validate_sources(
            manifest
                .iter()
                .map(|file| (file.name.as_str(), &file.sha256)),
            attempt,
        )
    }

    pub(crate) fn validate_sources<'a>(
        &self,
        manifest: impl ExactSizeIterator<Item = (&'a str, &'a Sha256)>,
        attempt: i32,
    ) -> Result<(), &'static str> {
        if self.version != 1 {
            return Err("unsupported signed outputs version");
        }
        if attempt <= 0 || self.sign_attempt != attempt {
            return Err("signed outputs do not match the signing attempt");
        }
        if self.files.is_empty() {
            return Err("signed outputs are empty");
        }

        // Imports flatten the logical paths, so a companion must not collide even
        // with a worker file in a different staging directory.
        let mut originals = HashMap::with_capacity(manifest.len());
        for (name, digest) in manifest {
            if originals.insert(basename(name), (name, digest)).is_some() {
                return Err("duplicate basename in the worker manifest");
            }
        }
        for file in &self.files {
            let source_basename = basename(&file.source_name);
            if SignedFormat::for_name(source_basename) != Some(self.format) {
                return Err("signed source does not match the package format");
            }
            let source = originals
                .remove(source_basename)
                .ok_or("missing or repeated signed source")?;
            if source.0 != file.source_name || source.1 != &file.source_sha256 {
                return Err("signed source does not match the worker manifest");
            }
            match self.format {
                SignedFormat::Arch => {
                    if file.name.strip_suffix(".sig") != Some(file.source_name.as_str()) {
                        return Err("invalid detached signature name");
                    }
                    if originals.contains_key(basename(&file.name)) {
                        return Err("detached signature conflicts with the worker manifest");
                    }
                }
                SignedFormat::Apk => {
                    if file.name != file.source_name {
                        return Err("signed APK must keep its original name");
                    }
                }
            }
        }
        if originals
            .keys()
            .any(|name| SignedFormat::for_name(name).is_some())
        {
            return Err("signed outputs omit package artifacts");
        }
        Ok(())
    }
}

fn basename(name: &str) -> &str {
    name.rsplit_once('/').map_or(name, |(_, basename)| basename)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SOURCE_SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const SIGNED_SHA: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn original(name: &str) -> ResultFile {
        ResultFile {
            name: name.into(),
            size: 4,
            sha256: SOURCE_SHA.parse().expect("valid source SHA-256"),
            md5: "11111111111111111111111111111111"
                .parse()
                .expect("valid MD5"),
        }
    }

    fn signed(source: &str, name: &str) -> SignedFile {
        SignedFile {
            source_name: source.into(),
            source_sha256: SOURCE_SHA.parse().expect("valid source SHA-256"),
            name: name.into(),
            size: 8,
            sha256: SIGNED_SHA.parse().expect("valid signed SHA-256"),
        }
    }

    fn outputs(format: SignedFormat, files: Vec<SignedFile>) -> SignedOutputs {
        SignedOutputs {
            version: 1,
            format,
            sign_attempt: 3,
            files,
        }
    }

    #[test]
    fn reads_and_validates_stored_arch_and_apk_manifests() {
        for (format, source, name) in [
            ("arch", "pkgs/a.pkg.tar.zst", "pkgs/a.pkg.tar.zst.sig"),
            ("apk", "a.apk", "a.apk"),
        ] {
            let stored = json!({
                "version": 1,
                "format": format,
                "sign_attempt": 3,
                "files": [{
                    "source_name": source,
                    "source_sha256": SOURCE_SHA,
                    "name": name,
                    "size": 8,
                    "sha256": SIGNED_SHA,
                }],
            });
            let outputs: SignedOutputs =
                serde_json::from_value(stored.clone()).expect("valid stored manifest");
            outputs
                .validate(&[original(source), original("logfile")], 3)
                .expect("signed artifacts match the committed worker manifest");
            assert_eq!(
                serde_json::to_value(outputs).expect("serializable signed manifest"),
                stored,
            );
        }
    }

    #[test]
    fn guards_legacy_completion_for_packages_but_not_sidecars() {
        for package in [
            "nested/a.pkg.tar.gz",
            "nested/a.pkg.tar.xz",
            "nested/a.pkg.tar.zst",
            "nested/a.apk",
        ] {
            assert!(
                SignedOutputs::requires_signing(&[original(package)]),
                "{package}"
            );
        }
        assert!(!SignedOutputs::requires_signing(&[
            original("a.rpm"),
            original("a.deb"),
            original("a.pkg.tar.zst.sig"),
            original("a.apk/logfile"),
        ]));
    }

    #[test]
    fn rejects_wrong_version_attempt_and_empty_outputs() {
        let manifest = [original("a.apk")];
        let mut outputs = outputs(SignedFormat::Apk, vec![signed("a.apk", "a.apk")]);
        assert!(outputs.validate(&manifest, 4).is_err());
        outputs.version = 2;
        assert!(outputs.validate(&manifest, 3).is_err());
        outputs.version = 1;
        outputs.files.clear();
        assert!(outputs.validate(&manifest, 3).is_err());
    }

    #[test]
    fn rejects_invalid_source_binding_and_replacement_names() {
        let source = "pkgs/a.apk";
        let manifest = [original(source)];
        let mut wrong_digest = signed(source, source);
        wrong_digest.source_sha256 = wrong_digest.sha256.clone();
        for file in [
            signed("elsewhere/a.apk", "elsewhere/a.apk"),
            signed(source, "pkgs/b.apk"),
            wrong_digest,
        ] {
            let outputs = outputs(SignedFormat::Apk, vec![file]);
            assert!(outputs.validate(&manifest, 3).is_err(), "{outputs:?}");
        }
    }

    #[test]
    fn rejects_incomplete_duplicate_and_mixed_format_outputs() {
        let first = signed("a.pkg.tar.zst", "a.pkg.tar.zst.sig");
        let second = signed("b.pkg.tar.xz", "b.pkg.tar.xz.sig");
        let manifest = [original(&first.source_name), original(&second.source_name)];
        let mut outputs = outputs(SignedFormat::Arch, vec![first.clone()]);
        assert!(outputs.validate(&manifest, 3).is_err(), "missing output");
        outputs.files.push(first);
        assert!(outputs.validate(&manifest, 3).is_err(), "duplicate source");
        outputs.files[1] = second;
        outputs
            .validate(&manifest, 3)
            .expect("distinct outputs cover both packages");
        outputs.files[1] = signed("b.apk", "b.apk");
        assert!(
            outputs
                .validate(&[original("a.pkg.tar.zst"), original("b.apk")], 3)
                .is_err(),
            "mixed signing formats",
        );
    }

    #[test]
    fn rejects_detached_signature_which_would_overwrite_a_worker_file() {
        let outputs = outputs(
            SignedFormat::Arch,
            vec![signed("pkgs/a.pkg.tar.zst", "pkgs/a.pkg.tar.zst.sig")],
        );
        assert!(
            outputs
                .validate(
                    &[
                        original("pkgs/a.pkg.tar.zst"),
                        original("elsewhere/a.pkg.tar.zst.sig"),
                    ],
                    3,
                )
                .is_err(),
        );
    }
}
