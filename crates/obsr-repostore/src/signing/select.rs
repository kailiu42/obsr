#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Artifact {
    Rpm,
    Arch,
    Unsupported,
    Unsigned,
}

impl Artifact {
    pub(super) fn rpm_dispatchable(self) -> bool {
        matches!(self, Self::Rpm | Self::Unsigned)
    }
}

pub(super) fn classify(path: &str) -> Artifact {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.ends_with(".rpm") {
        Artifact::Rpm
    } else if [".pkg.tar.gz", ".pkg.tar.xz", ".pkg.tar.zst"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
    {
        Artifact::Arch
    } else if [
        ".drpm",
        ".iso",
        ".sha256",
        ".sha512",
        ".AppImage",
        ".appx",
        ".apk",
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

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Artifact, classify};

    proptest! {
        #[test]
        fn only_rpm_basenames_are_signed(path in any::<String>()) {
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
                ".apk", ".helminfo", ".rsasign", "_slsa_provenance.json", ".kiwitree_tosign"
            ]),
        ) {
            prop_assert_eq!(classify(&format!("{package}{rpm_suffix}")), Artifact::Rpm);
            prop_assert_eq!(classify(&format!("{package}{sidecar}")), Artifact::Unsupported);
            prop_assert_eq!(classify(&format!("{package}.rpm/logfile")), Artifact::Unsigned);
        }
    }

    #[test]
    fn arch_sidecars_are_explicit_and_unsupported_formats_stay_closed() {
        for suffix in [".pkg.tar.gz", ".pkg.tar.xz", ".pkg.tar.zst"] {
            let artifact = classify(&format!("results/package{suffix}"));
            assert_eq!(artifact, Artifact::Arch);
            assert!(!artifact.rpm_dispatchable());
        }
        assert!(!classify("package.apk").rpm_dispatchable());
        assert_eq!(classify("package.deb"), Artifact::Unsigned);
    }
}
