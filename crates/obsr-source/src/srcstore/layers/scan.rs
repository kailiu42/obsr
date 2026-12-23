//! Discover layout markers and project Yocto recipe packages from a manifest.

use obsr_db::yocto::layers::LayerEntry;
use obsr_model::types::PackageName;
use obsr_model::yocto::{YoctoPackageKind, YoctoRole};
use obsr_storage_client::v1::layers::{LayerManifest, LayerRejection, TreePath};

/// Checks that the selected root contains the role's regular-file layout marker.
pub(super) fn validate_layout(
    manifest: &LayerManifest,
    subdir: &str,
    role: YoctoRole,
) -> Result<(), LayerRejection> {
    let marker = match role {
        YoctoRole::Layer => "conf/layer.conf",
        YoctoRole::Bitbake => "bin/bitbake",
        YoctoRole::Composition => return Err(LayerRejection::InvalidResult),
    };
    let marker_entry = manifest
        .entries
        .binary_search_by(|entry| {
            entry
                .path
                .as_str()
                .bytes()
                .cmp(subdir_prefix(subdir).chain(marker.bytes()))
        })
        .ok()
        .map(|index| &manifest.entries[index]);
    if !marker_entry.is_some_and(|entry| entry.kind.blob().is_some()) {
        return Err(LayerRejection::MissingLayout);
    }
    Ok(())
}

fn subdir_prefix(subdir: &str) -> impl Iterator<Item = u8> + '_ {
    subdir.bytes().chain((!subdir.is_empty()).then_some(b'/'))
}

/// Validates the selected role's layout and returns entries relative to the layer.
///
/// Paths not representable in the package projection are returned repository-relative.
pub(super) fn project(
    manifest: &LayerManifest,
    subdir: &str,
    role: YoctoRole,
) -> Result<(Vec<LayerEntry>, Vec<TreePath>), LayerRejection> {
    validate_layout(manifest, subdir, role)?;
    let mut projected = Vec::new();
    let mut skipped = Vec::new();
    if role == YoctoRole::Bitbake {
        return Ok((projected, skipped));
    }
    let start = manifest
        .entries
        .partition_point(|entry| entry.path.as_str().bytes().lt(subdir_prefix(subdir)));
    for entry in &manifest.entries[start..] {
        let path = entry.path.as_str();
        let path = if subdir.is_empty() {
            path
        } else {
            let Some(relative) = path
                .strip_prefix(subdir)
                .and_then(|path| path.strip_prefix('/'))
            else {
                break;
            };
            relative
        };
        if path
            .split_once('/')
            .is_some_and(|(dir, _)| matches!(dir, "conf" | "lib") || dir.starts_with("classes"))
        {
            continue;
        }
        let filename = path.rsplit('/').next().unwrap_or(path);
        let Some((stem, kind)) = recipe_stem(filename) else {
            continue;
        };
        let Some(package) = entry
            .kind
            .blob()
            .and_then(|_| layer_entry(path, stem, kind))
        else {
            skipped.push(entry.path.clone());
            continue;
        };
        projected.push(package);
    }
    Ok((projected, skipped))
}

fn recipe_stem(filename: &str) -> Option<(&str, YoctoPackageKind)> {
    filename
        .strip_suffix(".bb")
        .map(|stem| (stem, YoctoPackageKind::Recipe))
        .or_else(|| {
            filename
                .strip_suffix(".bbappend")
                .map(|stem| (stem, YoctoPackageKind::Append))
        })
}

fn layer_entry(path: &str, stem: &str, kind: YoctoPackageKind) -> Option<LayerEntry> {
    let (name, version) = stem.split_once('_').unwrap_or((stem, ""));
    let name = name.split_once('%').map_or(name, |(name, _)| name);
    let package_name: PackageName = name.parse().ok()?;
    Some(LayerEntry {
        path: path.parse().ok()?,
        package_name,
        kind,
        version: (!version.is_empty()).then(|| version.to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use obsr_storage_client::v1::layers::{
        LAYER_MANIFEST_VERSION, LayerEntry as ManifestEntry, LayerEntryKind,
    };
    use proptest::prelude::*;

    use super::*;

    fn manifest(paths: &[&str]) -> LayerManifest {
        let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let mut entries: Vec<_> = paths
            .iter()
            .map(|path| ManifestEntry {
                path: TreePath::parse(path).expect("valid test path"),
                kind: LayerEntryKind::File {
                    sha256: digest.parse().expect("test SHA-256"),
                    size: 0,
                },
            })
            .collect();
        entries.sort_unstable_by(|a, b| a.path.as_str().cmp(b.path.as_str()));
        LayerManifest {
            version: LAYER_MANIFEST_VERSION,
            entries,
        }
    }

    #[test]
    fn projects_only_recipes_in_the_layer_and_reports_unrepresentable_paths() {
        let mut manifest = manifest(&[
            "conf/layer.conf",
            "meta-else/foo.bb",
            "meta/classes-recipe/sample.bb",
            "meta/conf/layer.conf",
            "meta/conf/sample.bb",
            "meta/lib/templates/sample.bb",
            "meta/recipes/-invalid.bb",
            "meta/recipes/busybox_%.bbappend",
            "meta/recipes/busybox_1.34.bb",
            "meta/recipes/busybox_1.35.bb",
            "meta/recipes/foo_.bb",
            "meta/recipes/linux-yocto%.bbappend",
            "meta/recipes/path\\ambiguous/good.bb",
            "meta/recipes/symlink.bbappend",
            "other.bb",
        ]);
        manifest
            .entries
            .iter_mut()
            .find(|entry| entry.path.as_str() == "meta/recipes/symlink.bbappend")
            .expect("test recipe symlink")
            .kind = LayerEntryKind::Symlink {
            target: "busybox_%.bbappend".to_owned(),
        };
        let (entries, skipped) = project(&manifest, "meta", YoctoRole::Layer).expect("layer scan");
        assert_eq!(
            entries
                .iter()
                .map(|entry| (
                    entry.path.as_str(),
                    entry.package_name.as_str(),
                    entry.kind,
                    entry.version.as_deref()
                ))
                .collect::<Vec<_>>(),
            [
                (
                    "recipes/busybox_%.bbappend",
                    "busybox",
                    YoctoPackageKind::Append,
                    Some("%"),
                ),
                (
                    "recipes/busybox_1.34.bb",
                    "busybox",
                    YoctoPackageKind::Recipe,
                    Some("1.34"),
                ),
                (
                    "recipes/busybox_1.35.bb",
                    "busybox",
                    YoctoPackageKind::Recipe,
                    Some("1.35"),
                ),
                ("recipes/foo_.bb", "foo", YoctoPackageKind::Recipe, None),
                (
                    "recipes/linux-yocto%.bbappend",
                    "linux-yocto",
                    YoctoPackageKind::Append,
                    None,
                ),
            ]
        );
        assert_eq!(
            skipped.iter().map(TreePath::as_str).collect::<Vec<_>>(),
            [
                "meta/recipes/-invalid.bb",
                "meta/recipes/path\\ambiguous/good.bb",
                "meta/recipes/symlink.bbappend",
            ]
        );
    }

    #[test]
    fn checks_layout_at_the_chosen_layer_root_and_does_not_scan_bitbake() {
        let manifest = manifest(&["bitbake/bin/bitbake", "bitbake/foo.bb", "conf/layer.conf"]);
        assert_eq!(
            project(&manifest, "bitbake", YoctoRole::Layer),
            Err(LayerRejection::MissingLayout)
        );
        assert_eq!(
            project(&manifest, "", YoctoRole::Bitbake),
            Err(LayerRejection::MissingLayout)
        );
        assert_eq!(
            project(&manifest, "bitbake", YoctoRole::Bitbake),
            Ok((vec![], vec![]))
        );
        let (entries, _) = project(&manifest, "", YoctoRole::Layer).expect("repository root layer");
        assert_eq!(entries[0].path.as_str(), "bitbake/foo.bb");
    }

    proptest! {
        #[test]
        fn emitted_recipe_entries_never_carry_empty_or_nul_versions(name in ".{0,128}") {
            if let Some(entry) = layer_entry(&name, &name, YoctoPackageKind::Recipe) {
                prop_assert!(entry.version.is_none_or(|version| !version.is_empty() && !version.contains('\0')));
            }
        }
    }
}
