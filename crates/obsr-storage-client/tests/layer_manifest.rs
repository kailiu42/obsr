use obsr_storage_client::v1::layers::{
    LAYER_MANIFEST_VERSION, LayerEntry, LayerEntryKind, LayerManifest, LayerRejection, LayerUpload,
    TreePath,
};
use proptest::prelude::*;

const DIGEST: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

fn manifest(entries: impl IntoIterator<Item = LayerEntry>) -> LayerManifest {
    LayerManifest {
        version: LAYER_MANIFEST_VERSION,
        entries: entries.into_iter().collect(),
    }
}

fn entry(path: &str, kind: LayerEntryKind) -> LayerEntry {
    LayerEntry {
        path: TreePath::parse(path).expect("test entry path"),
        kind,
    }
}

fn file(path: &str) -> LayerEntry {
    entry(
        path,
        LayerEntryKind::File {
            sha256: DIGEST.parse().expect("test digest"),
            size: 5,
        },
    )
}

fn link(path: &str, target: &str) -> LayerEntry {
    entry(
        path,
        LayerEntryKind::Symlink {
            target: target.to_owned(),
        },
    )
}

#[test]
fn manifest_v1_canonical_json_and_raw_commit_wire_format() {
    let manifest = manifest([
        file(r"a\x2d.socket"),
        link("alias", r"a\x2d.socket"),
        entry(
            "bin/run",
            LayerEntryKind::Exec {
                sha256: DIGEST.parse().expect("test digest"),
                size: 5,
            },
        ),
    ]);
    manifest.validate().expect("valid v1 manifest");
    let golden = concat!(
        r#"{"version":1,"entries":["#,
        r#"{"path":"a\\x2d.socket","kind":"file","sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824","size":5},"#,
        r#"{"path":"alias","kind":"symlink","target":"a\\x2d.socket"},"#,
        r#"{"path":"bin/run","kind":"exec","sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824","size":5}]}"#,
    );
    assert_eq!(
        manifest.canonical_bytes().expect("canonical JSON"),
        golden.as_bytes()
    );
    let upload = LayerUpload {
        commit_sha: "3caa672120d36ddfc3251c77c722248c82477fdc".to_owned(),
        commit: vec![0, 0xfe, b'\n'],
        manifest,
    };
    let wire = serde_json::to_vec(&upload).expect("upload JSON");
    assert_eq!(
        wire,
        format!(
            r#"{{"commit_sha":"3caa672120d36ddfc3251c77c722248c82477fdc","commit":"AP4K","manifest":{golden}}}"#
        )
        .as_bytes(),
    );
    assert_eq!(
        serde_json::from_slice::<LayerUpload>(&wire).expect("upload"),
        upload
    );
}

#[test]
fn rejects_unsafe_paths_and_linux_byte_limits() {
    for path in [
        "", "/", "/a", "a//b", "a/", ".", "a/.", "a/../b", ".GiT/x", "x/\u{7f}",
    ] {
        assert_eq!(
            TreePath::parse(path),
            Err(LayerRejection::UnsafePath),
            "{path:?}"
        );
    }
    let component = "é".repeat(128);
    assert_eq!(TreePath::parse(&component), Err(LayerRejection::UnsafePath));
    let component = "x".repeat(255);
    let limit = [component.as_str(); 16].join("/");
    TreePath::parse(&limit).expect("4095-byte path fits");
    assert_eq!(
        TreePath::parse(&format!("{limit}/x")),
        Err(LayerRejection::UnsafePath)
    );
    assert_eq!(
        manifest([link("link", &format!("{limit}/x"))]).validate(),
        Err(LayerRejection::UnsafePath),
    );
    assert_eq!(
        manifest([link("link", &"x".repeat(256))]).validate(),
        Err(LayerRejection::UnsafePath),
    );
}

#[test]
fn rejects_noncanonical_and_inconsistent_entries() {
    for (entries, reason) in [
        (vec![file("b"), file("a")], LayerRejection::InvalidResult),
        (vec![file("a"), file("a")], LayerRejection::UnsafePath),
        (
            vec![file("a"), file("a.b"), file("a/b")],
            LayerRejection::UnsafePath,
        ),
        (
            vec![file("a"), file("a.b"), file("a/c")],
            LayerRejection::UnsafePath,
        ),
        (
            vec![file("a/b"), file("a/b-c"), file("a/b.d/x"), file("a/b/c")],
            LayerRejection::UnsafePath,
        ),
        (
            vec![entry("submodule", LayerEntryKind::Gitlink)],
            LayerRejection::Submodule,
        ),
        (
            vec![
                file("a"),
                entry(
                    "b",
                    LayerEntryKind::Exec {
                        sha256: DIGEST.parse().expect("test digest"),
                        size: 6,
                    },
                ),
            ],
            LayerRejection::InvalidResult,
        ),
    ] {
        assert_eq!(manifest(entries).validate(), Err(reason));
    }
}

#[test]
fn accepts_byte_prefixes_that_are_not_ancestors() {
    assert_eq!(
        manifest([file("a"), file("a.b/c"), file("a0/c")]).validate(),
        Ok(())
    );
}

#[test]
fn symlinks_follow_intermediates_before_parent_components() {
    let entries = [
        link("a/b/c/l2", "../../../z"),
        link("a/b/c/link", "l2/../.."),
        file("z"),
    ];
    assert_eq!(
        manifest(entries).validate(),
        Err(LayerRejection::UnsafePath)
    );
    for target in ["", "/root", "../root", ".GiT/config", "x/\u{0085}"] {
        assert_eq!(
            manifest([link("link", target)]).validate(),
            Err(LayerRejection::UnsafePath),
            "{target:?}",
        );
    }
    manifest([
        link("a/b", "../missing"),
        link("link", "./a/b//still-missing"),
    ])
    .validate()
    .expect("confined dangling links are valid");
}

#[test]
fn symlink_hop_limit_counts_the_original_link() {
    let chain = |hops: usize| {
        manifest((0..hops).map(|i| link(&format!("link-{i:02}"), &format!("link-{:02}", i + 1))))
    };
    chain(40)
        .validate()
        .expect("40 links including initial link");
    assert_eq!(chain(41).validate(), Err(LayerRejection::UnsafePath));
    assert_eq!(
        manifest([link("a", "b"), link("b", "a")]).validate(),
        Err(LayerRejection::UnsafePath),
    );
}

proptest! {
    #[test]
    fn ancestor_conflicts_match_pairwise_check(
        paths in proptest::collection::btree_set("[a0-]{1,3}(/[a0-]{1,3}){0,3}", 0..40),
    ) {
        let conflict = paths.iter().any(|leaf| {
            let prefix = format!("{leaf}/");
            paths.iter().any(|path| path.starts_with(&prefix))
        });
        let expected = if conflict { Err(LayerRejection::UnsafePath) } else { Ok(()) };
        prop_assert_eq!(manifest(paths.iter().map(|path| file(path))).validate(), expected);
    }

    #[test]
    fn manifest_and_path_accept_untrusted_input_without_panicking(
        bytes in proptest::collection::vec(any::<u8>(), 0..4096),
    ) {
        if let Ok(path) = std::str::from_utf8(&bytes)
            && let Ok(parsed) = TreePath::parse(path)
        {
            prop_assert_eq!(parsed.as_str(), path);
        }
        if let Ok(manifest) = serde_json::from_slice::<LayerManifest>(&bytes)
            && manifest.validate().is_ok()
        {
            let canonical = manifest.canonical_bytes().expect("canonical bytes");
            let round_trip = serde_json::from_slice::<LayerManifest>(&canonical)
                .expect("canonical manifest parses");
            prop_assert_eq!(round_trip, manifest);
        }
    }

    #[test]
    fn canonical_bytes_are_stable_for_nested_paths(
        paths in proptest::collection::btree_set("[a-z0-9]{1,12}", 0..40),
    ) {
        let manifest = manifest(paths.iter().map(|path| file(&format!("{path}/{path}.bb"))));
        manifest.validate().expect("independent nested paths");
        let bytes = manifest.canonical_bytes().expect("canonical bytes");
        let decoded = serde_json::from_slice::<LayerManifest>(&bytes).expect("manifest JSON");
        decoded.validate().expect("valid after round-trip");
        prop_assert_eq!(decoded.canonical_bytes().expect("canonical bytes"), bytes);
    }
}
