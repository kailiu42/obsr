use super::*;
use crate::wave::Baseline;

const INPUT: &str = r#"{
    "config_rev": 17,
    "schema_version": 1,
    "targets": ["image", "image:do_populate_sdk"],
    "domain_id": 3,
    "release": "scarthgap",
    "executor_image": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bitbake": {
        "snapshot_id": 91,
        "commit": "1111111111111111111111111111111111111111",
        "project": "Tool:BitBake"
    },
    "core_snapshot": {
        "project": "obsr:oe-core",
        "snapshot_id": 100,
        "commit": "1111111111111111111111111111111111111111"
    },
    "layers": [
        {
            "project": "Acme:Layer",
            "snapshot_id": 92,
            "commit": "1111111111111111111111111111111111111111",
            "subdir": "meta-acme",
            "mount": "first"
        },
        {
            "project": "Upstream:Layer",
            "snapshot_id": 93,
            "commit": "2222222222222222222222222222222222222222",
            "mount": "second"
        }
    ],
    "machine": "qemuarm64",
    "distro": "poky",
    "local_conf": "TOKEN = \"sensitive\"\n",
    "revisions": {
        "zeta": "1111111111111111111111111111111111111111",
        "alpha": "2222222222222222222222222222222222222222"
    }
}"#;

fn context() -> ContextInputs {
    serde_json::from_str(INPUT).expect("valid context fixture")
}

#[test]
fn digest_normalizes_json_object_order_and_absent_optional_fields() {
    let original = context();
    let canonical = serde_json::to_string(&original).expect("serialize context");
    assert!(canonical.contains(
        r#""revisions":{"alpha":"2222222222222222222222222222222222222222","zeta":"1111111111111111111111111111111111111111"}"#
    ));
    assert!(canonical.contains(r#""core_project":null"#));
    assert!(canonical.contains(r#""subdir":null"#));
    let from_storage =
        serde_json::from_str::<ContextInputs>(&canonical).expect("deserialize context");
    assert_eq!(
        original.digest().expect("hash original context"),
        from_storage.digest().expect("hash normalized context")
    );
}

#[test]
fn digest_preserves_layer_order_target_order_and_literal_config() {
    let original = context();
    let digest = original.digest().expect("hash original context");

    let mut reordered = original.clone();
    reordered.layers.swap(0, 1);
    assert_ne!(digest, reordered.digest().expect("hash reordered layers"));

    let mut reordered = original.clone();
    reordered.targets.swap(0, 1);
    assert_ne!(digest, reordered.digest().expect("hash reordered targets"));

    let mut relocated = original.clone();
    relocated.bitbake.subdir = Some("tools/bitbake".parse().expect("valid source subdir"));
    assert_ne!(digest, relocated.digest().expect("hash relocated BitBake"));

    let mut edited = original;
    edited.local_conf.push('\n');
    assert_ne!(digest, edited.digest().expect("hash modified config"));
}

#[test]
fn debug_redacts_literal_config() {
    assert!(!format!("{:?}", context()).contains("sensitive"));
}

#[test]
fn mounts_do_not_alias_namespaces_or_expand_long_names() {
    let namespaced: ProjectName = "Acme:Layer".parse().expect("valid project name");
    let underscored: ProjectName = "Acme_Layer".parse().expect("valid project name");
    let long: ProjectName = "a".repeat(200).try_into().expect("valid long project name");

    assert_ne!(layer_mount(&namespaced), layer_mount(&underscored));
    let mount = layer_mount(&long);
    assert_eq!(mount.len(), 64);
    assert!(
        mount
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
}

#[test]
fn scheduling_baseline_distinguishes_source_updates_from_global_changes() {
    let last = context();
    let mut current = last.clone();
    current.config_rev += 1;
    current.layers[0].snapshot_id += 1;
    current.layers[0].commit = last.layers[1].commit.clone();
    current
        .revisions
        .insert("alpha".to_owned(), last.revisions["zeta"].clone());
    assert_ne!(
        current.digest().expect("digest"),
        last.digest().expect("digest")
    );
    assert_eq!(Baseline::compare(&current, None), Baseline::Missing);
    assert_eq!(
        Baseline::compare(&current, Some(&last)),
        Baseline::Compatible
    );

    current.layers.swap(0, 1);
    assert_eq!(
        Baseline::compare(&current, Some(&last)),
        Baseline::GlobalConfigChanged
    );
    current.layers.swap(0, 1);
    current
        .local_conf
        .push_str("\nINHERIT += \"buildhistory\"\n");
    assert_eq!(
        Baseline::compare(&current, Some(&last)),
        Baseline::GlobalConfigChanged
    );
}
