use obsr_db::source::revisions::{PseudoEntry, TreeEntry};
use obsr_model::types::{Rev, Sha256, SrcMd5};
use obsr_model::xml::directory::{DirectoryItem, DirectorySource};
use obsr_model::xml::{Directory, from_str};
use obsr_source::manifest::{
    EMPTY_SRCMD5, link_digest, mark_service_tree, seal_service_tree, tree_digest, verify_digest,
};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

type RecordedManifest = (SrcMd5, Vec<(String, String)>, String);
type RecordedExpansion = (SrcMd5, SrcMd5, SrcMd5, String);

const NO_SHA: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn cassette_manifests_match_upstream_hashes() {
    let (manifests, expansions): (Vec<RecordedManifest>, Vec<RecordedExpansion>) =
        serde_json::from_str(include_str!("fixtures/upstream/srcmd5.json"))
            .expect("read upstream directory contracts");
    let sha256: Sha256 = NO_SHA.parse().expect("fixed placeholder digest");
    for (expected, entries, cassette) in manifests {
        let entries: Vec<_> = entries
            .into_iter()
            .map(|(name, md5)| TreeEntry::File {
                name: name.try_into().expect("upstream filename"),
                md5: md5.try_into().expect("upstream file digest"),
                sha256: sha256.clone(),
                size: 0,
            })
            .collect();
        assert_eq!(tree_digest(&entries), expected, "{cassette}");
    }
    for (target, local, expected, cassette) in expansions {
        assert_eq!(link_digest(&target, &local), expected, "{cassette}");
    }
}

#[test]
fn upstream_notmuch_manifest_and_expansion_are_byte_exact() {
    // The checked-in compat-qa fixture is a real upstream OBS directory listing;
    // the expected hashes are read from the server's response, not re-derived here.
    let directory: Directory = from_str(include_str!(
        "../../obsr-compat-qa/upstream/api/directory_filelist.xml"
    ))
    .expect("parse captured upstream directory");
    let Some(DirectorySource::Digest(expected_srcmd5)) = directory.srcmd5 else {
        panic!("fixture must declare an upstream tree digest");
    };
    let mut entries: Vec<_> = directory
        .items
        .into_iter()
        .filter_map(|item| match item {
            DirectoryItem::Entry(entry) => Some(TreeEntry::File {
                name: entry
                    .name
                    .expect("upstream file name")
                    .try_into()
                    .expect("valid filename"),
                md5: entry.md5.expect("upstream file digest"),
                sha256: NO_SHA.parse().expect("manifest does not use SHA-256"),
                size: entry.size.expect("upstream file length"),
            }),
            _ => None,
        })
        .collect();
    assert_eq!(tree_digest(&entries), expected_srcmd5);
    entries.reverse();
    assert_eq!(tree_digest(&entries), expected_srcmd5);
    let inner: SrcMd5 = "9e47261dc1fd93ce2744131619671fbc"
        .parse()
        .expect("upstream target");
    assert_eq!(
        link_digest(&inner, &expected_srcmd5).as_str(),
        "f516416f687b247b04d3c313a5b70e6c",
    );
    entries.push(TreeEntry::Pseudo {
        kind: PseudoEntry::Service,
        md5: inner.as_str().try_into().expect("service digest"),
    });
    assert_ne!(tree_digest(&entries), expected_srcmd5);
    assert_eq!(verify_digest(&entries), expected_srcmd5);
    assert_eq!(tree_digest(&[]).as_str(), EMPTY_SRCMD5);
}

#[test]
fn same_second_service_rerun_replaces_the_mark_before_hashing() {
    let project = "home:alice:q0-services".parse().unwrap();
    let package = "chain".parse().unwrap();
    let file = |name: &str, md5: &str| TreeEntry::File {
        name: name.try_into().unwrap(),
        md5: md5.try_into().unwrap(),
        sha256: NO_SHA.parse().unwrap(),
        size: 0,
    };
    let mut entries = vec![
        file("hello.txt", "a50fbf9fe847b7dd34a032b206c1d45c"),
        file("_service", "578ea8fa3af0e7f793e36dc143ad3ca2"),
    ];
    let first = mark_service_tree(&project, &package, 1700102000, None, &mut entries);
    assert_eq!(first.0.as_str(), "c2db8478cbbdc7d67ce04ccf0235c1df");
    let rerun = mark_service_tree(
        &project,
        &package,
        1700102000,
        Some(Rev::new(7)),
        &mut entries,
    );
    assert_eq!(rerun.0.as_str(), "0f989e5b58de0da3be539cf85aa49cc8");
    let raw = tree_digest(&entries);
    assert_eq!(raw.as_str(), "81bffe740deb5484ef956e4784b63c63");
    let generated = file(
        "_service:set_version:hello.txt",
        "329ffba8af828e6cff655df25b259694",
    );
    entries.push(generated.clone());
    seal_service_tree(&mut entries, &raw, None);
    assert_eq!(manifest_md5(&entries), "2a679918ee1a2c70073593780ffb65ea");
    assert_eq!(
        verify_digest(&entries).as_str(),
        "f45ba86aa14f5ed10022ba2c7a86a62a"
    );

    let mut linked = vec![
        file("_link", "bc57a32389c01b1aca995c42995aafd0"),
        file("_service", "578ea8fa3af0e7f793e36dc143ad3ca2"),
    ];
    let linked_mark = mark_service_tree(
        &project,
        &"linked".parse().expect("package"),
        1700102001,
        None,
        &mut linked,
    );
    assert_eq!(linked_mark.as_str(), "4d3dee112175631d0ca0607a36fd3a64");
    let linked_raw = tree_digest(&linked);
    assert_eq!(linked_raw.as_str(), "c720ce9c81176e6d5790bce63a6f0873");
    let target = SrcMd5::from(rerun.0);
    let input = link_digest(&target, &linked_raw);
    assert_eq!(input.as_str(), "b130d5237c6040ccdb885c87b302e520");
    linked.push(generated);
    seal_service_tree(&mut linked, &linked_raw, Some(&input));
    assert_eq!(manifest_md5(&linked), "003a3bc9d702afc8de8448ea0dc1b45a");
    assert_eq!(
        link_digest(&target, &linked_mark.0.into()).as_str(),
        "6793a06f2eb88cd4cab7bf7a674f1be0"
    );
}

fn manifest_md5(entries: &[TreeEntry]) -> String {
    use md5::{Digest as _, Md5};
    let mut hash = Md5::new();
    for entry in entries {
        let digest = match entry {
            TreeEntry::File { md5, .. } | TreeEntry::Pseudo { md5, .. } => md5,
            _ => panic!("unknown manifest entry"),
        };
        hash.update(format!("{digest}  {}\n", entry.name()));
    }
    format!("{:032x}", u128::from_be_bytes(hash.finalize().into()))
}

proptest! {
    #![proptest_config(ProptestConfig {
        rng_seed: RngSeed::Fixed(17),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn manifest_hash_ignores_input_order(
        files in proptest::collection::btree_map("[a-zA-Z0-9_-]{1,10}", any::<u128>(), 0..32),
        shift in any::<usize>(),
    ) {
        let mut entries: Vec<_> = files.into_iter().map(|(name, md5)| TreeEntry::File {
            name: name.try_into().expect("generated filename"),
            md5: format!("{md5:032x}").try_into().expect("generated MD5"),
            sha256: NO_SHA.parse().expect("fixed placeholder digest"),
            size: 0,
        }).collect();
        let initial = tree_digest(&entries);
        let len = entries.len();
        if len > 0 {
            entries.rotate_left(shift % len);
            entries.reverse();
        }
        prop_assert_eq!(tree_digest(&entries), initial);
    }
}
