use obsr_db::source::revisions::{PseudoEntry, TreeEntry};
use obsr_model::types::{Sha256, SrcMd5};
use obsr_model::xml::directory::{DirectoryItem, DirectorySource};
use obsr_model::xml::{Directory, from_str};
use obsr_source::manifest::{EMPTY_SRCMD5, link_digest, tree_digest, verify_digest};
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
