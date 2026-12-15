use std::io::{Cursor, Write};

use axum::response::IntoResponse;
use flate2::Compression;
use flate2::write::GzEncoder;
use proptest::prelude::*;
use zip::write::SimpleFileOptions;

use super::*;

const PROJECT: &str = "home:alice:q0-link-diff";
const EMPTY: &str = "d41d8cd98f00b204e9800998ecf8427e";
const BASE: &str = "c161288d4c7af858be8e09de2ed9a5b8";
const LINK: &str = "159c08528e15f187a301aff24cb33082";
const BASE_FILES: &[(&str, &[u8])] = &[
    ("alpha.txt", b"alpha from origin\n"),
    ("beta.txt", b"beta from origin\n"),
    ("excluded.txt", b"not selected by the diff filter\n"),
];

fn tree(package: &str, rev: &str, srcmd5: &str, files: &[(&str, &[u8])]) -> DiffTree {
    DiffTree {
        project: PROJECT.to_owned(),
        package: package.to_owned(),
        rev: rev.to_owned(),
        srcmd5: srcmd5.to_owned(),
        files: files
            .iter()
            .map(|(name, bytes)| {
                (
                    (*name).to_owned(),
                    DiffEntry {
                        md5: lower_hex(&Md5::digest(bytes)),
                        size: bytes.len() as u64,
                    },
                )
            })
            .collect(),
    }
}

fn render_test(
    old: &DiffTree,
    new: &DiffTree,
    old_files: &[(&str, &[u8])],
    new_files: &[(&str, &[u8])],
    options: &DiffOptions,
) -> String {
    let plan = Plan::new(old, new, options).unwrap();
    let mut blobs = Blobs::default();
    for ((side, name), _) in plan.blobs(old, new).unwrap() {
        let files = match side {
            DiffSide::Old => old_files,
            DiffSide::New => new_files,
        };
        let data = files.iter().find(|(key, _)| *key == name).unwrap().1;
        blobs.insert(side, name.to_owned(), data.to_vec());
    }
    plan.render(old, new, options, &blobs).unwrap()
}

#[test]
fn empty_tree_diff_matches_q0_bytes_in_both_directions() {
    let empty = tree("origin", "0", EMPTY, &[]);
    let base = tree("origin", "3", BASE, BASE_FILES);
    let options = DiffOptions {
        files: vec!["alpha.txt".into(), "beta.txt".into(), "alpha.txt".into()],
        xml: true,
        ..Default::default()
    };
    assert_eq!(
        render_test(&empty, &base, &[], BASE_FILES, &options),
        include_str!(
            "../../../../obsr-compat-qa/recordings/upstream/p2-source/source-link-diff/008-diff-from-empty-xml.body.xml"
        ),
    );
    assert_eq!(
        render_test(&base, &empty, BASE_FILES, &[], &options),
        include_str!(
            "../../../../obsr-compat-qa/recordings/upstream/p2-source/source-link-diff/009-diff-to-empty-xml.body.xml"
        ),
    );
    let unified = DiffOptions {
        unified: true,
        file_limit: 0,
        tar_limit: 0,
        ..options
    };
    assert_eq!(
        render_test(&empty, &base, &[], BASE_FILES, &unified).as_bytes(),
        include_bytes!(
            "../../../../obsr-compat-qa/recordings/upstream/p2-source/source-link-diff/007-diff-from-empty-text.body.bin"
        ),
    );
}

#[test]
fn linkdiff_matches_q0_with_source_hash_revisions() {
    let origin = tree("origin", BASE, BASE, BASE_FILES);
    let mut files = BASE_FILES.to_vec();
    files.extend([
        ("local-alpha.txt", &b"local alpha\n"[..]),
        ("local-beta.txt", &b"local beta\n"[..]),
    ]);
    let linked = tree("linked", LINK, LINK, &files);
    let options = DiffOptions {
        files: vec![
            "local-alpha.txt".into(),
            "local-beta.txt".into(),
            "local-alpha.txt".into(),
        ],
        xml: true,
        ..Default::default()
    };
    assert_eq!(
        render_test(&origin, &linked, BASE_FILES, &files, &options),
        include_str!(
            "../../../../obsr-compat-qa/recordings/upstream/p2-source/source-link-diff/013-linkdiff-xml.body.xml"
        ),
    );
    let unified = DiffOptions {
        unified: true,
        ..options
    };
    assert_eq!(
        render_test(&origin, &linked, BASE_FILES, &files, &unified).as_bytes(),
        include_bytes!(
            "../../../../obsr-compat-qa/recordings/upstream/p2-source/source-link-diff/012-linkdiff-text.body.bin"
        ),
    );
}

#[test]
fn changed_binary_and_rename_are_distinct_even_under_filtering() {
    let before: &[(&str, &[u8])] = &[("removed.txt", b"unchanged\n"), ("blob", b"a\0b")];
    let after: &[(&str, &[u8])] = &[("renamed.txt", b"unchanged\n"), ("blob", b"c\0d")];
    let old = tree("p", "1", BASE, before);
    let new = tree("p", "2", LINK, after);
    let options = DiffOptions {
        xml: true,
        files: vec!["removed.txt".into(), "blob".into()],
        ..Default::default()
    };
    let xml = render_test(&old, &new, before, after, &options);
    assert!(xml.contains("<diff binary=\"1\" lines=\"0\"/>"));
    assert!(xml.contains("<file state=\"renamed\">\n      <old name=\"removed.txt\""));
    assert!(xml.contains("<new name=\"renamed.txt\""));
    assert!(!xml.contains("unchanged"));
}

#[test]
fn plain_output_groups_file_list_and_changes() {
    let old = tree("p", "0", EMPTY, &[]);
    let files: &[(&str, &[u8])] = &[("a.txt", b"hello\n")];
    let new = tree("p", "1", BASE, files);
    assert_eq!(
        render_test(&old, &new, &[], files, &DiffOptions::default()),
        "\nnew:\n----\n  a.txt\n\nother changes:\n--------------\n\
         \n++++++ a.txt (new)\n--- a.txt\n+++ a.txt\n@@ -0,0 +1,1 @@\n+hello\n",
    );
}

#[tokio::test]
async fn declared_total_blob_limit_is_applied_before_reading_any_file() {
    let old = tree("p", "0", EMPTY, &[]);
    let mut new = tree("p", "1", BASE, &[]);
    for n in 0..5 {
        new.files.insert(
            format!("{n}.txt"),
            DiffEntry {
                md5: format!("{n:032x}"),
                size: MAX_BLOB_BYTES as u64,
            },
        );
    }
    struct NoBlobs;
    impl BlobReader for NoBlobs {
        async fn load(&self, _: DiffSide, _: &str, _: usize) -> Result<Vec<u8>, ApiError> {
            panic!("a request outside the hard byte budget should never start reading blobs")
        }
    }
    let error = render(old, new, DiffOptions::default(), &NoBlobs)
        .await
        .expect_err("five maximum-size blobs exceed the total budget");
    assert_eq!(
        error.into_response().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[test]
fn onlyissues_reports_changes_from_the_selected_changelogs() {
    let before: &[(&str, &[u8])] = &[
        (
            "a.changes",
            b"old bsc#1 and bsc#2\n------------------------------------------\nkept bsc#4\n",
        ),
        ("b.changes", b"old bsc#5\n"),
        ("notes.txt", b"bsc#6\n"),
    ];
    let after: &[(&str, &[u8])] = &[
        ("a.changes", b"new bsc#2, CVE-2026-1234 and bsc#4\n------------------------------------------\nkept bsc#4\n"),
        ("b.changes", b"old bsc#5\n"),
        ("notes.txt", b"bsc#7\n"),
    ];
    let old = tree("p", "1", BASE, before);
    let new = tree("p", "2", LINK, after);
    let options = DiffOptions {
        xml: true,
        only_issues: true,
        files: vec!["a.changes".into()],
        ..Default::default()
    };
    let xml = render_test(&old, &new, before, after, &options);
    assert!(xml.contains("<files/>\n  <issues>"));
    for (state, tracker, name) in [
        ("changed", "bsc", "2"),
        ("changed", "bsc", "4"),
        ("added", "cve", "CVE-2026-1234"),
        ("deleted", "bsc", "1"),
    ] {
        assert!(xml.contains(&format!(
            "<issue state=\"{state}\" tracker=\"{tracker}\" name=\"{name}\""
        )));
    }
    assert!(!xml.contains("bsc#5"));
    assert!(!xml.contains("bsc#6"));
    assert!(!xml.contains("bsc#7"));
}

fn packed_tar(root: &str, a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (name, data) in [("a.txt", a), ("b.txt", b)] {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, format!("{root}/{name}"), data)
            .unwrap();
    }
    tar.into_inner().unwrap()
}

fn packed_gzip(root: &str, a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&packed_tar(root, a, b)).unwrap();
    encoder.finish().unwrap()
}

fn packed_zip(root: &str, a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, data) in [("a.txt", a), ("b.txt", b)] {
        zip.start_file(format!("{root}/{name}"), opts).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

#[test]
fn gzip_tar_and_zip_compare_members_and_apply_xml_filters() {
    for (name, pack) in [
        ("pkg.tar", packed_tar as fn(&str, &[u8], &[u8]) -> Vec<u8>),
        ("pkg.tar.gz", packed_gzip),
        ("pkg.zip", packed_zip),
    ] {
        let before = pack("source-1", b"first\n", b"unselected old\n");
        let after = pack("source-2", b"second\n", b"unselected new\n");
        let before = &[(name, before.as_slice())];
        let after = &[(name, after.as_slice())];
        let old = tree("p", "1", BASE, before);
        let new = tree("p", "2", LINK, after);
        let options = DiffOptions {
            xml: true,
            files: vec![format!("{name}/a.txt")],
            ..Default::default()
        };
        let xml = render_test(&old, &new, before, after, &options);
        assert!(xml.contains(&format!("<old name=\"{name}/a.txt\"")));
        assert!(xml.contains("@@ -1,1 +1,1 @@\n-first\n+second\n"));
        assert!(!xml.contains("unselected"));
        assert!(!xml.contains("source-1"));
        let options = DiffOptions {
            xml: true,
            tar_limit: 1,
            ..Default::default()
        };
        let xml = render_test(&old, &new, before, after, &options);
        assert!(xml.contains("<diff lines=\"6\" shown=\"0\"/>"));
    }
}

#[test]
fn zero_removes_display_truncation_but_not_the_decoding_limit() {
    let mut budget = Budget {
        decoded: 64,
        ..Default::default()
    };
    let input = packed_gzip("source", b"hello", b"world");
    let error = archive::read(
        archive::kind("archive.tar.gz").unwrap(),
        &input,
        &mut budget,
    )
    .err()
    .expect("a compressed archive must debit decoded bytes including tar records");
    assert_eq!(
        error.into_response().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    let before: &[(&str, &[u8])] = &[("f.txt", b"before\n")];
    let after: &[(&str, &[u8])] = &[("f.txt", b"after\n")];
    let old = tree("p", "1", BASE, before);
    let new = tree("p", "2", LINK, after);
    let limited = DiffOptions {
        xml: true,
        file_limit: 1,
        ..Default::default()
    };
    let unlimited = DiffOptions {
        file_limit: 0,
        ..limited.clone()
    };
    assert!(render_test(&old, &new, before, after, &limited).contains("lines=\"3\" shown=\"1\""));
    assert!(render_test(&old, &new, before, after, &unlimited).contains("-before\n+after\n"));
}

proptest! {
    #[test]
    fn repeated_file_filters_do_not_change_the_diff(a in 1..12usize, b in 1..12usize) {
        let empty = tree("origin", "0", EMPTY, &[]);
        let base = tree("origin", "3", BASE, BASE_FILES);
        let unique = DiffOptions {
            xml: true,
            files: vec!["alpha.txt".into(), "beta.txt".into()],
            ..Default::default()
        };
        let repeated = DiffOptions {
            files: std::iter::repeat_n("beta.txt".into(), b)
                .chain(std::iter::repeat_n("alpha.txt".into(), a))
                .collect(),
            ..unique.clone()
        };
        prop_assert_eq!(
            render_test(&empty, &base, &[], BASE_FILES, &unique),
            render_test(&empty, &base, &[], BASE_FILES, &repeated),
        );
    }
}
