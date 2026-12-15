//! Byte-exact OBS tree and link identities.

use md5::{Digest as _, Md5};
use obsr_db::source::revisions::{PseudoEntry, TreeEntry};
use obsr_model::service::ServiceMark;
use obsr_model::types::{PackageName, ProjectName, Rev, SrcMd5};

/// The digest of an empty source manifest.
pub const EMPTY_SRCMD5: &str = "d41d8cd98f00b204e9800998ecf8427e";

/// Hashes the bytewise name-ordered manifest, including any pseudo entries.
#[must_use]
pub fn tree_digest(entries: &[TreeEntry]) -> SrcMd5 {
    digest(entries.iter())
}

/// Hashes only the real entries, to verify an expanded tree's file list.
#[must_use]
pub fn verify_digest(entries: &[TreeEntry]) -> SrcMd5 {
    digest(
        entries
            .iter()
            .filter(|entry| matches!(entry, TreeEntry::File { .. })),
    )
}

/// Replaces prior expansion metadata with the OBS mark for a new numeric revision.
/// The predecessor's decimal digits directly precede the first manifest line.
pub fn mark_service_tree(
    project: &ProjectName,
    package: &PackageName,
    second: i64,
    previous: Option<Rev>,
    entries: &mut Vec<TreeEntry>,
) -> ServiceMark {
    sort_files(entries);
    let mut hash = Md5::new();
    hash.update(format!("sourceservice/{project}/{package}/{second}\n"));
    if let Some(rev) = previous {
        hash.update(rev.get().to_string());
    }
    let md5 = ordered_digest(hash, entries.iter())
        .as_str()
        .try_into()
        .expect("source digest is MD5 hex");
    let mark = ServiceMark(md5);
    let index = entries.partition_point(|entry| entry.name() < PseudoEntry::Service.as_str());
    entries.insert(
        index,
        TreeEntry::Pseudo {
            kind: PseudoEntry::Service,
            md5: mark.0.clone(),
        },
    );
    mark
}

/// Prepares OBS `addmeta_service` order: sorted files, then the input references.
/// The key is the original service mark, not a hash of these manifest bytes.
pub fn seal_service_tree(entries: &mut Vec<TreeEntry>, raw: &SrcMd5, linked: Option<&SrcMd5>) {
    sort_files(entries);
    for (kind, digest) in [
        (PseudoEntry::LService, Some(raw)),
        (PseudoEntry::LxService, linked),
    ] {
        if let Some(digest) = digest {
            entries.push(TreeEntry::Pseudo {
                kind,
                md5: digest
                    .as_str()
                    .try_into()
                    .expect("source digest is MD5 hex"),
            });
        }
    }
}

fn sort_files(entries: &mut Vec<TreeEntry>) {
    entries.retain(|entry| matches!(entry, TreeEntry::File { .. }));
    if !entries.is_sorted_by(|a, b| a.name() <= b.name()) {
        entries.sort_unstable_by(|a, b| a.name().cmp(b.name()));
    }
}

/// Derives the expansion identity from the target tree and the local unexpanded tree.
#[must_use]
pub fn link_digest(target: &SrcMd5, local: &SrcMd5) -> SrcMd5 {
    let mut hash = Md5::new();
    hash.update(target.as_str());
    hash.update(b"  /LINK\n");
    hash.update(local.as_str());
    hash.update(b"  /LOCAL\n");
    finish(hash)
}

fn digest<'a>(entries: impl Iterator<Item = &'a TreeEntry> + Clone) -> SrcMd5 {
    let hash = Md5::new();
    if entries.clone().is_sorted_by_key(|entry| entry.name()) {
        return ordered_digest(hash, entries);
    }
    let mut ordered: Vec<_> = entries.collect();
    ordered.sort_unstable_by_key(|entry| entry.name());
    ordered_digest(hash, ordered)
}

fn ordered_digest<'a>(mut hash: Md5, entries: impl IntoIterator<Item = &'a TreeEntry>) -> SrcMd5 {
    for entry in entries {
        let md5 = match entry {
            TreeEntry::File { md5, .. } | TreeEntry::Pseudo { md5, .. } => md5,
            _ => unreachable!("source repository returned an unknown entry kind"),
        };
        hash.update(md5.as_str());
        hash.update(b"  ");
        hash.update(entry.name());
        hash.update(b"\n");
    }
    finish(hash)
}

fn finish(hash: Md5) -> SrcMd5 {
    format!("{:032x}", u128::from_be_bytes(hash.finalize().into()))
        .try_into()
        .expect("MD5 hex encoding is a valid source tree digest")
}
