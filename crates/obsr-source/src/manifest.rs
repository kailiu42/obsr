//! Byte-exact OBS tree and link identities.

use md5::{Digest as _, Md5};
use obsr_db::source::revisions::TreeEntry;
use obsr_model::types::SrcMd5;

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
    if entries.clone().is_sorted_by_key(|entry| entry.name()) {
        return ordered_digest(entries);
    }
    let mut ordered: Vec<_> = entries.collect();
    ordered.sort_unstable_by_key(|entry| entry.name());
    ordered_digest(ordered)
}

fn ordered_digest<'a>(entries: impl IntoIterator<Item = &'a TreeEntry>) -> SrcMd5 {
    let mut hash = Md5::new();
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
