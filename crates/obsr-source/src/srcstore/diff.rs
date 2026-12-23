//! Compares authorized, frozen source snapshots without opening user paths.

mod archive;
mod format;
mod issues;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write;

use axum::http::StatusCode;
use md5::{Digest, Md5};
use obsr_storage_client::server::response::ApiError;

use self::format::{Delta, DisplayLimit, Output};
use super::routes::lower_hex;

pub(super) use self::format::layer_file_diff;

const MAX_FILES: usize = 16_384;
const MAX_NAME_BYTES: usize = 2 * 1024 * 1024;
pub(super) const MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;
const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_DECODED_BYTES: usize = 64 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 16_384;
const MAX_TEXT_LINES: usize = 300_000;
const MAX_COMPARISONS: usize = 16_000_000;

/// Metadata for one immutable source file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DiffEntry {
    pub md5: String,
    pub size: u64,
}

/// An authorized manifest; blob reads must come from exactly this snapshot.
#[derive(Debug)]
pub(crate) struct DiffTree {
    pub project: String,
    pub package: String,
    pub rev: String,
    pub srcmd5: String,
    pub files: BTreeMap<String, DiffEntry>,
}

/// The desired source diff presentation. Zero removes a display limit only.
#[derive(Debug, Clone)]
pub(crate) struct DiffOptions {
    pub files: Vec<String>,
    pub unified: bool,
    pub xml: bool,
    pub file_limit: usize,
    pub tar_limit: usize,
    pub with_issues: bool,
    pub only_issues: bool,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            unified: false,
            xml: false,
            file_limit: 200,
            tar_limit: 16_000,
            with_issues: false,
            only_issues: false,
        }
    }
}

/// Selects which frozen snapshot supplies a blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DiffSide {
    Old,
    New,
}

/// Loads content from the exact selected tree, bounding the read before allocation.
pub(super) trait BlobReader: Sync {
    fn load(
        &self,
        side: DiffSide,
        name: &str,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<u8>, ApiError>> + Send;
}

/// Load only necessary blobs, sequentially, then format the comparison off the async executor.
///
/// The loader receives the maximum byte length and must bound its read before allocating.
pub(super) async fn render(
    old: DiffTree,
    new: DiffTree,
    options: DiffOptions,
    reader: &impl BlobReader,
) -> Result<String, ApiError> {
    // Hold the shared slot across blob loading, and through completion of the blocking
    // job even if the HTTP request is cancelled.
    let slot = super::cpu::acquire().await;
    let plan = Plan::new(&old, &new, &options)?;
    let mut blobs = Blobs::default();
    for ((side, name), size) in plan.blobs(&old, &new)? {
        let bytes = reader.load(side, name, size).await?;
        if bytes.len() != size {
            return Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                "invalid_source_blob",
                "loaded source blob does not match the frozen file size",
            ));
        }
        blobs.insert(side, name.to_owned(), bytes);
    }
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        plan.render(&old, &new, &options, &blobs)
    })
    .await
    .map_err(|err| {
        tracing::error!(%err, "source diff worker failed");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "source diff worker failed",
        )
    })?
}

#[derive(Default)]
struct Blobs {
    old: BTreeMap<String, Vec<u8>>,
    new: BTreeMap<String, Vec<u8>>,
}

impl Blobs {
    fn insert(&mut self, side: DiffSide, name: String, bytes: Vec<u8>) {
        match side {
            DiffSide::Old => &mut self.old,
            DiffSide::New => &mut self.new,
        }
        .insert(name, bytes);
    }

    fn map(&self, side: DiffSide) -> &BTreeMap<String, Vec<u8>> {
        match side {
            DiffSide::Old => &self.old,
            DiffSide::New => &self.new,
        }
    }

    fn bytes(&self, side: DiffSide, name: Option<&str>) -> &[u8] {
        name.map_or(&[], |name| self.map(side)[name].as_slice())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Plain,
    Unified,
    Xml,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum State {
    Changed,
    Renamed,
    Added,
    Deleted,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Renames {
    None,
    Exact,
    Similar,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            Self::Changed => "changed",
            Self::Renamed => "renamed",
            Self::Added => "added",
            Self::Deleted => "deleted",
        }
    }
}

struct Change {
    old: Option<String>,
    new: Option<String>,
    state: State,
}

impl Change {
    fn name(&self) -> &str {
        self.new
            .as_deref()
            .or(self.old.as_deref())
            .expect("a source diff change always has a file")
    }

    fn names(&self) -> impl Iterator<Item = (DiffSide, &str)> {
        self.old
            .as_deref()
            .map(|name| (DiffSide::Old, name))
            .into_iter()
            .chain(self.new.as_deref().map(|name| (DiffSide::New, name)))
    }
}

struct Plan {
    view: View,
    requested: BTreeSet<String>,
    selected: BTreeSet<String>,
    member_filter: bool,
    changes: Vec<Change>,
    issues: bool,
    files: bool,
}

impl Plan {
    fn new(old: &DiffTree, new: &DiffTree, options: &DiffOptions) -> Result<Self, ApiError> {
        if old.files.len() + new.files.len() + options.files.len() > MAX_FILES
            || old
                .files
                .keys()
                .chain(new.files.keys())
                .chain(&options.files)
                .map(String::len)
                .sum::<usize>()
                > MAX_NAME_BYTES
        {
            return Err(limit_error("too many source file names"));
        }
        let view = if options.unified {
            View::Unified
        } else if options.xml {
            View::Xml
        } else {
            View::Plain
        };
        let requested: BTreeSet<_> = options.files.iter().cloned().collect();
        let mut selected: BTreeSet<_> = requested
            .iter()
            .map(|file| outer(file).to_owned())
            .collect();
        let member_filter = requested.iter().any(|file| file.contains('/'));
        if member_filter && view != View::Xml {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_diff_filter",
                "in-archive file diff filtering only works for XML output",
            ));
        }
        let mut changes = pairs(
            &old.files,
            &new.files,
            |entry| (&entry.md5, entry.size),
            if view == View::Unified {
                Renames::None
            } else {
                Renames::Similar
            },
        );
        if !selected.is_empty() {
            changes.retain(|change| change.names().any(|(_, name)| selected.contains(name)));
            // The counterpart of an explicitly selected rename also contributes
            // to the XML key and may contain a selected archive member.
            for change in &changes {
                for (_, name) in change.names() {
                    selected.insert(name.to_owned());
                }
            }
        }
        if view == View::Plain {
            changes.sort_by_key(|change| format::section_rank(change.name()));
        }
        let issues = view == View::Xml
            && (options.with_issues || options.only_issues)
            && changes.iter().any(|change| {
                change.state != State::Renamed
                    && change.names().any(|(_, name)| name.ends_with(".changes"))
            });
        Ok(Self {
            view,
            requested,
            selected,
            member_filter,
            changes,
            issues,
            files: view != View::Xml || !options.only_issues,
        })
    }

    fn blobs<'a>(
        &self,
        old: &'a DiffTree,
        new: &'a DiffTree,
    ) -> Result<BTreeMap<(DiffSide, &'a str), usize>, ApiError> {
        let mut needed = BTreeSet::new();
        if self.files {
            for change in &self.changes {
                if change.state != State::Renamed {
                    needed.extend(change.names());
                }
            }
        }
        let mut result = BTreeMap::new();
        let mut remaining = MAX_INPUT_BYTES;
        for (side, tree) in [(DiffSide::Old, old), (DiffSide::New, new)] {
            for (name, entry) in &tree.files {
                if !(needed.contains(&(side, name.as_str()))
                    || self.issues
                        && name.ends_with(".changes")
                        && (self.selected.is_empty() || self.selected.contains(name)))
                {
                    continue;
                }
                let size = usize::try_from(entry.size)
                    .ok()
                    .filter(|&size| size <= MAX_BLOB_BYTES)
                    .ok_or_else(|| {
                        limit_error("source blob exceeds the per-file diff byte limit")
                    })?;
                charge(
                    &mut remaining,
                    size,
                    "source blobs exceed the total diff byte limit",
                )?;
                result.insert((side, name.as_str()), size);
            }
        }
        Ok(result)
    }

    fn render(
        self,
        old: &DiffTree,
        new: &DiffTree,
        options: &DiffOptions,
        blobs: &Blobs,
    ) -> Result<String, ApiError> {
        let mut budget = Budget::default();
        let mut output = Output::new(self.view, old, new);
        if self.view == View::Xml {
            output.start_xml(&self.xml_key(old, new, options))?;
        }
        if self.files {
            let mut list_written = false;
            let mut deletions_written = false;
            for change in &self.changes {
                if self.view == View::Plain
                    && !list_written
                    && format::section_rank(change.name()) != 0
                {
                    output.plain_file_list(&old.files, &new.files, &self.selected)?;
                    list_written = true;
                }
                if self.view == View::Plain
                    && !deletions_written
                    && change.state == State::Deleted
                    && format::section_rank(change.name()) == 3
                {
                    output.plain_deletions(
                        self.changes
                            .iter()
                            .filter(|item| {
                                item.state == State::Deleted
                                    && format::section_rank(item.name()) == 3
                            })
                            .map(Change::name),
                    )?;
                    deletions_written = true;
                }
                let left = change.old.as_deref().map(|name| (name, &old.files[name]));
                let right = change.new.as_deref().map(|name| (name, &new.files[name]));
                let selected = !self.member_filter
                    || change
                        .names()
                        .any(|(_, name)| self.requested.contains(name));
                let mut delta = None;
                if change.state != State::Renamed {
                    let left_bytes = blobs.bytes(DiffSide::Old, left.map(|(name, _)| name));
                    let right_bytes = blobs.bytes(DiffSide::New, right.map(|(name, _)| name));
                    let left_kind = left.and_then(|(name, _)| archive::kind(name));
                    let right_kind = right.and_then(|(name, _)| archive::kind(name));
                    if self.view != View::Unified
                        && ((left_kind.is_some() && right_kind.is_some())
                            || (self.member_filter
                                && (left_kind.is_some() && right.is_none()
                                    || right_kind.is_some() && left.is_none())))
                    {
                        let before = match left_kind {
                            Some(kind) => archive::read(kind, left_bytes, &mut budget)?,
                            None => BTreeMap::new(),
                        };
                        let after = match right_kind {
                            Some(kind) => archive::read(kind, right_bytes, &mut budget)?,
                            None => BTreeMap::new(),
                        };
                        let members = archive::compare(
                            (left.map_or("", |(name, _)| name), &before),
                            (right.map_or("", |(name, _)| name), &after),
                            options,
                            self.member_filter.then_some(&self.requested),
                            &mut budget,
                        )?;
                        output.archive(change.state, left, right, members, self.member_filter)?;
                        continue;
                    }
                    if selected {
                        let plain_summary =
                            self.view == View::Plain && format::section_rank(change.name()) < 3;
                        let old_name = left.map_or("", |(name, _)| name);
                        let new_name = right.map_or("", |(name, _)| name);
                        delta = if self.view == View::Plain
                            && (plain_summary && change.state == State::Deleted
                                || left_kind.is_some() && right.is_none()
                                || right_kind.is_some() && left.is_none())
                        {
                            None
                        } else if left_kind.is_some() || right_kind.is_some() {
                            Some(Delta::binary())
                        } else {
                            let limit = if plain_summary {
                                DisplayLimit::Unlimited
                            } else {
                                DisplayLimit::from_option(options.file_limit)
                            };
                            let context = if plain_summary && change.name().ends_with(".changes") {
                                0
                            } else {
                                3
                            };
                            let (before, after) = if self.view == View::Unified {
                                (left_bytes.into(), right_bytes.into())
                            } else {
                                (
                                    archive::uncompress(old_name, left_bytes, &mut budget)?,
                                    archive::uncompress(new_name, right_bytes, &mut budget)?,
                                )
                            };
                            Some(Delta::compiled(
                                &before,
                                &after,
                                limit,
                                context,
                                &mut budget,
                            )?)
                        };
                    }
                }
                if selected {
                    output.file(change.state, left, right, delta.as_ref())?;
                }
            }
            if self.view == View::Plain && !list_written {
                output.plain_file_list(&old.files, &new.files, &self.selected)?;
            }
        }
        if self.view == View::Xml {
            output.finish_files()?;
            if !self.changes.is_empty() && (options.with_issues || options.only_issues) {
                output.issues(&issues::compare(blobs)?)?;
            }
        }
        output.finish()
    }

    fn xml_key(&self, old: &DiffTree, new: &DiffTree, options: &DiffOptions) -> String {
        let mut digest = Md5::new();
        let mut key = HashWriter(&mut digest);
        write!(
            key,
            "//cacheversion:2/{}/{}/view:xml",
            old.srcmd5, new.srcmd5
        )
        .expect("hash writers cannot fail");
        if options.file_limit != 0 {
            write!(key, "/fmax:{}", options.file_limit).expect("hash writers cannot fail");
        }
        if options.tar_limit != 0 {
            write!(key, "/tmax:{}", options.tar_limit).expect("hash writers cannot fail");
        }
        if options.with_issues || options.only_issues {
            key.0.update(b"/withissues");
        }
        if options.only_issues {
            key.0.update(b"/onlyissues");
        }
        write!(
            key,
            "/opackage:{}/package:{}/oproject:{}/project:{}",
            old.package, new.package, old.project, new.project
        )
        .expect("hash writers cannot fail");
        for (label, side) in [("orev", old), ("rev", new)] {
            if let Some(rev) = revision(side) {
                write!(key, "/{label}:{rev}").expect("hash writers cannot fail");
            }
        }
        for name in &self.selected {
            write!(key, "/file:{name}").expect("hash writers cannot fail");
        }
        lower_hex(&digest.finalize())
    }
}

struct HashWriter<'a>(&'a mut Md5);

impl std::fmt::Write for HashWriter<'_> {
    fn write_str(&mut self, value: &str) -> std::fmt::Result {
        self.0.update(value);
        Ok(())
    }
}

fn pairs<T, K: Ord + ?Sized>(
    old: &BTreeMap<String, T>,
    new: &BTreeMap<String, T>,
    identity: impl Fn(&T) -> (&K, u64),
    renames: Renames,
) -> Vec<Change> {
    let mut old_only: BTreeSet<_> = old.keys().filter(|name| !new.contains_key(*name)).collect();
    let mut new_only: BTreeSet<_> = new.keys().filter(|name| !old.contains_key(*name)).collect();
    let mut changed = Vec::new();
    for (name, new_entry) in new {
        if let Some(old_entry) = old.get(name)
            && identity(old_entry) != identity(new_entry)
        {
            changed.push(Change {
                old: Some(name.clone()),
                new: Some(name.clone()),
                state: State::Changed,
            });
        }
    }
    if renames != Renames::None {
        let mut by_content: BTreeMap<_, VecDeque<_>> = BTreeMap::new();
        for &name in &old_only {
            let entry = identity(&old[name]);
            if entry.1 != 0 {
                by_content.entry(entry).or_default().push_back(name);
            }
        }
        new_only.retain(|&name| {
            let entry = identity(&new[name]);
            let Some(previous) = by_content.get_mut(&entry).and_then(VecDeque::pop_front) else {
                return true;
            };
            old_only.remove(previous);
            changed.push(Change {
                old: Some(previous.clone()),
                new: Some(name.clone()),
                state: State::Renamed,
            });
            false
        });
    }
    if renames == Renames::Similar {
        // Match version bumps without a cross product over both trees.
        let mut by_name: BTreeMap<_, VecDeque<_>> = BTreeMap::new();
        for &name in &old_only {
            if let Some(key) = series(name) {
                by_name.entry(key).or_default().push_back(name);
            }
        }
        new_only.retain(|&name| {
            let Some(previous) = series(name)
                .and_then(|key| by_name.get_mut(&key))
                .and_then(VecDeque::pop_front)
            else {
                return true;
            };
            old_only.remove(previous);
            changed.push(Change {
                old: Some(previous.clone()),
                new: Some(name.clone()),
                state: State::Changed,
            });
            false
        });
    }
    changed.sort_unstable_by(|a, b| a.name().cmp(b.name()));
    changed.extend(new_only.into_iter().map(|name| Change {
        old: None,
        new: Some(name.clone()),
        state: State::Added,
    }));
    changed.extend(old_only.into_iter().map(|name| Change {
        old: Some(name.clone()),
        new: None,
        state: State::Deleted,
    }));
    changed
}

fn series(name: &str) -> Option<(String, &str)> {
    let (base, ext) = archive::base_name(name)
        .map(|base| (base, "archive"))
        .or_else(|| name.rsplit_once('.'))?;
    // Ticket identifiers at the start of a patch filename are not versions.
    let keep_until = ["bnc-", "bsc-", "bug-", "issue-", "cve-", "CVE-"]
        .iter()
        .find_map(|prefix| base.strip_prefix(prefix).map(|rest| (prefix, rest)))
        .map_or(0, |(prefix, rest)| {
            prefix.len()
                + rest
                    .bytes()
                    .take_while(|c| c.is_ascii_digit() || *c == b'-')
                    .count()
        });
    let mut normalized = base[..keep_until].to_owned();
    let mut in_version = false;
    for ch in base[keep_until..].chars() {
        if ch.is_ascii_digit() || ch == '.' {
            if !in_version {
                normalized.push('\0');
            }
            in_version = true;
        } else {
            normalized.push(ch);
            in_version = false;
        }
    }
    Some((normalized, ext))
}

fn outer(name: &str) -> &str {
    name.split_once('/').map_or(name, |(outer, _)| outer)
}

fn revision(tree: &DiffTree) -> Option<&str> {
    (!matches!(tree.rev.as_str(), "" | "0")).then_some(tree.rev.as_str())
}

struct Budget {
    decoded: usize,
    zip_encoded: usize,
    entries: usize,
    archive_names: usize,
    archive_paths: usize,
    text_lines: usize,
    comparisons: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            decoded: MAX_DECODED_BYTES,
            zip_encoded: MAX_INPUT_BYTES,
            entries: MAX_ARCHIVE_ENTRIES,
            archive_names: MAX_NAME_BYTES,
            archive_paths: MAX_NAME_BYTES,
            text_lines: MAX_TEXT_LINES,
            comparisons: MAX_COMPARISONS,
        }
    }
}

fn charge(remaining: &mut usize, amount: usize, message: &'static str) -> Result<(), ApiError> {
    *remaining = remaining
        .checked_sub(amount)
        .ok_or_else(|| limit_error(message))?;
    Ok(())
}

pub(super) fn limit_error(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "diff_too_large", message)
}
