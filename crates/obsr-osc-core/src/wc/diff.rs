//! Compare a package working copy against its pristine files or a remote revision.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::Path;

use obsr_model::xml::directory::DirectoryRevision;

use super::files_xml::{entries, should_skip, validate_entries};
use super::state::PackageState;
use super::{FileState, PackageWc, WcError, validate_local_name};
use crate::api::ApiError;
use crate::config::GeneralOptions;
use crate::diff::{self, BINARY_SAMPLE_SIZE, DiffSource};
use crate::remote::Remote;
use crate::remote::source::{FileQuery, FilesQuery};

/// How to handle explicitly requested paths that are not under version control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unversioned {
    /// Fail the comparison, as `osc diff` does.
    Error,
    /// Omit the file, as commit message generation does.
    Ignore,
}

impl PackageWc {
    /// Compare working files against the pristine checkout.
    ///
    /// An empty file list selects all tracked files and scheduled additions.
    ///
    /// # Errors
    ///
    /// Returns errors from working-copy metadata, file reads, or a requested unversioned file.
    pub fn local_diff(
        &self,
        files: &[&str],
        unversioned: Unversioned,
        options: &GeneralOptions,
    ) -> Result<Vec<u8>, WcError> {
        let local = PackageState::load(&self.store)?;
        let revision = match local.revision.as_ref() {
            Some(DirectoryRevision::Revision(revision)) => revision.as_str(),
            Some(DirectoryRevision::Pattern) => "pattern",
            _ => "None",
        };
        let local_entries = local.index();
        let mut owned_selection = Vec::new();
        let selection: &[&str] = if files.is_empty() {
            owned_selection.extend(
                local
                    .files
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .filter(|name| !local_entries[*name].added)
                    .chain(local.added.iter().map(String::as_str)),
            );
            &owned_selection
        } else {
            files
        };

        let mut changes = Vec::new();
        let mut added = Vec::new();
        let mut deleted = Vec::new();
        for &name in selection {
            let entry = local_entries.get(name).copied().unwrap_or_default();
            let scheduled_state = if entry.added {
                Some(entry.status(&self.store, name, options)?)
            } else {
                None
            };
            if scheduled_state == Some(FileState::Added) {
                added.push(name);
            } else if entry.deleted {
                deleted.push(name);
            } else if entry.metadata.is_some() {
                changes.push((name, entry, scheduled_state));
            } else if scheduled_state == Some(FileState::Missing) {
                return Err(missing_added(Path::new(name)));
            } else if unversioned == Unversioned::Error {
                return Err(WcError::Invalid(format!(
                    "file '{name}' is not under version control"
                )));
            }
        }

        let mut output = Vec::new();
        for (name, entry, scheduled_state) in changes {
            let state = match scheduled_state {
                Some(state) => state,
                None => entry.status(&self.store, name, options)?,
            };
            if matches!(
                state,
                FileState::Modified | FileState::Conflict | FileState::Replaced
            ) {
                let pristine = self.store.sources_get_path(name)?;
                let original = read_text(&pristine)?;
                self.append_working_change(&mut output, name, revision, original.as_deref())?;
            }
        }
        for name in added {
            self.append_addition(&mut output, name, "revision 0")?;
        }
        for name in deleted {
            let pristine = self.store.sources_get_path(name)?;
            let content = read_text(&pristine)?;
            append_one_sided(
                &mut output,
                name,
                OneSided::Deletion(revision),
                content.as_deref(),
            );
        }
        Ok(output)
    }

    /// Compare the working tree against one remote revision, in source manifest order.
    ///
    /// Like Python osc, this mode compares the whole package even when filenames selected it.
    ///
    /// # Errors
    ///
    /// Returns errors from either working-copy data, remote sources, or invalid file metadata.
    pub async fn remote_diff(
        &self,
        remote: &Remote<'_>,
        revision: &str,
        options: &GeneralOptions,
    ) -> Result<Vec<u8>, WcError> {
        let project = self
            .store
            .project()?
            .ok_or_else(|| WcError::Invalid("missing project name".into()))?;
        let package = self
            .store
            .package()?
            .ok_or_else(|| WcError::Invalid("missing package name".into()))?;
        let source = DiffSource {
            project: &project,
            package: &package,
            revision: Some(revision),
        };
        let baseline = remote
            .files_meta(
                source.project,
                source.package,
                FilesQuery {
                    revision: source.revision,
                    link_revision: options.linkcontrol.then_some("base"),
                    meta: self.store.meta_mode()?,
                    ..FilesQuery::default()
                },
            )
            .await?;
        validate_entries(&baseline)?;
        let local = PackageState::load(&self.store)?;
        let local_entries = local.index();
        let limit = self.store.size_limit()?;
        let mut baseline_names = HashSet::new();
        let mut kept = Vec::new();
        let mut kept_names = HashSet::new();
        let mut added = Vec::new();
        let mut deleted = Vec::new();
        for entry in entries(&baseline) {
            let name = entry.name.as_deref().unwrap_or_default();
            baseline_names.insert(name);
            if entry.skipped.is_some() || should_skip(name, entry.size, options, limit) {
                if !name.starts_with("_service:") {
                    added.push(name);
                }
            } else if let Some(local_entry) = local_entries.get(name).copied()
                && let Some(metadata) = local_entry.metadata
                && metadata.skipped.is_none()
            {
                kept.push((name, entry, local_entry, metadata));
                kept_names.insert(name);
            } else {
                deleted.push(name);
            }
        }
        added.extend(
            local
                .files
                .iter()
                .map(|(name, _)| name.as_str())
                .filter(|name| !baseline_names.contains(name)),
        );
        added.extend(
            local
                .added
                .iter()
                .map(String::as_str)
                .filter(|name| !kept_names.contains(name)),
        );
        deleted.extend(local.deleted.iter().map(String::as_str));
        cancel_pairs(&mut added, &mut deleted);

        let mut output = Vec::new();
        for (name, original, entry, local) in kept {
            let state = entry.status(&self.store, name, options)?;
            if matches!(
                state,
                FileState::Deleted
                    | FileState::Skipped
                    | FileState::Missing
                    | FileState::Unversioned
            ) || (original.md5 == local.md5 && state != FileState::Modified)
            {
                continue;
            }
            let original = download_text(remote, source, name).await?;
            self.append_working_change(&mut output, name, revision, original.as_deref())?;
        }
        for name in added {
            let label = if local_entries.get(name).is_some_and(|entry| entry.added) {
                "revision 0"
            } else {
                "working copy"
            };
            self.append_addition(&mut output, name, label)?;
        }
        for name in deleted {
            let old = download_text(remote, source, name).await?;
            append_one_sided(
                &mut output,
                name,
                OneSided::Deletion(revision),
                old.as_deref(),
            );
        }
        Ok(output)
    }

    fn append_working_change(
        &self,
        output: &mut Vec<u8>,
        name: &str,
        revision: &str,
        original: Option<&[u8]>,
    ) -> Result<(), WcError> {
        validate_local_name(name)?;
        diff::append_index(output, name);
        if let Some(original) = original {
            let current = read_text(&self.store.root().join(name))?;
            diff::append_source_diff(output, name, revision, Some(original), current.as_deref());
        } else {
            diff::append_source_diff(output, name, revision, None, None);
        }
        Ok(())
    }

    fn append_addition(
        &self,
        output: &mut Vec<u8>,
        name: &str,
        label: &str,
    ) -> Result<(), WcError> {
        validate_local_name(name)?;
        let path = self.store.root().join(name);
        if !path.is_file() {
            return Err(missing_added(&path));
        }
        let content = read_text(&path)?;
        append_one_sided(output, name, OneSided::Addition(label), content.as_deref());
        Ok(())
    }
}

fn cancel_pairs(added: &mut Vec<&str>, deleted: &mut Vec<&str>) {
    if added.is_empty() || deleted.is_empty() {
        return;
    }
    let mut counts = HashMap::<_, (usize, usize)>::new();
    for &name in deleted.iter() {
        counts.entry(name).or_default().0 += 1;
    }
    added.retain(|name| match counts.get_mut(name) {
        Some((count, paired)) if *count > 0 => {
            *count -= 1;
            *paired += 1;
            false
        }
        _ => true,
    });
    deleted.retain(|name| match counts.get_mut(name) {
        Some((_, paired)) if *paired > 0 => {
            *paired -= 1;
            false
        }
        _ => true,
    });
}

fn missing_added(path: &Path) -> WcError {
    WcError::Invalid(format!(
        "file '{}' is marked as 'A' but does not exist\n(either add the missing file or revert it)",
        path.display()
    ))
}

fn read_text(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut file = File::open(path)?;
    let mut prefix = [0; BINARY_SAMPLE_SIZE];
    let mut len = 0;
    while len < prefix.len() {
        match file.read(&mut prefix[len..]) {
            Ok(0) => break,
            Ok(read) => len += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    if diff::is_binary(&prefix[..len]) {
        return Ok(None);
    }
    let mut text = prefix[..len].to_vec();
    if len == BINARY_SAMPLE_SIZE {
        file.read_to_end(&mut text)?;
    }
    Ok(Some(text))
}

async fn download_text(
    remote: &Remote<'_>,
    source: DiffSource<'_>,
    name: &str,
) -> Result<Option<Vec<u8>>, ApiError> {
    let mut response = remote
        .get_file(
            source.project,
            source.package,
            name,
            FileQuery {
                revision: source.revision,
                ..FileQuery::default()
            },
        )
        .await?;
    let mut text = Vec::new();
    let mut binary = false;
    while let Some(chunk) = response.chunk().await? {
        if binary {
            continue;
        }
        let incomplete_sample = text.len() < BINARY_SAMPLE_SIZE;
        if text.is_empty() && chunk.len() >= BINARY_SAMPLE_SIZE {
            binary = diff::is_binary(&chunk);
            if !binary {
                text.extend_from_slice(&chunk);
            }
            continue;
        }
        text.extend_from_slice(&chunk);
        if incomplete_sample && text.len() >= BINARY_SAMPLE_SIZE && diff::is_binary(&text) {
            binary = true;
        }
    }
    if binary || (text.len() < BINARY_SAMPLE_SIZE && diff::is_binary(&text)) {
        return Ok(None);
    }
    Ok(Some(text))
}

enum OneSided<'a> {
    Addition(&'a str),
    Deletion(&'a str),
}

fn append_one_sided(output: &mut Vec<u8>, name: &str, change: OneSided<'_>, text: Option<&[u8]>) {
    diff::append_index(output, name);
    let Some(text) = text else {
        let action = match change {
            OneSided::Addition(_) => "added",
            OneSided::Deletion(_) => "deleted",
        };
        writeln!(output, "Binary file '{name}' {action}.").expect("writing to Vec cannot fail");
        return;
    };
    let count = text.iter().filter(|&&byte| byte == b'\n').count()
        + usize::from(!text.is_empty() && !text.ends_with(b"\n"));
    let prefix = match change {
        OneSided::Addition(label) => {
            writeln!(output, "--- {name}\t(revision 0)\n+++ {name}\t({label})")
                .expect("writing to Vec cannot fail");
            if count > 0 {
                writeln!(output, "@@ -0,0 +1,{count} @@").expect("writing to Vec cannot fail");
            }
            b'+'
        }
        OneSided::Deletion(revision) => {
            writeln!(
                output,
                "--- {name}\t(revision {revision})\n+++ {name}\t(working copy)"
            )
            .expect("writing to Vec cannot fail");
            if count > 0 {
                writeln!(output, "@@ -1,{count} +0,0 @@").expect("writing to Vec cannot fail");
            }
            b'-'
        }
    };
    for line in text.split_inclusive(|&byte| byte == b'\n') {
        diff::append_line(output, prefix, line);
    }
}
