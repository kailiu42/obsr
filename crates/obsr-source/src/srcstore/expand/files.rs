use std::collections::BTreeMap;
use std::sync::Arc;

use axum::http::StatusCode;
use obsr_db::source::revisions::TreeEntry;
use obsr_model::types::{FileName, Md5, Sha256};
use obsr_model::xml::link::{AddPatch, LinkPatch};
use obsr_storage_client::server::response::ApiError;
use sha2::{Digest as _, Sha256 as Sha256Hasher};
use tokio::sync::OwnedSemaphorePermit;

use super::super::routes::{lower_hex, package_dir, store_error};
use super::blob::{self, Blob, hex_bytes};
use super::{Expanded, SrcstoreState, Step, corrupt_tree};
use crate::link::{self, patch, patchspec, spec};

pub(super) const MAX_TEXT_BYTES: u64 = patch::MAX_BYTES as u64;

// Hold one permit across both CPU and I/O for a worktree. The spawned closure
// also retains the permit so cancellation cannot admit extra CPU jobs.
pub(super) struct Workspace(Arc<OwnedSemaphorePermit>);

impl Workspace {
    pub(super) async fn acquire() -> Self {
        Self(Arc::new(crate::srcstore::cpu::acquire().await))
    }

    pub(super) async fn compute<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, ApiError> {
        let permit = self.0.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await
        .map_err(|error| {
            tracing::error!(%error, "source link worker failed");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "link_worker_failed",
                "source link worker failed",
            )
        })
    }
}

pub(super) async fn read_blob(
    state: &SrcstoreState,
    location: blob::Location<'_>,
    entry: &TreeEntry,
    limit: u64,
) -> Result<Option<Vec<u8>>, ApiError> {
    let blob = Blob::from_entry(entry).ok_or_else(|| corrupt_tree("expected a source file"))?;
    blob::read(state, location, blob, limit).await
}

pub(super) async fn write_blob(
    state: &SrcstoreState,
    target: &super::resolve::Node,
    name: FileName,
    data: Vec<u8>,
) -> Result<TreeEntry, ApiError> {
    let file = write_file(state, target, &name, data).await?;
    Ok(file.entry(name))
}

async fn write_file(
    state: &SrcstoreState,
    target: &super::resolve::Node,
    name: &FileName,
    data: Vec<u8>,
) -> Result<File, ApiError> {
    if target.shard != state.shard().id.0 {
        let info = blob::write_remote(state, target.location(), name, data.into()).await?;
        return Ok(File {
            location: Location::Local,
            md5: info.md5,
            sha256: info.sha256,
            size: info.size,
        });
    }
    let mut writer = state.volume().writer().await.map_err(store_error)?;
    writer.write_bytes(data.into()).await.map_err(store_error)?;
    let info = writer.info();
    writer
        .commit_content_addressed(&package_dir(&target.package)?, name.as_str())
        .await
        .map_err(store_error)?;
    Ok(File {
        location: Location::Local,
        md5: Md5::try_from(lower_hex(&info.md5)).expect("16 digest bytes form an MD5"),
        sha256: Sha256::try_from(lower_hex(&info.sha256)).expect("32 digest bytes form a SHA-256"),
        size: info.size,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Location {
    Local,
    Target,
}

struct File {
    location: Location,
    md5: Md5,
    sha256: Sha256,
    size: u64,
}

impl File {
    fn entry(self, name: FileName) -> TreeEntry {
        TreeEntry::File {
            name,
            md5: self.md5,
            sha256: self.sha256,
            size: self.size,
        }
    }

    fn blob<'a>(&'a self, name: &'a FileName) -> Blob<'a> {
        Blob {
            name,
            md5: &self.md5,
            sha256: &self.sha256,
            size: self.size,
        }
    }
}

fn same(left: Option<&File>, right: Option<&File>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            left.md5 == right.md5 && left.sha256 == right.sha256 && left.size == right.size
        }
        _ => false,
    }
}

type Files = BTreeMap<FileName, File>;

fn real_files(entries: impl IntoIterator<Item = TreeEntry>, location: Location) -> Files {
    entries
        .into_iter()
        .filter_map(|entry| match entry {
            TreeEntry::File {
                name,
                md5,
                sha256,
                size,
            } => Some((
                name,
                File {
                    location,
                    md5,
                    sha256,
                    size,
                },
            )),
            _ => None,
        })
        .collect()
}

pub(super) async fn apply(
    state: &SrcstoreState,
    step: &Step,
    target: &super::resolve::Node,
    target_entries: Vec<TreeEntry>,
) -> Result<Expanded, ApiError> {
    let workspace = Workspace::acquire().await;
    let cx = Worktree {
        state,
        workspace,
        local: &step.local,
        target,
    };
    // Service markers describe the individual inputs, not the merged tree.
    let mut local = real_files(step.local.entries.iter().cloned(), Location::Local);
    let mut target = real_files(target_entries, Location::Target);
    let local_services = local
        .keys()
        .any(|name| name.as_str().starts_with("_service"));
    if local_services {
        hide_service_files(&mut target);
    }
    let result = if let Some(base) = &step.branch_base {
        cx.branch(base, local, target, local_services).await?
    } else {
        local.remove("_link");
        cx.overlay(&step.spec, local, target).await?
    };
    match result {
        Ok(files) => cx.materialize(files).await.map(Ok),
        Err(error) => Ok(Err(error)),
    }
}

fn hide_service_files(files: &mut Files) {
    files.retain(|name, _| {
        !name
            .as_str()
            .strip_prefix("_service")
            .is_some_and(|suffix| suffix.starts_with([':', '_']))
    });
}

struct Worktree<'a> {
    state: &'a SrcstoreState,
    workspace: Workspace,
    local: &'a super::resolve::Node,
    target: &'a super::resolve::Node,
}

impl Worktree<'_> {
    async fn materialize(self, files: Files) -> Result<Vec<TreeEntry>, ApiError> {
        let mut entries = Vec::with_capacity(files.len() + 2);
        let local_shard = self.state.shard().id.0;
        let dirs = (self.local.shard == local_shard
            && self.target.shard == local_shard
            && self.local.package != self.target.package
            && files.values().any(|file| file.location == Location::Target))
        .then(|| {
            Ok::<_, ApiError>((
                package_dir(&self.target.package)?,
                package_dir(&self.local.package)?,
            ))
        })
        .transpose()?;
        for (name, file) in files {
            let needs_stage = match file.location {
                Location::Local => false,
                Location::Target => {
                    self.local.shard != self.target.shard
                        || self.local.package != self.target.package
                }
            };
            if let Some((source, destination)) = &dirs
                && file.location == Location::Target
            {
                self.state
                    .volume()
                    .link_content_addressed(
                        source,
                        destination,
                        name.as_str(),
                        file.blob(&name).info(),
                    )
                    .await
                    .map_err(store_error)?;
            } else if needs_stage {
                blob::stage(
                    self.state,
                    self.location(file.location),
                    self.local.location(),
                    file.blob(&name),
                )
                .await?;
            }
            entries.push(file.entry(name));
        }
        Ok(entries)
    }

    async fn load(&self, name: &FileName, file: &File) -> Result<Option<Vec<u8>>, ApiError> {
        blob::read(
            self.state,
            self.location(file.location),
            file.blob(name),
            MAX_TEXT_BYTES,
        )
        .await
    }

    fn location(&self, location: Location) -> blob::Location<'_> {
        match location {
            Location::Local => self.local.location(),
            Location::Target => self.target.location(),
        }
    }

    async fn write(&self, name: &FileName, data: Vec<u8>) -> Result<File, ApiError> {
        write_file(self.state, self.local, name, data).await
    }

    async fn overlay(
        &self,
        link: &obsr_model::xml::Link,
        mut local: Files,
        mut target: Files,
    ) -> Result<Result<Files, String>, ApiError> {
        let mut inputs = BTreeMap::new();
        for op in spec::operations(link) {
            let name = match op {
                LinkPatch::Add(patch) => &patch.name,
                LinkPatch::Apply(patch) => &patch.name,
                _ => continue,
            };
            if !local.contains_key(name) && !inputs.contains_key(name) {
                return Ok(Err(format!("patch '{name}' does not exist")));
            }
            if matches!(op, LinkPatch::Apply(_))
                && let Some(file) = local.remove(name)
            {
                inputs.insert(name, file);
            }
        }
        target.append(&mut local);
        let mut files = target;
        let mut budget = patch::SearchBudget::default();
        for op in spec::operations(link) {
            let error = match op {
                LinkPatch::Delete(patch) => {
                    files.remove(&patch.name);
                    None
                }
                LinkPatch::Apply(instruction) => {
                    self.apply_patch(
                        &instruction.name,
                        &inputs[&instruction.name],
                        &mut files,
                        &mut budget,
                    )
                    .await?
                }
                LinkPatch::Add(instruction) => {
                    self.edit_specs(&mut files, SpecEdit::Add(Arc::new(instruction.clone())))
                        .await?
                }
                LinkPatch::TopAdd(text) => {
                    self.edit_specs(&mut files, SpecEdit::TopAdd(Arc::from(text.as_str())))
                        .await?
                }
                _ => Some("_link is bad: unknown patch type".to_owned()),
            };
            if let Some(error) = error {
                return Ok(Err(error));
            }
        }
        Ok(Ok(files))
    }

    async fn apply_patch(
        &self,
        name: &FileName,
        input: &File,
        files: &mut Files,
        budget: &mut patch::SearchBudget,
    ) -> Result<Option<String>, ApiError> {
        let failed = || format!("could not apply patch '{name}'");
        let Some(input) = self.load(name, input).await? else {
            return Ok(Some(too_large(name)));
        };
        let patch = match self
            .workspace
            .compute(move || patch::Patch::parse(input))
            .await?
        {
            Ok(patch) => patch,
            Err(_) => return Ok(Some(failed())),
        };
        let patch = Arc::new(patch);
        for index in 0..patch.file_count() {
            if let Some(error) = self
                .apply_patch_section(&patch, index, files, name, budget)
                .await?
            {
                return Ok(Some(error));
            }
        }
        Ok(None)
    }

    async fn apply_patch_section(
        &self,
        patch: &Arc<patch::Patch<Vec<u8>>>,
        index: usize,
        files: &mut Files,
        patch_name: &FileName,
        budget: &mut patch::SearchBudget,
    ) -> Result<Option<String>, ApiError> {
        let mut data = BTreeMap::new();
        let previous = if let Some((name, file)) = patch
            .file_names(index)
            .find_map(|candidate| files.get_key_value(candidate))
        {
            let Some(data) = self.load(name, file).await? else {
                return Ok(Some(too_large(name)));
            };
            Some((name.clone(), data, hex_bytes::<32>(file.sha256.as_str())))
        } else {
            None
        };
        let patch = Arc::clone(patch);
        let mut remaining = *budget;
        let result = self
            .workspace
            .compute(move || {
                let previous = previous.map(|(name, previous_data, sha256)| {
                    data.insert(name.as_str().to_owned(), previous_data);
                    (name, sha256)
                });
                patch
                    .apply_file(index, &mut data, &mut remaining)
                    .map_err(|_| PatchError::Failed)?;
                // One file section modifies, creates, or removes at most one file.
                let Some((name, data)) = data.into_iter().next() else {
                    return Ok((
                        previous.map_or(SectionEdit::Unchanged, |(name, _)| {
                            SectionEdit::Remove(name)
                        }),
                        remaining,
                    ));
                };
                if !spec::valid_file(&name) || name == "_link" {
                    return Err(PatchError::IllegalName);
                }
                if previous.as_ref().is_some_and(|(original, checksum)| {
                    original.as_str() == name
                        && <[u8; 32]>::from(Sha256Hasher::digest(&data)) == *checksum
                }) {
                    return Ok((SectionEdit::Unchanged, remaining));
                }
                Ok((
                    SectionEdit::Put(
                        FileName::try_from(name).map_err(|_| PatchError::IllegalName)?,
                        data,
                    ),
                    remaining,
                ))
            })
            .await?;
        let (edit, remaining) = match result {
            Ok(result) => result,
            Err(PatchError::Failed) => {
                return Ok(Some(format!("could not apply patch '{patch_name}'")));
            }
            Err(PatchError::IllegalName) => {
                return Ok(Some("patch created an illegal file".to_owned()));
            }
        };
        *budget = remaining;
        match edit {
            SectionEdit::Unchanged => {}
            SectionEdit::Remove(name) => {
                files.remove(&name);
            }
            SectionEdit::Put(name, data) => {
                let written = self.write(&name, data).await?;
                files.insert(name, written);
            }
        }
        Ok(None)
    }

    async fn edit_specs(
        &self,
        files: &mut Files,
        edit: SpecEdit,
    ) -> Result<Option<String>, ApiError> {
        for (name, file) in files
            .iter_mut()
            .filter(|(name, _)| name.as_str().ends_with(".spec"))
        {
            let Some(data) = self.load(name, file).await? else {
                return Ok(Some(too_large(name)));
            };
            let edit_for_worker = edit.clone();
            let result = self
                .workspace
                .compute(move || match edit_for_worker {
                    SpecEdit::Add(patch) => {
                        patch::check_text(&data)?;
                        let updated = patchspec::add(
                            &data,
                            patch.name.as_str(),
                            patch.after.as_deref(),
                            patch.dir.as_deref(),
                            patch.popt.as_deref(),
                        )?;
                        patch::check_text(&updated)?;
                        Ok(updated)
                    }
                    SpecEdit::TopAdd(text) => link::topadd(data, &text),
                })
                .await?;
            let data = match result {
                Ok(data) => data,
                Err(error) => {
                    return Ok(Some(match &edit {
                        SpecEdit::Add(patch) => format!("could not add patch '{}'", patch.name),
                        SpecEdit::TopAdd(_) => format!("{name}: {error}"),
                    }));
                }
            };
            *file = self.write(name, data).await?;
        }
        Ok(None)
    }

    async fn branch(
        &self,
        entries: &[TreeEntry],
        mut mine: Files,
        mut theirs: Files,
        local_services: bool,
    ) -> Result<Result<Files, String>, ApiError> {
        let mut base = real_files(entries.iter().cloned(), Location::Target);
        if local_services {
            hide_service_files(&mut base);
        }
        mine.remove("_link");
        let mut names: Vec<_> = mine
            .keys()
            .chain(theirs.keys().filter(|name| !mine.contains_key(*name)))
            .cloned()
            .collect();
        names.sort_unstable_by(|a, b| {
            a.as_str()
                .len()
                .cmp(&b.as_str().len())
                .then_with(|| a.cmp(b))
        });
        let mut files = BTreeMap::new();
        for name in names {
            let before = base.get(&name);
            let local = mine.remove(&name);
            let target = theirs.remove(&name);
            let chosen = if same(before, local.as_ref()) {
                target
            } else if same(before, target.as_ref()) || same(local.as_ref(), target.as_ref()) {
                local
            } else {
                let (Some(before), Some(local), Some(target)) = (before, local, target) else {
                    return Ok(Err(format!("conflict in file {name}")));
                };
                if name.as_str().ends_with(".obscpio") {
                    return Ok(Err(format!("conflict in file {name}")));
                }
                let Some(base_bytes) = self.load(&name, before).await? else {
                    return Ok(Err(too_large(&name)));
                };
                let Some(mine_bytes) = self.load(&name, &local).await? else {
                    return Ok(Err(too_large(&name)));
                };
                let Some(theirs_bytes) = self.load(&name, &target).await? else {
                    return Ok(Err(too_large(&name)));
                };
                let filename = name.clone();
                let result = self
                    .workspace
                    .compute(move || {
                        let data = link::merge_file(
                            filename.as_str(),
                            &base_bytes,
                            &mine_bytes,
                            &theirs_bytes,
                        )?;
                        patch::check_text(&data)?;
                        if data == mine_bytes {
                            Ok(Merged::Mine)
                        } else if data == theirs_bytes {
                            Ok(Merged::Theirs)
                        } else {
                            Ok::<_, String>(Merged::Changed(data))
                        }
                    })
                    .await?;
                match result {
                    Ok(Merged::Mine) => Some(local),
                    Ok(Merged::Theirs) => Some(target),
                    Ok(Merged::Changed(data)) => Some(self.write(&name, data).await?),
                    Err(error) => return Ok(Err(error)),
                }
            };
            if let Some(file) = chosen {
                files.insert(name, file);
            }
        }
        Ok(Ok(files))
    }
}

#[derive(Clone)]
enum SpecEdit {
    Add(Arc<AddPatch>),
    TopAdd(Arc<str>),
}

enum Merged {
    Mine,
    Theirs,
    Changed(Vec<u8>),
}

enum PatchError {
    Failed,
    IllegalName,
}

enum SectionEdit {
    Unchanged,
    Remove(FileName),
    Put(FileName, Vec<u8>),
}

fn too_large(name: &FileName) -> String {
    format!("file {name} exceeds the source link size limit")
}
