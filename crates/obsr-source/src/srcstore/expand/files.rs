use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use axum::http::StatusCode;
use futures_util::StreamExt as _;
use obsr_db::source::revisions::{PseudoEntry, TreeEntry};
use obsr_filestore::ObjectInfo;
use obsr_model::types::{FileName, Md5, PackageName, Sha256};
use obsr_model::xml::link::{AddPatch, LinkPatch};
use obsr_storage_client::server::response::ApiError;
use sha2::{Digest as _, Sha256 as Sha256Hasher};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::super::routes::{blob_path, lower_hex, package_dir, store_error};
use super::{Expanded, SrcstoreState, Step, corrupt_tree};
use crate::link::{self, patch, patchspec, spec};

pub(super) const MAX_TEXT_BYTES: u64 = patch::MAX_BYTES as u64;

static WORKSPACES: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    Arc::new(Semaphore::new(threads))
});

// Hold one permit across both CPU and I/O for a worktree. The spawned closure
// also retains the permit so cancellation cannot admit extra CPU jobs.
pub(super) struct Workspace(Arc<OwnedSemaphorePermit>);

impl Workspace {
    pub(super) async fn acquire() -> Self {
        Self(Arc::new(
            WORKSPACES
                .clone()
                .acquire_owned()
                .await
                .expect("source link semaphore is never closed"),
        ))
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
    package: &PackageName,
    entry: &TreeEntry,
    limit: u64,
    workspace: &Workspace,
) -> Result<Option<Vec<u8>>, ApiError> {
    let TreeEntry::File {
        name,
        md5,
        sha256,
        size,
    } = entry
    else {
        return Err(corrupt_tree("expected a file in source tree"));
    };
    read(
        state,
        package,
        BlobRef {
            name,
            md5,
            sha256,
            size: *size,
        },
        limit,
        workspace,
    )
    .await
}

struct BlobRef<'a> {
    name: &'a FileName,
    md5: &'a Md5,
    sha256: &'a Sha256,
    size: u64,
}

async fn read(
    state: &SrcstoreState,
    package: &PackageName,
    blob: BlobRef<'_>,
    limit: u64,
    workspace: &Workspace,
) -> Result<Option<Vec<u8>>, ApiError> {
    let BlobRef {
        name,
        md5,
        sha256,
        size,
    } = blob;
    if size > limit {
        return Ok(None);
    }
    let path = blob_path(package, md5, name)?;
    let reader = state.volume().open_object(&path).await.map_err(|error| {
        corrupt_tree(format_args!(
            "could not open registered source blob: {error}"
        ))
    })?;
    if reader.len() != size {
        return Err(corrupt_tree("stored source blob has a different length"));
    }
    let mut stream = reader.range(0, size).await.map_err(store_error)?;
    let size = usize::try_from(size).expect("bounded source read length fits usize");
    let mut data = Vec::with_capacity(size);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk
            .map_err(|error| corrupt_tree(format_args!("could not read source blob: {error}")))?;
        data.extend_from_slice(&chunk);
    }
    if data.len() != size {
        return Err(corrupt_tree(
            "registered source blob was truncated during read",
        ));
    }
    let checksum = hex_bytes::<32>(sha256.as_str());
    let data = workspace
        .compute(move || {
            (<[u8; 32]>::from(Sha256Hasher::digest(&data)) == checksum).then_some(data)
        })
        .await?
        .ok_or_else(|| corrupt_tree("stored source blob has a different SHA-256"))?;
    Ok(Some(data))
}

pub(super) async fn write_blob(
    state: &SrcstoreState,
    package: &PackageName,
    name: FileName,
    data: Vec<u8>,
) -> Result<TreeEntry, ApiError> {
    let file = write_file(state, package, &name, data).await?;
    Ok(file.entry(name))
}

async fn write_file(
    state: &SrcstoreState,
    package: &PackageName,
    name: &FileName,
    data: Vec<u8>,
) -> Result<File, ApiError> {
    let mut writer = state.volume().writer().await.map_err(store_error)?;
    writer.write_bytes(data.into()).await.map_err(store_error)?;
    let info = writer.info();
    writer
        .commit_content_addressed(&package_dir(package)?, name.as_str())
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

    fn info(&self) -> ObjectInfo {
        ObjectInfo {
            md5: hex_bytes(self.md5.as_str()),
            sha256: hex_bytes(self.sha256.as_str()),
            size: self.size,
        }
    }
}

fn hex_bytes<const N: usize>(checksum: &str) -> [u8; N] {
    std::array::from_fn(|i| {
        u8::from_str_radix(&checksum[2 * i..2 * i + 2], 16).expect("digest type validates hex")
    })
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
type Pseudos = BTreeMap<&'static str, TreeEntry>;

fn split(entries: impl IntoIterator<Item = TreeEntry>, location: Location) -> (Files, Pseudos) {
    let mut files = BTreeMap::new();
    let mut pseudos = BTreeMap::new();
    for entry in entries {
        match entry {
            TreeEntry::File {
                name,
                md5,
                sha256,
                size,
            } => {
                files.insert(
                    name,
                    File {
                        location,
                        md5,
                        sha256,
                        size,
                    },
                );
            }
            TreeEntry::Pseudo { kind, .. }
                if !matches!(kind, PseudoEntry::Link | PseudoEntry::Local) =>
            {
                pseudos.insert(kind.as_str(), entry);
            }
            _ => {}
        }
    }
    (files, pseudos)
}

pub(super) async fn apply(
    state: &SrcstoreState,
    step: &Step,
    target_package: &PackageName,
    target_entries: Vec<TreeEntry>,
) -> Result<Expanded, ApiError> {
    let workspace = Workspace::acquire().await;
    let cx = Worktree {
        state,
        workspace,
        local: &step.local.package,
        target: target_package,
    };
    let (mut local, local_pseudos) = split(step.local.entries.iter().cloned(), Location::Local);
    let (mut target, mut pseudos) = split(target_entries, Location::Target);
    let local_services = local
        .keys()
        .any(|name| name.as_str().starts_with("_service"));
    if local_services {
        hide_service_files(&mut target);
    }
    pseudos.extend(local_pseudos);

    let result = if let Some(base) = &step.branch_base {
        cx.branch(base, local, target, local_services).await?
    } else {
        local.remove("_link");
        cx.overlay(&step.spec, local, target).await?
    };
    match result {
        Ok(files) => cx.materialize(files, pseudos).await.map(Ok),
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
    local: &'a PackageName,
    target: &'a PackageName,
}

impl Worktree<'_> {
    async fn materialize(self, files: Files, pseudos: Pseudos) -> Result<Vec<TreeEntry>, ApiError> {
        let mut entries = Vec::with_capacity(files.len() + pseudos.len() + 2);
        let cross_package = self.local != self.target;
        let dirs = if cross_package && files.values().any(|file| file.location == Location::Target)
        {
            Some((package_dir(self.target)?, package_dir(self.local)?))
        } else {
            None
        };
        for (name, file) in files {
            if let Some((source, destination)) = &dirs
                && file.location == Location::Target
            {
                self.state
                    .volume()
                    .link_content_addressed(source, destination, name.as_str(), file.info())
                    .await
                    .map_err(store_error)?;
            }
            entries.push(file.entry(name));
        }
        entries.extend(pseudos.into_values());
        Ok(entries)
    }

    async fn load(&self, name: &FileName, file: &File) -> Result<Option<Vec<u8>>, ApiError> {
        let package = match file.location {
            Location::Local => self.local,
            Location::Target => self.target,
        };
        read(
            self.state,
            package,
            BlobRef {
                name,
                md5: &file.md5,
                sha256: &file.sha256,
                size: file.size,
            },
            MAX_TEXT_BYTES,
            &self.workspace,
        )
        .await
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
        let (mut base, _) = split(entries.iter().cloned(), Location::Target);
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
