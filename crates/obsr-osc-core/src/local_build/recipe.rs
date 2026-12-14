//! Local recipe selection and buildinfo upload bodies.

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write as _};
use std::path::{Path, PathBuf};

use obsr_model::types::FileName;
use thiserror::Error;

// The scheduler's maximum buildinfo upload, including any archive overhead.
const MAX_UPLOAD: usize = 16 * 1024 * 1024;
const MAX_MEMBERS: usize = 1024;
const MAX_BASENAME: usize = 255;

const MAGIC: &[u8] = b"070701";
const HEADER_LEN: usize = 110;
const FILE_SIZE_OFFSET: usize = 54;
const BLOCK: usize = 512;
const TRAILER: &str = "TRAILER!!!";
const TRAILER_LEN: usize = (HEADER_LEN + TRAILER.len() + 1).next_multiple_of(4);

/// A local recipe cannot be selected or uploaded.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RecipeError {
    /// The path is not an RPM spec recipe.
    #[error("unsupported build recipe '{0}' (only .spec is supported)")]
    Unsupported(PathBuf),
    /// More than one recipe matches the requested package and repository.
    #[error("multiple build recipes found: {0}; specify a recipe explicitly")]
    Ambiguous(String),
    /// A recipe or sidecar could not be read.
    #[error("cannot read '{path}': {source}")]
    Io {
        /// Path that could not be read.
        path: PathBuf,
        /// The filesystem error.
        source: io::Error,
    },
    /// A path to upload is not a regular file.
    #[error("'{0}' is not a regular file")]
    NotRegular(PathBuf),
    /// The spec has no contents.
    #[error("build recipe '{0}' is empty")]
    Empty(PathBuf),
    /// A basename cannot be accepted as a newc member by the server.
    #[error("invalid buildinfo archive member name: '{0}'")]
    InvalidName(PathBuf),
    /// The coordinates would introduce path separators into a sidecar name.
    #[error("invalid build target for a _buildenv filename")]
    InvalidTarget,
    /// The archive would exceed the server's entry count limit.
    #[error("buildinfo archive has more than {MAX_MEMBERS} files")]
    TooManyMembers,
    /// The final request body would exceed the server's upload limit.
    #[error("buildinfo upload exceeds 16 MiB")]
    TooLarge,
}

/// Recognize upstream recipe names, including types the scheduler does not yet upload.
#[must_use]
pub fn is_recipe(path: &Path) -> bool {
    let Some(name) = path.file_name().map(std::ffi::OsStr::as_encoded_bytes) else {
        return false;
    };
    matches!(
        name,
        b"appimage.yml"
            | b"PKGBUILD"
            | b"build.collax"
            | b"Containerfile"
            | b"Dockerfile"
            | b"fissile.yml"
            | b"Chart.yaml"
            | b"_preinstallimage"
            | b"simpleimage"
            | b"snapcraft.yaml"
    ) || [b"Containerfile.".as_slice(), b"Dockerfile.", b"mkosi."]
        .iter()
        .any(|prefix| name.starts_with(prefix))
        || [
            b".spec".as_slice(),
            b".dsc",
            b".kiwi",
            b".livebuild",
            b".productcompose",
            b"flatpak.yaml",
            b"flatpak.yml",
            b"flatpak.json",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

/// Select an RPM spec, preferring `<package>-<repository>.spec` to `<package>.spec`.
///
/// Returns `None` only when no local recipe exists. Use the flavor as `package` when
/// building a multibuild flavor.
///
/// # Errors
///
/// Returns an error when the directory cannot be read, recipe selection is ambiguous,
/// or the only local recipes are unsupported.
pub fn select(
    directory: &Path,
    package: &str,
    repository: &str,
) -> Result<Option<PathBuf>, RecipeError> {
    let mut specs = Vec::new();
    let mut unsupported: Option<PathBuf> = None;
    for entry in fs::read_dir(directory).map_err(|source| io_error(directory, source))? {
        let entry = entry.map_err(|source| io_error(directory, source))?;
        let name = entry.file_name();
        if !is_recipe(Path::new(&name)) {
            continue;
        }
        let path = entry.path();
        if !fs::metadata(&path)
            .map_err(|source| io_error(&path, source))?
            .is_file()
        {
            continue;
        }
        if is_spec(&path) {
            specs.push(path);
        } else if unsupported.as_ref().is_none_or(|first| &path < first) {
            unsupported = Some(path);
        }
    }
    if specs.len() > 1 {
        let repo_spec = format!("{package}-{repository}.spec");
        let package_spec = format!("{package}.spec");
        for name in [repo_spec, package_spec] {
            if let Some(index) = specs
                .iter()
                .position(|path| path.file_name() == Some(std::ffi::OsStr::new(&name)))
            {
                return Ok(Some(specs.swap_remove(index)));
            }
        }
        specs.sort_unstable();
        let names = specs
            .iter()
            .filter_map(|path| path.file_name())
            .map(|name| name.to_string_lossy())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(RecipeError::Ambiguous(names));
    }
    match specs.pop() {
        Some(path) => Ok(Some(path)),
        None => unsupported.map_or(Ok(None), |path| Err(RecipeError::Unsupported(path))),
    }
}

/// Find the `_buildenv` override for a repository and architecture.
///
/// # Errors
///
/// Returns invalid coordinates or an error inspecting the potential file.
pub fn target_buildenv(
    path: &Path,
    repository: &str,
    arch: &str,
) -> Result<Option<PathBuf>, RecipeError> {
    if repository.contains(['/', '\\']) || arch.contains(['/', '\\']) {
        return Err(RecipeError::InvalidTarget);
    }
    let path = directory(path).join(format!("_buildenv.{repository}.{arch}"));
    Ok(optional_file(&path)?.then_some(path))
}

/// Read an RPM spec as plain bytes or package it with its sidecars in a newc archive.
///
/// Includes sibling `*.inc` and `_service` files and the chosen `_buildenv` (or
/// the unqualified `_buildenv` if no override was supplied).
///
/// # Errors
///
/// Returns invalid recipe, filesystem, filename, and upload size errors.
pub fn upload(path: &Path, buildenv_override: Option<&Path>) -> Result<Vec<u8>, RecipeError> {
    if !is_spec(path) {
        return Err(RecipeError::Unsupported(path.to_owned()));
    }
    let dir = directory(path);
    let mut includes = Vec::new();
    for entry in fs::read_dir(dir).map_err(|source| io_error(dir, source))? {
        let entry = entry.map_err(|source| io_error(dir, source))?;
        let name = entry.file_name();
        let name = name.as_encoded_bytes();
        if name.ends_with(b".inc") && !name.starts_with(b".") {
            let path = entry.path();
            if fs::metadata(&path)
                .map_err(|source| io_error(&path, source))?
                .is_file()
            {
                includes.push(path);
            }
        }
    }
    let default_buildenv = dir.join("_buildenv");
    let buildenv = match buildenv_override {
        Some(path) => Some(path),
        None => optional_file(&default_buildenv)?.then_some(default_buildenv.as_path()),
    };
    let service_path = dir.join("_service");
    let service = optional_file(&service_path)?.then_some(service_path.as_path());
    let member_count =
        1 + includes.len() + usize::from(buildenv.is_some()) + usize::from(service.is_some());
    if member_count > MAX_MEMBERS {
        return Err(RecipeError::TooManyMembers);
    }

    let mut body = Vec::new();
    if member_count == 1 {
        if append_file(&mut body, path, MAX_UPLOAD)? == 0 {
            return Err(RecipeError::Empty(path.to_owned()));
        }
        return Ok(body);
    }

    // Older OBS servers identify the recipe by its position, not its filename.
    if append_member(&mut body, member_name(path)?.as_str(), path)? == 0 {
        return Err(RecipeError::Empty(path.to_owned()));
    }
    includes.sort_unstable();
    for path in &includes {
        append_member(&mut body, member_name(path)?.as_str(), path)?;
    }
    if let Some(path) = buildenv {
        append_member(&mut body, "buildenv", path)?;
    }
    if let Some(path) = service {
        append_member(&mut body, "_service", path)?;
    }
    append_header(&mut body, TRAILER);
    body.resize(body.len().next_multiple_of(BLOCK), 0);
    Ok(body)
}

fn is_spec(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name.as_encoded_bytes().ends_with(b".spec"))
}

fn directory(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn optional_file(path: &Path) -> Result<bool, RecipeError> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(source) => Err(io_error(path, source)),
    }
}

fn io_error(path: &Path, source: io::Error) -> RecipeError {
    RecipeError::Io {
        path: path.to_owned(),
        source,
    }
}

fn member_name(path: &Path) -> Result<FileName, RecipeError> {
    path.file_name()
        .and_then(std::ffi::OsStr::to_str)
        .filter(|name| name.len() <= MAX_BASENAME)
        .and_then(|name| name.parse().ok())
        .ok_or_else(|| RecipeError::InvalidName(path.to_owned()))
}

fn append_file(body: &mut Vec<u8>, path: &Path, limit: usize) -> Result<usize, RecipeError> {
    let metadata = fs::metadata(path).map_err(|source| io_error(path, source))?;
    if !metadata.is_file() {
        return Err(RecipeError::NotRegular(path.to_owned()));
    }
    if metadata.len() > limit as u64 {
        return Err(RecipeError::TooLarge);
    }
    let file = File::open(path).map_err(|source| io_error(path, source))?;
    let size = file
        .take(limit as u64 + 1)
        .read_to_end(body)
        .map_err(|source| io_error(path, source))?;
    if size > limit {
        return Err(RecipeError::TooLarge);
    }
    Ok(size)
}

fn append_member(body: &mut Vec<u8>, name: &str, path: &Path) -> Result<usize, RecipeError> {
    let start = body.len();
    // Both the limit and trailer length are four-byte aligned, leaving space for
    // data padding as well as the archive's final 512-byte block padding.
    let header_len = (HEADER_LEN + name.len() + 1).next_multiple_of(4);
    let limit = (MAX_UPLOAD - TRAILER_LEN)
        .checked_sub(start + header_len)
        .ok_or(RecipeError::TooLarge)?;
    append_header(body, name);
    let size = append_file(body, path, limit)?;
    let size_at = start + FILE_SIZE_OFFSET;
    write!(&mut body[size_at..size_at + 8], "{size:08X}")
        .expect("bounded member size fits in an eight-character newc field");
    body.resize(body.len().next_multiple_of(4), 0);
    Ok(size)
}

fn append_header(body: &mut Vec<u8>, name: &str) {
    // newc fields: inode, mode, uid, gid, nlink, mtime, filesize, device
    // major/minor, rdevice major/minor, namesize (including NUL), and check.
    let fields = [0, 0o100644, 0, 0, 0, 0, 0, 0, 0, 0, 0, name.len() + 1, 0];
    body.extend_from_slice(MAGIC);
    for field in fields {
        write!(body, "{field:08X}").expect("writing to a vector cannot fail");
    }
    body.extend_from_slice(name.as_bytes());
    body.resize((body.len() + 1).next_multiple_of(4), 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipe_selection_prefers_precise_variants_and_reports_ambiguity() {
        let dir = tempfile::tempdir().expect("create checkout");
        let root = dir.path();
        for name in ["other.spec", "flavor.spec", "flavor-repo.spec", "pkg.dsc"] {
            fs::write(root.join(name), "contents").expect("write recipe");
        }
        for (repo, expected) in [("repo", "flavor-repo.spec"), ("elsewhere", "flavor.spec")] {
            assert_eq!(
                select(root, "flavor", repo).expect("select spec"),
                Some(root.join(expected))
            );
        }
        assert!(matches!(
            select(root, "pkg", "repo"),
            Err(RecipeError::Ambiguous(names)) if names == "flavor-repo.spec, flavor.spec, other.spec"
        ));
    }

    #[test]
    fn upload_rejects_archive_overhead_above_the_size_limit() {
        let dir = tempfile::tempdir().expect("create checkout");
        let spec = dir.path().join("pkg.spec");
        File::create(&spec)
            .expect("create sparse spec")
            .set_len(MAX_UPLOAD as u64)
            .expect("set sparse spec length");
        fs::write(dir.path().join("macros.inc"), "include").expect("write sidecar");
        assert!(matches!(upload(&spec, None), Err(RecipeError::TooLarge)));
    }

    #[test]
    fn target_buildenv_prefers_only_the_matching_sidecar() {
        let dir = tempfile::tempdir().expect("create checkout");
        let spec = dir.path().join("pkg.spec");
        let buildenv = dir.path().join("_buildenv.repo.x86_64");
        fs::write(&buildenv, "selected").expect("write sidecar");
        assert_eq!(
            target_buildenv(&spec, "repo", "x86_64").expect("find override"),
            Some(buildenv)
        );
        assert_eq!(
            target_buildenv(&spec, "repo", "aarch64").expect("find override"),
            None
        );
    }
}
