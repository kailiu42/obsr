// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use obsr_model::service::{MAX_SERVICE_BYTES, ServiceMode, ServicePlan, ServiceStep};
use obsr_model::xml::services::{Services, to_xml};

use super::archive::{self, ArchiveLimits};

const XML: &str = "_service";
const OBSINFO_BYTES: usize = 16 * 1024;
const MAX_MEMBERS: u32 = 250_000;

/// Check staged RPM sources before handing them to the upstream build hook.
///
/// Only call this on an attempt-private copy, not on a source cache. Writes a
/// canonical definition so the upstream XML reader only sees the steps and
/// arguments checked here. The upstream hook remains responsible for execution.
///
/// # Errors
/// Rejects unsafe or ambiguous inputs, malformed or over-budget archives, and
/// returns a cancellation or I/O error before the hook can run.
pub fn prepare_obs_build_services(
    sources: &Path,
    disk_bytes: u64,
    running: impl Fn() -> bool,
) -> Result<()> {
    let definition = definition(sources)?;
    let plan = definition
        .as_deref()
        .map_or_else(|| Ok(Vec::new()), parse)?;
    // obs-build extracts submitted .obscpio files before it opens _service.
    // Check those archives even when there was no submitted definition.
    if !plan.is_empty() || has_obscpio(sources)? {
        let files = effective_files(sources)?;
        let tree = tempfile::tempdir_in(sources.parent().context("missing attempt directory")?)?;
        let root = File::open(tree.path())?;
        let mut quota = ArchiveLimits {
            bytes: disk_bytes,
            files: MAX_MEMBERS,
        };
        for (name, path) in &files {
            ensure!(running(), "buildtime source preflight stopped");
            if !plan.is_empty() && default_obsinfo(name) {
                validate_obsinfo(path)?;
            } else if name.ends_with(".obscpio") {
                let input = BufReader::new(WhileRunning {
                    inner: File::open(path)?,
                    running: &running,
                });
                archive::validate_obscpio(input, &root, &mut quota)
                    .with_context(|| format!("validate buildtime archive {name}"))?;
            }
        }
        for entry in fs::read_dir(tree.path())? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().context("non-UTF-8 buildtime source root")?;
            let kind = entry.file_type()?;
            ensure!(
                effective_name(name) != XML
                    && !files.contains_key(name)
                    && (kind.is_dir()
                        || (kind.is_file() && (plan.is_empty() || name == ".gitignore"))),
                "unexpected buildtime archive root {name:?}"
            );
        }
        // Validate the directory used by an explicit subdir so the upstream
        // interpreter never follows a submitted symlink when selecting it.
        let mut names: BTreeSet<_> = files.keys().cloned().collect();
        for step in &plan {
            if step.name.as_str() == "tar" {
                for output in validate_tar_inputs(step, &files, tree.path())? {
                    ensure!(
                        names.insert(output.clone()),
                        "buildtime tar output collides with {output:?}"
                    );
                }
            } else {
                let extension = step
                    .params
                    .iter()
                    .find(|p| p.name == "compression")
                    .context("missing buildtime compression")?
                    .value
                    .as_str();
                let extension = if extension == "zstd" {
                    "zst"
                } else {
                    extension
                };
                // Upstream compares an existing target by unpacking it. Do
                // not let it unpack an unrelated submitted archive here.
                for name in names.iter().filter(|name| name.ends_with(".tar")) {
                    ensure!(
                        !names.contains(&format!("{name}.{extension}")),
                        "buildtime recompress target collides with {name}.{extension}"
                    );
                }
            }
        }
        tree.close()?;
    }
    let Some(definition) = definition else {
        return Ok(());
    };
    ensure!(running(), "buildtime source preflight stopped");
    let xml = to_xml(&ServicePlan::new(plan)?)?;
    let mut staged = tempfile::NamedTempFile::new_in(sources)?;
    staged.write_all(xml.as_bytes())?;
    // obs-build may copy the definition as the unprivileged build user.
    use std::os::unix::fs::PermissionsExt;
    staged
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    staged.persist(definition)?;
    Ok(())
}

fn has_obscpio(sources: &Path) -> Result<bool> {
    for entry in fs::read_dir(sources)? {
        let entry = entry?;
        if entry.file_name().as_encoded_bytes().ends_with(b".obscpio") {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn read_plan(sources: &Path) -> Result<Vec<ServiceStep>> {
    definition(sources)?.map_or_else(|| Ok(Vec::new()), |path| parse(&path))
}

fn effective_name(name: &str) -> &str {
    name.strip_prefix("_service:")
        .and_then(|value| value.rsplit_once(':').map(|(_, suffix)| suffix))
        .unwrap_or(name)
}

fn definition(sources: &Path) -> Result<Option<PathBuf>> {
    let mut found = None;
    for entry in fs::read_dir(sources)? {
        let entry = entry?;
        if entry.file_name().to_str().map(effective_name) != Some(XML) {
            continue;
        }
        ensure!(found.is_none(), "ambiguous buildtime _service inputs");
        ensure!(
            entry.file_type()?.is_file(),
            "buildtime _service is not a regular file"
        );
        found = Some(entry.path());
    }
    Ok(found)
}

pub(super) fn effective_files(sources: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(sources)? {
        let entry = entry?;
        let leaf = entry.file_name();
        let leaf = leaf.to_str().context("non-UTF-8 build source name")?;
        let name = effective_name(leaf);
        ensure!(
            !name.is_empty() && !matches!(name, "." | ".."),
            "invalid buildtime source name"
        );
        ensure!(
            entry.file_type()?.is_file(),
            "buildtime source is not a regular file"
        );
        ensure!(
            files.insert(name.to_owned(), entry.path()).is_none(),
            "duplicate effective buildtime source {name:?}"
        );
    }
    Ok(files)
}

fn parse(path: &Path) -> Result<Vec<ServiceStep>> {
    let xml = read_bounded(path, MAX_SERVICE_BYTES).context("read buildtime _service")?;
    let steps = Services::parse(&xml)
        .context("parse buildtime _service")?
        .into_plan()
        .into_steps();
    let mut plan = Vec::new();
    let mut made_tar = false;
    for step in steps
        .into_iter()
        .filter(|step| step.mode == ServiceMode::BuildTime)
    {
        let name = step.name.as_str();
        ensure!(
            matches!(name, "tar" | "recompress"),
            "unsupported buildtime service {name}"
        );
        for param in &step.params {
            // The upstream tools also interpret these arguments as filenames
            // and shell globs. Only pass their portable literal alphabet.
            ensure!(
                param
                    .value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-/+~^:%@,[]*?!".contains(&b)),
                "unsafe value for buildtime {name} parameter {}",
                param.name
            );
            if name == "recompress" && param.name == "file" {
                ensure!(
                    param.value.ends_with(".tar"),
                    "buildtime recompress requires a .tar pattern"
                );
            }
            if name == "recompress" && param.name == "compression" {
                ensure!(
                    matches!(param.value.as_str(), "gz" | "xz" | "zst" | "zstd"),
                    "unsupported buildtime recompress format"
                );
            }
            if name == "tar" && matches!(param.name.as_str(), "filename" | "version" | "obsinfo") {
                ensure!(
                    portable_component(&param.value),
                    "unsafe buildtime tar basename"
                );
            }
            if name == "tar" && param.name == "extension" {
                ensure!(param.value == "tar", "buildtime tar extension must be tar");
            }
        }
        if name == "recompress" {
            ensure!(made_tar, "buildtime recompress must follow tar");
        } else {
            made_tar = true;
        }
        plan.push(step);
    }
    Ok(plan)
}

struct ObsInfo {
    name: String,
    version: String,
}

pub(super) fn validate_obsinfo(path: &Path) -> Result<()> {
    obsinfo(path).map(|_| ())
}

pub(super) fn default_obsinfo(name: &str) -> bool {
    name.ends_with(".obsinfo") && !name.starts_with('.') && name != "_scmsync.obsinfo"
}

fn obsinfo(path: &Path) -> Result<ObsInfo> {
    let data = read_bounded(path, OBSINFO_BYTES).context("read buildtime .obsinfo")?;
    let text = std::str::from_utf8(&data)?;
    let mut name = None;
    let mut version = None;
    let mut mtime = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            bail!("malformed buildtime .obsinfo field");
        };
        let value = value.trim();
        match key {
            "name" if name.is_none() && portable_component(value) => name = Some(value.to_owned()),
            "version" if version.is_none() && (value.is_empty() || portable_component(value)) => {
                version = Some(value.to_owned());
            }
            "mtime" if mtime.is_none() && value.parse::<u32>().is_ok() => mtime = Some(()),
            "name" | "version" | "mtime" => bail!("invalid or duplicate buildtime .obsinfo {key}"),
            _ => {}
        }
    }
    ensure!(mtime.is_some(), "missing buildtime .obsinfo mtime");
    Ok(ObsInfo {
        name: name.context("missing buildtime .obsinfo name")?,
        version: version.context("missing buildtime .obsinfo version")?,
    })
}

pub(super) fn portable_component(value: &str) -> bool {
    value.len() <= 255
        && !value.is_empty()
        && !value.starts_with(['.', '-'])
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+~^-".contains(&b))
}

pub(super) fn validate_tar_inputs(
    step: &ServiceStep,
    files: &BTreeMap<String, PathBuf>,
    tree: &Path,
) -> Result<Vec<String>> {
    let param = |key| {
        step.params
            .iter()
            .find(|p| p.name == key)
            .map(|p| p.value.as_str())
    };
    let selected = param("obsinfo");
    let mut outputs = Vec::new();
    for (name, source) in files {
        if selected.map_or_else(|| default_obsinfo(name), |selected| name == selected) {
            let info = obsinfo(source)?;
            let base = param("filename").unwrap_or(&info.name);
            let version = param("version")
                .filter(|&v| v != "_auto_")
                .unwrap_or(&info.version);
            let versioned = if version.is_empty() || version == "_none_" {
                base.to_owned()
            } else {
                format!("{base}-{version}")
            };
            let version_dir = tree.join(&versioned);
            let dir = if version_dir.try_exists()? {
                version_dir
            } else {
                tree.join(base)
            };
            real_subdir(dir, param("subdir"))?;
            // tar derives the output name from clone_dir unless filename
            // is explicitly set. The tar alias does not append versionprefix.
            outputs.push(format!("{}.tar", param("filename").unwrap_or(&versioned)));
        }
    }
    ensure!(
        !outputs.is_empty(),
        "buildtime tar has no matching .obsinfo"
    );
    Ok(outputs)
}

fn real_subdir(mut dir: PathBuf, subdir: Option<&str>) -> Result<()> {
    ensure!(
        fs::symlink_metadata(&dir)?.is_dir(),
        "buildtime tar source is not a directory"
    );
    if let Some(subdir) = subdir {
        for part in subdir.split('/') {
            dir.push(part);
            ensure!(
                fs::symlink_metadata(&dir)?.is_dir(),
                "buildtime tar subdir is not a directory"
            );
        }
        check_subtree_links(&dir, 0)?;
    }
    Ok(())
}

fn check_subtree_links(directory: &Path, depth: usize) -> Result<()> {
    use std::path::Component;

    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            check_subtree_links(&entry.path(), depth + 1)?;
        } else if kind.is_symlink() {
            let mut level = depth;
            for component in fs::read_link(entry.path())?.components() {
                match component {
                    Component::Normal(_) => level += 1,
                    Component::CurDir => {}
                    Component::ParentDir if level != 0 => level -= 1,
                    _ => bail!("buildtime tar subdir has an escaping link"),
                }
            }
        }
    }
    Ok(())
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit as u64,
        "invalid bounded buildtime input"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "buildtime input byte limit exceeded");
    Ok(bytes)
}

struct WhileRunning<'a, R, F> {
    inner: R,
    running: &'a F,
}

impl<R: Read, F: Fn() -> bool> Read for WhileRunning<'_, R, F> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !(self.running)() {
            return Err(io::Error::other("buildtime archive preflight stopped"));
        }
        self.inner.read(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buildtime_handoff_keeps_only_authorized_ordered_steps() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("_service:source:_service");
        fs::write(
            &source,
            r#"<services>
                <service name="obs_scm" mode="manual"/>
                <service name="tar" mode="buildtime"/>
                <service name="recompress" mode="buildtime">
                    <param name="file">*.tar</param><param name="compression">zst</param>
                </service>
                <service name="unknown" mode="disabled"/>
            </services>"#,
        )?;
        let plan = read_plan(dir.path())?;
        assert!(
            plan.iter()
                .map(|step| step.name.as_str())
                .eq(["tar", "recompress"])
        );
        fs::write(dir.path().join("_service"), "<services/>")?;
        assert!(read_plan(dir.path()).is_err());
        Ok(())
    }

    #[test]
    fn buildtime_rejects_wrong_order_and_unapproved_program_or_arguments() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("_service");
        for (xml, reason) in [
            (
                r#"<service name="recompress" mode="buildtime"><param name="file">*.tar</param><param name="compression">zst</param></service><service name="tar" mode="buildtime"/>"#,
                "must follow tar",
            ),
            (
                r#"<service name="set_version" mode="buildtime"/>"#,
                "unsupported buildtime service",
            ),
            (
                r#"<service name="tar" mode="buildtime"><param name="subdir">../src</param></service>"#,
                "parse buildtime _service",
            ),
        ] {
            fs::write(&source, format!("<services>{xml}</services>"))?;
            let error = read_plan(dir.path()).expect_err("expected rejection");
            assert!(format!("{error:#}").contains(reason), "{error:#}");
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires the revision-pinned SLFO .obscpio files"]
    fn buildtime_accepts_real_slfo_obscpio_block_count() -> Result<()> {
        let samples = std::env::var_os("OBSR_BUILDTIME_SLFO_SAMPLES")
            .context("set OBSR_BUILDTIME_SLFO_SAMPLES to the verified source fixture directory")?;
        let samples = Path::new(&samples);
        for (name, revision, digest) in [
            (
                "dracut-059+suse.732.g39fc900f5",
                "62a46db073eac8b08c3bcdf0dd965e13",
                "71e4e2b85131c68d1c2fd362f33d1a74",
            ),
            (
                "pipewire-1.4.6",
                "fd17912db18f49b2d5e73e55f3971e14",
                "ee6f7accd745c271cd3eb81df7ce526f",
            ),
        ] {
            use md5::{Digest, Md5};
            let source = samples.join(format!("{name}.obscpio"));
            let mut hash = Md5::new();
            let mut file = File::open(&source)?;
            let mut buffer = [0; 32 * 1024];
            loop {
                let size = file.read(&mut buffer)?;
                if size == 0 {
                    break;
                }
                hash.update(&buffer[..size]);
            }
            ensure!(
                hex::encode(hash.finalize()) == digest,
                "sample does not match SLFO revision {revision}"
            );
            let dest = tempfile::tempdir()?;
            archive::validate_obscpio(
                BufReader::new(File::open(source)?),
                &File::open(dest.path())?,
                &mut ArchiveLimits {
                    bytes: 64 * 1024 * 1024,
                    files: MAX_MEMBERS,
                },
            )?;
            assert!(dest.path().join(name).is_dir());
        }
        Ok(())
    }
}
