// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::BufReader;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_model::service::ServiceStep;
use obsr_proto::builder::v1::Outcome;
use rustix::fs::{AtFlags, CWD, Gid, RenameFlags, Uid, chown, chownat, renameat_with};

use super::{Context, Interruptible, RPM_SOURCES, WorkerControl, checked, checked_path, chroot};
use crate::runtime::archive::{ArchiveLimits, extract_obscpio};
use crate::runtime::buildtime::{
    default_obsinfo, effective_files, portable_component, read_plan, validate_obsinfo,
    validate_tar_inputs,
};
use crate::runtime::{BUILD_GID, BUILD_UID};

const TAR: &str = "/usr/lib/obs/service/tar";
const RECOMPRESS: &str = "/usr/lib/obs/service/recompress";
const MAX_FILES: u32 = 250_000;
// Only the fixed program and working directory are used by the trampoline;
// the XML parameters are opaque arguments to that program.
const IN_DIRECTORY: &str = "CDPATH=; cd \"$1\" || exit; shift; exec \"$@\"";

pub(super) fn run(context: &mut Context<'_>) -> Result<()> {
    let root = context.root;
    let sources = checked_path(root, Path::new(RPM_SOURCES))?;
    let plan = read_plan(&sources).inspect_err(|_| {
        context.report.outcome = Outcome::RecipeFailure as i32;
    })?;
    if plan.is_empty() {
        return Ok(());
    }
    require_tool(root, TAR)?;
    if plan.iter().any(|step| step.name.as_str() == "recompress") {
        require_tool(root, RECOMPRESS)?;
    }

    let inputs = effective_files(&sources).inspect_err(|_| {
        context.report.outcome = Outcome::RecipeFailure as i32;
    })?;
    let scratch = tempfile::Builder::new()
        .prefix(".obsr-services-")
        .tempdir_in(root)?;
    let scratch_path = scratch.path();
    fs::set_permissions(scratch_path, fs::Permissions::from_mode(0o711))?;
    let tree = scratch_path.join("tree");
    let products = scratch_path.join("products");
    user_dir(&tree)?;
    user_dir(&products)?;
    let disk_bytes = context.spec.budget().disk_bytes;
    context.with_heartbeat(|control| prepare(&inputs, &plan, &tree, disk_bytes, control))?;

    let mut quota = ArchiveLimits {
        bytes: disk_bytes,
        files: MAX_FILES,
    };
    for step in &plan {
        match step.name.as_str() {
            "tar" => run_tar(
                context,
                step,
                scratch_path,
                &tree,
                &products,
                &inputs,
                &mut quota,
            )?,
            "recompress" => {
                run_recompress(context, step, scratch_path, &products, &inputs, &mut quota)?;
            }
            _ => bail!("unsupported native buildtime service"),
        }
    }

    // Recompress removed its inputs unless keep=enable. Only the surviving
    // products are visible to the recipe, never the extracted repository.
    for entry in fs::read_dir(&products)? {
        context.check_running()?;
        context.heartbeat()?;
        let entry = entry?;
        let (name, _) = product(&entry)?;
        move_product(&entry.path(), &sources.join(&name))?;
    }
    scratch.close()?;
    Ok(())
}

fn run_tar(
    context: &mut Context<'_>,
    step: &ServiceStep,
    scratch: &Path,
    tree: &Path,
    products: &Path,
    inputs: &BTreeMap<String, PathBuf>,
    quota: &mut ArchiveLimits,
) -> Result<()> {
    let expected = context
        .with_heartbeat(|_| validate_tar_inputs(step, inputs, tree))
        .inspect_err(|_| {
            context.report.outcome = Outcome::RecipeFailure as i32;
        })?;
    // A private output directory per .obsinfo lets us detect even
    // collisions between different inputs to the same tar step.
    let selected = inputs.keys().filter(|name| tar_selects(step, name));
    for (name, expected) in selected.zip(expected) {
        let output = user_tempdir(scratch)?;
        invoke(context, TAR, tree, output.path(), step, Some(name))?;
        let count = collect(context, output.path(), products, inputs, quota, |name| {
            name == expected.as_str()
        })?;
        ensure!(
            count == 1,
            "buildtime tar did not produce its expected archive"
        );
        output.close()?;
    }
    Ok(())
}

fn run_recompress(
    context: &mut Context<'_>,
    step: &ServiceStep,
    scratch: &Path,
    products: &Path,
    inputs: &BTreeMap<String, PathBuf>,
    quota: &mut ArchiveLimits,
) -> Result<()> {
    let work = user_tempdir(scratch)?;
    let output = user_tempdir(scratch)?;
    // Upstream recompress may extract and compare an existing compressed
    // target found in its working directory. It only receives our raw tars.
    for entry in fs::read_dir(products)? {
        context.check_running()?;
        context.heartbeat()?;
        let entry = entry?;
        let name = entry.file_name();
        if Path::new(&name).extension().is_some_and(|ext| ext == "tar") {
            move_product(&entry.path(), &work.path().join(name))?;
        }
    }
    invoke(context, RECOMPRESS, work.path(), output.path(), step, None)?;
    let compression = parameter(step, "compression").context("missing compression")?;
    let extension = if compression == "zstd" {
        "zst"
    } else {
        compression
    };
    let suffix = format!(".tar.{extension}");
    let count = collect(context, output.path(), products, inputs, quota, |name| {
        name.ends_with(&suffix)
    })?;
    ensure!(count > 0, "buildtime recompress produced no archives");
    for entry in fs::read_dir(work.path())? {
        context.check_running()?;
        context.heartbeat()?;
        let entry = entry?;
        let (name, _) = product(&entry)?;
        ensure!(
            name.ends_with(".tar"),
            "unexpected buildtime recompress input {name}"
        );
        move_product(&entry.path(), &products.join(name))?;
    }
    output.close()?;
    work.close()?;
    Ok(())
}

fn prepare(
    inputs: &BTreeMap<String, PathBuf>,
    plan: &[ServiceStep],
    tree: &Path,
    disk_bytes: u64,
    control: &WorkerControl<'_>,
) -> Result<()> {
    let root = File::open(tree)?;
    let mut quota = ArchiveLimits {
        bytes: disk_bytes,
        files: MAX_FILES,
    };
    for (name, path) in inputs {
        control.check_running()?;
        if name.ends_with(".obscpio") {
            let input = BufReader::new(Interruptible {
                inner: File::open(path)?,
                control,
            });
            extract_obscpio(input, &root, &mut quota)
                .with_context(|| format!("extract buildtime archive {name}"))?;
        }
    }
    for entry in fs::read_dir(tree)? {
        control.check_running()?;
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().context("non-UTF-8 buildtime source root")?;
        let kind = entry.file_type()?;
        ensure!(
            !inputs.contains_key(name)
                && (kind.is_dir() || (name == ".gitignore" && kind.is_file())),
            "unexpected buildtime archive root {name:?}"
        );
    }
    hand_over_tree(tree, control)?;
    let mut staged = BTreeSet::new();
    for step in plan.iter().filter(|step| step.name.as_str() == "tar") {
        for (name, input) in inputs.iter().filter(|(name, _)| tar_selects(step, name)) {
            control.check_running()?;
            if staged.insert(name) {
                validate_obsinfo(input)?;
                let mut output = File::create_new(tree.join(name))?;
                std::io::copy(&mut File::open(input)?, &mut output)?;
            }
        }
    }
    Ok(())
}

fn hand_over_tree(tree: &Path, control: &WorkerControl<'_>) -> Result<()> {
    // Retain the original modes, including owner-only permissions, for tar.
    let mut directories = vec![tree.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory)? {
            control.check_running()?;
            let entry = entry?;
            let path = entry.path();
            chownat(
                CWD,
                &path,
                Some(Uid::from_raw(BUILD_UID)),
                Some(Gid::from_raw(BUILD_GID)),
                AtFlags::SYMLINK_NOFOLLOW,
            )?;
            if entry.file_type()?.is_dir() {
                directories.push(path);
            }
        }
    }
    Ok(())
}

fn parameter<'a>(step: &'a ServiceStep, key: &str) -> Option<&'a str> {
    step.params
        .iter()
        .find(|param| param.name == key)
        .map(|param| param.value.as_str())
}

fn tar_selects(step: &ServiceStep, name: &str) -> bool {
    parameter(step, "obsinfo").map_or_else(|| default_obsinfo(name), |selected| selected == name)
}

fn require_tool(root: &Path, tool: &str) -> Result<()> {
    let relative = Path::new(tool.trim_start_matches('/'));
    let check = || -> Result<()> {
        let directory = checked_path(
            root,
            relative.parent().context("missing service directory")?,
        )?;
        let mut path = directory.join(relative.file_name().context("missing service name")?);
        let mut metadata = fs::symlink_metadata(&path)?;
        if tool == TAR && metadata.is_symlink() {
            // The upstream tar package installs this particular relative link.
            ensure!(
                fs::read_link(&path)? == Path::new("tar_scm"),
                "unexpected tar service link"
            );
            path = directory.join("tar_scm");
            metadata = fs::symlink_metadata(&path)?;
        }
        ensure!(
            metadata.is_file() && metadata.mode() & 0o111 != 0,
            "service tool is not an executable regular file"
        );
        Ok(())
    };
    check().with_context(|| format!("missing build-time service tool {tool}"))
}

fn user_dir(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    chown(
        path,
        Some(Uid::from_raw(BUILD_UID)),
        Some(Gid::from_raw(BUILD_GID)),
    )?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn user_tempdir(scratch: &Path) -> Result<tempfile::TempDir> {
    let output = tempfile::tempdir_in(scratch)?;
    chown(
        output.path(),
        Some(Uid::from_raw(BUILD_UID)),
        Some(Gid::from_raw(BUILD_GID)),
    )?;
    Ok(output)
}

fn invoke(
    context: &mut Context<'_>,
    tool: &str,
    cwd: &Path,
    output: &Path,
    step: &ServiceStep,
    obsinfo: Option<&str>,
) -> Result<()> {
    let root = context.root;
    let cwd = Path::new("/").join(cwd.strip_prefix(root)?);
    let output = Path::new("/").join(output.strip_prefix(root)?);
    let mut command = chroot(root, "/bin/sh", true);
    command
        .args(["-c", IN_DIRECTORY, "obsr-buildtime"])
        .arg(cwd)
        .arg(tool);
    for param in &step.params {
        if param.name != "obsinfo" {
            command.arg(format!("--{}", param.name)).arg(&param.value);
        }
    }
    if let Some(name) = obsinfo {
        command.arg(format!("--obsinfo={name}"));
    }
    command.arg("--outdir").arg(output);
    checked(context, &mut command, tool)
}

fn collect(
    context: &mut Context<'_>,
    output: &Path,
    products: &Path,
    inputs: &BTreeMap<String, PathBuf>,
    quota: &mut ArchiveLimits,
    expected: impl Fn(&str) -> bool,
) -> Result<u32> {
    let before = quota.files;
    for entry in fs::read_dir(output)? {
        context.check_running()?;
        context.heartbeat()?;
        let entry = entry?;
        let (name, size) = product(&entry)?;
        ensure!(expected(&name), "unexpected buildtime archive: {name}");
        ensure!(
            !inputs.contains_key(&name),
            "buildtime output conflicts with source {name}"
        );
        quota.bytes = quota
            .bytes
            .checked_sub(size)
            .context("buildtime output byte limit exceeded")?;
        quota.files = quota
            .files
            .checked_sub(1)
            .context("buildtime output file limit exceeded")?;
        move_product(&entry.path(), &products.join(&name))?;
    }
    Ok(before - quota.files)
}

fn product(entry: &fs::DirEntry) -> Result<(String, u64)> {
    let name = entry
        .file_name()
        .into_string()
        .map_err(|_| anyhow::anyhow!("non-UTF-8 buildtime output"))?;
    let metadata = entry.metadata()?;
    ensure!(
        portable_component(&name)
            && metadata.is_file()
            && metadata.nlink() == 1
            && metadata.len() > 0,
        "invalid buildtime output {name:?}"
    );
    Ok((name, metadata.len()))
}

fn move_product(source: &Path, destination: &Path) -> Result<()> {
    renameat_with(CWD, source, CWD, destination, RenameFlags::NOREPLACE)
        .with_context(|| format!("publish buildtime archive {}", destination.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_archive_is_not_replaced() -> Result<()> {
        let work = tempfile::tempdir()?;
        let from = work.path().join("generated.tar");
        let to = work.path().join("submitted.tar");
        fs::write(&from, b"generated")?;
        fs::write(&to, b"submitted")?;
        assert!(move_product(&from, &to).is_err());
        assert_eq!(fs::read(&to)?, b"submitted");
        assert_eq!(fs::read(&from)?, b"generated");
        Ok(())
    }

    #[test]
    fn generated_symlink_is_not_a_product() -> Result<()> {
        let work = tempfile::tempdir()?;
        let target = tempfile::NamedTempFile::new()?;
        fs::write(target.path(), b"outside")?;
        std::os::unix::fs::symlink(target.path(), work.path().join("archive.tar"))?;
        let entry = fs::read_dir(work.path())?
            .next()
            .context("missing fixture")??;
        assert!(product(&entry).is_err());
        Ok(())
    }
}
