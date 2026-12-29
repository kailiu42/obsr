// SPDX-License-Identifier: GPL-2.0-or-later

//! Visit pinned tar-based packages inside the restricted project boot helper.

use std::io::{BufRead, Read};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_proto::builder::v1::{Nevra, RecipeFormat};

use super::{MAX_ENTRIES, WINDOW};
use crate::{
    core::arch::{parse_pkginfo, version_parts},
    runtime::{
        DebianVersion,
        archive::{ArchiveLimits, Expanded, TarFormat, visit_tar},
        debian_identity, open_boot_archive, visit_apk, visit_deb,
    },
};

const MAX_METADATA: u64 = 1024 * 1024;

/// Streams package members to a visitor, which must discard its output on error.
pub(crate) fn visit(
    format: RecipeFormat,
    input: impl BufRead,
    length: u64,
    limit: u64,
    nevra: &Nevra,
    mut visitor: impl FnMut(&[u8], u64, u32, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    let mut input = input.take(length);
    let mut limits = ArchiveLimits {
        bytes: limit,
        files: MAX_ENTRIES as u32,
    };
    let mut expanded = limit;
    match format {
        RecipeFormat::Debian => visit_deb(&mut input, WINDOW, |control, input| {
            let input = Expanded {
                input,
                remaining: &mut expanded,
            };
            if control {
                let mut found = false;
                visit_tar(
                    input,
                    TarFormat::Standard,
                    &mut limits,
                    |name, size, mode, data| {
                        if name == b"control" {
                            let text = declaration(&mut found, size, mode, data)?;
                            let (name, version, arch) = debian_identity(&text)?;
                            let version = DebianVersion::parse(&version)?;
                            identity(
                                nevra,
                                &name,
                                version.epoch,
                                version.upstream,
                                version.revision,
                                &arch,
                            )?;
                        }
                        Ok(())
                    },
                )?;
                ensure!(found, "missing Debian control file");
                Ok(())
            } else {
                visit_tar(input, TarFormat::Standard, &mut limits, &mut visitor)
            }
        })?,
        RecipeFormat::Arch => {
            let mut found = false;
            let input = Expanded {
                input: open_boot_archive(&mut input, WINDOW)?,
                remaining: &mut expanded,
            };
            visit_tar(
                input,
                TarFormat::Standard,
                &mut limits,
                |name, size, mode, data| {
                    if name != b".PKGINFO" {
                        return visitor(name, size, mode, data);
                    }
                    let text = declaration(&mut found, size, mode, data)?;
                    let info = parse_pkginfo(&text)?;
                    let (epoch, version, release) =
                        version_parts(&info.version).context("invalid Arch package version")?;
                    identity(nevra, &info.name, epoch, version, Some(release), &info.arch)?;
                    visitor(name, size, mode, &mut text.as_bytes())
                },
            )?;
            ensure!(found, "missing Arch .PKGINFO");
        }
        RecipeFormat::Alpine => {
            let info = visit_apk(&mut input, limit, limits, visitor)?;
            let (version, release) = info
                .pkgver
                .rsplit_once('-')
                .context("missing Alpine package release")?;
            identity(
                nevra,
                &info.pkgname,
                None,
                version,
                Some(release),
                &info.arch,
            )?;
        }
        _ => bail!("unsupported tar package format"),
    }
    ensure!(input.limit() == 0, "truncated package input");
    Ok(())
}

fn declaration(found: &mut bool, size: u64, mode: u32, input: &mut dyn Read) -> Result<String> {
    ensure!(!*found, "duplicate package identity file");
    ensure!(
        mode & libc::S_IFMT == libc::S_IFREG && (1..=MAX_METADATA).contains(&size),
        "invalid package identity file"
    );
    let mut text = String::new();
    input.read_to_string(&mut text)?;
    ensure!(text.len() as u64 == size, "truncated package identity file");
    *found = true;
    Ok(text)
}

fn identity(
    pin: &Nevra,
    name: &str,
    epoch: Option<&str>,
    version: &str,
    release: Option<&str>,
    arch: &str,
) -> Result<()> {
    ensure!(
        pin.name == name
            && pin.epoch.as_deref() == epoch
            && pin.version.as_deref() == Some(version)
            && pin.release.as_deref() == release
            && pin.arch.as_deref() == Some(arch),
        "native package identity does not match frozen dependency"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
