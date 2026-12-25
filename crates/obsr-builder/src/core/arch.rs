// SPDX-License-Identifier: GPL-2.0-or-later

//! Validation of Arch package metadata independent of the archive decoder.

use anyhow::{Context as _, Result, ensure};

#[derive(Debug)]
pub(crate) struct PackageInfo {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub base: Option<String>,
    pub debug: bool,
    pub depends: Vec<String>,
    pub provides: Vec<String>,
}

pub(crate) fn package_name(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with(['-', '.'])
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b))
}

pub(crate) fn version_parts(value: &str) -> Option<(Option<&str>, &str, &str)> {
    let (epoch, rest) = match value.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            (Some(epoch), rest)
        }
        Some(_) => return None,
        None => (None, value),
    };
    let (version, release) = rest.rsplit_once('-')?;
    if version.is_empty()
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+~".contains(&b))
        || release.is_empty()
        || !release
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some((epoch, version, release))
}

pub(crate) fn parse_pkginfo(input: &str) -> Result<PackageInfo> {
    let (mut name, mut version, mut arch, mut base) = (None, None, None, None);
    let mut depends = Vec::new();
    let mut provides = Vec::new();
    let mut package_type = None;
    for line in input.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once(" = ")
            .context("invalid Arch .PKGINFO field")?;
        ensure!(
            !value.chars().any(char::is_control),
            "invalid Arch .PKGINFO value"
        );
        let slot = match key {
            "pkgname" => {
                ensure!(package_name(value), "invalid Arch package name");
                &mut name
            }
            "pkgbase" => {
                ensure!(package_name(value), "invalid Arch package base");
                &mut base
            }
            "pkgver" => {
                ensure!(
                    version_parts(value).is_some(),
                    "invalid Arch package version"
                );
                &mut version
            }
            "arch" => {
                ensure!(package_name(value), "invalid Arch package architecture");
                &mut arch
            }
            "xdata" if value.starts_with("pkgtype=") => {
                let kind = &value["pkgtype=".len()..];
                ensure!(
                    matches!(kind, "pkg" | "split" | "debug")
                        && package_type.replace(kind).is_none(),
                    "invalid or repeated Arch binary package type"
                );
                continue;
            }
            "depend" | "provides" => {
                let (dependency, constraint) = value
                    .find(['<', '=', '>'])
                    .map_or((value, ""), |index| value.split_at(index));
                ensure!(
                    package_name(dependency)
                        && constraint
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"<=>:._+~-".contains(&b))
                        && (constraint.is_empty()
                            || constraint
                                .trim_start_matches(['<', '=', '>'])
                                .starts_with(|c: char| c.is_ascii_alphanumeric())),
                    "invalid Arch package dependency"
                );
                if key == "depend" {
                    depends.push(value.to_owned());
                } else {
                    provides.push(value.to_owned());
                }
                continue;
            }
            _ => continue,
        };
        ensure!(
            slot.replace(value.to_owned()).is_none(),
            "duplicate Arch .PKGINFO {key}"
        );
    }
    Ok(PackageInfo {
        name: name.context("missing Arch package name")?,
        version: version.context("missing Arch package version")?,
        arch: arch.context("missing Arch package architecture")?,
        base,
        debug: package_type == Some("debug"),
        depends,
        provides,
    })
}

#[cfg(test)]
mod tests {
    use super::{parse_pkginfo, version_parts};

    #[test]
    fn reads_epoch_release_and_versioned_providers_without_coercion() -> anyhow::Result<()> {
        let info = parse_pkginfo(
            "pkgname = demo\npkgbase = base\npkgver = 2:1.0+git-3.1\narch = any\n\
             depend = libc.so=6-64\nprovides = virtual-demo=1.0\n",
        )?;
        assert_eq!(
            version_parts(&info.version),
            Some((Some("2"), "1.0+git", "3.1"))
        );
        assert_eq!(info.depends, ["libc.so=6-64"]);
        assert_eq!(info.provides, ["virtual-demo=1.0"]);
        assert!(
            parse_pkginfo("pkgname = demo\npkgname = other\npkgver = 1-1\narch = any\n").is_err()
        );
        assert!(
            parse_pkginfo("pkgname = demo\npkgver = 1-1\narch = any\ndepend = ../../file\n")
                .is_err()
        );
        Ok(())
    }
}
