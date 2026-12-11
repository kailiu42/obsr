use std::collections::HashSet;
use std::mem;

use bstr::BString;

use super::BuildConfig;
use crate::perl::is_space;

// Package defaults defined by obs-build 20261204 (Build.pm).
pub(crate) fn default_substitute(key: &[u8]) -> &'static [&'static [u8]] {
    match key {
        b"build-packages:livebuild" => &[
            b"apt-utils",
            b"dctrl-tools",
            b"debconf",
            b"dosfstools",
            b"e2fsprogs",
            b"grub",
            b"librsvg2-bin",
            b"live-boot",
            b"live-config",
            b"mtd-tools",
            b"parted",
            b"squashfs-tools",
            b"syslinux",
            b"syslinux-common",
            b"wget",
            b"xorriso",
            b"zsync",
        ],
        b"build-packages:helm" => &[b"helm"],
        b"build-packages:flatpak" => &[
            b"flatpak",
            b"flatpak-builder",
            b"fuse",
            b"unzip",
            b"gzip",
            b"xz",
            b"elfutils",
            b"gdk-pixbuf-loader-rsvg",
            b"perl(YAML::LibYAML)",
        ],
        b"system-packages:livebuild" => &[
            b"apt-utils",
            b"cpio",
            b"dpkg-dev",
            b"live-build",
            b"lsb-release",
            b"tar",
        ],
        b"system-packages:mkosi:rpm" => &[b"mkosi", b"createrepo", b"gzip"],
        b"system-packages:mkosi:deb" => &[b"mkosi", b"dpkg-dev", b"lsb-release", b"gzip"],
        b"system-packages:mkosi:arch" => &[b"mkosi", b"arch-install-scripts", b"gzip"],
        b"system-packages:mock" => &[b"mock", b"system-packages:repo-creation"],
        b"system-packages:debootstrap" => &[b"debootstrap", b"lsb-release"],
        b"system-packages:kiwi-image" => &[b"kiwi", b"tar", b"system-packages:repo-creation"],
        b"system-packages:kiwi-product" => &[b"kiwi"],
        b"system-packages:productcompose" => &[b"product-composer"],
        b"system-packages:docker" => &[b"docker", b"system-packages:repo-creation"],
        b"system-packages:podman" => &[b"podman", b"buildah", b"system-packages:repo-creation"],
        b"system-packages:fissile" => &[b"docker"],
        b"system-packages:deltarpm" => &[b"deltarpm"],
        b"system-packages:repo-creation:rpm" => &[b"createrepo"],
        b"system-packages:repo-creation:deb" => &[b"dpkg-dev"],
        b"system-packages:repo-creation:arch" => &[b"pacman"],
        b"system-packages:repo-creation:apk" => &[b"apk-tools"],
        _ => &[],
    }
}

impl BuildConfig {
    /// Applies `Substitute:` recursively in order, deduplicating exact dependencies.
    ///
    /// Lookup ignores a version constraint. A replacement by the same package
    /// retains the input dependency, including its constraint.
    #[must_use]
    pub fn substitute_dependencies(
        &self,
        dependencies: impl IntoIterator<Item = BString>,
    ) -> Vec<BString> {
        #[derive(Clone, Copy)]
        enum Dependency<'rule> {
            Input(usize),
            Rule(&'rule BString),
        }

        let mut roots: Vec<_> = dependencies.into_iter().collect();
        let mut pending: Vec<_> = (0..roots.len()).rev().map(Dependency::Input).collect();
        let mut seen = HashSet::new();
        let mut retained = Vec::new();
        while let Some(item) = pending.pop() {
            let dependency = match item {
                Dependency::Input(index) => &roots[index],
                Dependency::Rule(dependency) => dependency,
            };
            if !seen.insert(dependency) {
                continue;
            }
            let name = unversioned(dependency.as_ref());
            if let Some(replacements) = self.substitute.get(name) {
                pending.extend(replacements.iter().rev().map(Dependency::Rule));
                if !replacements.iter().any(|value| value.as_slice() == name) {
                    continue;
                }
            }
            retained.push(item);
        }

        retained
            .into_iter()
            .map(|item| match item {
                Dependency::Input(index) => mem::take(&mut roots[index]),
                Dependency::Rule(dependency) => dependency.clone(),
            })
            .collect()
    }

    /// Applies replacements to name/version pairs, taking the first visit to each name.
    ///
    /// A replacement ending in `=` inherits the original optional version
    /// constraint. An explicit self-substitution always retains the original pair.
    #[must_use]
    pub fn substitute_versioned_dependencies(
        &self,
        dependencies: impl IntoIterator<Item = (BString, Option<BString>)>,
    ) -> Vec<(BString, Option<BString>)> {
        let roots: Vec<_> = dependencies.into_iter().collect();
        let mut pending: Vec<_> = roots
            .iter()
            .rev()
            .map(|(name, version)| (name.as_slice(), version.as_ref()))
            .collect();
        let mut seen = HashSet::new();
        let mut retained = Vec::new();
        while let Some((name, version)) = pending.pop() {
            if !seen.insert(name) {
                continue;
            }
            if let Some(replacements) = self.substitute_vers.get(name) {
                pending.extend(replacements.iter().rev().map(|(child, inherit)| {
                    // Perl replaces '=' in either slot of its flat array.
                    let child = if child.as_slice() == b"=" {
                        version.map_or(b"".as_slice(), BString::as_ref)
                    } else {
                        child.as_slice()
                    };
                    (child, if *inherit { version } else { None })
                }));
                if !replacements
                    .iter()
                    .any(|(child, inherit)| child.as_slice() == name || (name == b"=" && *inherit))
                {
                    continue;
                }
            }
            retained.push((name.into(), version.cloned()));
        }
        retained
    }
}

fn unversioned(dependency: &[u8]) -> &[u8] {
    let Some(op) = dependency
        .iter()
        .position(|&b| matches!(b, b'<' | b'=' | b'>'))
    else {
        return dependency;
    };
    let name = &dependency[..op];
    let end = name
        .iter()
        .rposition(|&b| !is_space(b))
        .map_or(0, |i| i + 1);
    &name[..end]
}
