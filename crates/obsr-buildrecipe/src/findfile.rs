//! Recipe filename selection as in the OBS source server's `findfile`.

use std::collections::BTreeMap;

use crate::recipe::RecipeType;

/// Selects a recipe from a source manifest without reading file contents.
///
/// Pass the effective package name (the origin flavor, if applicable). When
/// `_service` exists, generated names are matched by their final component,
/// but the result is always a real manifest name.
#[must_use]
pub fn find_recipe<'a>(
    files: impl IntoIterator<Item = &'a [u8]>,
    package: &[u8],
    repo: Option<&[u8]>,
    ty: RecipeType,
) -> Option<&'a [u8]> {
    use RecipeType::*;

    // Flatpak alone searches the original names, not the service aliases.
    let mut flatpak = None;
    let files = logical_names(files.into_iter().inspect(|&name| {
        if ty == Flatpak
            && [b"flatpak.yaml".as_slice(), b"flatpak.yml", b"flatpak.json"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
            && flatpak.is_none_or(|first| name < first)
        {
            flatpak = Some(name);
        }
    }));
    let fixed = |name: &[u8]| files.get(name).copied();

    if !matches!(ty, Kiwi | ProductCompose | Docker | Mkosi)
        && files.len() == 1
        && let Some(image) = fixed(b"_preinstallimage")
    {
        return Some(image);
    }
    match ty {
        Helm => return fixed(b"Chart.yaml"),
        Appimage => return fixed(b"appimage.yml"),
        Arch => return fixed(b"PKGBUILD"),
        Apk => return fixed(b"APKBUILD"),
        Fissile => return fixed(b"fissile.yml"),
        _ => {}
    }
    if let Some(image) = fixed(b"simpleimage") {
        return Some(image);
    }

    let mut key = Vec::new();
    let mut exact = |parts: &[&[u8]]| {
        key.clear();
        for part in parts {
            key.extend_from_slice(part);
        }
        fixed(&key)
    };
    let suffix: &[u8] = match ty {
        Snapcraft => return fixed(b"snapcraft.yaml"),
        Flatpak => return flatpak,
        Mkosi => {
            return files.iter().find_map(|(name, &real)| {
                name.strip_prefix(b"mkosi.")
                    .is_some_and(|rest| rest == b"conf" || rest.ends_with(b".conf"))
                    .then_some(real)
            });
        }
        Docker => {
            return repo
                .and_then(|repo| exact(&[b"Dockerfile.", package, b"-", repo]))
                .or_else(|| exact(&[b"Dockerfile.", package]))
                .or_else(|| fixed(b"Dockerfile"));
        }
        Spec => b".spec",
        Dsc => b".dsc",
        Kiwi => b".kiwi",
        ProductCompose => b".productcompose",
        LiveBuild => b".livebuild",
        Collax => b".collax",
        PreinstallImage => b".preinstallimage",
        SimpleImage => b".simpleimage",
        Helm | Appimage | Arch | Apk | Fissile => return None,
    };

    if let Some(repo) = repo
        && let Some(real) = exact(&[package, b"-", repo, suffix])
    {
        return Some(real);
    }
    let mut stem = package;
    loop {
        if let Some(real) = exact(&[stem, suffix]) {
            return Some(real);
        }
        let Some(dot) = stem.iter().rposition(|&byte| byte == b'.') else {
            break;
        };
        stem = &stem[..dot];
    }

    by_suffix(&files, package, repo, suffix)
        .or_else(|| (ty == Dsc).then(|| fixed(b"debian.control")).flatten())
}

fn logical_names<'a>(files: impl IntoIterator<Item = &'a [u8]>) -> BTreeMap<&'a [u8], &'a [u8]> {
    let mut names: BTreeMap<_, _> = files.into_iter().map(|name| (name, name)).collect();
    if names.contains_key(b"_service".as_slice()) {
        let prefix = b"_service:".as_slice();
        let aliases: Vec<_> = names
            .range(prefix..)
            .map(|(&name, _)| name)
            .map_while(|name| name.strip_prefix(prefix).map(|rest| (name, rest)))
            .filter_map(|(name, rest)| {
                let colon = rest.iter().rposition(|&byte| byte == b':')?;
                Some((name, &rest[colon + 1..]))
            })
            .collect();
        // Generated files override original names. When services collide,
        // upstream applies them in sorted order, so the last one wins.
        for (real, logical) in aliases {
            names.remove(real);
            names.insert(logical, real);
        }
    }
    names
}

fn by_suffix<'a>(
    files: &BTreeMap<&[u8], &'a [u8]>,
    package: &[u8],
    repo: Option<&[u8]>,
    suffix: &[u8],
) -> Option<&'a [u8]> {
    let mut candidates = files.iter().filter(|(name, _)| name.ends_with(suffix));
    let first = candidates.next()?;
    let Some(second) = candidates.next() else {
        return Some(*first.1);
    };

    let mut package_matches =
        [first, second]
            .into_iter()
            .chain(candidates)
            .filter_map(|(&name, &file)| {
                let (prefix, rest) = name.split_at_checked(package.len())?;
                prefix.eq_ignore_ascii_case(package).then_some((rest, file))
            });
    let first = package_matches.next()?;
    let Some(repo) = repo else {
        // The map yields logical names in byte order.
        return Some(first.1);
    };
    let Some(second) = package_matches.next() else {
        return Some(first.1);
    };

    let mut repo_matches = [first, second]
        .into_iter()
        .chain(package_matches)
        .filter_map(|(rest, file)| {
            let prefix = rest.strip_prefix(b"-")?.get(..repo.len())?;
            prefix.eq_ignore_ascii_case(repo).then_some(file)
        });
    let first = repo_matches.next()?;
    repo_matches.next().is_none().then_some(first)
}

#[cfg(test)]
mod tests {
    use super::{RecipeType::*, find_recipe};

    type Name = &'static [u8];
    type Files = &'static [Name];

    #[test]
    fn fixed_names_and_image_precedence() {
        let fixed: &[(_, Name, Name)] = &[
            (Helm, b"Chart.yaml", b"pkg.helm"),
            (Appimage, b"appimage.yml", b"pkg.appimage"),
            (Arch, b"PKGBUILD", b"pkg.arch"),
            (Apk, b"APKBUILD", b"pkg.apk"),
            (Fissile, b"fissile.yml", b"pkg.fissile"),
            (Snapcraft, b"snapcraft.yaml", b"pkg.snapcraft"),
        ];
        for &(ty, name, other) in fixed {
            assert_eq!(
                find_recipe([other, name], b"pkg", None, ty),
                Some(name),
                "{ty:?}"
            );
            assert_eq!(find_recipe([other], b"pkg", None, ty), None, "{ty:?}");
            let expected = if ty == Snapcraft {
                b"simpleimage"
            } else {
                name
            };
            assert_eq!(
                find_recipe([name, b"simpleimage"], b"pkg", None, ty),
                Some(expected),
                "{ty:?}"
            );
        }
        assert_eq!(
            find_recipe([b"simpleimage".as_slice()], b"pkg", None, Helm),
            None
        );

        let preinstall = b"_preinstallimage".as_slice();
        for (ty, allowed) in [
            (Spec, true),
            (Helm, true),
            (Kiwi, false),
            (ProductCompose, false),
            (Docker, false),
            (Mkosi, false),
        ] {
            assert_eq!(
                find_recipe([preinstall], b"pkg", None, ty),
                allowed.then_some(preinstall),
                "{ty:?}"
            );
        }
        let simple = b"simpleimage".as_slice();
        assert_eq!(
            find_recipe([preinstall, b"pkg.spec"], b"pkg", None, Spec),
            Some(b"pkg.spec".as_slice())
        );
        assert_eq!(
            find_recipe([preinstall, simple, b"Dockerfile"], b"pkg", None, Docker),
            Some(simple)
        );
    }

    #[test]
    fn flatpak_and_mkosi_patterns() {
        let cases: &[(_, Files, Option<Name>)] = &[
            (
                Flatpak,
                &[b"z.flatpak.yml", b"a.flatpak.json", b"b.flatpak.yaml"],
                Some(b"a.flatpak.json"),
            ),
            (Flatpak, &[b"flatpak.yaml"], Some(b"flatpak.yaml")),
            (Flatpak, &[b"app.flatpak.yml"], Some(b"app.flatpak.yml")),
            (
                Flatpak,
                &[b"_service", b"_service:gen:z.flatpak.yml", b"a.flatpak.yml"],
                Some(b"_service:gen:z.flatpak.yml"),
            ),
            (Flatpak, &[b"app.flatpak.json.bak", b"pkg.flatpak"], None),
            (
                Mkosi,
                &[b"prefix.mkosi.aa.conf", b"mkosi.conf", b"mkosi.aa.conf"],
                Some(b"mkosi.aa.conf"),
            ),
            (Mkosi, &[b"mkosi.conf"], Some(b"mkosi.conf")),
            (Mkosi, &[b"mkosi..conf"], Some(b"mkosi..conf")),
            (Mkosi, &[b"mkosi.foo.conf.bak", b"prefix.mkosi.conf"], None),
        ];
        for &(ty, files, expected) in cases {
            assert_eq!(
                find_recipe(files.iter().copied(), b"pkg", None, ty),
                expected,
                "{ty:?}: {files:?}"
            );
        }
    }

    #[test]
    fn docker_uses_only_its_three_exact_names() {
        let cases: &[(Files, Option<Name>, Option<Name>)] = &[
            (
                &[b"Dockerfile", b"Dockerfile.pkg", b"Dockerfile.pkg-repo"],
                Some(b"repo"),
                Some(b"Dockerfile.pkg-repo"),
            ),
            (
                &[b"Dockerfile", b"Dockerfile.pkg", b"Dockerfile.pkg-repo"],
                None,
                Some(b"Dockerfile.pkg"),
            ),
            (
                &[b"Dockerfile", b"Dockerfile.pkg"],
                Some(b"repo"),
                Some(b"Dockerfile.pkg"),
            ),
            (
                &[b"Dockerfile", b"Dockerfile.other"],
                Some(b"repo"),
                Some(b"Dockerfile"),
            ),
            (
                &[b"Dockerfile.PKG", b"Dockerfile.other", b"pkg.docker"],
                Some(b"repo"),
                None,
            ),
            (&[b"Dockerfile.pkg-"], Some(b""), Some(b"Dockerfile.pkg-")),
        ];
        for &(files, repo, expected) in cases {
            assert_eq!(
                find_recipe(files.iter().copied(), b"pkg", repo, Docker),
                expected,
                "{files:?} in {repo:?}"
            );
        }
    }

    #[test]
    fn package_lookup_then_suffix_and_prefix_fallbacks() {
        type Lookup = (&'static str, Name, Option<Name>, Files, Option<Name>);
        let cases: &[Lookup] = &[
            ("no files", b"pkg", None, &[], None),
            (
                "package and repository take precedence",
                b"pkg",
                Some(b"repo"),
                &[b"pkg.spec", b"pkg-repo.spec", b"pkg-other.spec"],
                Some(b"pkg-repo.spec"),
            ),
            (
                "package exact match works without a repository",
                b"pkg",
                None,
                &[b"pkg-alt.spec", b"pkg.spec"],
                Some(b"pkg.spec"),
            ),
            (
                "longest dotted prefix wins",
                b"pkg.flavor.extra",
                Some(b"repo"),
                &[b"pkg.spec", b"pkg.flavor.spec", b"pkg.flavor-repo.spec"],
                Some(b"pkg.flavor.spec"),
            ),
            (
                "truncate more than one dotted segment",
                b"pkg.flavor.extra",
                None,
                &[b"pkg.spec", b"other.spec"],
                Some(b"pkg.spec"),
            ),
            (
                "only one suffix match needs no package prefix",
                b"pkg",
                Some(b"repo"),
                &[b"other.spec", b"pkg.Spec", b"pkg.spec.bak", b"pkgspec"],
                Some(b"other.spec"),
            ),
            (
                "sole ASCII case-insensitive package prefix match",
                b"pkg+flavor",
                Some(b"repo"),
                &[b"other.spec", b"PKG+FLAVOR-other.spec"],
                Some(b"PKG+FLAVOR-other.spec"),
            ),
            (
                "no package prefix among multiple suffix matches",
                b"pkg",
                None,
                &[b"other.spec", b"another.spec"],
                None,
            ),
            (
                "no repo picks the first in byte order",
                b"pkg",
                None,
                &[b"pkg-\xff.spec", b"pkg-\x80.spec", b"other.spec"],
                Some(b"pkg-\x80.spec"),
            ),
            (
                "sole ASCII case-insensitive repository prefix match",
                b"pkg",
                Some(b"repo"),
                &[b"pkg-other.spec", b"PKG-REPO-debug.spec", b"pkg.REPO.spec"],
                Some(b"PKG-REPO-debug.spec"),
            ),
            (
                "multiple repository matches are ambiguous",
                b"pkg",
                Some(b"repo"),
                &[b"pkg-repo-a.spec", b"pkg-repo-b.spec"],
                None,
            ),
            (
                "no repository prefix match",
                b"pkg",
                Some(b"repo"),
                &[b"pkg-other.spec", b"pkg.notrepo.spec"],
                None,
            ),
        ];
        for &(case, package, repo, files, expected) in cases {
            assert_eq!(
                find_recipe(files.iter().copied(), package, repo, Spec),
                expected,
                "{case}"
            );
        }
    }

    #[test]
    fn other_suffixes_and_debian_control_fallback() {
        let cases: &[(_, Files, Option<Name>)] = &[
            (Kiwi, &[b"pkg.spec", b"pkg.kiwi"], Some(b"pkg.kiwi")),
            (
                ProductCompose,
                &[b"pkg.kiwi", b"pkg.productcompose"],
                Some(b"pkg.productcompose"),
            ),
            (LiveBuild, &[b"pkg.livebuild"], Some(b"pkg.livebuild")),
            (Collax, &[b"build.collax"], Some(b"build.collax")),
            (
                PreinstallImage,
                &[b"pkg.preinstallimage"],
                Some(b"pkg.preinstallimage"),
            ),
            (SimpleImage, &[b"pkg.simpleimage"], Some(b"pkg.simpleimage")),
            (Dsc, &[b"debian.control", b"other.dsc"], Some(b"other.dsc")),
            (Dsc, &[b"debian.control"], Some(b"debian.control")),
            (
                Dsc,
                &[b"debian.control", b"other.dsc", b"another.dsc"],
                Some(b"debian.control"),
            ),
            (
                Dsc,
                &[b"debian.control", b"pkg-repo-a.dsc", b"pkg-repo-b.dsc"],
                Some(b"debian.control"),
            ),
            (Dsc, &[b"debian/control"], None),
        ];
        for &(ty, files, expected) in cases {
            assert_eq!(
                find_recipe(files.iter().copied(), b"pkg", Some(b"repo"), ty),
                expected,
                "{ty:?}: {files:?}"
            );
        }
    }

    #[test]
    fn services_match_logical_names_but_return_real_paths() {
        let cases: &[(_, Files, Option<Name>)] = &[
            (
                Spec,
                &[b"pkg.spec", b"_service:gen:pkg.spec"],
                Some(b"pkg.spec"),
            ),
            (
                Spec,
                &[
                    b"_service:z:flavor:pkg.spec",
                    b"pkg.spec",
                    b"_service:a:pkg.spec",
                    b"_service",
                ],
                Some(b"_service:z:flavor:pkg.spec"),
            ),
            (
                Spec,
                &[b"_service", b"_service:pkg.spec", b"other.spec"],
                None,
            ),
            (
                Spec,
                &[
                    b"_service",
                    b"_service:a:other.spec",
                    b"_service:z:other.spec",
                ],
                Some(b"_service:z:other.spec"),
            ),
            (
                Spec,
                &[
                    b"_service",
                    b"_service:a:pkg-z.spec",
                    b"_service:z:pkg-a.spec",
                ],
                Some(b"_service:z:pkg-a.spec"),
            ),
            (
                Helm,
                &[b"_service", b"_service:gen:Chart.yaml"],
                Some(b"_service:gen:Chart.yaml"),
            ),
            (
                Docker,
                &[
                    b"_service",
                    b"Dockerfile.pkg",
                    b"_service:gen:Dockerfile.pkg",
                ],
                Some(b"_service:gen:Dockerfile.pkg"),
            ),
            (
                Flatpak,
                &[
                    b"_service",
                    b"_service:gen:a.flatpak.yaml",
                    b"b.flatpak.yaml",
                ],
                Some(b"_service:gen:a.flatpak.yaml"),
            ),
            (
                Mkosi,
                &[b"_service", b"_service:gen:mkosi.conf"],
                Some(b"_service:gen:mkosi.conf"),
            ),
            (
                Dsc,
                &[b"_service", b"_service:gen:debian.control"],
                Some(b"_service:gen:debian.control"),
            ),
        ];
        for &(ty, files, expected) in cases {
            assert_eq!(
                find_recipe(files.iter().copied(), b"pkg", None, ty),
                expected,
                "{ty:?}: {files:?}"
            );
        }
    }
}
