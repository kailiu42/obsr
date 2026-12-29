// SPDX-License-Identifier: GPL-2.0-or-later

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;

use anyhow::{Context as _, Result, ensure};
use obsr_proto::builder::v1::BuildSpec;

const MAX_SPEC_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(super) enum BuildMode {
    Build,
    Repackage,
}

impl BuildMode {
    pub(super) fn arg(self) -> &'static str {
        match self {
            Self::Build => "-ba",
            Self::Repackage => "-bb",
        }
    }
}

pub(super) fn rpmbuild_argv(
    command: &mut Command,
    spec: &BuildSpec,
    jobs: u32,
    recipe: &str,
    mode: BuildMode,
) -> bool {
    command.args([mode.arg(), "--target", &spec.target_arch]);
    command.env("RPM_BUILD_NCPUS", jobs.to_string());
    if let Some(options) = &spec.options {
        for definition in &options.macros {
            define(command, &definition.name, &definition.value);
        }
        if let Some(disturl) = &options.disturl {
            define(command, "disturl", &disturl.replace('%', "%%"));
        }
        match options.debug {
            Some(true) => define(command, "_build_create_debug", "1"),
            Some(false) => {
                command.args(["--undefine", "_enable_debug_packages"]);
            }
            None => {}
        }
        if let Some(buildtime) = options.buildtime {
            command.env("SOURCE_DATE_EPOCH", buildtime.to_string());
            define(command, "_source_date_epoch_from_changelog", "0");
            define(command, "use_source_date_epoch_as_buildtime", "1");
            define(command, "_buildhost", "obsr.invalid");
        }
    }
    define(command, "_topdir", super::RPM_TOPDIR);
    define(command, "_sourcedir", "/obsr-build/SOURCES");
    define(command, "_rpmdir", "/obsr-build/RPMS");
    define(command, "_srcrpmdir", "/obsr-build/SRPMS");
    define(command, "_disable_source_fetch", "1");
    define(command, "_srcdefattr", "(-,root,root)");
    define(command, "_smp_build_ncpus", &jobs.to_string());
    define(command, "jobs", &jobs.to_string());
    define(command, "_smp_mflags", &format!("-j{jobs}"));
    if matches!(mode, BuildMode::Repackage) {
        define(command, "debug_package", "%{nil}");
        define(command, "_buildshell", "/bin/bash");
        // Use the PIN created by the upstream recipe for its own NSS database
        // on detached imports instead of prompting on a TTY.
        command.env(
            "BASH_FUNC_pesign%%",
            r#"() { local arg; for arg; do
    if [[ $arg == -R ]]; then
        /usr/bin/pesign --pinfile "$PWD/nss-db/passwd" "$@"
        return
    fi
done
/usr/bin/pesign "$@"
}"#,
        );
    }
    let suppress_checks =
        spec.checks.as_ref().and_then(|checks| checks.recipe_checks) == Some(false);
    if suppress_checks {
        command.arg("--nocheck");
    }
    command.arg(recipe);
    suppress_checks
}

fn define(command: &mut Command, name: &str, value: &str) {
    command.arg("--define").arg(format!("{name} {value}"));
}

pub(super) fn prepare(spec: &BuildSpec, recipe: &Path, changelog: Option<&[u8]>) -> Result<()> {
    let target = spec.target.as_ref().context("build target not specified")?;
    let options = spec.options.as_ref();
    let release = options.and_then(|options| options.release.as_deref());
    let vcs = options.and_then(|options| options.vcs.as_deref());
    ensure!(
        [
            release,
            vcs,
            Some(target.package.as_str()),
            target.flavor.as_deref()
        ]
        .into_iter()
        .flatten()
        .all(|field| !field.contains(['\n', '\r', '\0'])),
        "invalid RPM recipe substitution value"
    );
    let mut content = Vec::new();
    File::open(recipe)?
        .take(MAX_SPEC_BYTES + 1)
        .read_to_end(&mut content)?;
    ensure!(
        content.len() as u64 <= MAX_SPEC_BYTES,
        "RPM recipe exceeds size limit"
    );
    let source = std::str::from_utf8(&content)?;
    let transformed = rewrite(
        source,
        &target.package,
        target.flavor.as_deref().unwrap_or_default(),
        release,
        vcs,
        changelog,
    )?;
    if transformed.as_bytes() != content {
        let mut file = OpenOptions::new().write(true).truncate(true).open(recipe)?;
        file.write_all(transformed.as_bytes())?;
    }
    Ok(())
}

fn rewrite(
    input: &str,
    package: &str,
    flavor: &str,
    release: Option<&str>,
    vcs: Option<&str>,
    changelog: Option<&[u8]>,
) -> Result<String> {
    let mut result = String::with_capacity(input.len());
    let mut preamble = true;
    let mut in_changelog = false;
    let mut name_seen = false;
    for line in input.split_inclusive('\n') {
        let line = line
            .replace("@BUILD_FLAVOR@", flavor)
            .replace("@OBS_PACKAGE@", package);
        let directive = line
            .trim_start()
            .split_ascii_whitespace()
            .next()
            .unwrap_or_default();
        if matches!(
            directive,
            "%description"
                | "%prep"
                | "%generate_buildrequires"
                | "%conf"
                | "%build"
                | "%install"
                | "%check"
                | "%clean"
                | "%files"
                | "%changelog"
                | "%pre"
                | "%post"
                | "%preun"
                | "%postun"
                | "%pretrans"
                | "%posttrans"
        ) {
            preamble = false;
            in_changelog = directive == "%changelog";
        } else if directive == "%package" {
            preamble = true;
            in_changelog = false;
        }
        if in_changelog && changelog.is_some() {
            continue;
        }
        if preamble && let Some((field, value)) = line.split_once(':') {
            let field = field.trim();
            if let Some(vcs) = vcs {
                if field.eq_ignore_ascii_case("vcs") {
                    continue;
                }
                if !name_seen && field.eq_ignore_ascii_case("name") {
                    name_seen = true;
                    result.push_str(line.trim_end_matches('\n'));
                    result.push_str("\nVCS: ");
                    result.push_str(&vcs.replace('%', "%%"));
                    result.push('\n');
                    continue;
                }
            }
            if field.eq_ignore_ascii_case("release")
                && let Some(new_value) = release_value(value.trim(), release)
            {
                result.push_str("Release: ");
                result.push_str(&new_value);
                result.push('\n');
                continue;
            }
        }
        result.push_str(&line);
    }
    if let Some(changelog) = changelog {
        if !result.ends_with('\n') {
            result.push('\n');
        }
        result.push_str("\n%changelog\n");
        result.push_str(std::str::from_utf8(changelog)?);
    }
    Ok(result)
}

fn release_value(original: &str, release: Option<&str>) -> Option<String> {
    let release_macro = "<RELEASE";
    let mut value = String::new();
    let mut rest = original;
    while let Some((prefix, after)) = rest.split_once(release_macro) {
        value.push_str(prefix);
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        if let Some(after) = after[digits..].strip_prefix('>') {
            value.push_str(release.unwrap_or("0"));
            rest = after;
        } else {
            value.push_str(release_macro);
            rest = after;
        }
    }
    let matched = rest != original;
    value.push_str(rest);
    if value.contains("<CI_CNT>") || value.contains("<B_CNT>") {
        let (ci, build) = release.map_or(("0", "0"), |release| {
            release.rsplit_once('.').unwrap_or_else(|| {
                if value.contains("<CI_CNT>") {
                    (release, "0")
                } else {
                    ("0", release)
                }
            })
        });
        return Some(value.replace("<CI_CNT>", ci).replace("<B_CNT>", build));
    }
    match (matched, release) {
        (true, _) => Some(value),
        (false, Some(release)) => Some(release.replace("<SPEC_REL>", original)),
        (false, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_proto::builder::v1::{BuildOptions, CheckPolicy, MacroDefinition};
    use std::ffi::OsStr;

    #[test]
    fn disabling_recipe_checks_only_adds_nocheck() {
        let mut spec = BuildSpec {
            target_arch: "x86_64".into(),
            options: Some(BuildOptions {
                macros: vec![MacroDefinition {
                    name: "_with_tests".into(),
                    value: "1".into(),
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut default = Command::new("rpmbuild");
        assert!(!rpmbuild_argv(
            &mut default,
            &spec,
            2,
            "checks.spec",
            BuildMode::Build
        ));
        let normal: Vec<_> = default.get_args().collect();
        assert!(normal.contains(&OsStr::new("_with_tests 1")));
        assert!(!normal.contains(&OsStr::new("--nocheck")));
        for recipe_checks in [None, Some(true), Some(false)] {
            spec.checks = Some(CheckPolicy {
                recipe_checks,
                ..Default::default()
            });
            let mut command = Command::new("rpmbuild");
            let suppress = recipe_checks == Some(false);
            assert_eq!(
                rpmbuild_argv(&mut command, &spec, 2, "checks.spec", BuildMode::Build),
                suppress
            );
            let mut expected = normal.clone();
            if suppress {
                expected.insert(expected.len() - 1, OsStr::new("--nocheck"));
            }
            assert_eq!(command.get_args().collect::<Vec<_>>(), expected);
        }
    }

    #[test]
    fn replaces_release_tags_but_not_shell_content() -> anyhow::Result<()> {
        let input = "Name: @OBS_PACKAGE@\nRelease: 1.<RELEASE42>\n%description\n@BUILD_FLAVOR@\n%build\nRelease: keep\n";
        let output = super::rewrite(input, "my-pkg", "debug", Some("4"), None, None)?;
        assert_eq!(
            output,
            "Name: my-pkg\nRelease: 1.4\n%description\ndebug\n%build\nRelease: keep\n"
        );
        Ok(())
    }
}
