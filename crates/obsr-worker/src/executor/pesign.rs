//! Input and certificate checks for the single OBS pesign repackage step.

use std::collections::{BTreeMap, BTreeSet};
use std::{io::Read as _, path::Path};

use anyhow::{Context as _, Result, ensure};
use obsr_proto::worker::v1::SourceInput;
use sha2::{Digest as _, Sha256};
use tokio::{fs::File, io::AsyncReadExt as _};
use x509_parser::pem::parse_x509_pem;

use super::recipe::{MAX_RECIPE_BYTES, RecipeError};
use crate::{
    cache::digest_eq,
    inputs::PreparedSource,
    project_certificate::{ProjectCertificate, source_name_conflicts},
};

pub(crate) const CAPABILITY: &str = "pesign-followup-v1";
pub(crate) const RECIPE: &str = "pesign-repackage.spec";
const REQUEST: &str = ".cpio.rsasign";
const SIGNATURE: &str = ".cpio.rsasign.sig";
const CERT_START: &str = "cat >cert.crt <<EOF";

/// The pinned Leap BRP template assigns this filter as a shell word. Read
/// its static assignment, not shell or spec expansions, on the worker.
pub(super) fn repackage_filter(source: &PreparedSource) -> Result<String> {
    let mut file = std::fs::File::open(&source.path)?.take(MAX_RECIPE_BYTES + 1);
    let mut recipe = String::new();
    file.read_to_string(&mut recipe)?;
    ensure!(
        recipe.len() as u64 <= MAX_RECIPE_BYTES
            && digest_eq(&Sha256::digest(recipe.as_bytes()), &source.sha256),
        "PESIGN filter recipe differs from the verified handoff"
    );
    Ok(parse_filter(&recipe)?.to_owned())
}

fn parse_filter(recipe: &str) -> Result<&str> {
    let mut assignments = recipe
        .split('\n')
        .filter_map(|line| line.trim_start().strip_prefix("rpms_filter="));
    let value = assignments
        .next()
        .context("missing Leap PESIGN RPM filter")?;
    ensure!(assignments.next().is_none(), "duplicate PESIGN RPM filter");
    // Only accept assignments that can be read without either RPM macro
    // expansion or a shell. The quoted shell forms represent literal words.
    let static_value = match value.as_bytes().first() {
        Some(&quote @ (b'\'' | b'"')) => {
            let quote_char = char::from(quote);
            value
                .strip_prefix(quote_char)
                .and_then(|value| value.strip_suffix(quote_char))
                .filter(|word| {
                    word.bytes().all(|byte| {
                        (byte.is_ascii_graphic() || byte == b' ')
                            && byte != quote
                            && byte != b'%'
                            && (quote == b'\'' || !b"$`\\".contains(&byte))
                    })
                })
        }
        _ => (!value.starts_with('~')
            && !value.contains(":~")
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_~+.,^*?[]:-/".contains(&byte)))
        .then_some(value),
    };
    static_value.context("unsupported Leap PESIGN RPM filter")
}

pub(super) fn is_passthrough_rpm(name: &str, filter: &str) -> bool {
    if name.ends_with(".src.rpm")
        || name.ends_with(".nosrc.rpm")
        || name.contains("-debuginfo-")
        || name.contains("-debugsource-")
    {
        return true;
    }
    let identity = name
        .strip_suffix(".rpm")
        .and_then(|stem| stem.rsplit_once('.'))
        .and_then(|(nvr, arch)| nvr.rsplitn(3, '-').nth(2).map(|package| (package, arch)));
    if identity.is_some_and(|(package, arch)| match arch {
        "x86_64" | "s390x" | "ppc64" => package.ends_with("-32bit"),
        "ppc" | "aarch64_ilp32" => package.ends_with("-64bit"),
        "ia64" => package.ends_with("-x86"),
        _ => false,
    }) {
        return true;
    }
    // The template quotes "$rpms_filter" on the RHS of Bash's =~.
    !filter.is_empty() && !format!("/obsr-build/SOURCES/{name}").contains(filter)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Mode {
    Normal,
    Followup,
}

impl Mode {
    pub(crate) fn is_followup(self) -> bool {
        self == Self::Followup
    }
}

/// Checks the private handoff manifest and returns the exact expected RPM filenames.
pub(crate) fn check_sources(sources: &[SourceInput]) -> Result<BTreeSet<String>, RecipeError> {
    let mut names = BTreeSet::new();
    let mut rpms = BTreeSet::new();
    let mut archives = BTreeMap::<&str, (bool, bool)>::new();
    let mut recipe = false;
    let mut binary_rpm = false;
    for source in sources {
        let name = source.name.as_str();
        let materialized = if name.starts_with("_service:") {
            name.rsplit(':').next().unwrap_or_default()
        } else {
            name
        };
        RecipeError::check(
            obsr_model::types::FileName::try_from(materialized).is_ok()
                && !name.contains('\\')
                && !name.chars().any(|ch| ch.is_whitespace() || ch.is_control()),
            "invalid materialized pesign source filename",
        )?;
        RecipeError::check(
            names.insert(materialized),
            "duplicate materialized pesign source filename",
        )?;
        RecipeError::check(
            !source_name_conflicts(name),
            "source file collides with _projectcert.crt",
        )?;
        RecipeError::check(
            ![".key", ".p12", ".pfx", ".pkcs8"]
                .iter()
                .any(|suffix| materialized.ends_with(suffix)),
            "private key containers are not pesign sources",
        )?;
        RecipeError::check(
            !non_rpm_package(materialized.as_bytes()),
            "mixed package formats in pesign sources",
        )?;
        if materialized.ends_with(".spec") || materialized.ends_with(".rpm") {
            RecipeError::check(
                name == materialized && source.size != 0,
                "empty or service-prefixed pesign RPM or recipe",
            )?;
            if name.ends_with(".rpm") {
                binary_rpm |= !name.ends_with(".src.rpm") && !name.ends_with(".nosrc.rpm");
                rpms.insert(name.to_owned());
            } else {
                RecipeError::check(name == RECIPE, "unexpected recipe in pesign sources")?;
                recipe = true;
            }
        } else if let Some((stem, signed)) = materialized
            .strip_suffix(SIGNATURE)
            .map(|stem| (stem, true))
            .or_else(|| materialized.strip_suffix(REQUEST).map(|stem| (stem, false)))
        {
            RecipeError::check(
                name == materialized && !stem.is_empty() && source.size != 0,
                "invalid pesign archive name or size",
            )?;
            let pair = archives.entry(stem).or_default();
            if signed {
                pair.1 = true;
            } else {
                pair.0 = true;
            }
        } else if materialized.ends_with(".rsasign") || materialized.ends_with(".rsasign.sig") {
            return Err(RecipeError("unsupported pesign archive name"));
        }
    }
    RecipeError::check(recipe, "missing pesign repackage recipe")?;
    RecipeError::check(binary_rpm, "missing binary RPMs for pesign repackage")?;
    RecipeError::check(
        !archives.is_empty()
            && archives
                .values()
                .all(|&(unsigned, signed)| unsigned && signed),
        "missing matching pesign request or signature archive",
    )?;
    Ok(rpms)
}

pub(super) fn non_rpm_package(name: &[u8]) -> bool {
    [
        b".deb".as_slice(),
        b".ddeb",
        b".udeb",
        b".dsc",
        b".apk",
        b".ipk",
        b".snap",
        b".drpm",
        b".pkg.tar",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
        || name
            .rsplitn(2, |&byte| byte == b'.')
            .nth(1)
            .is_some_and(|stem| stem.ends_with(b".pkg.tar"))
}

/// Leap BRP embeds the first round's public certificate in the recipe. Native
/// follow-up requires it because it does not inject a second certificate.
pub(crate) async fn check_certificate(
    path: &Path,
    certificate: &ProjectCertificate,
    require_embedded: bool,
) -> Result<(), RecipeError> {
    let mut recipe = String::new();
    File::open(path)
        .await
        .map_err(|_| RecipeError("cannot open pesign repackage recipe"))?
        .take(MAX_RECIPE_BYTES + 1)
        .read_to_string(&mut recipe)
        .await
        .map_err(|_| RecipeError("cannot read pesign repackage recipe as UTF-8"))?;
    RecipeError::check(
        recipe.len() as u64 <= MAX_RECIPE_BYTES,
        "pesign repackage recipe exceeds 16 MiB",
    )?;
    check_embedded_certificate(&recipe, certificate, require_embedded)
}

fn check_embedded_certificate(
    recipe: &str,
    certificate: &ProjectCertificate,
    require_embedded: bool,
) -> Result<(), RecipeError> {
    let Some((_, rest)) = recipe.split_once("\ncat >cert.crt <<EOF\n") else {
        return Err(RecipeError(
            "pesign repackage recipe lacks the Leap certificate block",
        ));
    };
    let (embedded, following) = if let Some(following) = rest.strip_prefix("EOF\n") {
        ("", following)
    } else {
        rest.split_once("\nEOF\n")
            .ok_or(RecipeError("unterminated pesign recipe certificate block"))?
    };
    RecipeError::check(
        !following.lines().any(|line| line == CERT_START),
        "duplicate pesign recipe certificate block",
    )?;
    RecipeError::check(
        !require_embedded || !embedded.is_empty(),
        "native pesign recipe lacks an embedded project certificate",
    )?;
    if !embedded.is_empty() {
        RecipeError::check(
            embedded.starts_with("-----BEGIN CERTIFICATE-----\n")
                && embedded.ends_with("\n-----END CERTIFICATE-----"),
            "invalid embedded pesign recipe certificate",
        )?;
        let (remaining, actual) = parse_x509_pem(embedded.as_bytes())
            .map_err(|_| RecipeError("invalid embedded pesign recipe certificate"))?;
        let (_, expected) = parse_x509_pem(certificate.as_bytes())
            .map_err(|_| RecipeError("invalid lease project certificate"))?;
        RecipeError::check(
            remaining.is_empty() && actual.contents == expected.contents,
            "pesign recipe certificate differs from the lease project certificate",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leap_filter_matches_bash_quoted_condition() -> Result<()> {
        let filter = parse_filter("rpms_filter=demo-1+git-1.x86_64.rpm\n")?;
        for (name, passthrough) in [
            ("demo-1+git-1.x86_64.rpm", false),
            ("demo-11git-1.x86_64.rpm", true),
            ("demo-doc-1+git-1.noarch.rpm", true),
        ] {
            let status = std::process::Command::new("/bin/bash")
                .env_clear()
                .args([
                    "--noprofile",
                    "--norc",
                    "-c",
                    r#"rpms_filter=$1; rpm=$2; [[ -n "$rpms_filter" && ! "$rpm" =~ "$rpms_filter" ]]"#,
                    "pesign-filter",
                    filter,
                    &format!("/obsr-build/SOURCES/{name}"),
                ])
                .status()?;
            assert_eq!(status.code(), Some(i32::from(!passthrough)), "{name}");
            assert_eq!(is_passthrough_rpm(name, filter), passthrough, "{name}");
        }
        Ok(())
    }

    #[test]
    fn leap_filter_rejects_expansions_and_keeps_fixed_exemptions() -> Result<()> {
        for name in [
            "kernel-1-1.nosrc.rpm",
            "kernel-debuginfo-1-1.x86_64.rpm",
            "kernel-debugsource-1-1.x86_64.rpm",
            "kernel-32bit-1-1.x86_64.rpm",
        ] {
            assert!(is_passthrough_rpm(name, ""), "{name}");
        }
        assert!(!is_passthrough_rpm(
            "kernel-doc-1-1.noarch.rpm",
            parse_filter("rpms_filter=\n")?
        ));
        assert_eq!(parse_filter("rpms_filter='a|b$'\n")?, "a|b$");
        assert_eq!(parse_filter("rpms_filter=\"demo+1\"\n")?, "demo+1");
        for recipe in [
            "",
            "rpms_filter=one\nrpms_filter=two\n",
            "rpms_filter=$rpm_pattern\n",
            "rpms_filter='%{_target_cpu}'\n",
            "rpms_filter=\"$rpm_pattern\"\n",
            "rpms_filter=\"$(printf demo)\"\n",
            "rpms_filter=one;two\n",
            "rpms_filter='é'\n",
            "rpms_filter=\"é\n",
            "rpms_filter=a:~\n",
        ] {
            assert!(parse_filter(recipe).is_err(), "{recipe:?}");
        }
        Ok(())
    }

    const VALID: &[&str] = &[
        RECIPE,
        "kernel-1-1.x86_64.rpm",
        "kernel-1-1.src.rpm",
        "kernel-debuginfo-1-1.x86_64.rpm",
        "kernel.cpio.rsasign",
        "kernel.cpio.rsasign.sig",
        "pesign-repackage.changes",
        "pesign-spec-macros",
        "source_files.cpio",
    ];

    fn manifest(names: &[&str]) -> Vec<SourceInput> {
        names
            .iter()
            .map(|name| SourceInput {
                name: (*name).to_owned(),
                size: 1,
                ..Default::default()
            })
            .collect()
    }

    #[test]
    fn requires_complete_pairs_and_preserves_all_rpms() -> anyhow::Result<()> {
        assert_eq!(
            check_sources(&manifest(VALID))?,
            VALID[1..4].iter().map(|name| (*name).to_owned()).collect()
        );
        for index in [0, 3, 4, 5] {
            let mut input = manifest(VALID);
            if index == 3 {
                input.drain(1..=3);
            } else {
                input.remove(index);
            }
            assert!(check_sources(&input).is_err(), "missing index {index}");
        }
        let mut input = manifest(VALID);
        input[5].size = 0;
        assert!(check_sources(&input).is_err());
        Ok(())
    }

    #[test]
    fn rejects_shadowing_and_mixed_sources() {
        for name in [
            "pesign-spec-macros",
            "_service:demo:pesign-spec-macros",
            "_service:demo:..",
            "_projectcert.crt",
            "_service:demo:_projectcert.crt",
            "signing.key",
            "other.spec",
            "other.apk",
            ".cpio.rsasign",
            "other.rsasign",
        ] {
            let mut input = manifest(VALID);
            input.extend(manifest(&[name]));
            assert!(check_sources(&input).is_err(), "accepted {name}");
        }
    }

    #[test]
    fn embedded_certificate_must_match_current_lease() -> anyhow::Result<()> {
        let pem = include_str!("../../tests/fixtures/project-certificate.pem");
        let cert = ProjectCertificate::parse(pem.as_bytes().to_vec())?;
        let recipe = |body: &str| format!("Name: pesign-repackage\n{CERT_START}\n{body}EOF\n");
        check_embedded_certificate(&recipe(pem), &cert, true)?;
        check_embedded_certificate(&recipe(""), &cert, false)?;
        assert!(check_embedded_certificate(&recipe(""), &cert, true).is_err());
        let before = "-----BEGIN CERTIFICATE-----\n";
        let replacement = format!("{before}Z{}", &pem[before.len() + 1..]);
        assert!(check_embedded_certificate(&recipe(&replacement), &cert, true).is_err());
        assert!(check_embedded_certificate("Name: pesign-repackage\n", &cert, true).is_err());
        Ok(())
    }
}
