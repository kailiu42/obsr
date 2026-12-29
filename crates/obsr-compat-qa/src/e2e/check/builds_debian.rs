use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;

use super::{Artifact, Capture, EvidenceFile, Marker, Scope, line, markers, read_json};

const OPTIONS: &str = "OBSR_CHECK_POLICY_DEB_OPTIONS=";
const PROFILES: &str = "OBSR_CHECK_POLICY_DEB_PROFILES=";
const SOURCES: [&str; 2] = ["obsr-check-probe_1.0.dsc", "obsr-check-probe_1.0.tar.xz"];

fn options(log: &str, enabled: bool, extras: &[&str]) -> Result<()> {
    let mut seen = false;
    for value in log.lines().filter_map(|line| line.strip_prefix(OPTIONS)) {
        seen = true;
        let tokens = value.split_ascii_whitespace();
        ensure!(
            tokens.clone().count() == 1 + extras.len() + usize::from(!enabled)
                && tokens.clone().any(|token| token == "parallel=2")
                && tokens.clone().any(|token| token == "nocheck") != enabled
                && extras
                    .iter()
                    .all(|expected| tokens.clone().any(|token| token == *expected)),
            "unexpected DEB_BUILD_OPTIONS in debian/rules: {value:?}"
        );
    }
    ensure!(
        seen,
        "missing DEB_BUILD_OPTIONS observation from debian/rules"
    );
    Ok(())
}

pub(super) fn ordinary_options(log: &str, enabled: bool) -> Result<()> {
    // The worker and native local build packer do not populate tools.debian.
    options(log, enabled, &[])
}

fn configured_options(log: &str, enabled: bool) -> Result<()> {
    options(log, enabled, &["noopt", "terse"])?;
    let mut seen = false;
    for value in log.lines().filter_map(|line| line.strip_prefix(PROFILES)) {
        seen = true;
        ensure!(
            value
                .split_ascii_whitespace()
                .eq(["stage1", "pkg.obsr.probe"]),
            "wrong DEB_BUILD_PROFILES in configured debian/rules: {value:?}"
        );
    }
    ensure!(
        seen,
        "missing DEB_BUILD_PROFILES observation from debian/rules"
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configured {
    source: Vec<EvidenceFile>,
    enabled: ConfiguredAttempt,
    disabled: ConfiguredAttempt,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfiguredAttempt {
    id: String,
    spec: EvidenceFile,
    accepted_sha256: String,
    log: Capture,
    package: Artifact,
}

impl ConfiguredAttempt {
    fn verify(&self, scope: &Scope<'_>, enabled: bool, ids: &mut BTreeSet<String>) -> Result<()> {
        ensure!(
            !self.id.trim().is_empty() && ids.insert(self.id.clone()),
            "missing or repeated configured Debian run ID"
        );
        self.spec.verify(scope)?;
        ensure!(
            self.spec.sha256 == self.accepted_sha256,
            "builder did not accept this exact configured Debian BuildSpec"
        );
        let log = self.log.read(scope, &self.id, true)?;
        let (policy, marker) = if enabled {
            (
                "recipe_checks=enabled format=debian action=tool-decides",
                Marker::Pass,
            )
        } else {
            (
                "recipe_checks=disabled format=debian action=DEB_BUILD_OPTIONS:nocheck",
                Marker::Absent,
            )
        };
        ensure!(
            line(&log, policy)
                && log
                    .lines()
                    .filter(|line| line.starts_with("recipe_checks="))
                    .count()
                    == 1,
            "missing or conflicting configured Debian runtime policy"
        );
        markers(&log, marker)?;
        configured_options(&log, enabled)?;
        ensure!(
            self.package.verify(scope, "debian")?
                && self.package.file.name.starts_with("obsr-check-probe_")
                && self.package.payload.is_some(),
            "missing configured Debian binary package and extracted probe"
        );
        Ok(())
    }
}

pub(super) fn verify_configured(
    scope: &Scope<'_>,
    ordinary_pass: &BTreeMap<&str, &str>,
    ids: &mut BTreeSet<String>,
) -> Result<()> {
    let proof: Configured = read_json(scope.root, &format!("{}/evidence.json", scope.dir))?;
    ensure!(
        proof.source.len() == SOURCES.len(),
        "wrong number of configured Debian source files"
    );
    for name in SOURCES {
        let file = proof
            .source
            .iter()
            .find(|file| file.name == name)
            .with_context(|| format!("missing configured Debian source file {name}"))?;
        file.verify(scope)?;
        ensure!(
            ordinary_pass.get(name).copied() == Some(file.sha256.as_str()),
            "configured Debian BuildSpec did not use the ordinary passing fixture"
        );
    }
    ensure!(
        proof.enabled.spec.sha256 != proof.disabled.spec.sha256,
        "configured Debian attempts reused a BuildSpec"
    );
    proof.enabled.verify(&scope.child("enabled"), true, ids)?;
    proof.disabled.verify(&scope.child("disabled"), false, ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_debian_requires_parallel_and_only_policy_controlled_nocheck() -> Result<()> {
        ordinary_options(&format!("{OPTIONS}parallel=2"), true)?;
        ordinary_options(&format!("{OPTIONS}nocheck parallel=2\n{PROFILES}"), false)?;
        for log in [
            format!("{OPTIONS}parallel=4 nocheck"),
            format!("{OPTIONS}parallel=2"),
            format!("{OPTIONS}parallel=2 nocheck nocheck"),
            format!("{OPTIONS}parallel=2 nocheck\n{OPTIONS}parallel=2"),
            format!("{OPTIONS}parallel=2 noopt nocheck"),
            format!("+ echo {OPTIONS}parallel=2 nocheck"),
        ] {
            assert!(ordinary_options(&log, false).is_err(), "accepted {log:?}");
        }
        assert!(ordinary_options(&format!("{OPTIONS}parallel=2 nocheck"), true).is_err());
        Ok(())
    }

    #[test]
    fn configured_debian_retains_options_and_profiles_in_both_policies() -> Result<()> {
        for (enabled, nocheck) in [(true, ""), (false, " nocheck")] {
            let log = format!(
                "{OPTIONS}parallel=2 terse noopt{nocheck}\n{PROFILES}stage1 pkg.obsr.probe"
            );
            configured_options(&log, enabled)?;
            for missing in [" noopt", " terse", "stage1 ", " pkg.obsr.probe"] {
                assert!(configured_options(&log.replace(missing, ""), enabled).is_err());
            }
            assert!(configured_options(&log, !enabled).is_err());
        }
        Ok(())
    }
}
