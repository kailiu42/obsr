//! Flat worker metadata for the result importer.

use std::fmt::Write;

use anyhow::{Context, Result, ensure};
use obsr_model::xml::{BuildInfo, buildinfo::BuildDependency};

use crate::{executor::BuildPlan, inputs::frozen_startup};

fn dependency_name(dep: &BuildDependency) -> Result<&str> {
    let name = dep
        .name
        .as_deref()
        .context("build dependency has no name")?;
    ensure!(
        !name.is_empty()
            && !name.starts_with("__sysroot__")
            && !name.contains(['/', ':', '\\'])
            && !name.chars().any(|ch| ch.is_whitespace() || ch.is_control()),
        "invalid build dependency name {name:?}"
    );
    Ok(name)
}

/// Renders the verified source checksum and direct dependency header checksums.
///
/// The scheduler owns transitive rebuild metadata. The worker does not obtain
/// dependency `.meta` files from `ResolveInputs`.
pub(crate) fn render(info: &BuildInfo) -> Result<String> {
    render_inner(info, None)
}

pub(crate) fn render_kvm(plan: &BuildPlan<'_>) -> Result<String> {
    render_inner(plan.info, Some(plan))
}

fn render_inner(info: &BuildInfo, project_boot: Option<&BuildPlan<'_>>) -> Result<String> {
    let package = info.package.as_ref().context("buildinfo has no package")?;
    let source = info
        .verifymd5
        .as_ref()
        .or(info.srcmd5.as_ref())
        .context("buildinfo has no source checksum")?;
    let mut deps = info
        .build_dependencies
        .iter()
        .filter(|dep| {
            dep.notmeta != Some(true)
                && !dep
                    .repoarch
                    .as_ref()
                    .is_some_and(|arch| arch.as_str() == "src")
        })
        .map(|dep| {
            let name = dependency_name(dep)?;
            let checksum = dep
                .hdrmd5
                .as_ref()
                .with_context(|| format!("missing hdrmd5 for {name}"))?;
            Ok((name, checksum.as_str(), dep))
        })
        .collect::<Result<Vec<_>>>()?;
    // All direct dependency paths have depth zero. BSBuild::gen_meta sorts
    // them by binary name, then by the complete line as a tiebreaker.
    deps.sort_unstable_by_key(|&(name, checksum, _)| (name, checksum));
    if let Some(plan) = project_boot {
        // The assignment has passed preflight. Only the same fully pinned
        // startup dependency can appear more than once on a KVM attempt.
        deps.dedup_by(|(_, _, a), (_, _, b)| a == b && frozen_startup(plan, a));
    }
    let mut meta = format!("{source}  {package}\n");
    for (name, checksum, _) in deps {
        writeln!(meta, "{checksum}  {name}").expect("writing to String cannot fail");
    }
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_meta_uses_verified_source_and_sorts_direct_binary_names() {
        let mut info = BuildInfo::default();
        info.package = Some("sample:flavor".parse().unwrap());
        info.srcmd5 = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".parse().unwrap());
        info.verifymd5 = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".parse().unwrap());
        let mut zlib = BuildDependency::default();
        zlib.name = Some("zlib".into());
        zlib.hdrmd5 = Some("11111111111111111111111111111111".parse().unwrap());
        let mut bash_completion = BuildDependency::default();
        bash_completion.name = Some("bash-completion".into());
        bash_completion.hdrmd5 = Some("22222222222222222222222222222222".parse().unwrap());
        let mut bash = BuildDependency::default();
        bash.name = Some("bash".into());
        bash.hdrmd5 = Some("33333333333333333333333333333333".parse().unwrap());
        let mut ignored = BuildDependency::default();
        ignored.name = Some("vm-only".into());
        ignored.notmeta = Some(true);
        info.build_dependencies = vec![zlib, bash_completion, bash, ignored];
        assert_eq!(
            render(&info).unwrap(),
            include_str!("../../tests/golden/meta.txt")
        );
    }
}
