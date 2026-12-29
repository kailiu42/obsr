//! Check admission inputs read from immutable job payloads.

use obsr_buildrecipe::{prjconf::RepositoryFormat, recipe::RecipeType};
use obsr_model::{types::FileName, xml::BuildInfo, yocto::YoctoJobSpec};

/// Build format a worker must support to honor disabled recipe checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckFormat {
    /// RPM spec build.
    Rpm,
    /// Debian source build.
    Debian,
    /// Arch PKGBUILD build.
    Arch,
    /// Alpine APKBUILD build.
    Alpine,
    /// Yocto job with disabled check units.
    Yocto,
}

/// Check policy frozen when the job was enqueued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrozenCheck {
    /// Checks run as usual, including for valid older payloads with no setting.
    Enabled,
    /// Checks are disabled for the indicated format.
    Disabled(CheckFormat),
    /// The payload cannot establish a valid policy; the job is not priceable.
    Invalid,
}

pub(super) fn package(buildinfo: Option<&str>, recipe_type: Option<&str>) -> FrozenCheck {
    let Some(info) = buildinfo.and_then(|xml| BuildInfo::from_job_xml(xml).ok()) else {
        return FrozenCheck::Invalid;
    };
    if info.check != Some(false) {
        return FrozenCheck::Enabled;
    }
    let Some((format, recipe)) = disabled_format(info) else {
        return FrozenCheck::Invalid;
    };
    if recipe_type.is_some_and(|kind| kind != recipe.recipe()) {
        return FrozenCheck::Invalid;
    }
    FrozenCheck::Disabled(format)
}

fn disabled_format(info: BuildInfo) -> Option<(CheckFormat, RepositoryFormat)> {
    let file = FileName::try_from(
        info.file
            .filter(|name| !name.is_empty())
            .or(info.specfile)?,
    )
    .ok()?;
    let name = file.as_str();
    let unprefixed = if name.starts_with("_service:") {
        name.rsplit_once(':').map_or(name, |(_, tail)| tail)
    } else {
        name
    };
    if name.len() > 255
        || name.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || unprefixed.starts_with("Dockerfile.")
    {
        return None;
    }
    match RecipeType::from_recipe_name(name.as_bytes())? {
        RecipeType::Spec => Some((CheckFormat::Rpm, RepositoryFormat::Rpm)),
        RecipeType::Dsc => Some((CheckFormat::Debian, RepositoryFormat::Debian)),
        RecipeType::Arch => Some((CheckFormat::Arch, RepositoryFormat::Arch)),
        RecipeType::Apk => Some((CheckFormat::Alpine, RepositoryFormat::Apk)),
        _ => None,
    }
}

/// Projects both admission and the write domain from the same validated spec.
pub(super) fn yocto(task_spec: Option<&str>) -> (FrozenCheck, Option<i64>) {
    let Some(spec) = task_spec.and_then(|json| serde_json::from_str::<YoctoJobSpec>(json).ok())
    else {
        return (FrozenCheck::Invalid, None);
    };
    if spec.validate().is_err() {
        return (FrozenCheck::Invalid, None);
    }
    let Some(domain_id) = spec
        .execution
        .and_then(|exec| exec.domain_chain.first().copied())
    else {
        return (FrozenCheck::Invalid, None);
    };
    let check = if spec.check_disabled_units.is_empty() {
        FrozenCheck::Enabled
    } else {
        FrozenCheck::Disabled(CheckFormat::Yocto)
    };
    (check, Some(domain_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_requires_one_buildinfo_document() {
        for xml in [
            "<buildinfo/>",
            "<?xml version=\"1.0\"?>\n<buildinfo><legacy/></buildinfo>\n",
            "<buildinfo/><!-- saved by old scheduler -->\n",
        ] {
            assert_eq!(package(Some(xml), None), FrozenCheck::Enabled, "{xml}");
        }
        for xml in [
            "",
            "<other/>",
            "<buildinfo/><buildinfo><check>0</check></buildinfo>",
            "<buildinfo/>unexpected text",
            "<buildinfo/><",
            "<buildinfo><check/></buildinfo>",
            "<buildinfo><check>1</check><check>0</check></buildinfo>",
        ] {
            assert_eq!(package(Some(xml), None), FrozenCheck::Invalid, "{xml}");
        }
    }
}
