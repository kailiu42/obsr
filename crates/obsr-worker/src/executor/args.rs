//! Select the recipe and project configuration from an OBS assignment.

use std::borrow::Cow;

use anyhow::{Context as _, Result, bail, ensure};
use obsr_builder::core::recipe_format;
use obsr_buildrecipe::{
    prjconf::{self, BuildConfig, FlagValue, RepositoryFormat},
    recipe::RecipeType,
};
use obsr_model::{types::FileName, xml::BuildInfo};
use obsr_proto::builder::v1::RecipeFormat;

use super::{
    VmType, native, native_inputs,
    pesign::{Mode, RECIPE as PESIGN_SPEC},
};
use crate::{config::WorkerConfig, resources::Execution};

/// Rejects unsupported KVM jobs before resolving or downloading their inputs.
pub(crate) fn validate<'a>(
    cfg: &WorkerConfig,
    info: &'a BuildInfo,
    pesign_admitted: bool,
    execution: Execution,
) -> Result<BuildPlan<'a>> {
    ensure!(
        execution == Execution::NativeKvm && cfg.build.vm_type == VmType::Kvm,
        "expected native KVM execution"
    );
    validate_kvm_for_arch(&cfg.worker.hostarch, info, pesign_admitted)
}

/// Validates the same four-format plan in the session, controller, and Pod phases.
pub(crate) fn validate_pod_for_arch<'a>(arch: &str, info: &'a BuildInfo) -> Result<BuildPlan<'a>> {
    ensure!(
        info.followupfile.is_none() && matches!(info.followupsteps, None | Some(0)),
        "PESIGN followup requires a capable native KVM session"
    );
    let plan = BuildPlan::with_mode(info, Mode::Normal)?;
    native_inputs::validate(&plan, arch, false)?;
    Ok(plan)
}

fn validate_kvm_for_arch<'a>(
    arch: &str,
    info: &'a BuildInfo,
    pesign_admitted: bool,
) -> Result<BuildPlan<'a>> {
    let mode = match (
        info.followupfile.as_ref().map(FileName::as_str),
        info.followupsteps,
    ) {
        (None, None | Some(0)) => Mode::Normal,
        (Some(PESIGN_SPEC), Some(1)) => {
            ensure!(
                pesign_admitted,
                "pesign followup requires a capable KVM session"
            );
            Mode::Followup
        }
        _ => bail!("unsupported followup: expected {PESIGN_SPEC} at step 1"),
    };
    let plan = BuildPlan::with_mode(info, mode)?;
    ensure!(
        native::supports_format(arch, plan.format()),
        "native KVM does not support this recipe format on {arch}"
    );
    if plan.dependencies != RecipeType::Spec {
        let config = if plan.config.recipe_type == "deb" {
            Cow::Owned(prjconf::read_obsr_config(
                arch.as_bytes(),
                info.config.as_deref().unwrap_or_default().as_bytes(),
            ))
        } else {
            Cow::Borrowed(&plan.config)
        };
        let format = prjconf::effective_format(&config).map_err(anyhow::Error::msg)?;
        ensure!(
            matches!(
                (plan.dependencies, format),
                (RecipeType::Dsc, RepositoryFormat::Debian)
                    | (RecipeType::Arch, RepositoryFormat::Arch)
                    | (RecipeType::Apk, RepositoryFormat::Apk)
            ),
            "project repository format conflicts with native KVM recipe"
        );
    }
    native_inputs::validate(&plan, arch, true)?;
    Ok(plan)
}

/// The recipe filename as materialized in `.build-srcdir` before service prefixes are stripped.
fn recipe(info: &BuildInfo) -> Result<(&str, RecipeType)> {
    let name = info
        .file
        .as_deref()
        .filter(|name| !name.is_empty())
        .or(info.specfile.as_deref())
        .context("buildinfo has no recipe filename")?;
    ensure!(
        name.len() <= 255
            && FileName::try_from(name).is_ok()
            && !name.chars().any(|ch| ch.is_whitespace() || ch.is_control()),
        "invalid recipe filename"
    );
    let basename = if name.starts_with("_service:") {
        name.rsplit_once(':').map_or(name, |(_, tail)| tail)
    } else {
        name
    };
    ensure!(
        !basename.starts_with("Dockerfile."),
        "Dockerfile image builds are not supported"
    );
    ensure!(
        basename != "debian.control",
        "debian.control is not supported by native builders; use a .dsc source package"
    );
    let kind = match recipe_format(name) {
        Some(RecipeFormat::Rpm) => RecipeType::Spec,
        Some(RecipeFormat::Debian) => RecipeType::Dsc,
        Some(RecipeFormat::Arch) => RecipeType::Arch,
        Some(RecipeFormat::Alpine) => RecipeType::Apk,
        _ => bail!("unsupported recipe {name:?}"),
    };
    Ok((name, kind))
}

#[derive(Debug)]
pub(crate) struct BuildPlan<'a> {
    pub(crate) info: &'a BuildInfo,
    pub(crate) name: &'a str,
    pub(crate) dependencies: RecipeType,
    pub(crate) mode: Mode,
    pub(super) config: BuildConfig,
}

impl<'a> BuildPlan<'a> {
    #[cfg(test)]
    pub(crate) fn new(info: &'a BuildInfo) -> Result<Self> {
        Self::with_mode(info, Mode::Normal)
    }

    pub(super) fn with_mode(info: &'a BuildInfo, mode: Mode) -> Result<Self> {
        let (name, kind) = recipe(info)?;
        let arch = info.arch.as_ref().context("missing build architecture")?;
        let text = info
            .config
            .as_deref()
            .context("missing build configuration")?;
        let config = prjconf::read_config(arch.as_str().as_bytes(), text.as_bytes());
        check_format(kind, &config)?;
        ensure!(
            info.check != Some(false) || kind == RecipeType::Spec,
            crate::recipe_checks::NATIVE_REQUIRED
        );
        ensure!(config.modules.is_none(), "modularity is not supported");
        let name = if mode.is_followup() {
            ensure!(
                kind == RecipeType::Spec,
                "pesign followup requires an RPM recipe"
            );
            PESIGN_SPEC
        } else {
            name
        };
        Ok(Self {
            info,
            name,
            config,
            dependencies: kind,
            mode,
        })
    }

    pub(crate) fn effective_config(&self) -> Cow<'a, [u8]> {
        let config = self.info.config.as_deref().unwrap_or_default().as_bytes();
        // Normalize the OBSR alias without appending inside an open Macros: block.
        if self.config.recipe_type == "deb" {
            Cow::Owned(prjconf::combine_configs(&[config, b"Type: dsc\n"]).into())
        } else {
            Cow::Borrowed(config)
        }
    }

    pub(super) fn format(&self) -> RecipeFormat {
        match self.dependencies {
            RecipeType::Spec => RecipeFormat::Rpm,
            RecipeType::Dsc => RecipeFormat::Debian,
            RecipeType::Arch => RecipeFormat::Arch,
            RecipeType::Apk => RecipeFormat::Alpine,
            _ => unreachable!("build plan only admits native recipe formats"),
        }
    }
}

fn check_format(kind: RecipeType, config: &BuildConfig) -> Result<()> {
    if let Some(error) = &config.parse_error {
        bail!("invalid project configuration: {error}");
    }
    if kind == RecipeType::Apk {
        ensure!(
            config.recipe_type == "apk",
            "project Type conflicts with APKBUILD"
        );
        ensure!(
            config.binarytype == "apk",
            "project Binarytype conflicts with APKBUILD"
        );
        ensure!(
            matches!(config.repotype.as_slice(), [repo] if repo.as_slice() == b"apk"),
            "APKBUILD requires explicit Repotype: apk without other repository types"
        );
        return Ok(());
    }
    ensure!(
        !config.repotype.iter().any(|repo| {
            let name = repo.as_slice();
            name == b"apk" || name.starts_with(b"apk:")
        }),
        "project Repotype conflicts with build recipe"
    );
    let (recipe_type, binary_type) = match kind {
        RecipeType::Spec => (
            matches!(config.recipe_type.as_slice(), b"spec" | b"UNDEFINED"),
            b"rpm".as_slice(),
        ),
        RecipeType::Dsc => (
            matches!(
                config.recipe_type.as_slice(),
                b"dsc" | b"deb" | b"UNDEFINED"
            ),
            b"deb".as_slice(),
        ),
        RecipeType::Arch => (
            matches!(config.recipe_type.as_slice(), b"arch" | b"UNDEFINED"),
            b"arch".as_slice(),
        ),
        _ => bail!("unsupported native recipe format"),
    };
    ensure!(recipe_type, "project Type conflicts with build recipe");
    ensure!(
        config.binarytype == "UNDEFINED" || config.binarytype.as_slice() == binary_type,
        "project Binarytype conflicts with build recipe"
    );
    Ok(())
}

pub(super) fn effective_engine(kind: RecipeType, config: &BuildConfig) -> Option<&[u8]> {
    let flag: &[u8] = match kind {
        RecipeType::Spec => b"buildengine.spec",
        RecipeType::Dsc => b"buildengine.dsc",
        RecipeType::Apk => b"buildengine.apk",
        _ => return None,
    };
    let engine = config
        .buildengine
        .as_ref()
        .map(|engine| engine.as_slice())
        .filter(|&engine| {
            // For APK, a nonempty "0" is an explicit engine.
            !matches!(engine, b"" | b"UNDEFINED") && (kind == RecipeType::Apk || engine != b"0")
        })
        .or_else(|| config.buildflag(flag).map(FlagValue::as_bytes));
    if kind == RecipeType::Apk {
        engine.filter(|&value| !matches!(value, b"" | b"UNDEFINED"))
    } else {
        engine
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) const ARCH: &str = "x86_64";

    fn job() -> BuildInfo {
        let mut info = BuildInfo::default();
        info.project = Some("home:demo".parse().unwrap());
        info.repository = Some("standard".parse().unwrap());
        info.package = Some("sample:flavor".parse().unwrap());
        info.arch = Some(ARCH.parse().unwrap());
        info.srcmd5 = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".parse().unwrap());
        info
    }

    #[test]
    fn preflight_handles_all_four_native_formats() -> Result<()> {
        for (recipe, config, kind, wrong_binary) in [
            ("sample.spec", "Type: spec", RecipeType::Spec, "tool.deb"),
            ("sample.dsc", "Type: deb", RecipeType::Dsc, "tool.rpm"),
            (
                "_service:scm:PKGBUILD",
                "Type: arch",
                RecipeType::Arch,
                "tool.apk",
            ),
            (
                "_service:scm:APKBUILD",
                "Type: apk\nBinarytype: apk\nRepotype: apk",
                RecipeType::Apk,
                "tool.rpm",
            ),
        ] {
            let mut info = job();
            info.file = Some(recipe.into());
            info.config = Some(config.into());
            let plan = validate_pod_for_arch(ARCH, &info)?;
            assert_eq!((plan.name, plan.dependencies), (recipe, kind));
            validate_kvm_for_arch(ARCH, &info, false)
                .with_context(|| format!("native x86_64 KVM rejected {recipe}"))?;
            info.check = Some(false);
            assert_eq!(
                validate_pod_for_arch(ARCH, &info).is_ok(),
                kind == RecipeType::Spec,
                "{recipe}: only certified RPM may disable checks"
            );
            assert_eq!(
                validate_kvm_for_arch(ARCH, &info, false).is_ok(),
                kind == RecipeType::Spec,
                "{recipe}: only certified RPM may disable checks on KVM"
            );
            info.check = None;
            info.arch = Some("aarch64".parse()?);
            assert_eq!(
                validate_kvm_for_arch("aarch64", &info, false).is_ok(),
                kind == RecipeType::Spec,
                "{recipe}: only RPM is supported on AArch64 KVM"
            );
            info.arch = Some(ARCH.parse()?);
            let mut dep = obsr_model::xml::buildinfo::BuildDependency::default();
            dep.name = Some("tool".into());
            dep.hdrmd5 = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".parse()?);
            dep.binary = Some(wrong_binary.parse()?);
            info.build_dependencies.push(dep);
            assert!(validate_pod_for_arch(ARCH, &info).is_err(), "{recipe}");
            assert!(
                validate_kvm_for_arch(ARCH, &info, false).is_err(),
                "{recipe}"
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_incompatible_modes_before_fetching() -> Result<()> {
        let mut info = job();
        for (file, config) in [
            ("sample.spec", "Type: spec\nBuildFlags: vmfstype:ext4"),
            ("sample.spec", "Type: spec\nBuildEngine: debbuild"),
            ("sample.dsc", "Type: dsc\nBuildEngine: debootstrap"),
            (
                "PKGBUILD",
                "Type: arch\nBuildFlags: buildengine.arch:foreign",
            ),
            ("APKBUILD", "Type: apk\nBinarytype: apk"),
            (
                "APKBUILD",
                "Type: apk\nBinarytype: apk\nRepotype: apk\nBuildEngine: 0",
            ),
            ("Dockerfile.spec", "Type: spec"),
            ("debian/control", "Type: dsc"),
        ] {
            info.file = Some(file.into());
            info.config = Some(config.into());
            assert!(
                validate_pod_for_arch(ARCH, &info).is_err(),
                "{file} {config}"
            );
            assert!(
                validate_kvm_for_arch(ARCH, &info, false).is_err(),
                "{file} {config}"
            );
        }
        info.file = Some("_service:gen:debian.control".into());
        info.config = Some("Type: dsc".into());
        let error = validate_pod_for_arch(ARCH, &info).expect_err("legacy-only Debian recipe");
        assert!(error.to_string().contains("use a .dsc"));
        Ok(())
    }

    #[test]
    fn rejects_mismatched_kvm_repository_types() {
        let mut info = job();
        for (file, config) in [
            ("sample.dsc", "Type: deb\nRepotype: rpm-md"),
            ("PKGBUILD", "Type: arch\nRepotype: debian"),
        ] {
            info.file = Some(file.into());
            info.config = Some(config.into());
            assert!(validate_kvm_for_arch(ARCH, &info, false).is_err(), "{file}");
        }
    }

    #[test]
    fn requires_capable_kvm_for_the_first_pesign_followup() -> Result<()> {
        let mut info = job();
        info.file = Some("sample.spec".into());
        info.config = Some("Type: spec".into());
        info.followupfile = Some(PESIGN_SPEC.parse()?);
        info.followupsteps = Some(1);
        assert!(validate_pod_for_arch(ARCH, &info).is_err());
        assert!(validate_kvm_for_arch(ARCH, &info, false).is_err());
        let plan = validate_kvm_for_arch(ARCH, &info, true)?;
        assert!(plan.mode.is_followup());
        assert_eq!(plan.name, PESIGN_SPEC);
        info.file = Some("sample.dsc".into());
        info.config = Some("Type: dsc".into());
        assert!(validate_kvm_for_arch(ARCH, &info, true).is_err());
        info.file = Some("sample.spec".into());
        info.config = Some("Type: spec".into());
        info.followupsteps = Some(2);
        assert!(validate_kvm_for_arch(ARCH, &info, true).is_err());
        Ok(())
    }

    #[test]
    fn kvm_requires_consistent_native_architectures() -> Result<()> {
        let mut info = job();
        info.file = Some("sample.spec".into());
        info.config = Some("Type: spec".into());
        validate_kvm_for_arch(ARCH, &info, false)?;
        for arch in ["aarch64", "s390x", "ppc64le"] {
            assert!(validate_kvm_for_arch(arch, &info, false).is_err(), "{arch}");
        }
        info.hostarch = Some("aarch64".parse()?);
        assert!(validate_kvm_for_arch(ARCH, &info, false).is_err());
        info.hostarch = None;
        info.crossarch = Some("aarch64".parse()?);
        assert!(validate_kvm_for_arch(ARCH, &info, false).is_err());
        Ok(())
    }
}
