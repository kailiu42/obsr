//! Render the upstream worker's obs-build invocation.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use obsr_buildrecipe::prjconf::{self, BuildConfig, FlagValue};
use obsr_buildrecipe::recipe::RecipeType;
use obsr_model::{types::FileName, xml::BuildInfo};
use obsr_proto::worker::v1::ResourceGrant;

use super::{
    VmType,
    pesign::{Mode, RECIPE as PESIGN_SPEC},
    recipe::RecipeFeatures,
    results, rpmlist, vm,
};
use crate::{
    config::WorkerConfig,
    hostinfo, inputs,
    resources::{Execution, MIB},
};

/// Rejects unsupported jobs before resolving or downloading their inputs.
pub(crate) fn validate<'a>(
    cfg: &WorkerConfig,
    info: &'a BuildInfo,
    pesign_admitted: bool,
    execution: Execution,
) -> Result<BuildPlan<'a>> {
    ensure!(
        info.check != Some(false) || execution == Execution::NativeKvm,
        crate::recipe_checks::NATIVE_REQUIRED
    );
    validate_assignment(
        &cfg.worker.hostarch,
        info,
        pesign_admitted,
        execution,
        cfg.build.vm_type,
    )
}

pub(crate) fn validate_for_arch<'a>(hostarch: &str, info: &'a BuildInfo) -> Result<BuildPlan<'a>> {
    validate_assignment(hostarch, info, false, Execution::Legacy, VmType::Kube)
}

fn validate_assignment<'a>(
    hostarch: &str,
    info: &'a BuildInfo,
    pesign_admitted: bool,
    execution: Execution,
    vm_type: VmType,
) -> Result<BuildPlan<'a>> {
    let mode = match (
        info.followupfile.as_ref().map(FileName::as_str),
        info.followupsteps,
    ) {
        (None, None | Some(0)) => Mode::Normal,
        (Some(PESIGN_SPEC), Some(1)) => {
            ensure!(
                pesign_admitted
                    && matches!(execution, Execution::Legacy | Execution::NativeKvm)
                    && vm_type == VmType::Kvm,
                "pesign followup requires a capable KVM session"
            );
            Mode::Followup
        }
        _ => bail!("unsupported followup: expected {PESIGN_SPEC} at step 1"),
    };
    validate_job(hostarch, info)?;
    BuildPlan::with_mode(info, mode)
}

fn validate_job(hostarch: &str, info: &BuildInfo) -> Result<()> {
    ensure!(
        info.reprorepoid.is_none() && info.reprojobid.is_none(),
        "_reproduciblecheck builds are not supported"
    );
    ensure!(
        info.crossarch.is_none()
            && (info.hostarch.is_none() || info.hostarch == info.arch)
            && info.system_paths.is_empty()
            && !info.build_dependencies.iter().any(|dep| {
                dep.sysroot == Some(true)
                    || dep.cbpreinstall == Some(true)
                    || dep.cbinstall == Some(true)
            }),
        "cross builds are not supported"
    );
    ensure!(
        info.modules.is_empty()
            && info.modularity_package.is_none()
            && info.modularity_srcmd5.is_none()
            && info.modularity_macros.is_none()
            && info.modularity_label.is_none()
            && info.modularity_platform.is_none()
            && info.modularity_meta.is_none()
            && info.modularity_yaml.is_none(),
        "modularity is not supported"
    );
    ensure!(
        info.slsaprovenance != Some(true),
        "slsaprovenance is not supported"
    );
    ensure!(info.obsgendiff.is_none(), "obsgendiff is not supported");
    ensure!(
        info.preinstallimage.is_none(),
        "preinstallimage is not supported"
    );
    ensure!(
        info.image_types.is_empty()
            && info.container_paths.is_empty()
            && info.containerannotation.is_none(),
        "image mode is not supported"
    );
    if let Some(error) = info.error.as_deref().filter(|error| !error.is_empty()) {
        bail!("buildinfo reports an error: {error}");
    }
    CommandInfo::new(info)?.helper(hostarch)?;
    for dep in &info.build_dependencies {
        ensure!(
            !rpmlist::is_extra_source(dep),
            "additional source dependencies are not supported"
        );
        rpmlist::dependency_name(dep)?;
    }
    Ok(())
}

/// The recipe filename as materialized in `.build-srcdir`.
///
/// Keep service prefixes in the source path: obs-build strips them after
/// copying the source tree, before invoking the recipe's build phase.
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
    let kind = if name.starts_with("_service:") {
        name.rsplit_once(':').map_or(name, |(_, tail)| tail)
    } else {
        name
    };
    ensure!(
        !kind.starts_with("Dockerfile."),
        "Dockerfile image builds are not supported"
    );
    match RecipeType::from_recipe_name(name.as_bytes()) {
        Some(kind @ (RecipeType::Spec | RecipeType::Dsc | RecipeType::Arch | RecipeType::Apk)) => {
            Ok((name, kind))
        }
        _ => bail!("unsupported recipe {name:?}"),
    }
}

/// All phases use the same selected file and expanded project configuration.
#[derive(Debug)]
pub(crate) struct BuildPlan<'a> {
    pub(crate) info: &'a BuildInfo,
    pub(crate) name: &'a str,
    pub(crate) dependencies: RecipeType,
    pub(crate) mode: Mode,
    pub(super) kind: RecipeType,
    pub(super) config: BuildConfig,
}

impl<'a> BuildPlan<'a> {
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
        let dependencies = check_format(kind, &config)?;
        ensure!(config.modules.is_none(), "modularity is not supported");
        let name = if mode.is_followup() {
            ensure!(
                kind == RecipeType::Spec
                    && dependencies == RecipeType::Spec
                    && matches!(config.recipe_type.as_slice(), b"UNDEFINED" | b"spec")
                    && matches!(config.binarytype.as_slice(), b"UNDEFINED" | b"rpm")
                    && matches!(effective_engine(kind, &config), None | Some(b"build")),
                "pesign followup requires an RPM recipe, RPM configuration and the standard RPM engine"
            );
            ensure!(
                info.build_dependencies.iter().all(|dep| {
                    dep.binary.as_ref().is_none_or(|file| {
                        inputs::matches_binary_suffix(dependencies, file.as_str())
                    })
                }),
                "pesign followup requires RPM build dependencies"
            );
            PESIGN_SPEC
        } else {
            name
        };
        Ok(Self {
            info,
            name,
            kind,
            config,
            dependencies,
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
}

fn check_format(kind: RecipeType, config: &BuildConfig) -> Result<RecipeType> {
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
        // Repotype is a list, but a later assignment replaces the whole list.
        ensure!(
            matches!(config.repotype.as_slice(), [repo] if repo.as_slice() == b"apk"),
            "APKBUILD requires explicit Repotype: apk without other repository types"
        );
        ensure!(
            matches!(effective_engine(kind, config), None | Some(b"build")),
            "APKBUILD requires the native obs-build engine"
        );
        return Ok(kind);
    }
    ensure!(
        !config.repotype.iter().any(|repo| {
            let name = repo.as_slice();
            name == b"apk" || name.starts_with(b"apk:")
        }),
        "project Repotype conflicts with build recipe"
    );
    let debbuild = kind == RecipeType::Spec && effective_engine(kind, config) == Some(b"debbuild");
    let dependencies = if debbuild { RecipeType::Dsc } else { kind };
    let matches = match config.recipe_type.as_slice() {
        b"UNDEFINED" => true,
        b"dsc" | b"deb" => dependencies == RecipeType::Dsc,
        b"arch" => kind == RecipeType::Arch,
        b"apk" => false,
        _ => !matches!(kind, RecipeType::Dsc | RecipeType::Arch),
    };
    ensure!(matches, "project Type conflicts with build recipe");
    let matches = match config.binarytype.as_slice() {
        b"UNDEFINED" => true,
        b"deb" => dependencies == RecipeType::Dsc,
        b"arch" => dependencies == RecipeType::Arch,
        b"apk" => false,
        _ => !matches!(dependencies, RecipeType::Dsc | RecipeType::Arch),
    };
    ensure!(matches, "project Binarytype conflicts with build recipe");
    Ok(dependencies)
}

pub(crate) fn vm_disk_mib(configured: u32, grant: Option<&ResourceGrant>) -> Result<u64> {
    match grant {
        Some(grant) => Ok(grant
            .charged
            .as_ref()
            .context("missing resource charge")?
            .disk_bytes
            / MIB),
        None => Ok(u64::from(configured)),
    }
}

/// Identifies the build root (and VM files) for both builds and control commands.
pub(super) fn root_args(cfg: &WorkerConfig, root: &Path) -> Vec<OsString> {
    let mut args = Vec::with_capacity(8);
    push_vm_root_args(&mut args, cfg.build.vm_type, root);
    args
}

fn push_vm_root_args(args: &mut Vec<OsString>, vm: VmType, root: &Path) {
    push_option(args, "--root", vm::build_root(root));
    if vm != VmType::Kube {
        push_option(args, "--vm-type", vm.as_str());
    }
    if vm == VmType::Kvm {
        push_option(args, "--vm-disk", root.join(".vm-disk"));
        push_option(args, "--vm-swap", root.join(".vm-swap"));
    }
}

/// The command and whether it exposes uninstalled package archives to the build.
#[derive(Debug)]
pub(crate) struct Invocation<'a> {
    pub(crate) argv: Vec<OsString>,
    pub(crate) jobs: u32,
    pub(crate) exposes_binary_archives: bool,
    pub(crate) layout: results::Layout,
    pub(crate) config: Cow<'a, [u8]>,
}

pub(crate) const POD_OBS_BUILD: &str = "/usr/lib/build/build";

pub(crate) fn pod_build<'a>(
    hostarch: &str,
    jobs: u32,
    root: &Path,
    plan: &BuildPlan<'a>,
    recipe: &[u8],
) -> Result<Invocation<'a>> {
    let features = RecipeFeatures::inspect(recipe)?;
    ensure!(
        !features.needs_project_certificate,
        "needssslcertforbuild is not supported by Kubernetes builds"
    );
    ensure!(
        !features.needs_project_public_key,
        "needspubkeyforbuild is not supported by Kubernetes builds"
    );
    render(
        &Settings {
            hostarch,
            jobs,
            threads: 0,
            obs_build: Path::new(POD_OBS_BUILD),
            vm_type: VmType::Kube,
            memory: 0,
            disk: 0,
            swap: 0,
            filesystem: "",
            grant: None,
        },
        root,
        plan,
        features,
    )
}

/// Renders argv from the verified recipe features, including the tool or cando helper.
pub(super) fn build<'a>(
    cfg: &WorkerConfig,
    root: &Path,
    plan: &BuildPlan<'a>,
    features: RecipeFeatures,
    grant: Option<&ResourceGrant>,
) -> Result<Invocation<'a>> {
    render(
        &Settings {
            hostarch: &cfg.worker.hostarch,
            jobs: cfg.worker.jobs,
            threads: cfg.worker.threads,
            obs_build: cfg.build.obs_build()?,
            vm_type: cfg.build.vm_type,
            memory: cfg.build.vm.memory,
            disk: cfg.build.vm.disk,
            swap: cfg.build.vm.swap,
            filesystem: &cfg.build.vm.filesystem,
            grant,
        },
        root,
        plan,
        features,
    )
}

struct Settings<'a> {
    hostarch: &'a str,
    jobs: u32,
    threads: u32,
    obs_build: &'a Path,
    vm_type: VmType,
    memory: u32,
    disk: u32,
    swap: u32,
    filesystem: &'a str,
    grant: Option<&'a ResourceGrant>,
}

struct CommandInfo<'a> {
    project: &'a str,
    repository: &'a str,
    package: &'a str,
    arch: &'a str,
    helper_arch: &'a str,
    srcmd5: &'a str,
}

impl<'a> CommandInfo<'a> {
    fn new(info: &'a BuildInfo) -> Result<Self> {
        let arch = info.arch.as_ref().context("buildinfo has no target arch")?;
        Ok(Self {
            project: info
                .project
                .as_ref()
                .context("buildinfo has no project")?
                .as_ref(),
            repository: info
                .repository
                .as_ref()
                .context("buildinfo has no repository")?
                .as_ref(),
            package: info
                .package
                .as_ref()
                .context("buildinfo has no package")?
                .as_ref(),
            arch: arch.as_ref(),
            helper_arch: info.hostarch.as_ref().unwrap_or(arch).as_ref(),
            srcmd5: info
                .srcmd5
                .as_ref()
                .or(info.verifymd5.as_ref())
                .context("buildinfo has no source checksum")?
                .as_ref(),
        })
    }

    fn helper(&self, hostarch: &str) -> Result<Option<&'static str>> {
        hostinfo::helper(hostarch, self.helper_arch)
    }
}

fn render<'a>(
    settings: &Settings<'_>,
    root: &Path,
    plan: &BuildPlan<'a>,
    features: RecipeFeatures,
) -> Result<Invocation<'a>> {
    let info = plan.info;
    let job = CommandInfo::new(info)?;
    let recipe_name = plan.name;
    let prjconf = &plan.config;
    let kind = plan.kind;
    let engine = effective_engine(kind, prjconf);
    let config = plan.effective_config();
    let enabled = |flag: &[u8]| prjconf.buildflag(flag).filter(|value| value.is_truthy());

    let mut args = Vec::with_capacity(52);
    if let Some(helper) = job.helper(settings.hostarch)? {
        args.push(helper.into());
    }
    args.push(settings.obs_build.into());
    push_vm_root_args(&mut args, settings.vm_type, root);
    args.push("--statistics".into());
    if settings.vm_type == VmType::Kvm {
        args.push("--vm-watchdog".into());
        let memory = if let Some(grant) = settings.grant {
            let charged = grant.charged.as_ref().context("missing resource charge")?;
            charged.memory_bytes / MIB
        } else {
            u64::from(settings.memory)
        };
        push_nonzero(&mut args, "--memory", memory);
        push_nonzero(
            &mut args,
            "--vmdisk-rootsize",
            vm_disk_mib(settings.disk, settings.grant)?,
        );
        push_nonzero(&mut args, "--vmdisk-swapsize", u64::from(settings.swap));
        let filesystem =
            enabled(b"vmfstype").map_or(settings.filesystem.as_bytes(), FlagValue::as_bytes);
        if !filesystem.is_empty() {
            push_option(
                &mut args,
                "--vmdisk-filesystem",
                OsStr::from_bytes(filesystem),
            );
        }
        if let Some(options) = enabled(b"vmfsoptions") {
            push_option(
                &mut args,
                "--vmdisk-filesystem-options",
                OsStr::from_bytes(options.as_bytes()),
            );
        }
    }

    args.extend(["--clean".into(), "--changelog".into()]);
    if plan.mode.is_followup() {
        // Run rpmbuild -bb: preserve any SRPMs copied by the recipe, but
        // don't create an outer SRPM or regenerate existing baselibs.
        push_option(&mut args, "--stage", "b");
    } else {
        args.push("--baselibs-internal".into());
    }
    push_option(&mut args, "--dist", root.join(".build.config"));
    push_option(&mut args, "--rpmlist", root.join(".build.rpmlist"));
    if settings.vm_type == VmType::Kube {
        // The wrapper captures stdout/stderr without letting obs-build replace it.
        args.push("--norootforbuild".into());
        push_option(&mut args, "--cachedir", root.join(".build-cache"));
    } else {
        push_option(&mut args, "--logfile", root.join(".build.log"));
    }
    if let Some(release) = &info.release {
        push_option(&mut args, "--release", release.as_str());
    }
    if info.debuginfo == Some(true) {
        args.push("--debug".into());
    }
    push_option(&mut args, "--arch", job.arch);
    let max_jobs = enabled(b"maxjobs")
        .and_then(|flag| {
            std::str::from_utf8(flag.as_bytes())
                .ok()?
                .parse::<u32>()
                .ok()
        })
        .filter(|max| *max != 0);
    let jobs = settings.grant.map_or(settings.jobs, |grant| grant.jobs);
    let jobs = max_jobs.map_or(jobs, |max| jobs.min(max));
    push_nonzero(&mut args, "--jobs", u64::from(jobs));
    if settings.grant.is_none() {
        push_nonzero(&mut args, "--threads", u64::from(settings.threads));
    }
    push_option(
        &mut args,
        "--reason",
        format!(
            "Building {} for project '{}' repository '{}' arch '{}' srcmd5 '{}'",
            job.package, job.project, job.repository, job.arch, job.srcmd5,
        ),
    );
    if enabled(b"nodisturl").is_none()
        && let Some(disturl) = info.disturl.as_deref().filter(|value| !value.is_empty())
    {
        push_option(&mut args, "--disturl", disturl);
    }
    if enabled(b"setvcs").is_some()
        && let Some(vcs) = info.vcs.as_deref().filter(|value| !value.is_empty())
    {
        push_option(&mut args, "--vcs", vcs);
    }
    if let Some(buildtime) = info.buildtime.filter(|time| *time != 0) {
        push_option(&mut args, "--buildtime", buildtime.to_string());
    }
    let (package, flavor) = job
        .package
        .rsplit_once(':')
        .filter(|(package, _)| !matches!(*package, "_product" | "_patchinfo"))
        .map_or((job.package, None), |(name, flavor)| (name, Some(flavor)));
    if features.needs_obspackage {
        args.push(format!("--obspackage={package}").into());
    }
    if let Some(flavor) = flavor {
        args.push(format!("--buildflavor={flavor}").into());
    }
    args.push(
        root.join(".build-srcdir")
            .join(recipe_name)
            .into_os_string(),
    );
    Ok(Invocation {
        argv: args,
        jobs,
        config,
        layout: results::Layout::for_recipe(kind, engine),
        exposes_binary_archives: features.needs_binaries
            || matches!(
                (kind, engine),
                (RecipeType::Spec, Some(b"mock")) | (RecipeType::Dsc, Some(b"debootstrap"))
            ),
    })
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
            // Preserve legacy engine selection for the existing formats.
            // For APK, obs-build treats a nonempty "0" as an explicit engine.
            !matches!(engine, b"" | b"UNDEFINED") && (kind == RecipeType::Apk || engine != b"0")
        })
        .or_else(|| config.buildflag(flag).map(FlagValue::as_bytes));
    if kind == RecipeType::Apk {
        engine.filter(|&value| !matches!(value, b"" | b"UNDEFINED"))
    } else {
        engine
    }
}

fn push_option(args: &mut Vec<OsString>, key: &'static str, value: impl Into<OsString>) {
    args.push(key.into());
    args.push(value.into());
}

fn push_nonzero(args: &mut Vec<OsString>, key: &'static str, value: u64) {
    if value != 0 {
        push_option(args, key, value.to_string());
    }
}

#[cfg(test)]
mod tests {
    use obsr_model::xml::buildinfo::{BuildDependency, GeneratedDiffTarget, PreinstallImage};

    use super::*;

    fn invocation<'a>(
        settings: &Settings<'_>,
        root: &Path,
        info: &'a BuildInfo,
        recipe: &[u8],
    ) -> Result<Invocation<'a>> {
        render(
            settings,
            root,
            &BuildPlan::new(info)?,
            RecipeFeatures::inspect(recipe)?,
        )
    }

    fn job() -> BuildInfo {
        let mut info = BuildInfo::default();
        info.project = Some("home:demo".parse().unwrap());
        info.repository = Some("standard".parse().unwrap());
        info.package = Some("sample:flavor".parse().unwrap());
        info.arch = Some("i586".parse().unwrap());
        info.srcmd5 = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".parse().unwrap());
        info.config = Some(
            "BuildFlags: vmfstype:ext4 vmfsoptions:nodirindex setvcs\n\
             %ifarch i586\n\
             BuildFlags: maxjobs:2 nodisturl\n\
             %endif\n"
                .into(),
        );
        info.file = Some("sample.spec".into());
        info.release = Some("42.1".into());
        info.debuginfo = Some(true);
        info.disturl = Some("obs://obs/home:demo/standard/source-sample".into());
        info.vcs = Some("https://example.org/sample.git".into());
        info.buildtime = Some(123);
        info
    }

    fn settings(vm_type: VmType) -> Settings<'static> {
        Settings {
            vm_type,
            hostarch: "x86_64",
            jobs: 8,
            threads: 4,
            obs_build: Path::new("/usr/bin/build"),
            memory: 2048,
            disk: 10240,
            swap: 1024,
            filesystem: "xfs",
            grant: None,
        }
    }

    #[test]
    fn golden_granted_argv() {
        use obsr_proto::worker::v1::ResourceVector;

        let grant = ResourceGrant {
            charged: Some(ResourceVector {
                memory_bytes: 3072 * MIB + 7,
                disk_bytes: 4096 * MIB + MIB - 1,
                cpu_millis: 1500,
            }),
            jobs: 3,
            cpu_limit_millis: 1500,
        };
        let mut info = job();
        for (vm_type, golden, jobs) in [
            (
                VmType::Kvm,
                include_str!("../../tests/golden/args/kvm-grant.txt"),
                2,
            ),
            (
                VmType::Podman,
                include_str!("../../tests/golden/args/podman-grant.txt"),
                3,
            ),
        ] {
            if vm_type == VmType::Podman {
                info.config = Some("BuildFlags: setvcs nodisturl\n".into());
            }
            let settings = Settings {
                grant: Some(&grant),
                ..settings(vm_type)
            };
            let invocation = invocation(&settings, Path::new("/jobs/0"), &info, b"@OBS_PACKAGE@")
                .expect("render granted command");
            assert_eq!(invocation.jobs, jobs, "{vm_type:?}");
            assert_eq!(
                invocation.argv,
                golden.lines().map(OsString::from).collect::<Vec<_>>(),
                "{vm_type:?}"
            );
        }
    }

    #[test]
    fn golden_obs_build_argv() {
        let info = job();
        for (vm_type, golden) in [
            (VmType::Kvm, include_str!("../../tests/golden/args/kvm.txt")),
            (
                VmType::Podman,
                include_str!("../../tests/golden/args/podman.txt"),
            ),
        ] {
            let invocation = invocation(
                &settings(vm_type),
                Path::new("/jobs/0"),
                &info,
                b"Name: @OBS_PACKAGE@",
            )
            .expect("render OBS command");
            assert_eq!(
                invocation.argv,
                golden.lines().map(OsString::from).collect::<Vec<_>>(),
                "{vm_type:?}"
            );
        }
    }

    #[test]
    fn golden_podman_apk_argv() {
        let mut info = job();
        info.arch = Some("x86_64".parse().unwrap());
        info.file = Some("_service:source:APKBUILD".into());
        info.config = Some("Preinstall: apk-tools\nRepotype: apk\nBuildFlags: setvcs:0\n".into());
        let invocation = invocation(
            &settings(VmType::Podman),
            Path::new("/jobs/0"),
            &info,
            b"pkgname=sample",
        )
        .expect("render native Podman APK command");
        let golden = include_str!("../../tests/golden/args/podman-apk.txt");
        assert_eq!(
            invocation.argv,
            golden.lines().map(OsString::from).collect::<Vec<_>>()
        );
    }

    #[test]
    fn raw_binary_exposure_follows_recipe_markers_and_effective_engines() {
        let settings = settings(VmType::Podman);
        let mut info = job();
        for (name, recipe, config, exposed) in [
            (
                "sample.spec",
                "Name: sample\n#\tneedsbinariesforbuild ",
                "",
                true,
            ),
            ("sample.spec", "#needsbinariesforbuild-other\n", "", false),
            ("sample.spec", " # needsbinariesforbuild\n", "", false),
            ("sample.dsc", "Obs: needsbinariesforbuild\n", "", false),
            ("sample.spec", "", "BuildEngine: mock\n", true),
            ("sample.dsc", "", "BuildEngine: debootstrap\n", true),
            (
                "_service:scm:debian.control",
                "",
                "Type: dsc\nBuildEngine: debootstrap\n",
                true,
            ),
            ("PKGBUILD", "", "BuildEngine: mock\n", false),
            (
                "sample.dsc",
                "",
                "BuildFlags: buildengine.dsc:debootstrap\n",
                true,
            ),
            (
                "sample.spec",
                "",
                "BuildFlags: buildengine.spec:mock\n",
                true,
            ),
            (
                "sample.spec",
                "",
                "BuildEngine: debbuild\nBuildFlags: buildengine.spec:mock\n",
                false,
            ),
        ] {
            info.file = Some(name.into());
            info.config = Some(config.into());
            let invocation = invocation(&settings, Path::new("/jobs/0"), &info, recipe.as_bytes())
                .expect("render job");
            assert_eq!(
                invocation.exposes_binary_archives, exposed,
                "{name}, {recipe:?}, {config:?}"
            );
        }
    }

    #[test]
    fn resolves_service_recipes_and_rejects_conflicting_formats() {
        let mut info = job();
        info.file = Some(String::new());
        info.specfile = Some("_service:scm:debian.control".into());
        info.config = Some("Type: deb\nMacros:\n%foo bar\n".into());
        let root = Path::new("/jobs/1");
        let invocation = invocation(&settings(VmType::Podman), root, &info, b"").unwrap();
        let parsed = prjconf::read_config(b"i586", &invocation.config);
        assert_eq!(parsed.recipe_type, "dsc");
        assert_eq!(parsed.binarytype, "deb");
        assert_eq!(
            invocation.argv.last().unwrap(),
            "/jobs/1/.build-srcdir/_service:scm:debian.control"
        );
        info.file = Some("_service:scm:PKGBUILD".into());
        assert!(BuildPlan::new(&info).is_err());
        info.config = Some("Preinstall: pacman\n".into());
        assert_eq!(
            BuildPlan::new(&info).unwrap().dependencies,
            RecipeType::Arch
        );
        for (name, config) in [
            ("debian.control", "Type: dsc\nBinarytype: rpm"),
            ("sample.dsc", "Type: arch"),
            ("PKGBUILD", "Type: arch\nBinarytype: deb"),
            ("sample.spec", "Type: deb"),
        ] {
            info.file = Some(name.into());
            info.config = Some(config.into());
            assert!(BuildPlan::new(&info).is_err());
        }
    }

    #[test]
    fn accepts_native_apk_and_uses_the_expanded_format() {
        let mut info = job();
        info.file = Some("_service:scm:APKBUILD".into());
        let root = Path::new("/jobs/1");
        for config in [
            "Type: apk\nBinarytype: apk\nRepotype: apk\nBuildEngine: build",
            "Binarytype: apk\nPreinstall: apk-tools\nRepotype: apk",
            "Type: apk\nRepotype: apk\nBuildFlags: buildengine.apk:build",
            "Repotype: rpm-md\n\
             %ifarch i586\nType: apk\nRepotype: apk\n\
             %else\nType: spec\nRepotype: rpm-md\n%endif",
            "Type: apk\nRepotype: apk\nBuildFlags: buildengine.apk:mock\nBuildEngine: build",
        ] {
            info.config = Some(config.into());
            let plan = BuildPlan::new(&info).unwrap_or_else(|err| panic!("{config:?}: {err}"));
            assert_eq!(plan.dependencies, RecipeType::Apk);
            let invocation = render(
                &settings(VmType::Podman),
                root,
                &plan,
                RecipeFeatures::default(),
            )
            .expect("render native APK build");
            assert_eq!(
                invocation.argv.last().unwrap(),
                "/jobs/1/.build-srcdir/_service:scm:APKBUILD"
            );
            assert!(
                invocation
                    .argv
                    .windows(2)
                    .any(|pair| pair[0] == "--arch" && pair[1] == "i586")
            );
            assert!(!invocation.exposes_binary_archives);
        }
    }

    #[test]
    fn rejects_apk_format_conflicts_in_both_directions() {
        let mut info = job();
        info.file = Some("APKBUILD".into());
        for (config, directive) in [
            ("Binarytype: apk\nRepotype: apk", "Type"),
            ("Type: spec\nBinarytype: apk\nRepotype: apk", "Type"),
            ("Type: apk\nBinarytype: rpm\nRepotype: apk", "Binarytype"),
            ("Type: apk", "Repotype"),
            ("Type: apk\nRepotype: rpm-md", "Repotype"),
            ("Type: apk\nRepotype: apk rpm-md", "Repotype"),
            ("Type: apk\nRepotype: apk\nRepotype:", "Repotype"),
            ("Type: apk\nRepotype: apk\nBuildEngine: mock", "engine"),
            (
                "Type: apk\nRepotype: apk\nBuildEngine: UNDEFINED\n\
                 BuildFlags: buildengine.apk:debootstrap",
                "engine",
            ),
            ("Type: apk\nRepotype: apk\nBuildEngine: 0", "engine"),
        ] {
            info.config = Some(config.into());
            let error = BuildPlan::new(&info).expect_err(config);
            assert!(error.to_string().contains(directive), "{config}: {error}");
        }
        for (recipe, config, directive) in [
            ("sample.spec", "Type: apk\nBinarytype: rpm", "Type"),
            ("sample.spec", "Type: spec\nBinarytype: apk", "Binarytype"),
            ("sample.spec", "Preinstall: apk-tools", "Type"),
            ("sample.spec", "Type: spec\nRepotype: apk", "Repotype"),
            (
                "sample.spec",
                "Type: spec\nRepotype: rpm-md apk",
                "Repotype",
            ),
            ("sample.dsc", "Type: dsc\nRepotype: apk", "Repotype"),
            ("PKGBUILD", "Type: arch\nRepotype: apk", "Repotype"),
        ] {
            info.file = Some(recipe.into());
            info.config = Some(config.into());
            let error = BuildPlan::new(&info).expect_err(config);
            assert!(error.to_string().contains(directive), "{config}: {error}");
        }
    }

    #[test]
    fn rejects_modes_outside_p1_even_with_service_prefix() {
        let mut info = job();
        for recipe in [
            "_delta",
            "_ptf",
            "_reproduciblecheck",
            "_preinstallimage",
            "_service:kiwi:sample.kiwi",
            "_service:docker:Dockerfile",
            "Dockerfile.spec",
            "image.productcompose",
            "mkosi.conf",
            "../sample.spec",
            "debian/control",
            "_service:scm:debian/control",
        ] {
            info.file = Some(recipe.into());
            assert!(super::recipe(&info).is_err(), "{recipe}");
        }
    }

    #[test]
    fn fails_unsupported_buildinfo_features_before_downloading() {
        type FeatureCase = (&'static str, fn(&mut BuildInfo));
        let cases: [FeatureCase; 10] = [
            ("_reproduciblecheck", |info| {
                info.reprojobid = info.srcmd5.clone()
            }),
            ("cross builds", |info| {
                info.crossarch = Some("x86_64".parse().unwrap())
            }),
            ("cross builds", |info| {
                info.hostarch = Some("x86_64".parse().unwrap())
            }),
            ("cross builds", |info| {
                let mut dep = BuildDependency::default();
                dep.sysroot = Some(true);
                info.build_dependencies.push(dep);
            }),
            ("modularity", |info| info.modules.push("module".into())),
            ("modularity", |info| {
                info.modularity_macros = Some("Macros:".into())
            }),
            ("slsaprovenance", |info| info.slsaprovenance = Some(true)),
            ("obsgendiff", |info| {
                info.obsgendiff = Some(GeneratedDiffTarget::default())
            }),
            ("preinstallimage", |info| {
                info.preinstallimage = Some(PreinstallImage::default())
            }),
            ("image mode", |info| info.image_types.push("product".into())),
        ];
        let base = job();
        validate_job("x86_64", &base).unwrap();
        for (reason, enable) in cases {
            let mut info = base.clone();
            enable(&mut info);
            let error = validate_job("x86_64", &info).unwrap_err();
            assert!(
                error.to_string().contains(reason),
                "expected {reason}, got {error}"
            );
        }
    }

    #[test]
    fn admits_only_the_first_pesign_followup_and_uses_its_rpm_recipe() -> Result<()> {
        fn validate(info: &BuildInfo) -> Result<BuildPlan<'_>> {
            validate_assignment("x86_64", info, true, Execution::Legacy, VmType::Kvm)
        }

        let mut info = job();
        for (name, steps) in [
            (None, Some(1)),
            (Some(PESIGN_SPEC), None),
            (Some(PESIGN_SPEC), Some(0)),
            (Some(PESIGN_SPEC), Some(2)),
            (Some("next.spec"), Some(1)),
            (Some("_service:scm:pesign-repackage.spec"), Some(1)),
        ] {
            info.followupfile = name.map(str::parse).transpose()?;
            info.followupsteps = steps;
            assert!(validate(&info).is_err(), "{name:?} {steps:?}");
        }
        info.followupfile = Some(PESIGN_SPEC.parse()?);
        info.followupsteps = Some(1);
        {
            let plan = validate(&info)?;
            assert!(plan.mode.is_followup());
            assert_eq!(plan.dependencies, RecipeType::Spec);
            let invocation = render(
                &settings(VmType::Kvm),
                Path::new("/jobs/0"),
                &plan,
                RecipeFeatures::default(),
            )?;
            assert_eq!(
                invocation.argv.last().unwrap(),
                "/jobs/0/.build-srcdir/pesign-repackage.spec"
            );
            assert!(
                invocation
                    .argv
                    .windows(2)
                    .any(|args| args[0] == "--stage" && args[1] == "b")
            );
            assert!(
                !invocation
                    .argv
                    .iter()
                    .any(|arg| arg == "--baselibs-internal")
            );
        }
        for (file, config) in [
            ("sample.dsc", "Type: dsc"),
            ("sample.spec", "Type: kiwi"),
            ("sample.spec", "Binarytype: deb"),
            ("sample.spec", "BuildEngine: debbuild"),
            ("sample.spec", "BuildFlags: buildengine.spec:mock"),
        ] {
            info.file = Some(file.into());
            info.config = Some(config.into());
            assert!(validate(&info).is_err(), "{file} {config}");
        }
        info.file = Some("sample.spec".into());
        info.config = Some("Type: spec".into());
        let mut dep = BuildDependency::default();
        dep.name = Some("tool".parse()?);
        dep.binary = Some("tool.deb".parse()?);
        info.build_dependencies.push(dep);
        let error = validate(&info).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("requires RPM build dependencies"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn followup_requires_an_admitted_kvm_assignment() -> Result<()> {
        let mut info = job();
        for (admitted, execution, vm_type, allowed) in [
            (false, Execution::Legacy, VmType::Kvm, false),
            (false, Execution::NativeKvm, VmType::Kvm, false),
            (true, Execution::Legacy, VmType::Kvm, true),
            (true, Execution::NativeKvm, VmType::Kvm, true),
            (true, Execution::Legacy, VmType::Podman, false),
            (true, Execution::Legacy, VmType::Kube, false),
            (true, Execution::Yocto, VmType::Kvm, false),
        ] {
            info.followupfile = Some(PESIGN_SPEC.parse()?);
            info.followupsteps = Some(1);
            let followup = validate_assignment("x86_64", &info, admitted, execution, vm_type);
            if allowed {
                let plan = followup?;
                assert!(plan.mode.is_followup());
                assert_eq!(plan.name, PESIGN_SPEC);
            } else {
                assert!(followup.is_err(), "{execution:?} {vm_type:?}");
            }
            info.followupfile = None;
            info.followupsteps = Some(0);
            let plan = validate_assignment("x86_64", &info, admitted, execution, vm_type)?;
            assert!(!plan.mode.is_followup());
            assert_eq!(plan.name, "sample.spec");
        }
        Ok(())
    }

    #[test]
    fn project_signing_material_does_not_add_obs_build_arguments() -> Result<()> {
        let info = job();
        let settings = settings(VmType::Kvm);
        let root = Path::new("/jobs/1");
        let plain = invocation(&settings, root, &info, b"Name: demo")?;
        let requesting = invocation(
            &settings,
            root,
            &info,
            b"# needssslcertforbuild\n# needspubkeyforbuild",
        )?;
        assert_eq!(plain.argv, requesting.argv);
        Ok(())
    }

    #[test]
    fn pod_build_rejects_project_signing_material_requests() -> Result<()> {
        let info = job();
        let plan = BuildPlan::new(&info)?;
        let root = Path::new("/jobs/1");
        pod_build("x86_64", 1, root, &plan, b"Name: demo")?;
        for (recipe, marker) in [
            (&b"Obs: needssslcertforbuild"[..], "needssslcertforbuild"),
            (b"# needspubkeyforbuild", "needspubkeyforbuild"),
        ] {
            let error = pod_build("x86_64", 1, root, &plan, recipe).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("{marker} is not supported by Kubernetes builds")
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_unsupported_appx_certificate_request() {
        let error = RecipeFeatures::inspect(b"Obs: needsappxsslcertforbuild\n").unwrap_err();
        assert_eq!(
            error.to_string(),
            "needsappxsslcertforbuild is not supported"
        );
    }
}
