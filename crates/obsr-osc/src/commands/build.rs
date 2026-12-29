use std::env;
#[cfg(target_os = "linux")]
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions, TryLockError},
    io,
    path::{Path, PathBuf},
};

#[cfg(target_os = "linux")]
use anyhow::{Context as _, ensure};
use anyhow::{Result, bail};
#[cfg(target_os = "linux")]
use obsr_model::{
    types::{IsolationPolicy, KNOWN_ARCHS},
    xml::project::{ProjectChild, RepositoryChild},
};
#[cfg(target_os = "linux")]
use obsr_osc_core::{
    config::GeneralOptions,
    local_build::{deps, recipe},
    remote::{Remote, build::LogTarget},
    store::{BuildRepository, BuildRoot, Store, StoreKind},
};

use crate::context::Context;
#[cfg(target_os = "linux")]
use {
    super::results::normalize_project,
    crate::errors::{CliError, wrong_args, wrong_options},
};

#[cfg(target_os = "linux")]
mod native;
#[cfg(target_os = "linux")]
mod roots;
#[cfg(target_os = "linux")]
mod session;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
#[cfg_attr(target_os = "linux", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(target_os = "linux", serde(rename_all = "lowercase"))]
enum BackendChoice {
    Podman,
    Kvm,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
enum EngineChoice {
    #[default]
    Auto,
    Legacy,
    Native,
}

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    #[arg(value_name = "REPOSITORY [ARCH [BUILD_DESCR]]", num_args = 0..=3)]
    target: Vec<String>,
    /// Use another project's build configuration and dependency repositories.
    #[arg(long, value_name = "PROJECT")]
    alternative_project: Option<String>,
    /// Select a multibuild flavor.
    #[arg(short = 'M', long = "multibuild-package", value_name = "FLAVOR")]
    flavor: Option<String>,
    /// Override the build root directory.
    #[arg(long, value_name = "PATH")]
    root: Option<String>,
    /// Retired VM option; use --backend instead.
    #[arg(long, value_name = "TYPE", hide = true)]
    vm_type: Option<String>,
    /// Select the native engine (auto and native are equivalent; legacy is retired).
    #[arg(long, value_enum, default_value = "auto")]
    engine: EngineChoice,
    /// Select the native backend (default: rootless Podman unless policy requires KVM).
    ///
    /// On x86_64 Linux, KVM supports RPM, Debian, Arch, and Alpine. It boots
    /// the project's kernel-obs-build package; only use it with trusted projects.
    #[arg(long, value_enum)]
    backend: Option<BackendChoice>,
    /// Clean the build root before initializing it.
    #[arg(long)]
    clean: bool,
    /// Use cached build metadata and dependencies without contacting the API.
    ///
    /// KVM requires the verified project boot composition from an earlier
    /// online build. --clean does not bypass this verification.
    #[arg(long)]
    offline: bool,
    /// Enable recipe checks for this local build only.
    #[arg(long, conflicts_with = "nocheck")]
    check: bool,
    /// Disable recipe checks for this local build only.
    #[arg(long)]
    nocheck: bool,
    /// Skip RPM signature verification (does not disable TLS or checksums).
    #[arg(long)]
    no_verify: bool,
}

#[cfg(target_os = "linux")]
#[derive(Default, Debug, PartialEq, Eq)]
struct Positionals<'a> {
    repo: Option<&'a str>,
    arch: Option<&'a str>,
    recipe: Option<&'a str>,
}

pub(super) fn host_arch() -> &'static str {
    match env::consts::ARCH {
        "x86" => "i586",
        "arm" => "armv7l",
        "powerpc" => "ppc",
        "powerpc64" if cfg!(target_endian = "little") => "ppc64le",
        "powerpc64" => "ppc64",
        arch => arch,
    }
}

#[cfg(target_os = "linux")]
fn parse_positionals(args: &[String]) -> Result<Positionals<'_>> {
    if let [repo, arch, recipe] = args {
        return Ok(Positionals {
            repo: Some(repo),
            arch: Some(arch),
            recipe: Some(recipe),
        });
    }
    let mut target = Positionals::default();
    for value in args {
        let path = Path::new(value);
        let recipe =
            path.parent().is_some_and(|parent| parent != Path::new("")) || recipe::is_recipe(path);
        let field = if recipe {
            &mut target.recipe
        } else if value == host_arch()
            || KNOWN_ARCHS.contains(&value.as_str())
            || target.repo.is_some()
        {
            &mut target.arch
        } else {
            &mut target.repo
        };
        if field.replace(value).is_some() {
            return Err(wrong_args(
                "expected a repository, architecture, and build description",
            ));
        }
    }
    Ok(target)
}

#[cfg(target_os = "linux")]
fn check_component(label: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || matches!(value, "." | "..")
        || value.contains(['/', '\\'])
        || value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(wrong_args(format!("invalid {label}: {value:?}")));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) async fn run(_: &Context, _: Args, _: bool) -> Result<()> {
    bail!("local osc build and chroot require Linux; remote commands remain available")
}

#[cfg(target_os = "linux")]
pub(crate) async fn run(context: &Context, args: Args, shell: bool) -> Result<()> {
    let general = context.general();
    ensure_native_options(general, &args)?;
    if args.backend == Some(BackendChoice::Kvm) {
        session::reject_retired_kvm_environment()?;
    }
    let cwd = env::current_dir()?;
    let position = parse_positionals(&args.target)?;
    let candidate = Store::open_unchecked(&cwd)?;
    let is_package = candidate.kind()? == Some(StoreKind::Package);
    let stored_project = is_package
        .then(|| candidate.project())
        .transpose()?
        .flatten();
    let alternative = args
        .alternative_project
        .as_deref()
        .map(|name| normalize_project(context, name));
    let project = alternative
        .as_deref()
        .or(stored_project.as_deref())
        .ok_or_else(|| {
            wrong_args("run this command from a package checkout or specify --alternative-project")
        })?;
    let alternate_project = stored_project.as_deref() != Some(project);
    let host = if alternate_project {
        context.for_remote(&cwd)?
    } else {
        context.for_working_copy(&cwd)?
    };
    let store = is_package.then(|| Store::open(&cwd)).transpose()?;
    let stored_package = store.as_ref().map(Store::package).transpose()?.flatten();
    let flavor = args.flavor.as_deref();
    check_component("project", project)?;
    if let Some(flavor) = flavor {
        check_component("build flavor", flavor)?;
        if flavor.contains(':') {
            return Err(wrong_args(format!("invalid build flavor: {flavor:?}")));
        }
    }
    if shell {
        return enter_native(
            context,
            &args,
            &position,
            &cwd,
            store.as_ref(),
            NativeCheckout {
                host,
                project,
                package: stored_package.as_deref(),
                alternate_project,
            },
        )
        .await;
    }
    let previous = if args.target.is_empty() {
        store
            .as_ref()
            .map(Store::last_buildroot)
            .transpose()?
            .flatten()
    } else {
        None
    };
    if let Some(vm_type) = previous.as_ref().and_then(|last| last.vm_type.as_deref())
        && !matches!(vm_type, "" | "chroot")
        && args.backend != Some(BackendChoice::Kvm)
    {
        return Err(wrong_options(format!(
            "the previous build used legacy VM type {vm_type:?}; rerun with --backend kvm"
        )));
    }
    let arch = position
        .arch
        .or_else(|| previous.as_ref().map(|last| last.arch.as_str()))
        .unwrap_or_else(|| host_arch());
    check_component("architecture", arch)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = (!args.offline)
        .then(|| {
            Remote::new(&client, &host.apiurl)
                .map(|remote| remote.with_ui(terminal.as_ref().map(|ui| ui as _)))
        })
        .transpose()?;

    let selected = position
        .repo
        .or_else(|| previous.as_ref().map(|last| last.repo.as_str()));
    let available = if selected.is_some() {
        None
    } else if let Some(remote) = &remote {
        Some(repositories(remote, project).await?)
    } else if !alternate_project {
        store
            .as_ref()
            .map(Store::build_repositories)
            .transpose()?
            .flatten()
    } else {
        None
    };
    let repo = match selected.or_else(|| {
        let names = available
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|repo| repo.name.as_str());
        select_repository(names, &general.build_repository)
    }) {
        Some(repo) => repo,
        None if remote.is_none() => {
            return Err(wrong_args("no cached build repository; specify REPOSITORY"));
        }
        None => {
            return Err(wrong_args(format!(
                "no repositories defined for project {project:?}"
            )));
        }
    };
    check_component("repository", repo)?;

    let local_name = stored_package
        .as_deref()
        .or_else(|| cwd.file_name().and_then(OsStr::to_str))
        .unwrap_or("_repository");
    let recipes = if let Some(recipe) = position.recipe {
        recipe::Recipes::explicit(cwd.join(recipe))?
    } else {
        recipe::Recipes::discover(&cwd)?
    };
    if recipes.is_empty() {
        return Err(wrong_args(
            "no local build description; specify BUILD_DESCR",
        ));
    }
    if store.is_some() {
        check_component("package", local_name)?;
    }
    let source_name = if alternate_project {
        "_repository"
    } else {
        local_name
    };
    let with_flavor = |package: &str| flavor.map(|flavor| format!("{package}:{flavor}"));
    let source_flavor = with_flavor(source_name);
    let target = LogTarget {
        project,
        repository: repo,
        arch,
        package: source_flavor.as_deref().unwrap_or(source_name),
    };
    let mut host_name = host.apiurl.host_str().unwrap_or_default().to_owned();
    if let Some(port) = host.apiurl.port() {
        use std::fmt::Write as _;
        write!(host_name, ":{port}")?;
    }
    let user = env::var("LOGNAME")
        .or_else(|_| env::var("USER"))
        .unwrap_or_default();
    let dash_user = if user.is_empty() {
        String::new()
    } else {
        format!("-{user}")
    };
    let source_package = with_flavor(local_name);
    let mut variables = [
        ("repo", repo),
        ("arch", arch),
        ("project", project),
        ("package", source_package.as_deref().unwrap_or(local_name)),
        ("apihost", host_name.as_str()),
        ("user", user.as_str()),
        ("dash_user", dash_user.as_str()),
    ];
    let base = resolve_path(&general.package_cache_dir, &variables, &cwd)?;
    let snapshot_key = native_key(host, target, &cwd, local_name, "", None)?;
    let select_recipe = |recipes: recipe::Recipes, config: &[u8]| -> Result<recipe::Recipe> {
        ensure!(
            !config.iter().all(u8::is_ascii_whitespace),
            "empty buildconfig for {project}/{repo}"
        );
        let kind = recipe::Kind::from_config(arch, config)?;
        recipes
            .select(flavor.unwrap_or(local_name), repo, Some(kind))?
            .ok_or_else(|| wrong_args("no local build description; specify BUILD_DESCR"))
    };
    let package_name = |recipe: &recipe::Recipe| {
        if store.is_none() {
            recipe
                .path()
                .file_stem()
                .and_then(OsStr::to_str)
                .unwrap_or(local_name)
                .to_owned()
        } else {
            local_name.to_owned()
        }
    };
    let (config, recipe, package, policy, backend, podman, cache) = if let Some(remote) = &remote {
        let config = remote.build_config(project, repo).await?;
        let recipe = select_recipe(recipes, &config)?;
        let package = package_name(&recipe);
        check_component("package", &package)?;
        // Use source-package policy, not the uploaded recipe's flavor.
        let policy = remote
            .build_isolation(project, &package)
            .await
            .context("read the current source package build isolation policy")?;
        let backend = select_backend(args.backend, policy)?;
        let normalized_arch = native::architecture(recipe.kind(), arch);
        let podman = match backend {
            BackendChoice::Kvm => {
                session::announce_kvm();
                if args.backend.is_none() {
                    session::reject_retired_kvm_environment()?;
                }
                session::check_arch(normalized_arch)?;
                None
            }
            BackendChoice::Podman => Some(session::Runtime::podman(normalized_arch, None, false)?),
        };
        let cache = NativeCache::open(&client, &base, &snapshot_key, true).await?;
        (config, recipe, package, policy, backend, podman, cache)
    } else {
        let offline = async {
            let cache = NativeCache::open(&client, &base, &snapshot_key, false).await?;
            let runtime = cache.offline_runtime(&recipes, args.backend, arch)?;
            Ok::<_, anyhow::Error>((cache, runtime))
        }
        .await;
        let (cache, (backend, podman, metadata)) = if args.backend == Some(BackendChoice::Kvm) {
            offline.context(KVM_REBUILD)?
        } else {
            offline?
        };
        if backend == BackendChoice::Kvm {
            session::announce_kvm();
            if args.backend.is_none() {
                session::reject_retired_kvm_environment()?;
            }
        }
        let recipe = select_recipe(recipes, &metadata.config)?;
        let package = package_name(&recipe);
        check_component("package", &package)?;
        (
            metadata.config.into(),
            recipe,
            package,
            metadata.policy,
            backend,
            podman,
            cache,
        )
    };
    let local_flavor = with_flavor(&package);
    variables[3].1 = local_flavor.as_deref().unwrap_or(&package);
    let root = resolve_path(
        args.root.as_deref().unwrap_or(&general.build_root),
        &variables,
        &cwd,
    )?;
    let root = if args.root.is_none()
        && general.build_root == GeneralOptions::default().build_root
        && backend == BackendChoice::Podman
        && let Some(mount) = env::var_os("OBSR_LOCAL_PODMAN_ROOTS")
    {
        PathBuf::from(mount).join(root.file_name().context("invalid build root")?)
    } else {
        root
    };
    let (root, lock) = lock_root(&root, &cwd, false)?;
    if let Some(runtime) = &podman {
        runtime.check_root_location(&root)?;
    }
    let format = native::format(recipe.kind());
    let cache_profile = podman
        .as_ref()
        .map_or(KVM_CACHE_PROFILE.into(), session::Runtime::profile_id);
    let domain = native_key(host, target, &cwd, &package, &cache_profile, Some(format))?;
    let verify = !(args.no_verify || general.no_verify);
    let input_key = scoped_root_key(&domain, &cache.scope, verify);
    let snapshot = cache.snapshot(format, &cache_profile);
    let offline_kvm = args.offline && backend == BackendChoice::Kvm;
    let resolved = native::inputs(native::InputRequest {
        target,
        checkout: &cwd,
        recipe: &recipe,
        config: &config,
        options: deps::DependencyOptions {
            remote: remote.as_ref(),
            api_url: host.apiurl.as_str(),
            cache_dir: &cache.dir,
            build_arch: arch,
            verify_signatures: verify,
        },
        snapshot: &snapshot,
        authenticator: cache.authenticator,
        auth_scope: &cache.scope,
        local_id: &input_key,
        profile_id: &cache_profile,
        policy,
        package: &package,
        flavor,
    })
    .await;
    let (inputs, boot_lock, snapshot_checks) = if offline_kvm {
        resolved.context(KVM_REBUILD)?
    } else {
        resolved?
    };
    use obsr_builder::local::LocalRun;

    let override_checks = if args.check {
        Some(true)
    } else if args.nocheck {
        Some(false)
    } else {
        None
    };
    let (mut runtime, run, staging) = match podman {
        Some(runtime) => {
            let run = LocalRun::new_with_checks(
                inputs,
                runtime.profile(),
                runtime.budget(),
                snapshot_checks,
                override_checks,
            )?;
            (runtime, run, None)
        }
        None => {
            let staging = roots::private_temp(
                ".osc-kvm-inputs-",
                root.parent().context("missing build root parent")?,
            )?;
            let selected = run_local(context, move |cancel| {
                let (run, plan) = LocalRun::new_kvm_with_checks(
                    inputs,
                    session::kvm_budget(),
                    staging.path(),
                    cancel,
                    EMBEDDED_AGENT,
                    snapshot_checks,
                    override_checks,
                )
                .context("select the frozen project KVM boot inputs")?;
                Ok((plan, run, staging))
            })
            .await;
            let (plan, run, staging) = if offline_kvm {
                selected.context(KVM_REBUILD)?
            } else {
                selected?
            };
            let composition = plan.composition_sha256();
            boot_lock.verify(composition).context(KVM_REBUILD)?;
            session::record_kvm_boot(&plan);
            // The lock records verified inputs, not whether this host can launch QEMU.
            boot_lock
                .publish(&snapshot, composition, cache.authenticator, &cache.scope)
                .await?;
            obsr_builder::kvm::check_host()?;
            (session::Runtime::Kvm(plan), run, Some(staging))
        }
    };
    let profile = runtime.profile_id().into_owned();
    let key = match backend {
        BackendChoice::Podman => input_key,
        BackendChoice::Kvm => {
            let domain = native_key(host, target, &cwd, &package, &profile, Some(format))?;
            scoped_root_key(&domain, &cache.scope, verify)
        }
    };
    let entry = NativeEntry {
        backend,
        profile,
        api_url: host.apiurl.to_string(),
        project: project.into(),
        package,
        repo: repo.into(),
        arch: arch.into(),
        format: Some(format.into()),
        flavor: flavor.map(str::to_owned),
        checkout: cwd,
        root: root.clone(),
        key: key.clone(),
        verify_signatures: verify,
    };
    let source = match (override_checks, snapshot_checks) {
        (Some(_), _) => "override",
        (None, None) => "default",
        (None, Some(_)) if args.offline => "offline lock",
        (None, Some(_)) => "online buildinfo",
    };
    let effective_checks = override_checks.or(snapshot_checks).unwrap_or(true);
    eprintln!("Recipe checks: {effective_checks} ({source})");
    run_local(context, move |cancel| {
        let _lock = lock;
        let _staging = staging;
        roots::build(&root, &mut runtime, run, &key, args.clean, cancel, || {
            entry.save(&root.join(NATIVE_ENTRY))?;
            if let Some(store) = store {
                entry.save(&store.path(NATIVE_ENTRY)?)?;
                if !alternate_project && let Some(repos) = &available {
                    store.set_build_repositories(Some(repos))?;
                }
                store.set_last_buildroot(Some(&BuildRoot {
                    repo: entry.repo.clone(),
                    arch: entry.arch.clone(),
                    vm_type: None,
                }))?;
            }
            Ok(())
        })
    })
    .await
}

#[cfg(target_os = "linux")]
const NATIVE_ENTRY: &str = "_obsr_native_root_v1";

#[cfg(target_os = "linux")]
const EMBEDDED_AGENT: &[u8] = include_bytes!(env!("OBSR_EMBEDDED_AGENT"));

// Input locks locate the frozen dependency selection before its boot composition is known.
// Working roots use the selected composition instead.
#[cfg(target_os = "linux")]
const KVM_CACHE_PROFILE: &str = "kvm:project-v1";

#[cfg(target_os = "linux")]
const KVM_REBUILD: &str = "refresh the trusted KVM lock: rerun osc build --backend kvm --clean without --offline for the same target";

#[cfg(target_os = "linux")]
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeEntry {
    backend: BackendChoice,
    profile: String,
    api_url: String,
    project: String,
    package: String,
    repo: String,
    arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    format: Option<String>,
    flavor: Option<String>,
    checkout: PathBuf,
    root: PathBuf,
    key: String,
    verify_signatures: bool,
}

#[cfg(target_os = "linux")]
impl NativeEntry {
    fn open(path: &Path) -> Result<Option<Self>> {
        use rustix::fs::{Mode, OFlags, open};
        let file = match open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(file) => File::from(file),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error).context("open native build root registration"),
        };
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.len() <= 16 * 1024,
            "invalid native build root registration"
        );
        Ok(Some(serde_json::from_reader(file).context(
            "incompatible native root registration; rebuild before entering",
        )?))
    }

    fn save(&self, path: &Path) -> Result<()> {
        let mut stage =
            tempfile::NamedTempFile::new_in(path.parent().context("invalid root path")?)?;
        serde_json::to_writer(&mut stage, self)?;
        stage.as_file().sync_all()?;
        stage.persist(path)?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
struct NativeCheckout<'a> {
    host: &'a obsr_osc_core::config::Host,
    project: &'a str,
    package: Option<&'a str>,
    alternate_project: bool,
}

#[cfg(target_os = "linux")]
async fn enter_native(
    context: &Context,
    args: &Args,
    position: &Positionals<'_>,
    cwd: &Path,
    store: Option<&Store>,
    checkout: NativeCheckout<'_>,
) -> Result<()> {
    let NativeCheckout {
        host,
        project,
        package,
        alternate_project,
    } = checkout;
    let explicit = args.root.as_ref().map(|root| cwd.join(root));
    let path = if let Some(root) = &explicit {
        root.join(NATIVE_ENTRY)
    } else if let Some(store) = store {
        store.path(NATIVE_ENTRY)?
    } else {
        return Err(wrong_args(
            "specify --root for native chroot entry; build this target first",
        ));
    };
    let entry = NativeEntry::open(&path)?
        .context("no registered native root; build this target before entering its root")?;
    ensure!(
        !args.clean && position.recipe.is_none() && !args.no_verify && !args.check && !args.nocheck,
        "native chroot enters an existing root; omit --clean, --no-verify, --check, --nocheck and BUILD_DESCR"
    );
    let (root, lock) = lock_root(explicit.as_deref().unwrap_or(&entry.root), cwd, true)?;
    let entry = NativeEntry::open(&root.join(NATIVE_ENTRY))?
        .context("missing native root registration; rebuild before entering")?;
    ensure!(
        roots::registered(&root)?
            && entry.root == root
            && entry.checkout == cwd
            && entry.api_url == host.apiurl.as_str()
            && entry.project == project
            && package.is_none_or(|package| entry.package == package)
            && args
                .flavor
                .as_ref()
                .is_none_or(|flavor| entry.flavor.as_ref() == Some(flavor))
            && position.repo.is_none_or(|repo| entry.repo == repo)
            && position.arch.is_none_or(|arch| entry.arch == arch)
            && args.backend.is_none_or(|backend| entry.backend == backend),
        "the registered native root does not match this checkout or target; rebuild or specify --root"
    );
    if entry.backend == BackendChoice::Kvm {
        session::announce_kvm();
        if args.backend.is_none() {
            session::reject_retired_kvm_environment()?;
        }
    }
    let source = if alternate_project {
        "_repository"
    } else {
        &entry.package
    };
    let flavored = entry
        .flavor
        .as_ref()
        .map(|flavor| format!("{source}:{flavor}"));
    let target = LogTarget {
        project: &entry.project,
        repository: &entry.repo,
        arch: &entry.arch,
        package: flavored.as_deref().unwrap_or(source),
    };
    let scope = context.build_cache_scope(host).await?;
    let kind = native::kind(entry.format.as_deref().unwrap_or("rpm"))?;
    let domain = native_key(
        host,
        target,
        cwd,
        &entry.package,
        &entry.profile,
        entry.format.as_deref(),
    )?;
    let key = scoped_root_key(&domain, &scope, entry.verify_signatures);
    ensure!(
        key == entry.key,
        "native root belongs to a different API identity; rebuild before entering"
    );
    let mismatch = match entry.backend {
        BackendChoice::Kvm => {
            "native KVM root profile changed; run osc build --backend kvm --clean online for the same target, then retry osc chroot"
        }
        BackendChoice::Podman => "native root profile changed; rebuild before entering",
    };
    let arch = native::architecture(kind, &entry.arch).to_owned();
    let status = run_local(context, move |cancel| {
        let _lock = lock;
        let mut runtime = match entry.backend {
            BackendChoice::Kvm => {
                session::check_arch(&arch)?;
                let plan = roots::load_kvm_boot(&root, &key, cancel, EMBEDDED_AGENT)
                    .context("cannot load the root's frozen project KVM boot inputs; run osc build --backend kvm --clean online for the same target, then retry osc chroot")?;
                let runtime = session::Runtime::kvm(plan, &entry.profile, mismatch)?;
                obsr_builder::kvm::check_host()?;
                runtime
            }
            BackendChoice::Podman => session::Runtime::podman(
                &arch,
                Some((&entry.profile, mismatch)),
                entry.format.is_none(),
            )?,
        };
        runtime.check_root_location(&root)?;
        let mut tty = session::Terminal::open()?;
        roots::enter(&root, &mut runtime, &key, cancel, &mut tty)
    })
    .await?;
    let code = match status {
        obsr_builder::local::ShellExit::Code(code) => code,
        obsr_builder::local::ShellExit::Signal(signal) => 128 + signal,
    };
    if code != 0 {
        return Err(CliError {
            code: u8::try_from(code).unwrap_or(1),
            message: String::new(),
        }
        .into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_native_options(general: &GeneralOptions, args: &Args) -> Result<()> {
    if args.engine == EngineChoice::Legacy {
        return Err(wrong_options(
            "--engine legacy has been retired; use --engine native or omit --engine",
        ));
    }
    if args.vm_type.is_some() || !general.build_type.is_empty() {
        return Err(wrong_options(
            "native builds do not accept legacy VM types; use --backend podman or --backend kvm",
        ));
    }
    let defaults = GeneralOptions::default();
    if general.build_cmd != defaults.build_cmd || general.su_wrapper != defaults.su_wrapper {
        return Err(wrong_options(
            "remove custom build-cmd and su-wrapper settings for native builds; native backends never use them",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn native_key(
    host: &obsr_osc_core::config::Host,
    target: LogTarget<'_>,
    cwd: &Path,
    package: &str,
    profile: &str,
    format: Option<&str>,
) -> Result<String> {
    use sha2::{Digest as _, Sha256};
    let mut hash = Sha256::new();
    for value in [
        b"osc-native-root-v1",
        host.apiurl.as_str().as_bytes(),
        host.client_id.as_bytes(),
        target.project.as_bytes(),
        target.package.as_bytes(),
        target.repository.as_bytes(),
        target.arch.as_bytes(),
        cwd.as_os_str().as_encoded_bytes(),
        package.as_bytes(),
        profile.as_bytes(),
    ] {
        hash.update(u64::try_from(value.len())?.to_le_bytes());
        hash.update(value);
    }
    if let Some(format) = format {
        hash.update(u64::try_from(format.len())?.to_le_bytes());
        hash.update(format.as_bytes());
    }
    Ok(hex::encode(hash.finalize()))
}

#[cfg(target_os = "linux")]
struct NativeCache<'a> {
    dir: PathBuf,
    target_dir: PathBuf,
    scope: String,
    authenticator: &'a obsr_osc_core::auth::Authenticator,
}

#[cfg(target_os = "linux")]
impl<'a> NativeCache<'a> {
    async fn open(
        client: &'a obsr_osc_core::api::ApiClient,
        base: &Path,
        key: &str,
        online: bool,
    ) -> Result<Self> {
        let authenticator = client
            .authenticator()
            .context("native build requires an API identity domain")?;
        let scope = authenticator.build_cache_scope().await?;
        let dir = native_scope(base, &scope, online).with_context(|| {
            if online {
                "open native package cache"
            } else {
                "--offline: no usable native package cache; rerun without --offline"
            }
        })?;
        let target_dir = dir.join(key);
        Ok(Self {
            dir,
            target_dir,
            scope,
            authenticator,
        })
    }

    fn snapshot(&self, format: &str, profile: &str) -> PathBuf {
        profile_snapshot(&self.target_dir, format, profile)
    }

    fn offline_runtime(
        &self,
        recipes: &recipe::Recipes,
        explicit: Option<BackendChoice>,
        arch: &str,
    ) -> Result<(
        BackendChoice,
        Option<session::Runtime>,
        native::OfflineMetadata,
    )> {
        let (kind, locks) = offline_locks(&self.target_dir, recipes, arch)?;
        // A previously recorded VM requirement must not silently become a
        // container build just because its KVM profile is now unavailable.
        let policy = locks
            .iter()
            .map(|lock| lock.policy)
            .find(|policy| *policy != IsolationPolicy::Any)
            .unwrap_or(IsolationPolicy::Any);
        let backend = select_backend(explicit, policy)?;
        let mut locks = locks.into_iter().filter(|lock| match backend {
            BackendChoice::Podman => lock.profile_id.starts_with("podman:"),
            BackendChoice::Kvm => lock.profile_id == KVM_CACHE_PROFILE,
        });
        let mismatch = match backend {
            BackendChoice::Kvm => {
                "--offline: no trusted lock for this KVM profile; run osc build --backend kvm --clean online for the same target"
            }
            BackendChoice::Podman => {
                "--offline: no trusted native lock for this Podman profile; rerun without --offline"
            }
        };
        let first = locks.next().context(mismatch)?;
        let second = locks.next();
        let arch = native::architecture(kind, arch);
        let podman = match backend {
            BackendChoice::Kvm => {
                session::check_arch(arch)?;
                None
            }
            BackendChoice::Podman => Some(session::Runtime::podman(
                arch,
                second
                    .is_none()
                    .then_some((first.profile_id.as_str(), mismatch)),
                false,
            )?),
        };
        let profile = podman
            .as_ref()
            .map_or(KVM_CACHE_PROFILE.into(), session::Runtime::profile_id);
        let metadata = [Some(first), second]
            .into_iter()
            .flatten()
            .chain(locks)
            .find(|lock| lock.profile_id == profile.as_ref())
            .context(mismatch)?;
        ensure!(
            select_backend(explicit, metadata.policy)? == backend,
            "--offline: cached isolation policies disagree; rerun without --offline"
        );
        Ok((backend, podman, metadata))
    }
}

#[cfg(target_os = "linux")]
fn profile_snapshot(target: &Path, format: &str, profile: &str) -> PathBuf {
    target
        .join(format)
        .join(deps::api_cache_key(profile))
        .join("snapshot")
}

#[cfg(target_os = "linux")]
fn scoped_root_key(domain: &str, scope: &str, verify: bool) -> String {
    deps::api_cache_key(&format!("{domain}:{scope}:{verify}"))
}

#[cfg(target_os = "linux")]
fn offline_locks(
    target: &Path,
    recipes: &recipe::Recipes,
    arch: &str,
) -> Result<(recipe::Kind, Vec<native::OfflineMetadata>)> {
    let mut found = None;
    for kind in [
        recipe::Kind::Rpm,
        recipe::Kind::Debian,
        recipe::Kind::Arch,
        recipe::Kind::Alpine,
    ] {
        if !recipes.supports(kind) {
            continue;
        }
        let format = native::format(kind);
        let dirs = match fs::read_dir(target.join(format)) {
            Ok(dirs) => dirs,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).context("read native offline locks"),
        };
        let mut locks = Vec::new();
        for dir in dirs {
            let dir = dir?;
            if !dir.file_type()?.is_dir() {
                continue;
            }
            let path = dir.path().join("snapshot");
            match path.symlink_metadata() {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error).context("inspect native offline lock"),
            }
            let metadata = native::offline_metadata(&path)?;
            ensure!(
                path == profile_snapshot(target, format, &metadata.profile_id)
                    && kind == recipe::Kind::from_config(arch, &metadata.config)?,
                "--offline: native lock format or profile mismatch; rerun without --offline"
            );
            locks.push(metadata);
        }
        if !locks.is_empty() {
            ensure!(
                found.is_none(),
                "--offline: locks cover multiple formats; specify BUILD_DESCR"
            );
            found = Some((kind, locks));
        }
    }
    found.context("--offline: no trusted native lock for this target; rerun without --offline")
}

#[cfg(target_os = "linux")]
fn native_namespace(cache: &Path, create: bool) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;

    if create {
        fs::create_dir_all(cache)?;
    } else if !cache.try_exists()? {
        let uid = rustix::process::geteuid().as_raw();
        return Ok(cache.join(format!("native-v2-{uid}")));
    }
    let cache = cache.canonicalize().context("open native package cache")?;
    let uid = rustix::process::geteuid().as_raw();
    let info = cache.metadata()?;
    ensure!(
        info.is_dir() && (info.uid() == uid || info.uid() == 0) && info.mode() & 0o022 == 0,
        "native package cache must not be writable by other users; configure packagecachedir"
    );
    let namespace = cache.join(format!("native-v2-{uid}"));
    private_native_dir(&namespace, create)?;
    Ok(namespace)
}

#[cfg(target_os = "linux")]
fn private_native_dir(dir: &Path, create: bool) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    let uid = rustix::process::geteuid().as_raw();
    if create {
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context("create private native package cache"),
        }
    }
    match dir.symlink_metadata() {
        Ok(info) => ensure!(
            info.is_dir() && info.uid() == uid && info.mode() & 0o077 == 0,
            "native package cache namespace is not private: {}",
            dir.display()
        ),
        Err(error) if !create && error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect native package cache namespace"),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn native_scope(cache: &Path, scope: &str, create: bool) -> Result<PathBuf> {
    let path = native_namespace(cache, create)?.join(scope);
    private_native_dir(&path, create)?;
    Ok(path)
}
#[cfg(target_os = "linux")]
fn select_backend(
    explicit: Option<BackendChoice>,
    policy: IsolationPolicy,
) -> Result<BackendChoice> {
    if policy != IsolationPolicy::Any {
        ensure!(
            explicit != Some(BackendChoice::Podman),
            "project or package isolation policy requires KVM; omit --backend or select --backend kvm"
        );
        Ok(BackendChoice::Kvm)
    } else {
        Ok(explicit.unwrap_or(BackendChoice::Podman))
    }
}

#[cfg(target_os = "linux")]
async fn run_local<T: Send + 'static>(
    context: &Context,
    operation: impl FnOnce(&obsr_builder::local::LocalCancellation) -> Result<T> + Send + 'static,
) -> Result<T> {
    context
        .with_local_interrupt(async |interrupt| {
            run_local_with_interrupt(operation, async {
                let _ = interrupt.await;
            })
            .await
        })
        .await
}

#[cfg(target_os = "linux")]
async fn run_local_with_interrupt<T: Send + 'static>(
    operation: impl FnOnce(&obsr_builder::local::LocalCancellation) -> Result<T> + Send + 'static,
    interrupt: impl Future<Output = ()>,
) -> Result<T> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let mut quit = signal(SignalKind::quit())?;
    run_local_until_signal(operation, async {
        tokio::select! {
            _ = interrupt => 2,
            _ = quit.recv() => 3,
            _ = terminate.recv() => 15,
            _ = hangup.recv() => 1,
        }
    })
    .await
}

#[cfg(target_os = "linux")]
async fn run_local_until_signal<T: Send + 'static>(
    operation: impl FnOnce(&obsr_builder::local::LocalCancellation) -> Result<T> + Send + 'static,
    signal: impl Future<Output = u8>,
) -> Result<T> {
    use std::sync::Arc;
    let stop = Arc::new(obsr_builder::local::LocalCancellation::default());
    let worker = Arc::clone(&stop);
    let mut join = tokio::task::spawn_blocking(move || operation(&worker));
    let signal = tokio::select! {
        biased;
        signal = signal => signal,
        result = &mut join => return result.context("local builder thread failed")?,
    };
    stop.cancel();
    let result = join
        .await
        .context("local builder thread failed during cancellation")?;
    if result
        .as_ref()
        .is_err_and(|failure| failure.is::<obsr_builder::local::ReapError>())
    {
        return result;
    }
    Err(CliError {
        code: 128 + signal,
        message: String::new(),
    }
    .into())
}

#[cfg(target_os = "linux")]
async fn repositories(remote: &Remote<'_>, project: &str) -> Result<Vec<BuildRepository>> {
    let metadata = remote.project_metadata(project).await?;
    let mut repos = Vec::new();
    for child in metadata.children {
        if let ProjectChild::Repository(repo) = child {
            let start = repos.len();
            let name = repo.name.to_string();
            for child in repo.children {
                if let RepositoryChild::Arch(arch) = child {
                    repos.push(BuildRepository {
                        name: name.clone(),
                        arch: arch.to_string(),
                    });
                }
            }
            if repos.len() == start {
                repos.push(BuildRepository {
                    name,
                    arch: String::new(),
                });
            }
        }
    }
    Ok(repos)
}

pub(super) fn select_repository<'a>(
    repos: impl Iterator<Item = &'a str> + Clone,
    preferred: &str,
) -> Option<&'a str> {
    [
        preferred,
        "standard",
        "openSUSE_Factory",
        "openSUSE_Tumbleweed",
    ]
    .into_iter()
    .find_map(|name| repos.clone().find(|repo| *repo == name))
    .or_else(|| repos.max())
}

#[cfg(target_os = "linux")]
fn resolve_path(template: &str, variables: &[(&str, &str)], cwd: &Path) -> Result<PathBuf> {
    if template.is_empty() {
        return Err(wrong_options("a build path cannot be empty"));
    }
    let mut rest = template;
    let mut path = String::new();
    while let Some((before, tail)) = rest.split_once("%(") {
        let (key, remaining) = tail
            .split_once(")s")
            .ok_or_else(|| wrong_options(format!("invalid build path template: {template:?}")))?;
        let value = variables
            .iter()
            .find_map(|&(name, value)| (name == key).then_some(value))
            .ok_or_else(|| wrong_options(format!("unknown build path placeholder: {key:?}")))?;
        path.push_str(before);
        path.push_str(value);
        rest = remaining;
    }
    path.push_str(rest);
    let path = Path::new(&path);
    if let Ok(suffix) = path.strip_prefix("~")
        && let Some(home) = env::home_dir()
    {
        return Ok(cwd.join(home).join(suffix));
    }
    Ok(cwd.join(path))
}

#[cfg(target_os = "linux")]
fn lock_root(path: &Path, cwd: &Path, existing: bool) -> Result<(PathBuf, File)> {
    let root = match path.canonicalize() {
        Ok(root) => {
            ensure!(
                root.is_dir(),
                "build root is not a directory: {}",
                root.display()
            );
            root
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound && !existing => {
            let parent = path
                .parent()
                .with_context(|| format!("invalid build root: {}", path.display()))?;
            let name = path
                .file_name()
                .with_context(|| format!("invalid build root: {}", path.display()))?;
            fs::create_dir_all(parent)
                .with_context(|| format!("create build root parent {}", parent.display()))?;
            let candidate = parent.canonicalize()?.join(name);
            match fs::symlink_metadata(&candidate) {
                Ok(metadata) if metadata.is_symlink() => {
                    let root = candidate
                        .canonicalize()
                        .with_context(|| format!("open build root {}", candidate.display()))?;
                    ensure!(
                        root.is_dir(),
                        "build root is not a directory: {}",
                        root.display()
                    );
                    root
                }
                Ok(metadata) if metadata.is_dir() => candidate,
                Ok(_) => bail!("build root is not a directory: {}", candidate.display()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => candidate,
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("inspect build root {}", candidate.display()));
                }
            }
        }
        Err(err) => return Err(err).with_context(|| format!("open build root {}", path.display())),
    };
    ensure!(
        !cwd.starts_with(&root),
        "build root contains the working directory: {}",
        root.display()
    );
    let name = root
        .file_name()
        .with_context(|| format!("invalid build root: {}", root.display()))?;
    let mut lock_name = OsString::from(".osc-build-lock-");
    lock_name.push(name);
    // Keep the exclusive lock outside the root so --clean cannot unlink it.
    let path = root.with_file_name(lock_name);
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .with_context(|| format!("open build root lock {}", path.display()))?;
    match lock.try_lock() {
        Ok(()) => Ok((root, lock)),
        Err(TryLockError::WouldBlock) => bail!("build root is already in use: {}", root.display()),
        Err(TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("lock build root {}", root.display()))
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn vm_policy_never_downgrades_to_podman() -> Result<()> {
        assert_eq!(
            select_backend(None, IsolationPolicy::Any)?,
            BackendChoice::Podman
        );
        for policy in [IsolationPolicy::Vm, IsolationPolicy::Kvm] {
            assert_eq!(select_backend(None, policy)?, BackendChoice::Kvm);
            assert!(select_backend(Some(BackendChoice::Podman), policy).is_err());
        }
        Ok(())
    }

    #[test]
    fn offline_lock_moved_to_another_profile_is_rejected() -> Result<()> {
        use sha2::{Digest as _, Sha256};

        let cache = tempfile::tempdir()?;
        let checkout = tempfile::tempdir()?;
        let recipe = checkout.path().join("pkg.spec");
        fs::write(&recipe, "Name: pkg\n")?;
        let recipes = recipe::Recipes::explicit(recipe)?;
        let profile = format!("kvm:{}", "1".repeat(64));
        let path = profile_snapshot(cache.path(), "rpm", &profile);
        fs::create_dir_all(path.parent().context("snapshot has no parent")?)?;
        let identity = [0_u8; 32];
        let data = serde_json::to_vec(&serde_json::json!({
            "identity": identity,
            "config": "Type: spec\n",
            "policy": IsolationPolicy::Vm,
            "profile_id": profile,
            "recipe": "pkg.spec",
            "sources": [],
            "packages": [],
        }))?;
        fs::write(
            &path,
            [b"OSCNATIVE\0\x02".as_slice(), &Sha256::digest(&data), &data].concat(),
        )?;
        let (_, locks) = offline_locks(cache.path(), &recipes, "x86_64")?;
        assert_eq!(locks[0].profile_id, profile);
        let wrong = profile_snapshot(cache.path(), "rpm", &format!("kvm:{}", "2".repeat(64)));
        fs::create_dir_all(wrong.parent().context("snapshot has no parent")?)?;
        fs::rename(path, wrong)?;
        let error = offline_locks(cache.path(), &recipes, "x86_64").unwrap_err();
        assert!(
            error.to_string().contains("format or profile mismatch"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn canonical_root_alias_cannot_bypass_exclusive_lock() -> Result<()> {
        let workspace = tempfile::tempdir()?;
        let root = workspace.path().join("root");
        let alias = workspace.path().join("alias");
        fs::create_dir(&root)?;
        std::os::unix::fs::symlink(&root, &alias)?;
        let (_, lock) = lock_root(&root, workspace.path(), true)?;
        let error = lock_root(&alias, workspace.path(), true).unwrap_err();
        assert!(
            error.to_string().contains("build root is already in use"),
            "{error}"
        );
        drop(lock);
        lock_root(&alias, workspace.path(), true)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn interrupted_local_operation_waits_for_cleanup() -> Result<()> {
        use std::{future::poll_fn, sync::mpsc, task::Poll, time::Duration};
        use tokio::sync::oneshot;

        let (started, wait_started) = oneshot::channel();
        let (interrupt, wait_interrupt) = oneshot::channel();
        let (release, wait_release) = mpsc::channel();
        let operation = run_local_until_signal(
            move |cancel| -> Result<()> {
                started.send(()).expect("start receiver dropped");
                wait_release.recv_timeout(Duration::from_secs(5))?;
                ensure!(
                    cancel.as_driver().reason().is_some(),
                    "local operation did not receive cancellation"
                );
                Err(obsr_builder::local::ReapError::new(anyhow::anyhow!("cleanup failed")).into())
            },
            async {
                wait_interrupt.await.expect("interrupt sender dropped");
                2
            },
        );
        tokio::pin!(operation);
        tokio::select! {
            started = wait_started => started?,
            result = &mut operation => panic!("operation returned before interruption: {result:?}"),
        }

        interrupt.send(()).expect("interrupt receiver dropped");
        poll_fn(|cx| {
            assert!(
                operation.as_mut().poll(cx).is_pending(),
                "interrupted operation returned before cleanup finished"
            );
            Poll::Ready(())
        })
        .await;
        release.send(())?;

        let error = operation.await.expect_err("local cleanup failure was lost");
        assert!(error.is::<obsr_builder::local::ReapError>(), "{error:#}");
        Ok(())
    }

    #[test]
    fn architecture_and_recipe_can_be_supplied_without_repository() -> Result<()> {
        let args = ["package.spec".to_owned(), "aarch64".to_owned()];
        assert_eq!(
            parse_positionals(&args)?,
            Positionals {
                repo: None,
                arch: Some("aarch64"),
                recipe: Some("package.spec")
            }
        );
        Ok(())
    }

    #[test]
    fn repository_preference_is_independent_of_server_order() {
        let repos = ["z-testing", "standard", "openSUSE_Factory"].into_iter();
        assert_eq!(
            select_repository(repos.clone(), "openSUSE_Factory"),
            Some("openSUSE_Factory")
        );
        assert_eq!(select_repository(repos, "removed"), Some("standard"));
    }
}
