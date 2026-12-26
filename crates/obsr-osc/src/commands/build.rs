use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use anyhow::{Context as _, Result, bail, ensure};
#[cfg(target_os = "linux")]
use obsr_model::types::IsolationPolicy;
use obsr_model::types::KNOWN_ARCHS;
use obsr_model::xml::project::{ProjectChild, RepositoryChild};
use obsr_osc_core::config::GeneralOptions;
use obsr_osc_core::local_build::{deps, recipe};
use obsr_osc_core::remote::{Remote, build::LogTarget};
use obsr_osc_core::store::{BuildRepository, BuildRoot, Store, StoreKind};
use tokio::process::Command;

use super::results::normalize_project;
use crate::context::Context;
use crate::errors::{CliError, wrong_args, wrong_options};

#[cfg(target_os = "linux")]
mod activation;
#[cfg(target_os = "linux")]
mod native;
#[cfg(target_os = "linux")]
mod roots;
#[cfg(target_os = "linux")]
mod session;

const SNAPSHOT_MAGIC: &[u8] = b"OSCBLD\0\x02";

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
    /// Select a VM type, or use `chroot` to override a configured VM.
    #[arg(long, value_name = "TYPE")]
    vm_type: Option<String>,
    /// Select the build engine; native requires qualifying comparison evidence.
    ///
    /// Auto uses native only when OBSR_OSC_LOCAL_NATIVE_COMPARISONS supplies
    /// qualifying v2 evidence for the selected target and backend. Use legacy
    /// with a separate build root to roll back without altering native roots.
    #[arg(long, value_enum, default_value = "auto")]
    engine: EngineChoice,
    /// Select an isolated native backend after the combination qualifies.
    #[arg(long, value_enum, conflicts_with = "vm_type")]
    backend: Option<BackendChoice>,
    /// Clean the build root before initializing it.
    #[arg(long)]
    clean: bool,
    /// Use cached build metadata and dependencies without contacting the API.
    #[arg(long)]
    offline: bool,
    /// Skip RPM signature verification (does not disable TLS or checksums).
    #[arg(long)]
    no_verify: bool,
}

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

pub(crate) async fn run(context: &Context, args: Args, shell: bool) -> Result<()> {
    if args.engine == EngineChoice::Legacy && args.backend.is_some() {
        return Err(wrong_options(
            "--backend cannot be used with --engine legacy",
        ));
    }
    #[cfg(not(target_os = "linux"))]
    if args.backend.is_some() || args.engine == EngineChoice::Native {
        bail!("native local build backends require Linux");
    }
    let cwd = env::current_dir()?;
    let position = parse_positionals(&args.target)?;
    let general = context.general();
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
    let previous = if args.target.is_empty() {
        store
            .as_ref()
            .map(Store::last_buildroot)
            .transpose()?
            .flatten()
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    if shell
        && args.engine != EngineChoice::Legacy
        && enter_native(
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
        .await?
    {
        return Ok(());
    }
    let vm_type = args
        .vm_type
        .as_deref()
        .or_else(|| previous.as_ref()?.vm_type.as_deref())
        .unwrap_or(&general.build_type);
    let vm_type = (!matches!(vm_type, "" | "chroot")).then_some(vm_type);
    let enter_existing = shell && vm_type.is_none();
    if enter_existing && args.clean {
        return Err(wrong_options(
            "--clean cannot be used when entering an existing chroot",
        ));
    }
    let arch = position
        .arch
        .or_else(|| previous.as_ref().map(|last| last.arch.as_str()))
        .unwrap_or_else(|| host_arch());
    check_component("architecture", arch)?;
    let remote_client = (!enter_existing && !args.offline)
        .then(|| context.client(Some(host)))
        .transpose()?;
    let terminal = context.terminal(host);
    let remote = remote_client
        .as_ref()
        .map(|client| {
            Remote::new(client, &host.apiurl)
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
        None if enter_existing && args.root.is_some() => &general.build_repository,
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
    let recipes = if enter_existing {
        None
    } else {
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
        Some(recipes)
    };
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
    #[cfg(target_os = "linux")]
    let mut candidates = if shell || args.engine == EngineChoice::Legacy {
        Vec::new()
    } else {
        let formats: Vec<_> = [
            recipe::Kind::Rpm,
            recipe::Kind::Debian,
            recipe::Kind::Arch,
            recipe::Kind::Alpine,
        ]
        .into_iter()
        .filter(|kind| {
            recipes
                .as_ref()
                .is_some_and(|recipes| recipes.supports(*kind))
        })
        .map(native::format)
        .collect();
        activation::candidates(host.apiurl.as_str(), target, &formats)?
    };
    let mut host_name = host.apiurl.host_str().unwrap_or_default().to_owned();
    if let Some(port) = host.apiurl.port() {
        use std::fmt::Write as _;
        write!(host_name, ":{port}")?;
    }
    let rootless = matches!(vm_type, Some("kvm" | "qemu" | "podman"));
    let user = if rootless || cfg!(target_os = "linux") {
        env::var("LOGNAME")
            .or_else(|_| env::var("USER"))
            .unwrap_or_default()
    } else {
        String::new()
    };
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
        ("user", if rootless { user.as_str() } else { "" }),
        ("dash_user", if rootless { dash_user.as_str() } else { "" }),
    ];
    let online_config;
    let offline_snapshot;
    #[cfg(target_os = "linux")]
    let offline_client;
    #[cfg(target_os = "linux")]
    let native_cache_base = if candidates.is_empty() {
        None
    } else {
        let mut native_variables = variables;
        native_variables[5].1 = user.as_str();
        native_variables[6].1 = dash_user.as_str();
        Some((
            resolve_path(&general.package_cache_dir, &native_variables, &cwd)?,
            native_key(host, target, &cwd, local_name, "", None)?,
        ))
    };
    #[cfg(target_os = "linux")]
    if let Some((base, _)) = &native_cache_base {
        drop_revoked(&mut candidates, &native_namespace(base, false)?)?;
    }
    #[cfg(target_os = "linux")]
    if !shell && (args.backend.is_some() || args.engine == EngineChoice::Native) {
        require_native_evidence(&candidates, args.backend)?;
    }
    #[cfg(target_os = "linux")]
    let offline_cache = if let Some((base, key)) = &native_cache_base
        && args.offline
        && !candidates.is_empty()
        && base.try_exists()?
    {
        offline_client = context.client(Some(host))?;
        Some(NativeCache::open(&offline_client, base, key, false).await?)
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let offline_native = offline_cache
        .as_ref()
        .map(|cache| cache.offline_metadata(&candidates, args.backend, vm_type))
        .transpose()?
        .flatten();
    #[cfg(target_os = "linux")]
    let offline_native = if let Some(known) = offline_native {
        let format = native::format(recipe::Kind::from_config(arch, &known.config)?);
        if candidates
            .iter()
            .any(|candidate| candidate.format == format)
        {
            Some(known)
        } else {
            require_explicit_native_evidence(&[], args.backend, args.engine)?;
            None
        }
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    if args.offline && offline_native.is_none() && !shell {
        match args.backend {
            Some(BackendChoice::Kvm) => bail!(
                "--offline: no trusted v2 lock for this KVM profile; run osc build --backend kvm --clean online for the same target"
            ),
            Some(BackendChoice::Podman) => bail!(
                "--offline: no trusted native lock for this backend profile; rerun without --offline"
            ),
            None if args.engine == EngineChoice::Native => bail!(
                "--offline: no trusted v2 native lock for this target; rerun online with --clean"
            ),
            None => {}
        }
    }
    let selected = if let Some(recipes) = recipes {
        // The snapshot must be locatable before reading its config to choose a
        // recipe, even when a standalone package cache template uses %(package)s.
        let metadata_dir = resolve_path(&general.package_cache_dir, &variables, &cwd)?;
        let local_source =
            alternate_project.then_some((stored_project.as_deref().unwrap_or(project), local_name));
        let metadata_path =
            metadata_path(&metadata_dir, host.apiurl.as_str(), target, local_source)?;
        let metadata = if let Some(remote) = &remote {
            online_config = remote.build_config(project, repo).await?;
            BuildMetadata::Online {
                remote,
                dist: &online_config,
            }
        } else {
            #[cfg(target_os = "linux")]
            if let Some(known) = &offline_native {
                BuildMetadata::NativeOffline(&known.config)
            } else {
                offline_snapshot = read_metadata(&metadata_path)?;
                BuildMetadata::Offline(decode_metadata(&offline_snapshot)?)
            }
            #[cfg(not(target_os = "linux"))]
            {
                offline_snapshot = read_metadata(&metadata_path)?;
                BuildMetadata::Offline(decode_metadata(&offline_snapshot)?)
            }
        };
        let dist = metadata.dist();
        ensure!(
            !dist.iter().all(u8::is_ascii_whitespace),
            "empty buildconfig for {project}/{repo}"
        );
        let kind = recipe::Kind::from_config(arch, dist)?;
        let recipe = recipes
            .select(flavor.unwrap_or(local_name), repo, Some(kind))?
            .ok_or_else(|| wrong_args("no local build description; specify BUILD_DESCR"))?;
        Some((recipe, metadata_path, metadata))
    } else {
        None
    };
    let local_name = if store.is_none() {
        selected
            .as_ref()
            .and_then(|(recipe, ..)| recipe.path().file_stem())
            .and_then(OsStr::to_str)
            .unwrap_or(local_name)
    } else {
        local_name
    };
    check_component("package", local_name)?;
    let local_flavor = with_flavor(local_name);
    variables[3].1 = local_flavor.as_deref().unwrap_or(local_name);
    #[cfg(target_os = "linux")]
    let native_plan = {
        candidates.retain(|qualification| {
            selected
                .as_ref()
                .is_some_and(|(recipe, ..)| native::format(recipe.kind()) == qualification.format)
        });
        if candidates.is_empty()
            || (native_cache_base.is_some() && remote.is_some())
            || offline_native.is_some()
        {
            choose_native(
                candidates,
                async || {
                    if let Some(remote) = &remote {
                        // Use source-package policy, not the uploaded recipe's flavor.
                        remote
                            .build_isolation(project, local_name)
                            .await
                            .context("read the current source package build isolation policy")
                    } else {
                        Ok(offline_native.as_ref()
                            .context("--offline: no trusted native lock with a known isolation policy; rerun without --offline")?
                            .policy)
                    }
                },
                args.backend,
                args.engine,
                vm_type,
                offline_native.as_ref().map(|known| known.profile_id.as_str()),
            )
            .await?
        } else {
            ensure!(
                args.backend.is_none() && args.engine != EngineChoice::Native,
                "no qualified native backend for this target"
            );
            None
        }
    };
    #[cfg(target_os = "linux")]
    if native_plan.is_some() {
        variables[5].1 = user.as_str();
        variables[6].1 = dash_user.as_str();
    }
    let root = resolve_path(
        args.root.as_deref().unwrap_or(&general.build_root),
        &variables,
        &cwd,
    )?;
    #[cfg(target_os = "linux")]
    let root = if args.root.is_none()
        && general.build_root == GeneralOptions::default().build_root
        && native_plan
            .as_ref()
            .is_some_and(|(q, _)| q.backend == BackendChoice::Podman)
        && let Some(mount) = env::var_os("OBSR_LOCAL_PODMAN_ROOTS")
    {
        PathBuf::from(mount).join(root.file_name().context("invalid build root")?)
    } else {
        root
    };
    let (root, _lock) = lock_root(&root, &cwd, enter_existing)?;
    #[cfg(target_os = "linux")]
    {
        if let (
            Some((qualification, policy)),
            Some((base, snapshot_key)),
            Some((recipe, _, metadata)),
        ) = (native_plan, native_cache_base, &selected)
        {
            ensure_native_options(general, &args)?;
            let cache = if let Some(cache) = offline_cache {
                cache
            } else {
                NativeCache::open(
                    remote_client
                        .as_ref()
                        .context("missing online API client")?,
                    &base,
                    &snapshot_key,
                    true,
                )
                .await?
            };
            let normalized_arch = native::architecture(recipe.kind(), arch);
            let namespace = native_namespace(&base, true)?;
            let mut runtime = session::Runtime::load(
                context,
                qualification.backend,
                normalized_arch,
                qualification.profile.clone(),
                "local backend profile changed since qualification; provide OBSR_OSC_LOCAL_NATIVE_COMPARISONS evidence for this executable and backend profile",
            )
            .await
            .map_err(|error| runtime_load_failure(&qualification, &namespace, error))?;
            let format = qualification.format.as_str();
            let domain = native_key(
                host,
                target,
                &cwd,
                local_name,
                runtime.profile_id(),
                Some(format),
            )?;
            let verify = !(args.no_verify || general.no_verify);
            let key = scoped_root_key(&domain, &cache.scope, verify);
            let snapshot = cache.snapshot(format, runtime.profile_id());
            let entry = NativeEntry {
                backend: qualification.backend,
                profile: runtime.profile_id().into(),
                api_url: host.apiurl.to_string(),
                project: project.into(),
                package: local_name.into(),
                repo: repo.into(),
                arch: arch.into(),
                format: Some(format.into()),
                flavor: flavor.map(str::to_owned),
                checkout: cwd.clone(),
                root: root.clone(),
                key: key.clone(),
                verify_signatures: verify,
            };
            let inputs = native::inputs(native::InputRequest {
                target,
                checkout: &cwd,
                recipe,
                config: metadata.dist(),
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
                local_id: &key,
                profile_id: runtime.profile_id(),
                policy,
                package: local_name,
                flavor,
            })
            .await?;
            let run =
                obsr_builder::local::LocalRun::new(inputs, runtime.profile(), runtime.budget())
                    .map_err(|error| revoke_native(&qualification, &namespace, error))?;
            let clean = args.clean;
            if args.engine == EngineChoice::Auto {
                eprintln!(
                    "Using qualified native {} backend ({:?}); use --engine legacy with a separate --root to roll back",
                    qualification.format, qualification.backend
                );
            }
            run_local(move |cancel| {
                let _lock = _lock;
                runtime.check_root_location(&root)?;
                let result = roots::build(&root, &mut runtime, run, &key, clean, cancel, || {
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
                });
                result.map_err(|error| {
                    if roots::is_non_engine_failure(&error) {
                        error
                    } else {
                        revoke_native(&qualification, &namespace, error)
                    }
                })
            })
            .await?;
            return Ok(());
        }
        ensure!(
            !roots::registered(&root)?,
            "the selected path is a native build root; choose a separate --root for legacy builds"
        );
    }
    let mut command = build_command(general, rootless)?;
    // Keep the lock on the outer root shared by osc clients, not the VM mount.
    if matches!(vm_type, Some(kind) if !matches!(kind, "lxc" | "nspawn")) {
        path_arg(&mut command, "--root=", &root.join(".mount"));
        path_arg(&mut command, "--vm-disk=", &root.join("img"));
        path_arg(&mut command, "--vm-swap=", &root.join("swap"));
        path_arg(&mut command, "--logfile=", &root.join(".build.log"));
    } else {
        path_arg(&mut command, "--root=", &root);
    }
    command.arg("--norootforbuild");
    if shell {
        command.arg("--shell");
    }
    let Some((recipe, metadata_path, metadata)) = selected.as_ref() else {
        command.arg("--noinit");
        return execute(&mut command).await;
    };
    let cache_dir = resolve_path(&general.package_cache_dir, &variables, &cwd)?;
    let (inputs, build_arch) = prepare_build(
        target,
        recipe,
        &cwd,
        metadata_path,
        metadata,
        deps::DependencyOptions {
            remote: remote.as_ref(),
            api_url: host.apiurl.as_str(),
            cache_dir: &cache_dir,
            build_arch: arch,
            verify_signatures: !(args.no_verify || general.no_verify),
        },
    )
    .await?;
    path_arg(&mut command, "--dist=", &inputs.path().join("buildconfig"));
    path_arg(&mut command, "--rpmlist=", &inputs.path().join("rpmlist"));
    command.arg(format!("--arch={build_arch}"));
    if let Some(vm_type) = vm_type {
        command.arg(format!("--vm-type={vm_type}"));
    }
    if let Some(flavor) = flavor {
        command.arg(format!("--buildflavor={flavor}"));
    }
    if args.clean {
        command.arg("--clean");
    }
    command.arg(recipe.path());
    if let Some(store) = &store {
        if remote.is_some()
            && !alternate_project
            && let Some(repos) = &available
        {
            store.set_build_repositories(Some(repos))?;
        }
        store.set_last_buildroot(Some(&BuildRoot {
            repo: repo.to_owned(),
            arch: arch.to_owned(),
            vm_type: vm_type.map(str::to_owned),
        }))?;
    }
    execute(&mut command).await?;
    #[cfg(target_os = "linux")]
    if !shell && let Some(store) = &store {
        match fs::remove_file(store.path(NATIVE_ENTRY)?) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("clear the previous native root selection"),
        }
    }
    Ok(())
}

fn metadata_path(
    cache_dir: &Path,
    api_url: &str,
    target: LogTarget<'_>,
    local_source: Option<(&str, &str)>,
) -> Result<PathBuf> {
    let LogTarget {
        project,
        repository,
        arch,
        package,
    } = target;
    let mut metadata = cache_dir
        .join("build-metadata")
        .join(deps::api_cache_key(api_url))
        .join(project)
        .join(repository)
        .join(arch)
        .join(package);
    if let Some((project, package)) = local_source {
        check_component("working-copy project", project)?;
        // Alternate-project uploads share the remote _repository package.
        metadata.push(project);
        metadata.push(package);
    }
    metadata.push("snapshot");
    Ok(metadata)
}

async fn prepare_build(
    target: LogTarget<'_>,
    recipe: &recipe::Recipe,
    checkout: &Path,
    metadata_path: &Path,
    metadata: &BuildMetadata<'_, '_>,
    options: deps::DependencyOptions<'_>,
) -> Result<(tempfile::TempDir, String)> {
    let upload = recipe.upload(target.repository, target.arch)?;
    let dist = metadata.dist();
    let fingerprint = recipe.fingerprint(checkout, dist, &upload);
    let online_info;
    let (info, new_fingerprint) = match metadata {
        BuildMetadata::Offline(cached) => {
            ensure!(
                cached.fingerprint == &fingerprint.finish(cached.info),
                "--offline: cached buildconfig or buildinfo is corrupt or no longer matches the selected recipe and its inputs; rerun without --offline"
            );
            (cached.info, None)
        }
        BuildMetadata::Online { remote, .. } => {
            online_info = remote.build_info(target, Some(upload)).await?;
            let info = online_info.as_ref();
            (info, Some(fingerprint.finish(info)))
        }
        #[cfg(target_os = "linux")]
        BuildMetadata::NativeOffline(_) => {
            bail!(
                "native offline snapshot cannot initialize a legacy build; run osc build --engine legacy online to prepare its cache"
            )
        }
    };
    let dependencies = deps::BuildDependencies::parse(info)?;
    let build_arch = dependencies.build_arch().unwrap_or(target.arch);
    check_component("build architecture", build_arch)?;
    let rpmlist = dependencies
        .prepare(options, recipe.kind())
        .await?
        .rpmlist()?;
    if let Some(fingerprint) = new_fingerprint {
        save_metadata(metadata_path, &fingerprint, dist, info)?;
    }
    let inputs = tempfile::tempdir()?;
    fs::write(inputs.path().join("buildconfig"), dist)?;
    fs::write(inputs.path().join("rpmlist"), rpmlist)?;
    Ok((inputs, build_arch.to_owned()))
}

#[cfg(target_os = "linux")]
const NATIVE_ENTRY: &str = "_obsr_native_root_v1";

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
) -> Result<bool> {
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
        ensure!(
            args.backend.is_none() && args.engine != EngineChoice::Native,
            "specify --root for native chroot entry"
        );
        return Ok(false);
    };
    let Some(entry) = NativeEntry::open(&path)? else {
        ensure!(
            args.backend.is_none() && args.engine != EngineChoice::Native,
            "no registered native root; build this target online before entering its root"
        );
        return Ok(false);
    };
    ensure!(
        !args.clean && position.recipe.is_none() && !args.no_verify,
        "native chroot enters an existing root; omit --clean, --no-verify and BUILD_DESCR"
    );
    ensure!(
        args.vm_type.is_none(),
        "--vm-type is a legacy option; use --backend podman or --backend kvm"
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
    let arch = native::architecture(kind, &entry.arch);
    let mut runtime = if entry.format.is_none() {
        session::Runtime::load_registered(context, entry.backend, arch, entry.profile, mismatch)
            .await?
    } else {
        session::Runtime::load(context, entry.backend, arch, entry.profile, mismatch).await?
    };
    let status = run_local(move |cancel| {
        let _lock = lock;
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
    Ok(true)
}

#[cfg(target_os = "linux")]
fn ensure_native_options(general: &GeneralOptions, args: &Args) -> Result<()> {
    if args.vm_type.is_some()
        || !matches!(general.build_type.as_str(), "" | "kvm" | "qemu" | "podman")
    {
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

    fn offline_metadata(
        &self,
        candidates: &[activation::Qualification],
        explicit: Option<BackendChoice>,
        vm_type: Option<&str>,
    ) -> Result<Option<native::OfflineMetadata>> {
        offline_profile(&self.target_dir, candidates, explicit, vm_type)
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
fn offline_profile(
    target: &Path,
    candidates: &[activation::Qualification],
    explicit: Option<BackendChoice>,
    vm_type: Option<&str>,
) -> Result<Option<native::OfflineMetadata>> {
    use obsr_model::types::IsolationPolicy;

    let mut podman = None;
    let mut kvm = None;
    let mut format = None;
    for candidate in candidates {
        if explicit.is_some_and(|backend| backend != candidate.backend) {
            continue;
        }
        let path = profile_snapshot(target, &candidate.format, &candidate.profile);
        match path.symlink_metadata() {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).context("inspect native offline lock"),
        }
        let metadata = native::offline_metadata(&path)?;
        ensure!(
            format.is_none_or(|format| format == candidate.format.as_str()),
            "--offline: qualified locks cover multiple formats; specify BUILD_DESCR"
        );
        format = Some(candidate.format.as_str());
        ensure!(
            metadata.profile_id == candidate.profile,
            "{}",
            match candidate.backend {
                BackendChoice::Kvm => {
                    "--offline: native KVM lock profile mismatch; run osc build --backend kvm --clean online for the same target"
                }
                BackendChoice::Podman => {
                    "--offline: native lock profile mismatch; rerun without --offline"
                }
            }
        );
        match candidate.backend {
            BackendChoice::Podman => podman = Some(metadata),
            BackendChoice::Kvm => kvm = Some(metadata),
        }
    }
    let requires_vm = matches!(vm_type, Some("kvm" | "qemu"))
        || podman
            .iter()
            .chain(kvm.iter())
            .any(|lock| lock.policy != IsolationPolicy::Any);
    Ok(match explicit {
        Some(BackendChoice::Podman) => podman,
        Some(BackendChoice::Kvm) => kvm,
        None if requires_vm => kvm.filter(|lock| {
            matches!(vm_type, Some("kvm" | "qemu")) || lock.policy != IsolationPolicy::Any
        }),
        None => podman,
    })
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
fn revoke_native(
    qualification: &activation::Qualification,
    namespace: &Path,
    error: anyhow::Error,
) -> anyhow::Error {
    match qualification.revoke(namespace, &format!("{error:#}")) {
        Ok(()) => error.context("native qualification revoked; use a separate legacy root or provide new comparison evidence"),
        Err(record_error) => error.context(format!("failed to record native qualification revocation: {record_error:#}")),
    }
}

#[cfg(target_os = "linux")]
fn runtime_load_failure(
    qualification: &activation::Qualification,
    namespace: &Path,
    error: anyhow::Error,
) -> anyhow::Error {
    if session::is_profile_mismatch(&error) {
        revoke_native(qualification, namespace, error)
    } else {
        error.context(
            "native backend is unavailable on this host; fix it or use --engine legacy with a separate --root",
        )
    }
}

#[cfg(target_os = "linux")]
fn drop_revoked(candidates: &mut Vec<activation::Qualification>, namespace: &Path) -> Result<()> {
    let mut index = 0;
    while let Some(qualification) = candidates.get(index) {
        if let Some(reason) = qualification.revocation_reason(namespace)? {
            eprintln!(
                "Native {}/{:?} qualification revoked: {reason}; new comparison evidence is required",
                qualification.format, qualification.backend
            );
            candidates.swap_remove(index);
        } else {
            index += 1;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn choose_native(
    candidates: Vec<activation::Qualification>,
    policy: impl AsyncFnOnce() -> Result<IsolationPolicy>,
    backend: Option<BackendChoice>,
    engine: EngineChoice,
    vm_type: Option<&str>,
    offline_profile: Option<&str>,
) -> Result<Option<(activation::Qualification, IsolationPolicy)>> {
    require_explicit_native_evidence(&candidates, backend, engine)?;
    if candidates.is_empty() {
        return Ok(None);
    }
    let policy = policy().await?;
    let chosen = activation::select(candidates, policy, backend, vm_type)?;
    if let Some(profile) = offline_profile {
        ensure!(
            chosen
                .as_ref()
                .is_some_and(|chosen| chosen.profile == profile),
            "--offline: the locked backend profile is not qualified for this selection; rerun without --offline"
        );
    }
    ensure!(
        chosen.is_some() || engine != EngineChoice::Native,
        "no qualified native backend for this target"
    );
    Ok(chosen.map(|chosen| (chosen, policy)))
}

#[cfg(target_os = "linux")]
fn require_explicit_native_evidence(
    candidates: &[activation::Qualification],
    backend: Option<BackendChoice>,
    engine: EngineChoice,
) -> Result<()> {
    if backend.is_some() || engine == EngineChoice::Native {
        require_native_evidence(candidates, backend)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn require_native_evidence(
    candidates: &[activation::Qualification],
    backend: Option<BackendChoice>,
) -> Result<()> {
    ensure!(
        candidates
            .iter()
            .any(|candidate| backend.is_none_or(|backend| backend == candidate.backend)),
        "no current qualifying replay evidence for this target; provide OBSR_OSC_LOCAL_NATIVE_COMPARISONS evidence or use --engine legacy"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
async fn run_local<T: Send + 'static>(
    operation: impl FnOnce(&obsr_builder::local::LocalCancellation) -> Result<T> + Send + 'static,
) -> Result<T> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    run_local_with_interrupt(operation, async {
        interrupt.recv().await;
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
    // Keep the lock outside the root: obs-build may delete the entire directory during --clean.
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

enum BuildMetadata<'a, 'api> {
    Online {
        remote: &'a Remote<'api>,
        dist: &'a [u8],
    },
    Offline(Snapshot<'a>),
    #[cfg(target_os = "linux")]
    NativeOffline(&'a [u8]),
}

impl<'a> BuildMetadata<'a, '_> {
    fn dist(&self) -> &'a [u8] {
        match self {
            Self::Online { dist, .. } => dist,
            Self::Offline(snapshot) => snapshot.dist,
            #[cfg(target_os = "linux")]
            Self::NativeOffline(dist) => dist,
        }
    }
}

fn read_metadata(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).with_context(|| {
        format!(
            "--offline: cannot read cached buildconfig and buildinfo at {}",
            path.display()
        )
    })
}

struct Snapshot<'a> {
    fingerprint: &'a [u8; 32],
    dist: &'a [u8],
    info: &'a [u8],
}

fn decode_metadata(snapshot: &[u8]) -> Result<Snapshot<'_>> {
    let corrupt = || {
        anyhow::anyhow!(
            "--offline: incompatible or corrupt cached buildconfig and buildinfo; rerun without --offline"
        )
    };
    let data = snapshot.strip_prefix(SNAPSHOT_MAGIC).ok_or_else(corrupt)?;
    let (fingerprint, data) = data.split_first_chunk::<32>().ok_or_else(corrupt)?;
    let (prefix, data) = data.split_first_chunk::<8>().ok_or_else(corrupt)?;
    let len = usize::try_from(u64::from_le_bytes(*prefix)).map_err(|_| corrupt())?;
    let (dist, info) = data.split_at_checked(len).ok_or_else(corrupt)?;
    Ok(Snapshot {
        fingerprint,
        dist,
        info,
    })
}

fn save_metadata(path: &Path, fingerprint: &[u8; 32], dist: &[u8], info: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("build metadata has no parent directory")?;
    fs::create_dir_all(parent)?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(SNAPSHOT_MAGIC)?;
    staged.write_all(fingerprint)?;
    staged.write_all(&u64::try_from(dist.len())?.to_le_bytes())?;
    staged.write_all(dist)?;
    staged.write_all(info)?;
    staged
        .persist(path)
        .with_context(|| format!("save build metadata at {}", path.display()))?;
    Ok(())
}

fn build_command(general: &GeneralOptions, rootless: bool) -> Result<Command> {
    ensure!(
        !general.build_cmd.is_empty(),
        "build-cmd must name an obs-build executable"
    );
    let wrapper = if rootless {
        Vec::new()
    } else {
        shell_words::split(&general.su_wrapper).context("invalid su-wrapper")?
    };
    let mut command = if let Some((program, args)) = wrapper.split_first() {
        let mut command = Command::new(program);
        if Path::new(program).file_name() == Some(OsStr::new("su")) {
            let args = match args {
                [args @ .., last] if last == "-c" => args,
                _ => args,
            };
            command.args(args);
            command.args(["-s", &general.build_cmd, "root", "--"]);
        } else {
            command.args(args).arg(&general.build_cmd);
        }
        command
    } else {
        Command::new(&general.build_cmd)
    };
    command.kill_on_drop(true);
    Ok(command)
}

fn path_arg(command: &mut Command, flag: &str, path: &Path) {
    let mut arg = OsString::from(flag);
    arg.push(path.as_os_str());
    command.arg(arg);
}

async fn execute(command: &mut Command) -> Result<()> {
    let program = command.as_std().get_program().to_owned();
    let status = command
        .status()
        .await
        .with_context(|| format!("run {}", program.to_string_lossy()))?;
    if status.success() {
        Ok(())
    } else {
        Err(CliError {
            code: exit_code(status),
            message: String::new(),
        }
        .into())
    }
}

fn exit_code(status: ExitStatus) -> u8 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(signal) = status.signal() {
            return u8::try_from(128 + signal).unwrap_or(1);
        }
    }
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    fn rpm_qualification() -> activation::Qualification {
        activation::Qualification {
            backend: BackendChoice::Kvm,
            profile: format!("kvm:{}", "1".repeat(64)),
            format: "rpm".into(),
            revocation_key: "test-rpm".into(),
        }
    }

    #[cfg(target_os = "linux")]
    async fn choose_without_policy(
        candidates: Vec<activation::Qualification>,
        backend: Option<BackendChoice>,
        engine: EngineChoice,
    ) -> Result<Option<(activation::Qualification, IsolationPolicy)>> {
        choose_native(
            candidates,
            async || panic!("empty candidates must not load isolation policy"),
            backend,
            engine,
            None,
            None,
        )
        .await
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn empty_native_candidates_skip_policy_and_require_explicit_evidence() -> Result<()> {
        assert!(
            choose_without_policy(Vec::new(), None, EngineChoice::Auto)
                .await?
                .is_none()
        );
        for (backend, engine) in [
            (None, EngineChoice::Native),
            (Some(BackendChoice::Kvm), EngineChoice::Auto),
        ] {
            let error = choose_without_policy(Vec::new(), backend, engine)
                .await
                .expect_err("explicit native selection requires evidence");
            assert!(
                error
                    .to_string()
                    .contains("no current qualifying replay evidence")
            );
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn revoked_native_candidate_falls_back_without_loading_policy() -> Result<()> {
        let namespace = tempfile::tempdir()?;
        let mut candidates = vec![rpm_qualification()];
        candidates[0].revoke(namespace.path(), "engine failure")?;
        drop_revoked(&mut candidates, namespace.path())?;
        assert!(
            choose_without_policy(candidates, None, EngineChoice::Auto)
                .await?
                .is_none()
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_profile_mismatch_revokes_qualification_on_runtime_load_failure() -> Result<()> {
        let namespace = tempfile::tempdir()?;
        let qualification = rpm_qualification();
        for error in [
            anyhow::anyhow!("set OBSR_LOCAL_PODMAN_IMAGE"),
            CliError {
                code: 130,
                message: "interrupted".into(),
            }
            .into(),
        ] {
            let cause = error.to_string();
            let signal = error.downcast_ref::<CliError>().map(|error| error.code);
            let error = runtime_load_failure(&qualification, namespace.path(), error);
            assert!(error.to_string().contains("--engine legacy"));
            assert_eq!(error.root_cause().to_string(), cause);
            assert_eq!(
                error.downcast_ref::<CliError>().map(|error| error.code),
                signal
            );
            assert!(qualification.revocation_reason(namespace.path())?.is_none());
        }
        let error = runtime_load_failure(
            &qualification,
            namespace.path(),
            session::ProfileMismatch("profile changed").into(),
        );
        assert!(error.to_string().contains("native qualification revoked"));
        assert_eq!(
            qualification
                .revocation_reason(namespace.path())?
                .as_deref(),
            Some("profile changed")
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn offline_kvm_snapshot_cannot_be_reused_for_another_composition() -> Result<()> {
        use sha2::{Digest as _, Sha256};

        let cache = tempfile::tempdir()?;
        let mut qualified = [activation::Qualification {
            backend: BackendChoice::Kvm,
            profile: format!("kvm:{}", "1".repeat(64)),
            format: "rpm".into(),
            revocation_key: "unused".into(),
        }];
        let path = profile_snapshot(cache.path(), "rpm", &qualified[0].profile);
        fs::create_dir_all(path.parent().context("snapshot has no parent")?)?;
        let identity = [0_u8; 32];
        let data = serde_json::to_vec(&serde_json::json!({
            "identity": identity,
            "config": "Type: spec\n",
            "policy": obsr_model::types::IsolationPolicy::Vm,
            "profile_id": qualified[0].profile,
            "recipe": "pkg.spec",
            "sources": [],
            "packages": [],
        }))?;
        let snapshot = [b"OSCNATIVE\0\x02".as_slice(), &Sha256::digest(&data), &data].concat();
        fs::write(&path, snapshot)?;
        let read = |qualified: &[activation::Qualification]| {
            offline_profile(cache.path(), qualified, Some(BackendChoice::Kvm), None)
        };
        assert_eq!(
            read(&qualified)?
                .context("existing lock was skipped")?
                .config,
            b"Type: spec\n"
        );
        qualified[0].format = "apk".into();
        assert!(read(&qualified)?.is_none());
        qualified[0].format = "rpm".into();
        qualified[0].profile = format!("kvm:{}", "2".repeat(64));
        assert!(read(&qualified)?.is_none());
        // Even moving the old snapshot into the new namespace cannot authorize it.
        let new_path = profile_snapshot(cache.path(), "rpm", &qualified[0].profile);
        fs::create_dir_all(new_path.parent().context("snapshot has no parent")?)?;
        fs::copy(path, new_path)?;
        let error = read(&qualified).expect_err("accepted a lock from another composition");
        assert!(
            error
                .to_string()
                .contains("osc build --backend kvm --clean online"),
            "{error}"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn interrupted_blocking_probe_waits_for_cleanup() -> Result<()> {
        use std::{future::poll_fn, sync::mpsc, task::Poll, time::Duration};
        use tokio::sync::oneshot;

        let (started, wait_started) = oneshot::channel();
        let (interrupt, wait_interrupt) = oneshot::channel();
        let (release, wait_release) = mpsc::channel();
        let probe = run_local_until_signal(
            move |cancel| -> Result<()> {
                started.send(()).expect("probe start receiver dropped");
                wait_release.recv_timeout(Duration::from_secs(5))?;
                ensure!(
                    cancel.as_driver().reason().is_some(),
                    "probe did not receive cancellation"
                );
                Err(obsr_builder::local::ReapError::new(anyhow::anyhow!("cleanup failed")).into())
            },
            async {
                wait_interrupt.await.expect("interrupt sender dropped");
                2
            },
        );
        tokio::pin!(probe);
        tokio::select! {
            started = wait_started => started?,
            result = &mut probe => panic!("probe returned before interruption: {result:?}"),
        }

        interrupt
            .send(())
            .expect("probe interrupt receiver dropped");
        poll_fn(|cx| {
            assert!(
                probe.as_mut().poll(cx).is_pending(),
                "interrupted probe returned before cleanup finished"
            );
            Poll::Ready(())
        })
        .await;
        release.send(())?;

        let error = probe.await.expect_err("probe cleanup failure was lost");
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

    #[test]
    fn offline_metadata_refuses_a_truncated_buildconfig() {
        let mut snapshot = SNAPSHOT_MAGIC.to_vec();
        snapshot.extend_from_slice(&[0; 32]);
        snapshot.extend_from_slice(&20_u64.to_le_bytes());
        snapshot.extend_from_slice(b"Macros:\n");
        assert!(decode_metadata(&snapshot).is_err());
    }

    #[test]
    fn offline_metadata_refuses_snapshots_that_did_not_hash_buildinfo() {
        let mut snapshot = b"OSCBLD\0\x01".to_vec();
        snapshot.extend_from_slice(&[0; 32]);
        let dist = b"Type: dsc\n";
        snapshot.extend_from_slice(&(dist.len() as u64).to_le_bytes());
        snapshot.extend_from_slice(dist);
        snapshot.extend_from_slice(b"<buildinfo/>");
        let Err(error) = decode_metadata(&snapshot) else {
            panic!("version 1 snapshot accepted");
        };
        assert!(error.to_string().contains("incompatible or corrupt"));
    }
}
