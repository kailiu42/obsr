use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use anyhow::{Context as _, Result, bail, ensure};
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

const SNAPSHOT_MAGIC: &[u8] = b"OSCBLD\0\x02";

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
    let mut host_name = host.apiurl.host_str().unwrap_or_default().to_owned();
    if let Some(port) = host.apiurl.port() {
        use std::fmt::Write as _;
        write!(host_name, ":{port}")?;
    }
    let rootless = matches!(vm_type, Some("kvm" | "qemu" | "podman"));
    let user = if rootless {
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
        ("user", user.as_str()),
        ("dash_user", dash_user.as_str()),
    ];
    let online_config;
    let offline_snapshot;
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
            offline_snapshot = fs::read(&metadata_path).with_context(|| {
                format!(
                    "--offline: cannot read cached buildconfig and buildinfo at {}",
                    metadata_path.display()
                )
            })?;
            BuildMetadata::Offline(decode_metadata(&offline_snapshot)?)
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
    let root = resolve_path(
        args.root.as_deref().unwrap_or(&general.build_root),
        &variables,
        &cwd,
    )?;
    let (root, _lock) = lock_root(&root, &cwd, enter_existing)?;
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
    execute(&mut command).await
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
    };
    let dependencies = deps::BuildDependencies::parse(info)?;
    let build_arch = dependencies.build_arch().unwrap_or(target.arch);
    check_component("build architecture", build_arch)?;
    let rpmlist = dependencies.prepare(options, recipe.kind()).await?;
    if let Some(fingerprint) = new_fingerprint {
        save_metadata(metadata_path, &fingerprint, dist, info)?;
    }
    let inputs = tempfile::tempdir()?;
    fs::write(inputs.path().join("buildconfig"), dist)?;
    fs::write(inputs.path().join("rpmlist"), rpmlist)?;
    Ok((inputs, build_arch.to_owned()))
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
}

impl<'a> BuildMetadata<'a, '_> {
    fn dist(&self) -> &'a [u8] {
        match self {
            Self::Online { dist, .. } => dist,
            Self::Offline(snapshot) => snapshot.dist,
        }
    }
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
