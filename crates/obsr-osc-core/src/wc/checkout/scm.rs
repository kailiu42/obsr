//! Stage and publish Git-backed OBS working copies.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;

use obsr_model::scm::{CommitSha, GitRef, ScmUrl};
use obsr_model::yocto::LayerPath;
use reqwest::StatusCode;
use tokio::process::Command;
use url::Url;

use super::{Source, WcError, init_store};
use crate::api::ApiError;
use crate::remote::source::FileQuery;
use crate::store::StoreKind;

const OBSINFO: &str = "_scmsync.obsinfo";
const MAX_OBSINFO: usize = 64 * 1024;

/// A validated source and Git selection for an SCM checkout.
#[derive(Debug)]
pub(in crate::wc) struct Checkout {
    url: ScmUrl,
    selection: Selection,
}

#[derive(Debug)]
enum Selection {
    Default,
    Branch(GitRef),
    Commit(CommitSha),
}

/// Select the package's current SCM source or resolve its requested historical OBS revision.
pub(super) async fn package(
    raw: &str,
    source: Source<'_>,
    revision: Option<&str>,
) -> Result<Checkout, WcError> {
    let url = parse_url(raw)?;
    let Some(revision) = revision.filter(|_| !url.options().no_obs_info()) else {
        return Checkout::select(url);
    };
    let mut response = source
        .remote
        .get_file(
            source.project,
            source.package,
            OBSINFO,
            FileQuery {
                revision: Some(revision),
                ..FileQuery::default()
            },
        )
        .await
        .map_err(|error| match error {
            ApiError::Http {
                code: StatusCode::NOT_FOUND,
                ..
            } => invalid("missing _scmsync.obsinfo for the requested OBS revision"),
            ApiError::Http { code, .. } => invalid(format_args!(
                "cannot fetch _scmsync.obsinfo for the requested OBS revision (HTTP {code})"
            )),
            _ => invalid("cannot fetch _scmsync.obsinfo for the requested OBS revision"),
        })?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| invalid("cannot read _scmsync.obsinfo for the requested OBS revision"))?
    {
        if chunk.len() > MAX_OBSINFO - bytes.len() {
            return Err(invalid("_scmsync.obsinfo is too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| bad_obsinfo("text encoding"))?;
    Checkout::from_obsinfo(text)
}

impl Checkout {
    /// Parse an SCM URL and its default, branch, or commit selection.
    pub(super) fn new(raw: &str) -> Result<Self, WcError> {
        Self::select(parse_url(raw)?)
    }

    fn select(url: ScmUrl) -> Result<Self, WcError> {
        let selection = match url.git_ref() {
            None => Selection::Default,
            Some(reference) => match reference.as_str().parse() {
                Ok(commit) => Selection::Commit(commit),
                Err(_) => {
                    branch_name(reference)?;
                    Selection::Branch(reference.clone())
                }
            },
        };
        Ok(Self { url, selection })
    }

    /// Report whether only directory contents, not a Git worktree, will be installed.
    pub(super) fn is_export(&self) -> bool {
        self.url.subdir().is_some()
    }

    fn from_obsinfo(text: &str) -> Result<Self, WcError> {
        let mut mtime = None;
        let mut url = None;
        let mut commit = None;
        let mut subdir = None;
        let mut revision = None;
        let mut tracking = None;
        let mut project = None;
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let (key, value) = line.split_once(": ").ok_or_else(|| bad_obsinfo("line"))?;
            match key {
                "mtime" if mtime.is_none() => {
                    mtime = Some(value.parse::<u64>().map_err(|_| bad_obsinfo("mtime"))?);
                }
                "url" if url.is_none() => {
                    url = Some(parse_url(value).map_err(|_| bad_obsinfo("url"))?);
                }
                "commit" if commit.is_none() => {
                    commit = Some(
                        value
                            .parse::<CommitSha>()
                            .map_err(|_| bad_obsinfo("commit"))?,
                    );
                }
                "subdir" if subdir.is_none() => {
                    subdir = Some(
                        value
                            .parse::<LayerPath>()
                            .map_err(|_| bad_obsinfo("subdir"))?,
                    );
                }
                "revision" if revision.is_none() => {
                    revision = Some(
                        value
                            .parse::<GitRef>()
                            .map_err(|_| bad_obsinfo("revision"))?,
                    );
                }
                "trackingbranch" if tracking.is_none() => {
                    tracking = Some(obsinfo_branch(value)?);
                }
                "projectscmsync" if project.is_none() => {
                    project = Some(parse_url(value).map_err(|_| bad_obsinfo("projectscmsync"))?);
                }
                _ => return Err(bad_obsinfo("unknown or repeated field")),
            }
        }
        mtime.ok_or_else(|| bad_obsinfo("missing mtime"))?;
        let historical = url.ok_or_else(|| bad_obsinfo("missing url"))?;
        let commit = commit.ok_or_else(|| bad_obsinfo("missing commit"))?;
        let fallback_branch = revision.as_ref().filter(|revision| {
            let value = revision.as_str();
            !(value.len() >= 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        });
        if let Some(reference) = fallback_branch {
            branch_name(reference).map_err(|_| bad_obsinfo("revision"))?;
        }
        let tracking = tracking.as_ref().or(fallback_branch);

        // Upstream uses the historical URL and overlays the file's subdir, tracking branch,
        // and commit. The tracking branch is descriptive, never a fallback for the commit.
        let mut marker = Url::parse(historical.repository_url()).map_err(|_| bad_obsinfo("url"))?;
        let address = historical.as_str().split('#').next().unwrap_or_default();
        if let Some((_, query)) = address.split_once('?') {
            marker.set_query(Some(query));
        }
        if subdir.is_some() || tracking.is_some() {
            let base = marker.clone();
            let mut query = marker.query_pairs_mut();
            query
                .clear()
                .extend_pairs(base.query_pairs().filter(|(key, _)| {
                    !(key == "subdir" && subdir.is_some()
                        || key == "trackingbranch" && tracking.is_some())
                }));
            if let Some(subdir) = subdir {
                query.append_pair("subdir", subdir.as_str());
            }
            if let Some(tracking) = tracking {
                query.append_pair("trackingbranch", tracking.as_str());
            }
        }
        marker.set_fragment(Some(commit.as_str()));
        Ok(Self {
            url: parse_url(marker.as_str()).map_err(|_| bad_obsinfo("url options"))?,
            selection: Selection::Commit(commit),
        })
    }

    /// Stage the checkout beside its destination, then publish without replacing an existing entry.
    pub(super) async fn install(
        self,
        path: &Path,
        apiurl: &Url,
        project: &str,
        package: Option<&str>,
    ) -> Result<(), WcError> {
        let Some(parent) = path.parent().filter(|_| path.file_name().is_some()) else {
            return Err(invalid("invalid Git checkout destination"));
        };
        match path.symlink_metadata() {
            Ok(_) => return Err(destination_exists(path)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if package.is_none() {
            fs::create_dir_all(parent)?;
        }
        let mut staging = tempfile::Builder::new();
        staging.prefix(".osc-scm-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            staging.permissions(fs::Permissions::from_mode(0o700));
        }
        let stage = staging.tempdir_in(parent)?;
        let clone = stage.path().join("checkout");
        let mut command = git();
        command
            .args([
                "clone",
                "--no-checkout",
                "--no-recurse-submodules",
                "--origin",
                "origin",
                "--template=",
                "--",
            ])
            .arg(self.url.repository_url())
            .arg(&clone);
        run_git(command, "clone the repository").await?;
        self.selection.checkout(&clone).await?;

        let selected = selected_directory(&clone, self.url.subdir())?;
        validate_tree(&clone, &selected)?;
        if selected == clone {
            let info = clone.join(".git/info");
            fs::create_dir_all(&info)?;
            // Keep local OBS identity out of Git commits.
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(info.join("exclude"))?
                .write_all(b"\n/.osc/\n")?;
        }
        let kind = if package.is_some() {
            StoreKind::Package
        } else {
            StoreKind::Project
        };
        let store = init_store(&selected, apiurl, project, kind)?;
        if let Some(package) = package {
            store.set_package(Some(package))?;
        }
        store.set_scmurl(Some(self.url.as_str()))?;
        publish(&selected, path)?;
        Ok(())
    }
}

fn parse_url(raw: &str) -> Result<ScmUrl, WcError> {
    let url = ScmUrl::parse(raw).map_err(invalid)?;
    if let Some(tracking) = url.options().tracking_branch() {
        branch_name(tracking)?;
    }
    Ok(url)
}

fn obsinfo_branch(value: &str) -> Result<GitRef, WcError> {
    let reference = value.parse().map_err(|_| bad_obsinfo("trackingbranch"))?;
    branch_name(&reference).map_err(|_| bad_obsinfo("trackingbranch"))?;
    Ok(reference)
}

fn branch_name(reference: &GitRef) -> Result<&str, WcError> {
    let reference = reference.as_str();
    let branch = if let Some(branch) = reference.strip_prefix("refs/heads/") {
        branch
    } else if reference.starts_with("refs/") {
        return Err(invalid("expected a Git branch under refs/heads/"));
    } else {
        reference
    };
    if branch.starts_with('-') || branch == "HEAD" {
        return Err(invalid("invalid Git branch"));
    }
    Ok(branch)
}

impl Selection {
    async fn checkout(&self, path: &Path) -> Result<(), WcError> {
        let mut command = git_at(path);
        match self {
            Self::Default => {
                // Clone has already selected the remote's HEAD and set its upstream.
                command.args(["reset", "--hard", "--no-recurse-submodules", "HEAD"]);
                run_git(command, "check out the remote default branch").await?;
            }
            Self::Branch(branch) => {
                let branch = branch_name(branch)?;
                let remote_branch = format!("refs/remotes/origin/{branch}");
                // Checkout's revision lookup can DWIM even a fully spelled but missing ref.
                let mut verify = git_at(path);
                verify.args(["show-ref", "--verify", "--quiet", "--", &remote_branch]);
                run_git(verify, "find the specified remote branch").await?;
                command.args([
                    "checkout",
                    "--no-recurse-submodules",
                    "--track",
                    "-B",
                    branch,
                    &remote_branch,
                    "--",
                ]);
                run_git(command, "check out the specified remote branch").await?;
            }
            Self::Commit(commit) => {
                if !is_commit(path, commit).await? {
                    let mut fetch = git_at(path);
                    fetch.args([
                        "fetch",
                        "--no-recurse-submodules",
                        "--",
                        "origin",
                        commit.as_str(),
                    ]);
                    run_git(fetch, "fetch the specified commit").await?;
                    if !is_commit(path, commit).await? {
                        return Err(invalid("the specified Git object is not a commit"));
                    }
                }
                command.args([
                    "checkout",
                    "--no-recurse-submodules",
                    "--detach",
                    commit.as_str(),
                    "--",
                ]);
                run_git(command, "check out the specified commit").await?;
            }
        }
        Ok(())
    }
}

async fn is_commit(path: &Path, commit: &CommitSha) -> Result<bool, WcError> {
    let mut command = git_at(path);
    command.args([
        "rev-parse",
        "--verify",
        "--end-of-options",
        &format!("{}^{{commit}}", commit.as_str()),
    ]);
    let output = command.output().await.map_err(git_run_error)?;
    Ok(output.status.success() && output.stdout.trim_ascii_end() == commit.as_str().as_bytes())
}

fn git() -> Command {
    let mut command = Command::new("git");
    command
        .args([
            "-c",
            "core.hooksPath=.git/osc-disabled-hooks",
            "-c",
            "submodule.recurse=false",
            "-c",
            "http.followRedirects=false",
        ])
        .env("GIT_ALLOW_PROTOCOL", "https")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        // Git LFS uses its own HTTP client and can take its endpoint from the repository.
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_GRAFT_FILE")
        .env_remove("GIT_SHALLOW_FILE")
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("OSC_"))
        {
            command.env_remove(key);
        }
    }
    command
}

fn git_at(path: &Path) -> Command {
    let mut command = git();
    command.current_dir(path);
    command
}

async fn run_git(mut command: Command, action: &str) -> Result<(), WcError> {
    let status = command
        .stdout(Stdio::null())
        .status()
        .await
        .map_err(git_run_error)?;
    if !status.success() {
        return Err(invalid(format_args!("Git could not {action} ({status})")));
    }
    Ok(())
}

fn git_run_error(error: io::Error) -> WcError {
    if error.kind() == io::ErrorKind::NotFound {
        return invalid("Git is required for this checkout; install git and retry");
    }
    invalid(format_args!("cannot start Git: {error}"))
}

fn selected_directory(root: &Path, subdir: Option<&LayerPath>) -> Result<PathBuf, WcError> {
    let mut path = root.to_owned();
    if let Some(subdir) = subdir {
        for part in subdir.as_str().split('/') {
            let part = OsStr::new(part);
            if reserved_name(part).is_some() || !normal_component(part) {
                return Err(invalid("invalid SCM checkout subdir"));
            }
            path.push(part);
            match path.symlink_metadata() {
                Ok(metadata) if metadata.is_dir() => (),
                Ok(metadata) if metadata.is_symlink() => {
                    return Err(invalid("SCM checkout subdir traverses a symlink"));
                }
                Ok(_) => return Err(invalid("SCM checkout subdir is not a directory")),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(invalid("SCM checkout subdir is missing"));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(path)
}

fn validate_tree(root: &Path, selected: &Path) -> Result<(), WcError> {
    let mut directories = vec![root.to_owned()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let kind = entry.file_type()?;
            if directory == root && name == ".git" && kind.is_dir() {
                continue;
            }
            if let Some(name) = reserved_name(&name) {
                return Err(invalid(format_args!(
                    "the Git repository contains a reserved {name} entry"
                )));
            }
            if kind.is_dir() {
                directories.push(entry.path());
            } else if kind.is_symlink() {
                let boundary = if directory.starts_with(selected) {
                    selected
                } else {
                    root
                };
                let mut position = directory.to_owned();
                let mut links = 1;
                validate_link(
                    boundary,
                    &mut position,
                    &fs::read_link(entry.path())?,
                    &mut links,
                )?;
            } else if !kind.is_file() {
                return Err(invalid(
                    "the Git repository contains an unsupported file type",
                ));
            }
        }
    }
    Ok(())
}

fn reserved_name(name: &OsStr) -> Option<&'static str> {
    let name = name.to_str()?.trim_end_matches(['.', ' ']);
    [".osc", ".git"]
        .into_iter()
        .find(|reserved| name.eq_ignore_ascii_case(reserved))
}

fn normal_component(name: &OsStr) -> bool {
    !cfg!(windows) || !name.as_encoded_bytes().contains(&b':')
}

fn validate_link(
    boundary: &Path,
    position: &mut PathBuf,
    target: &Path,
    links: &mut usize,
) -> Result<(), WcError> {
    for component in target.components() {
        match component {
            Component::CurDir => (),
            Component::ParentDir if *position != boundary => {
                position.pop();
            }
            Component::Normal(part) if reserved_name(part).is_none() && normal_component(part) => {
                position.push(part);
                match position.symlink_metadata() {
                    Ok(metadata) if metadata.is_symlink() => {
                        *links += 1;
                        if *links > 40 {
                            return Err(invalid("Git checkout contains a symlink loop"));
                        }
                        let target = fs::read_link(&*position)?;
                        position.pop();
                        validate_link(boundary, position, &target, links)?;
                    }
                    Ok(_) => (),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            _ => {
                return Err(invalid(
                    "Git checkout contains a symlink outside the checkout or into metadata",
                ));
            }
        }
    }
    Ok(())
}

fn destination_exists(path: &Path) -> WcError {
    invalid(format_args!(
        "Git checkout destination '{}' already exists",
        path.display()
    ))
}

#[cfg(unix)]
fn publish(stage: &Path, path: &Path) -> Result<(), WcError> {
    use std::os::unix::fs::DirBuilderExt as _;

    // POSIX rename replaces an empty directory. Reserve the name exclusively before
    // using that operation, and never remove a destination directory containing files.
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                destination_exists(path)
            } else {
                error.into()
            }
        })?;
    if let Err(error) = fs::rename(stage, path) {
        let _ = fs::remove_dir(path);
        return Err(error.into());
    }
    Ok(())
}

#[cfg(windows)]
fn publish(stage: &Path, path: &Path) -> Result<(), WcError> {
    // Windows cannot replace an existing directory (or file) with a directory.
    // No reservation is needed, and a reservation would make every rename fail.
    fs::rename(stage, path).map_err(|error| {
        if path.symlink_metadata().is_ok() {
            destination_exists(path)
        } else {
            error.into()
        }
    })
}

fn bad_obsinfo(field: &str) -> WcError {
    invalid(format_args!("invalid _scmsync.obsinfo: {field}"))
}

fn invalid(message: impl std::fmt::Display) -> WcError {
    WcError::Invalid(format!("SCM checkout: {message}"))
}
