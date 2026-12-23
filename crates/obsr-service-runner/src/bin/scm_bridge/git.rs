use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::fs::symlink;
use std::os::unix::process::CommandExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use obsr_model::scm::{CommitSha, ScmUrl};
use url::Url;

use crate::wire::{BridgeFailure, BridgeRequest, BridgeScope};

const GIT: &str = "/usr/bin/git";
const GIT_LFS: &str = "/usr/bin/git-lfs";
const GIT_PROXY: &str = "GIT_CONFIG_VALUE_0";
const LOOPBACK_PROXY: &str = "OBSR_BRIDGE_LOOPBACK_PROXY";
const PUBLIC_CA: &str = "/var/lib/ca-certificates/ca-bundle.pem";
const SCRATCH: &str = "OBSR_BRIDGE_SCRATCH";
const REPOSITORY: &str = "OBSR_BRIDGE_REPOSITORY";
const SUBDIR: &str = "OBSR_BRIDGE_SUBDIR";
const COMMIT: &str = "checkout-commit";
const REJECTED: &str = "checkout-rejected";
const RAW: &str = "bridge-output";
const CONFIG: &[(&str, &str)] = &[
    ("protocol.allow", "never"),
    ("protocol.https.allow", "always"),
    ("credential.helper", ""),
    ("core.hooksPath", "/dev/null"),
    ("http.sslVerify", "true"),
    ("http.proxySSLVerify", "true"),
    ("http.proxyAuthMethod", "basic"),
    ("http.followRedirects", "false"),
    ("http.version", "HTTP/1.1"),
    ("fetch.fsckObjects", "true"),
];
const LFS: &[(&str, &str)] = &[
    ("filter.lfs.process", "git-lfs filter-process"),
    ("filter.lfs.required", "true"),
];

pub(super) struct Checkout<'a> {
    scratch: &'a Path,
    source: &'a ScmUrl,
    scope: BridgeScope,
    rewritten_ssh: bool,
    raw: PathBuf,
    proxy: Url,
    origin_ca: PathBuf,
}

impl<'a> Checkout<'a> {
    pub(super) fn new(
        scratch: &'a Path,
        source: &'a ScmUrl,
        request: &BridgeRequest,
    ) -> Result<Self, BridgeFailure> {
        let proxy = proxy_url(request)?;
        let origin_ca = setup(scratch, request).map_err(|_| BridgeFailure::FetchFailed)?;
        Ok(Self {
            scratch,
            source,
            scope: request.scope,
            rewritten_ssh: request.rewritten_ssh,
            raw: scratch.join(RAW),
            proxy,
            origin_ca,
        })
    }

    pub(super) fn raw(&self) -> &Path {
        &self.raw
    }

    pub(super) fn origin_ca(&self) -> &Path {
        &self.origin_ca
    }

    pub(super) fn configure(&self, command: &mut Command) {
        let mut path = self.scratch.as_os_str().to_owned();
        path.push(":/usr/bin:/bin");
        command
            .env_clear()
            .env("PATH", path)
            .env("HOME", "/nonexistent")
            .env("LC_ALL", "C.UTF-8")
            .env("TMPDIR", self.scratch)
            .env("GIT_CEILING_DIRECTORIES", self.scratch)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("OBS_SERVICE_DAEMON", "1")
            .env("EVERGIT_CONFIG", "/nonexistent")
            .env(SCRATCH, self.scratch)
            .env(REPOSITORY, self.source.repository_url())
            .current_dir(self.scratch);
        if matches!(self.scope, BridgeScope::Package)
            && let Some(subdir) = self.source.subdir()
        {
            command.env(SUBDIR, subdir.as_str());
        }
        let proxy_ca = self.scratch.join("proxy-ca.pem");
        let empty_ca = self.scratch.join("empty-ca");
        let transport = [
            (
                "http.proxySSLCAInfo",
                proxy_ca.to_str().expect("UTF-8 sandbox path"),
            ),
            (
                "http.sslCAInfo",
                self.origin_ca.to_str().expect("UTF-8 sandbox path"),
            ),
            (
                "http.sslCAPath",
                empty_ca.to_str().expect("UTF-8 sandbox path"),
            ),
        ];
        // Credential material is scoped to child processes, never written into a
        // Git config, worktree, argv, or an artifact.
        let lfs = if self.source.lfs_enabled() { LFS } else { &[] };
        let config = CONFIG.iter().chain(&transport).chain(lfs);
        command
            .env("GIT_CONFIG_COUNT", (1 + config.clone().count()).to_string())
            .env("GIT_CONFIG_KEY_0", "http.proxy")
            .env(GIT_PROXY, self.proxy.as_str());
        for (index, (key, value)) in config.enumerate() {
            let index = index + 1;
            command
                .env(format!("GIT_CONFIG_KEY_{index}"), key)
                .env(format!("GIT_CONFIG_VALUE_{index}"), value);
        }
    }

    pub(super) fn validate_status(&self, status: ExitStatus) -> Result<(), BridgeFailure> {
        match fs::symlink_metadata(self.scratch.join(REJECTED)) {
            Ok(_) => return Err(BridgeFailure::UnsafePath),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(BridgeFailure::InvalidResult),
        }
        if status.success() {
            Ok(())
        } else if self.rewritten_ssh {
            Err(BridgeFailure::SshUnsupported)
        } else {
            Err(BridgeFailure::FetchFailed)
        }
    }

    pub(super) fn commit(&self) -> Result<CommitSha, BridgeFailure> {
        fs::read_to_string(self.scratch.join(COMMIT))
            .map_err(|_| BridgeFailure::InvalidResult)?
            .parse()
            .map_err(|_| BridgeFailure::InvalidResult)
    }
}

fn proxy_url(request: &BridgeRequest) -> Result<Url, BridgeFailure> {
    let mut proxy = Url::parse(&request.proxy_url).map_err(|_| BridgeFailure::FetchRejected)?;
    if proxy.scheme() != "https"
        || proxy.host().is_none()
        || proxy.port() == Some(0)
        || !proxy.username().is_empty()
        || proxy.password().is_some()
        || proxy.path() != "/"
        || proxy.query().is_some()
        || proxy.fragment().is_some()
        || request.session_token.len() != 64
        || !request
            .session_token
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        || request.proxy_ca.trim().is_empty()
        || request
            .origin_ca
            .as_ref()
            .is_some_and(|ca| ca.trim().is_empty())
    {
        return Err(BridgeFailure::FetchRejected);
    }
    proxy
        .set_username("obsr")
        .map_err(|()| BridgeFailure::FetchRejected)?;
    proxy
        .set_password(Some(&request.session_token))
        .map_err(|()| BridgeFailure::FetchRejected)?;
    Ok(proxy)
}

fn setup(scratch: &Path, request: &BridgeRequest) -> io::Result<PathBuf> {
    let launcher = env::current_exe()?;
    symlink(&launcher, scratch.join("git"))?;
    symlink(launcher, scratch.join("git-lfs"))?;
    fs::create_dir(scratch.join("empty-ca"))?;
    fs::write(scratch.join("proxy-ca.pem"), &request.proxy_ca)?;
    if let Some(ca) = &request.origin_ca {
        let path = scratch.join("origin-ca.pem");
        fs::write(&path, ca)?;
        Ok(path)
    } else {
        Ok(PathBuf::from(PUBLIC_CA))
    }
}

pub(super) fn configure_lfs(command: &mut Command, proxy: &str) {
    command.env(LOOPBACK_PROXY, proxy);
}

pub(super) fn run_lfs(args: impl Iterator<Item = OsString>) {
    if let Some(proxy) = env::var_os(LOOPBACK_PROXY) {
        // Git LFS uses one TLS root store for both proxy and origin, and its
        // http.proxy setting overrides https_proxy. Only this child takes the
        // plaintext loopback hop; the adapter authenticates the HTTPS proxy.
        let _ = Command::new(GIT_LFS)
            .args(args)
            .env(GIT_PROXY, proxy)
            .exec();
    }
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> io::Result<ExitStatus> {
    let scratch = PathBuf::from(env::var_os(SCRATCH).ok_or(io::ErrorKind::InvalidInput)?);
    let repository = env::var_os(REPOSITORY).ok_or(io::ErrorKind::InvalidInput)?;
    let mut args: Vec<_> = args.collect();
    let checkout = checked_out(&args, &scratch, &repository);
    full_ref_clone(&mut args, &repository);
    let status = Command::new(GIT).args(&args).status()?;
    if status.success()
        && let Some(path) = checkout
    {
        let subdir = env::var_os(SUBDIR);
        if verify_checkout(&path, subdir.as_deref()).is_err() {
            fs::write(scratch.join(REJECTED), [])?;
            return Err(io::ErrorKind::InvalidData.into());
        }
        let commit = head(&path)?;
        fs::write(scratch.join(COMMIT), commit.as_str())?;
    }
    Ok(status)
}

pub(super) fn full_ref_clone(args: &mut [OsString], repository: &OsStr) {
    if let [clone, flag, reference, url, ..] = args
        && clone.as_os_str() == "clone"
        && flag.as_os_str() == "-b"
        && (reference.as_os_str() == "HEAD" || reference.as_encoded_bytes().starts_with(b"refs/"))
        && url.as_os_str() == repository
    {
        // `git clone -b` understands short branch/tag names only. `--revision`
        // addresses the exact ref and also supports an explicit remote HEAD.
        *flag = OsString::from("--revision");
    }
}

fn checked_out(args: &[OsString], scratch: &Path, repository: &OsStr) -> Option<PathBuf> {
    let path = match args {
        [command, rest @ ..]
            if command == "clone" && !rest.iter().any(|arg| arg == "--no-checkout") =>
        {
            let offset = rest.iter().position(|arg| arg == repository)?;
            PathBuf::from(rest.get(offset + 1)?)
        }
        [change_dir, path, command, ..] if change_dir == "-C" && command == "checkout" => {
            PathBuf::from(path)
        }
        _ => return None,
    };
    (path == scratch.join(RAW)
        || path.parent() == Some(scratch)
            && path
                .file_name()
                .is_some_and(|name| name.as_encoded_bytes().starts_with(b"obs-scm-bridge")))
    .then_some(path)
}

pub(super) fn head(path: &Path) -> io::Result<CommitSha> {
    let output = Command::new(GIT)
        .arg("--git-dir")
        .arg(path.join(".git"))
        .args(["rev-parse", "--verify", "HEAD^{commit}"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|sha| sha.trim_end().parse().ok())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

pub(super) fn verify_checkout(path: &Path, subdir: Option<&OsStr>) -> io::Result<()> {
    let root = path.canonicalize()?;
    let selected = if let Some(subdir) = subdir {
        let chosen = root.join(subdir).canonicalize()?;
        if !chosen.starts_with(&root) || !chosen.is_dir() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        chosen
    } else {
        root
    };
    match fs::symlink_metadata(selected.join("_service_error")) {
        Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let mut dirs = vec![selected.clone()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_name() == ".git" {
                continue;
            }
            let entry_type = entry.file_type()?;
            let path = entry.path();
            if entry_type.is_dir() {
                dirs.push(path);
            } else if entry_type.is_symlink() {
                let target = fs::read_link(&path)?;
                if target.is_absolute() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                match path.canonicalize() {
                    Ok(target)
                        if target.starts_with(&selected)
                            && !target.components().any(|part| part.as_os_str() == ".git") => {}
                    Err(err)
                        if err.kind() == io::ErrorKind::NotFound
                            && target.components().all(|part| {
                                matches!(part, Component::Normal(_) | Component::CurDir)
                            }) => {}
                    _ => return Err(io::ErrorKind::InvalidData.into()),
                }
            }
        }
    }
    Ok(())
}
