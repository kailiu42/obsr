use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;

use obsr_model::scm::{CommitSha, GitRef};
use tempfile::NamedTempFile;
use url::Url;

use super::wire::{FetchFailure, FetchRequest};

const GIT: &str = "/usr/bin/git";
const MAX_REF_OUTPUT: u64 = 256 * 1024;
const MAX_DIAGNOSTIC: u64 = 32 * 1024;
const PUBLIC_CA: &str = "/var/lib/ca-certificates/ca-bundle.pem";

const CONFIG: &str = "\
[protocol]
    allow = never
[protocol \"https\"]
    allow = always
[credential]
    helper =
[core]
    hooksPath = /dev/null
[http]
    sslVerify = true
    proxyAuthMethod = basic
    followRedirects = false
    version = HTTP/1.1
[fetch]
    fsckObjects = true
";

pub(crate) enum Selection {
    Pinned(CommitSha),
    Remote(Vec<String>),
}

impl Selection {
    pub(crate) fn parse(reference: Option<&str>) -> Result<Self, FetchFailure> {
        let Some(reference) = reference else {
            return Ok(Self::Remote(vec!["HEAD".to_owned()]));
        };
        if let Ok(commit) = reference.parse::<CommitSha>() {
            return Ok(Self::Pinned(commit));
        }
        reference
            .parse::<GitRef>()
            .map_err(|_| FetchFailure::RefNotFound)?;
        if reference.starts_with("refs/") {
            Ok(Self::Remote(vec![reference.to_owned()]))
        } else {
            Ok(Self::Remote(vec![
                format!("refs/heads/{reference}"),
                format!("refs/tags/{reference}"),
            ]))
        }
    }
}

pub(crate) struct Resolved {
    pub(crate) commit: CommitSha,
    reference: Option<String>,
}

pub(crate) struct Git {
    directory: PathBuf,
    repo: PathBuf,
    repository: Url,
    config: NamedTempFile,
    rewritten_ssh: bool,
}

impl Git {
    pub(super) fn new(directory: &Path, request: &FetchRequest) -> Result<Self, FetchFailure> {
        let repository = https_url(&request.repository)?;
        let mut proxy = https_url(&request.proxy_url)?;
        if proxy.path() != "/" || proxy.query().is_some() {
            return Err(FetchFailure::FetchRejected);
        }
        if request.session_token.len() != 64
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
            return Err(FetchFailure::FetchRejected);
        }
        proxy
            .set_username("obsr")
            .map_err(|()| FetchFailure::FetchRejected)?;
        proxy
            .set_password(Some(&request.session_token))
            .map_err(|()| FetchFailure::FetchRejected)?;

        Self::with_config(directory, repository, request.rewritten_ssh, |config| {
            // Work paths are local, but quote them so the Git config grammar can't
            // interpret a directory name as another directive.
            writeln!(config, "[http]")?;
            let proxy_ca = directory.join("proxy.pem");
            std::fs::write(&proxy_ca, &request.proxy_ca)?;
            let origin_ca = if let Some(pem) = &request.origin_ca {
                let path = directory.join("origin.pem");
                std::fs::write(&path, pem)?;
                // CURLOPT_CAINFO and CURLOPT_CAPATH are additive. Do not leave
                // libcurl's compiled-in public CA directory active for a private origin.
                let empty_ca_directory = directory.join("empty-ca");
                std::fs::create_dir(&empty_ca_directory)?;
                write_config(config, "sslCAPath", &empty_ca_directory.to_string_lossy())?;
                path
            } else {
                PathBuf::from(PUBLIC_CA)
            };
            write_config(config, "proxy", proxy.as_str())?;
            write_config(config, "proxySSLCAInfo", &proxy_ca.to_string_lossy())?;
            write_config(config, "sslCAInfo", &origin_ca.to_string_lossy())
        })
    }

    pub(crate) fn with_config(
        directory: &Path,
        repository: Url,
        rewritten_ssh: bool,
        configure: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Result<Self, FetchFailure> {
        // NamedTempFile creates this mode 0600; only the filename enters Git's environment.
        let mut config = NamedTempFile::new_in(directory).map_err(|_| FetchFailure::FetchFailed)?;
        config
            .write_all(CONFIG.as_bytes())
            .map_err(|_| FetchFailure::FetchFailed)?;
        configure(config.as_file_mut()).map_err(|_| FetchFailure::FetchFailed)?;
        Ok(Self {
            directory: directory.to_owned(),
            repo: directory.join("repo"),
            repository,
            config,
            rewritten_ssh,
        })
    }

    fn command(&self) -> Command {
        let mut command = Command::new(GIT);
        command
            .current_dir(&self.directory)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/nonexistent")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.config.path())
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(parent) = self.directory.parent() {
            command.env("GIT_CEILING_DIRECTORIES", parent);
        }
        command
    }

    pub(crate) fn local(&self) -> Command {
        let mut command = self.command();
        command.arg("--git-dir").arg(&self.repo);
        command
    }

    pub(crate) fn resolve(&self, selection: Selection) -> Result<Resolved, FetchFailure> {
        let references = match selection {
            Selection::Remote(references) => references,
            Selection::Pinned(commit) => {
                return Ok(Resolved {
                    commit,
                    reference: None,
                });
            }
        };
        let mut command = self.command();
        command.args(["ls-remote", "--exit-code", "--", self.repository.as_str()]);
        // ls-remote matches suffixes too. Use exact names when parsing the reply.
        for reference in &references {
            command.arg(reference).arg(format!("{reference}^{{}}"));
        }
        let output = self.network(&mut command, false)?;
        resolve_advertisement(&output, references)
    }

    pub(crate) fn fetch(&self, remote: &Resolved) -> Result<CommitSha, FetchFailure> {
        let object_format = if remote.commit.as_str().len() == 40 {
            "sha1"
        } else {
            "sha256"
        };
        capture(
            self.command()
                .args(["init", "--quiet", "--bare", "--template="])
                .arg(format!("--object-format={object_format}"))
                .arg(&self.repo),
            256,
        )?;
        let reference = remote
            .reference
            .as_deref()
            .unwrap_or(remote.commit.as_str());
        self.network(
            self.local().args([
                "fetch",
                "--quiet",
                "--no-tags",
                "--depth=1",
                "--no-auto-maintenance",
                "--no-write-commit-graph",
                "--recurse-submodules=no",
                "--",
                self.repository.as_str(),
                reference,
            ]),
            remote.reference.is_none(),
        )?;
        let raw = capture(
            self.local()
                .args(["rev-parse", "--verify", "FETCH_HEAD^{commit}"]),
            128,
        )
        .map_err(|_| FetchFailure::RefNotFound)?;
        let commit = parse_commit(&raw)?;
        if remote.reference.is_none() && commit != remote.commit {
            return Err(FetchFailure::RefNotFound);
        }
        Ok(commit)
    }

    fn network(&self, command: &mut Command, pinned: bool) -> Result<Vec<u8>, FetchFailure> {
        let mut process = GitChild::spawn(command.stderr(Stdio::piped()))?;
        let stderr = process.0.stderr.take().ok_or(FetchFailure::FetchFailed)?;
        thread::scope(|scope| {
            let diagnostics = scope.spawn(move || {
                let mut diagnostics = Vec::new();
                let mut head = stderr.take(MAX_DIAGNOSTIC);
                head.read_to_end(&mut diagnostics)?;
                io::copy(&mut head.into_inner(), &mut io::sink())?;
                Ok::<_, io::Error>(diagnostics)
            });
            let stdout = process.read_stdout(MAX_REF_OUTPUT);
            if stdout.is_err() {
                let _ = process.0.kill();
            }
            let status = process.0.wait().map_err(|_| FetchFailure::FetchFailed);
            let diagnostics = diagnostics
                .join()
                .map_err(|_| FetchFailure::FetchFailed)?
                .map_err(|_| FetchFailure::FetchFailed)?;
            let stdout = stdout?;
            let status = status?;
            if status.success() {
                Ok(stdout)
            } else {
                Err(classify(
                    status.code(),
                    &diagnostics,
                    pinned,
                    self.rewritten_ssh,
                ))
            }
        })
    }
}

fn https_url(url: &str) -> Result<Url, FetchFailure> {
    let parsed = Url::parse(url).map_err(|_| FetchFailure::FetchRejected)?;
    if parsed.scheme() != "https"
        || parsed.host().is_none()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(FetchFailure::FetchRejected);
    }
    Ok(parsed)
}

fn write_config(output: &mut File, key: &str, value: &str) -> io::Result<()> {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    writeln!(output, "    {key} = \"{escaped}\"")
}

fn resolve_advertisement(output: &[u8], references: Vec<String>) -> Result<Resolved, FetchFailure> {
    // Ignore unrelated names as well as symbolic advertisements; prefer a peeled
    // tag over the tag object, and a matching branch over a matching tag.
    for reference in references {
        let peeled = format!("{reference}^{{}}");
        let mut direct = None;
        let mut target = None;
        for line in output.split(|&byte| byte == b'\n') {
            let Some(tab) = line.iter().position(|&byte| byte == b'\t') else {
                continue;
            };
            let (id, name) = (&line[..tab], &line[tab + 1..]);
            if name == reference.as_bytes() {
                direct = Some(parse_commit(id)?);
            } else if name == peeled.as_bytes() {
                target = Some(parse_commit(id)?);
            }
        }
        if let Some(commit) = direct.map(|commit| target.unwrap_or(commit)) {
            return Ok(Resolved {
                commit,
                reference: Some(reference),
            });
        }
    }
    Err(FetchFailure::RefNotFound)
}

pub(crate) fn parse_commit(output: &[u8]) -> Result<CommitSha, FetchFailure> {
    let output = output.strip_suffix(b"\n").unwrap_or(output);
    let hex = std::str::from_utf8(output).map_err(|_| FetchFailure::InvalidResult)?;
    hex.parse().map_err(|_| FetchFailure::InvalidResult)
}

fn classify(code: Option<i32>, stderr: &[u8], pinned: bool, rewritten_ssh: bool) -> FetchFailure {
    let text = String::from_utf8_lossy(stderr);
    let lines = || {
        text.lines()
            .filter(|line| line.starts_with("fatal:") || line.starts_with("error:"))
    };
    if lines().any(|line| line.ends_with("CONNECT tunnel failed, response 403")) {
        FetchFailure::FetchRejected
    } else if lines().any(|line| {
        ["401", "403", "404"].into_iter().any(|code| {
            line.strip_suffix(code)
                .is_some_and(|prefix| prefix.ends_with("The requested URL returned error: "))
        }) || line.starts_with("fatal: Authentication failed for ")
            || line.starts_with("fatal: could not read Username for ")
                && line.ends_with(": terminal prompts disabled")
            || !rewritten_ssh
                && line.starts_with("fatal: repository ")
                && line.ends_with(" not found")
    }) {
        FetchFailure::AccessDenied
    } else if !pinned
        && (code == Some(2)
            || lines().any(|line| line.starts_with("fatal: couldn't find remote ref ")))
    {
        FetchFailure::RefNotFound
    } else if lines().any(|line| line.ends_with("No space left on device")) {
        FetchFailure::LimitExceeded
    } else if lines().any(|line| {
        line.starts_with("error: object ")
            && [
                ": hasDotgit:",
                ": hasDot:",
                ": hasDotdot:",
                ": emptyName:",
                ": fullPathname:",
            ]
            .into_iter()
            .any(|diagnostic| line.contains(diagnostic))
    }) {
        FetchFailure::UnsafePath
    } else if rewritten_ssh
        && lines().any(|line| {
            line.starts_with("fatal: unable to access ")
                || line.starts_with("fatal: repository ") && line.ends_with(" not found")
                || line.ends_with("does not appear to be a git repository")
                || line.contains("not valid: is this a git repository?")
                || line.ends_with("expected flush after ref listing")
        })
    {
        FetchFailure::SshUnsupported
    } else {
        FetchFailure::FetchFailed
    }
}

pub(crate) fn capture(command: &mut Command, max: u64) -> Result<Vec<u8>, FetchFailure> {
    let mut process = GitChild::spawn(command)?;
    let stdout = process.read_stdout(max)?;
    process.finish()?;
    Ok(stdout)
}

pub(super) struct GitChild(pub(super) Child);

impl GitChild {
    pub(super) fn spawn(command: &mut Command) -> Result<Self, FetchFailure> {
        command
            .spawn()
            .map(Self)
            .map_err(|_| FetchFailure::FetchFailed)
    }

    fn read_stdout(&mut self, max: u64) -> Result<Vec<u8>, FetchFailure> {
        let stdout = self.0.stdout.take().ok_or(FetchFailure::FetchFailed)?;
        let mut output = Vec::new();
        stdout
            .take(max + 1)
            .read_to_end(&mut output)
            .map_err(|_| FetchFailure::FetchFailed)?;
        if output.len() as u64 > max {
            return Err(FetchFailure::LimitExceeded);
        }
        Ok(output)
    }

    pub(super) fn finish(mut self) -> Result<(), FetchFailure> {
        match self.0.wait() {
            Ok(status) if status.success() => Ok(()),
            _ => Err(FetchFailure::FetchFailed),
        }
    }
}

impl Drop for GitChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
