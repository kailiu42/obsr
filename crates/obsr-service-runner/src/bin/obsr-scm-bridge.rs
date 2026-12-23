//! Runs the packaged OBS SCM bridge inside a one-shot sandbox.

#[path = "scm_bridge/asset_proxy.rs"]
mod asset_proxy;
#[path = "scm_bridge/git.rs"]
mod git;
#[path = "scm_bridge/output.rs"]
mod output;
#[cfg(test)]
#[path = "scm_bridge/tests.rs"]
mod tests;
#[path = "../scmsync/wire.rs"]
mod wire;

use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

use obsr_model::scm::{CommitSha, ScmBuildType, ScmUrl};
use url::Url;

use wire::{
    BridgeFailure, BridgeFile, BridgeRequest, BridgeResult, BridgeScope, RESULT_BYTES, RESULT_NAME,
};

const UPSTREAM: &str = "/usr/lib/obs/service/obs_scm_bridge";
const MAX_REQUEST_BYTES: u64 = 1024 * 1024;

fn main() -> ExitCode {
    let mut args = env::args_os();
    let entrypoint = args.next();
    match entrypoint
        .as_deref()
        .and_then(|arg| Path::new(arg).file_name())
    {
        Some(name) if name == OsStr::new("git") => {
            // Preserve Git's streams to upstream, but not beyond the sandbox.
            return git::run(args).map_or(ExitCode::FAILURE, |status| {
                ExitCode::from(
                    status
                        .code()
                        .and_then(|code| u8::try_from(code).ok())
                        .unwrap_or(1),
                )
            });
        }
        Some(name) if name == OsStr::new("git-lfs") => {
            git::run_lfs(args);
            return ExitCode::FAILURE;
        }
        _ => {}
    }
    run(
        Path::new("/input"),
        Path::new("/output"),
        Path::new("/work"),
    )
    .map_or(ExitCode::FAILURE, |()| ExitCode::SUCCESS)
}

fn run(input: &Path, output: &Path, work: &Path) -> io::Result<()> {
    let staged = tempfile::tempdir_in(output)?;
    let prepared = read_request(input).and_then(|request| {
        let limits = output::Limits::from_env(request.max_file_bytes)?;
        let (commit, files) = execute(&request, staged.path(), work, &limits)?;
        let count = files.len();
        let file_bytes = files.iter().map(|file| file.size).sum::<u64>();
        let receipt = serde_json::to_vec(&BridgeResult::Completed { commit, files })
            .map_err(|_| BridgeFailure::InvalidResult)?;
        let receipt_bytes = receipt.len() as u64;
        if receipt_bytes > RESULT_BYTES || file_bytes.saturating_add(receipt_bytes) > limits.bytes {
            return Err(BridgeFailure::LimitExceeded);
        }
        Ok((receipt, count))
    });
    let (receipt, files) = match prepared {
        Ok(prepared) => prepared,
        Err(failure) => (
            serde_json::to_vec(&BridgeResult::Failed(failure)).map_err(io::Error::other)?,
            0,
        ),
    };
    for index in 0..files {
        let name = wire::payload_name(index);
        fs::rename(staged.path().join(&name), output.join(name))?;
    }
    staged.close()?;
    fs::write(output.join(RESULT_NAME), receipt)
}

fn read_request(input: &Path) -> Result<BridgeRequest, BridgeFailure> {
    let mut bytes = Vec::new();
    File::open(input.join("request.json"))
        .and_then(|file| file.take(MAX_REQUEST_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| BridgeFailure::InvalidResult)?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err(BridgeFailure::LimitExceeded);
    }
    serde_json::from_slice(&bytes).map_err(|_| BridgeFailure::InvalidResult)
}

fn execute(
    request: &BridgeRequest,
    staged: &Path,
    work: &Path,
    limits: &output::Limits,
) -> Result<(CommitSha, Vec<BridgeFile>), BridgeFailure> {
    let source: ScmUrl = request
        .repository
        .parse()
        .map_err(|_| BridgeFailure::FetchRejected)?;
    let upstream_url = upstream_url(&source)?;
    let scratch = tempfile::tempdir_in(work).map_err(|_| BridgeFailure::FetchFailed)?;
    let checkout = git::Checkout::new(scratch.path(), &source, request)?;
    let mut command = Command::new(UPSTREAM);
    checkout.configure(&mut command);
    command
        .arg("--outdir")
        .arg(checkout.raw())
        .arg("--url")
        .arg(upstream_url);
    if matches!(request.scope, BridgeScope::Project) {
        command.args(["--projectmode", "true"]);
    }
    if let Some(project) = &request.projectscmsync {
        project
            .parse::<ScmUrl>()
            .map_err(|_| BridgeFailure::FetchRejected)?;
        command.arg("--projectscmsync").arg(project);
    }
    let _asset_proxy = if source.lfs_enabled() || matches!(request.scope, BridgeScope::Package) {
        let proxy = asset_proxy::Proxy::new(
            &request.proxy_url,
            &request.proxy_ca,
            &request.session_token,
        )
        .map_err(|_| BridgeFailure::FetchRejected)?;
        let proxy_url = proxy.url();
        git::configure_lfs(&mut command, &proxy_url);
        if matches!(request.scope, BridgeScope::Package) {
            command
                .env("https_proxy", &proxy_url)
                .env("http_proxy", &proxy_url)
                .env("PERL_LWP_SSL_CA_FILE", checkout.origin_ca());
        }
        Some(proxy)
    } else {
        None
    };
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| BridgeFailure::FetchFailed)?;
    checkout.validate_status(status)?;
    let commit = checkout.commit()?;
    if let Some(reference) = source.git_ref().map(obsr_model::scm::GitRef::as_str)
        && matches!(reference.len(), 40 | 64)
        && reference.bytes().all(|byte| byte.is_ascii_hexdigit())
        && !reference.eq_ignore_ascii_case(commit.as_str())
    {
        return Err(BridgeFailure::InvalidResult);
    }
    let files = output::prepare(
        checkout.raw(),
        staged,
        request.scope,
        &source,
        &commit,
        limits,
    )?;
    Ok((commit, files))
}

fn upstream_url(source: &ScmUrl) -> Result<String, BridgeFailure> {
    let mut url = Url::parse(source.repository_url()).map_err(|_| BridgeFailure::FetchRejected)?;
    let options = source.options();
    {
        let mut query = url.query_pairs_mut();
        if let Some(subdir) = source.subdir() {
            // Upstream passes this operand to sparse-checkout without `--`.
            if subdir.as_str().starts_with('-') {
                return Err(BridgeFailure::FetchRejected);
            }
            query.append_pair("subdir", subdir.as_str());
        }
        if !source.lfs_enabled() {
            query.append_pair("lfs", "0");
        }
        for arch in options.arch() {
            // The OBS build tool receives architectures as command arguments.
            if arch.starts_with('-') {
                return Err(BridgeFailure::FetchRejected);
            }
            query.append_pair("arch", arch);
        }
        if let Some(branch) = options.tracking_branch() {
            query.append_pair("trackingbranch", branch.as_str());
        }
        for package in options.only_build() {
            query.append_pair("onlybuild", package);
        }
        for kind in options.build_types() {
            let value = match kind {
                ScmBuildType::Spec => "spec",
                ScmBuildType::Dsc => "dsc",
                ScmBuildType::Fedpkg => "fedpkg",
                ScmBuildType::Golang => "golang",
            };
            query.append_pair("buildtype", value);
        }
        if options.no_obs_info() {
            query.append_pair("noobsinfo", "1");
        }
    }
    if url.query() == Some("") {
        url.set_query(None);
    }
    // urllib leaves fragments encoded. ScmUrl has already decoded and checked the
    // ref, so append it literally instead of re-encoding it as a URL component.
    let mut upstream_url = String::new();
    if source
        .as_str()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("git+"))
    {
        upstream_url.push_str("git+");
    }
    upstream_url.push_str(url.as_str());
    if let Some(reference) = source.git_ref() {
        upstream_url.push('#');
        upstream_url.push_str(reference.as_str());
    }
    Ok(upstream_url)
}
