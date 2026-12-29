//! Black-box package lifecycle checks against a disposable kind deployment.

mod alpine;
mod arch;
mod base;
mod check;
mod debian;
mod exec;
mod obs;
mod oracle;
mod osc;
mod p2_source;
mod pending;
mod pod_worker;
mod publish;
mod report;
mod sizing;
mod steps;
mod trust;
mod working_copy;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use reqwest::{Client, Url};

use crate::http;

#[derive(clap::Subcommand)]
pub(crate) enum Command {
    /// Delete and recreate the selected scenario's disposable projects.
    Run(Args),
    /// Collect or replay the independent RFC-0009 qualification matrix.
    #[command(subcommand)]
    Check(check::Command),
    /// Download and verify the locked build dependencies and pack them into a newc archive.
    BaseArchive(BaseArchiveArgs),
    /// Seed the build base of a disposable instance and wait for the packages to be indexed.
    SeedBase(SeedBaseArgs),
    /// Download and verify the signed Debian snapshot before obtaining an admin token.
    PrepareDebianBase(PrepareDebianBaseArgs),
    /// Seed obsr-e2e:debianbase with the signed Debian build inputs and wait for indexing.
    SeedDebianBase(SeedDebianBaseArgs),
}

#[derive(clap::Args)]
pub(crate) struct BaseArchiveArgs {
    /// Directory for cached RPMs.
    #[arg(long)]
    cache: PathBuf,
    /// Destination for the newc archive.
    #[arg(long)]
    out: PathBuf,
}

#[derive(clap::Args)]
pub(crate) struct SeedBaseArgs {
    #[arg(long)]
    api: String,
    /// Public repository root to set on the disposable instance.
    #[arg(long)]
    download_url: String,
    /// CA certificate bundle for the API.
    #[arg(long)]
    ca: Option<PathBuf>,
    #[arg(long)]
    archive: PathBuf,
    #[arg(long)]
    project: String,
    /// Read the admin bearer token from standard input, never from the command line.
    #[arg(long = "admin-token-stdin", required = true)]
    _admin_token_stdin: bool,
    #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u64).range(1..))]
    poll_ms: u64,
}

#[derive(clap::Args)]
pub(crate) struct PrepareDebianBaseArgs {
    /// Directory for cached Debian snapshot objects.
    #[arg(long)]
    cache: PathBuf,
}

#[derive(clap::Args)]
pub(crate) struct SeedDebianBaseArgs {
    /// API endpoint for the disposable instance.
    #[arg(long)]
    api: String,
    /// CA certificate bundle for the API.
    #[arg(long)]
    ca: PathBuf,
    /// Directory for cached Debian snapshot objects.
    #[arg(long)]
    cache: PathBuf,
    /// Read the admin bearer token from standard input, never from the command line.
    #[arg(long = "admin-token-stdin", required = true)]
    _admin_token_stdin: bool,
}

#[derive(Clone, Copy, clap::ValueEnum, Debug)]
enum Scenario {
    Rpm,
    Arch,
    Debian,
    Alpine,
    Sizing,
    PodWorker,
    /// Run the Pod lifecycle without claiming independent isolation acceptance.
    PodWorkerLifecycle,
    /// Run the Kata VM Pod lifecycle and package matrix with independent isolation acceptance.
    PodWorkerVm,
    #[value(skip)]
    P2Source,
    /// Compare XML and Web search on disposable kind without running build scenarios.
    P2Search,
}

impl Scenario {
    fn uses_pod_worker(self) -> bool {
        matches!(
            self,
            Self::Arch
                | Self::Debian
                | Self::Alpine
                | Self::PodWorker
                | Self::PodWorkerLifecycle
                | Self::PodWorkerVm
        )
    }
}

#[derive(clap::Args)]
pub(crate) struct Args {
    #[arg(long, value_enum, default_value = "rpm")]
    scenario: Scenario,
    /// Run the source-service, CLI, BFF and release acceptance suite on disposable kind.
    #[arg(long)]
    p2_source: bool,
    /// Override the public HTTPS archive URL used by the RPM source fixture.
    #[arg(long, requires = "p2_source")]
    p2_source_url: Option<String>,
    #[arg(long)]
    api: String,
    /// Public repository root to set on the disposable instance.
    #[arg(long)]
    download_url: String,
    #[arg(long)]
    token_url: String,
    /// Private file containing the disposable obsr-ci client secret.
    #[arg(long)]
    secret_file: PathBuf,
    #[arg(long)]
    ca: Option<PathBuf>,
    #[arg(long, default_value = "docker", value_parser = ["docker", "podman"])]
    engine: String,
    #[arg(long)]
    pending: Option<PathBuf>,
    #[arg(long, default_value_t = 5000)]
    poll_ms: u64,
    /// Maximum time to wait for the latest build.
    #[arg(long, default_value_t = 1800, value_parser = clap::value_parser!(u64).range(1..))]
    build_timeout_secs: u64,
    #[arg(long, default_value = "target/compat/e2e/cache")]
    cache: PathBuf,
    #[arg(long, default_value = "obsr-osc")]
    osc: PathBuf,
}

struct Run {
    root: PathBuf,
    private: PathBuf,
    artifacts: PathBuf,
    cache: PathBuf,
    api: String,
    download_url: Url,
    token_url: Url,
    ca: Option<PathBuf>,
    engine: String,
    osc: PathBuf,
    p2_source_url: Option<Url>,
    pod_worker: Option<pod_worker::Config>,
    client: Client,
    token: String,
    admin_token: String,
    refresh_at: Instant,
    secret: String,
    step: &'static str,
    poll: Duration,
    build_timeout: Duration,
}

fn source_archive(p2_source: bool, requested: Option<&str>) -> Result<Option<Url>> {
    if !p2_source {
        return Ok(None);
    }
    let fixture = include_str!("../../scenarios/p2-source/data/services/chain.spec");
    let url = requested
        .or_else(|| {
            fixture
                .lines()
                .find_map(|line| line.strip_prefix("Source0: "))
        })
        .context("P2 Source0 fixture URL is absent")?;
    let url = http::credential_url(url)?;
    ensure!(
        url.scheme() == "https",
        "P2 source fixture requires a plain HTTPS URL"
    );
    Ok(Some(url))
}

// Preserve PATH lookup for bare names, but resolve relative binaries before chdir.
fn program(path: PathBuf) -> Result<PathBuf> {
    if path.components().count() > 1 {
        return Ok(std::path::absolute(path)?);
    }
    Ok(path)
}

pub(crate) async fn execute(
    command: Command,
    root: PathBuf,
    artifacts: PathBuf,
) -> Result<ExitCode> {
    match command {
        Command::Run(args) => return run(args, root, artifacts).await,
        Command::Check(command) => return check::execute(command, &root).await,
        Command::BaseArchive(args) => base::base_archive(args, &root).await?,
        Command::SeedBase(args) => base::seed_base(args, &root).await?,
        Command::PrepareDebianBase(args) => debian::prepare_debian_base(args, &root).await?,
        Command::SeedDebianBase(args) => debian::seed_debian_base(args, &root).await?,
    }
    Ok(ExitCode::SUCCESS)
}

async fn run(args: Args, root: PathBuf, artifacts: PathBuf) -> Result<ExitCode> {
    let root = root.canonicalize()?;
    let scenario = if args.p2_source {
        ensure!(
            matches!(args.scenario, Scenario::Rpm),
            "--p2-source is an RPM acceptance scenario"
        );
        Scenario::P2Source
    } else {
        args.scenario
    };
    let pending = match scenario {
        Scenario::Rpm => pending::load(
            &args
                .pending
                .unwrap_or_else(|| root.join("e2e/pending.toml")),
        )?,
        scenario @ (Scenario::Arch
        | Scenario::Debian
        | Scenario::Alpine
        | Scenario::Sizing
        | Scenario::PodWorker
        | Scenario::PodWorkerLifecycle
        | Scenario::PodWorkerVm
        | Scenario::P2Source
        | Scenario::P2Search) => {
            ensure!(
                args.pending.is_none(),
                "--pending is forbidden for {scenario:?}"
            );
            ensure!(args.ca.is_some(), "{scenario:?} requires --ca");
            pending::Pending::new()
        }
    };
    let api = http::credential_url(&args.api)?;
    let download_url = http::credential_url(&args.download_url)?;
    let token_url = http::credential_url(&args.token_url)?;
    if !matches!(scenario, Scenario::Rpm) {
        ensure!(
            [&api, &download_url, &token_url]
                .iter()
                .all(|url| url.scheme() == "https"),
            "{:?} requires HTTPS for all endpoints",
            scenario
        );
    }
    let pod_worker = if scenario.uses_pod_worker() {
        let work = std::env::var_os("OBSR_QA_POD_WORK")
            .context("native Pod scenario requires a disposable runner workspace")?;
        let config = pod_worker::Config::load(std::path::Path::new(&work))?;
        config.check_api(&api)?;
        // The standalone package scenarios use the certified runtime of either deployment.
        match scenario {
            Scenario::PodWorkerVm => ensure!(
                config.isolation() == "vm",
                "{scenario:?} requires Pod isolation vm"
            ),
            Scenario::PodWorker | Scenario::PodWorkerLifecycle => ensure!(
                config.isolation() == "any",
                "{scenario:?} requires Pod isolation any"
            ),
            _ => {}
        }
        Some(config)
    } else {
        None
    };
    let p2_source_url = source_archive(args.p2_source, args.p2_source_url.as_deref())?;
    let ca = args.ca.map(fs::canonicalize).transpose()?;
    let client = obs::client(ca.as_deref())?;
    let secret = fs::read_to_string(args.secret_file).context("reading obsr-ci secret")?;
    let secret = secret.trim_end();
    ensure!(!secret.is_empty(), "empty obsr-ci secret");
    fs::create_dir_all(&artifacts)?;
    let artifacts = artifacts.canonicalize()?;
    let private = artifacts
        .parent()
        .context("report directory cannot be /")?
        .join("private");
    ensure!(artifacts != private, "report directory cannot be private");
    fs::create_dir_all(&private)?;
    let work = tempfile::tempdir_in(private)?;
    let mut run = Run {
        root,
        private: work.path().to_owned(),
        artifacts,
        api: api.as_str().trim_end_matches('/').to_owned(),
        download_url,
        token_url,
        ca,
        engine: args.engine,
        osc: program(args.osc)?,
        p2_source_url,
        pod_worker,
        client,
        token: String::new(),
        admin_token: String::new(),
        refresh_at: Instant::now(),
        secret: secret.to_owned(),
        step: "auth.token",
        poll: Duration::from_millis(args.poll_ms),
        build_timeout: Duration::from_secs(args.build_timeout_secs),
        cache: std::path::absolute(args.cache)?,
    };
    run.execute(scenario, &pending).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_osc_config_is_private_and_contains_no_credentials() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir()?;
        let run = Run {
            root: PathBuf::new(),
            private: tmp.path().into(),
            artifacts: PathBuf::new(),
            cache: PathBuf::new(),
            api: "https://api.example".into(),
            download_url: Url::parse("https://download.example/repositories")?,
            token_url: Url::parse("https://id.example/token")?,
            ca: Some(PathBuf::from("/dev/ca.pem")),
            engine: String::new(),
            osc: PathBuf::new(),
            p2_source_url: None,
            pod_worker: None,
            client: Client::new(),
            token: "token-value".into(),
            admin_token: "admin-token-value".into(),
            secret: "secret-value".into(),
            refresh_at: Instant::now(),
            step: "auth.token",
            poll: Duration::ZERO,
            build_timeout: Duration::from_secs(2),
        };
        run.write_osc_config()?;
        let path = run.private.join("obsr.oscrc");
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        let text = fs::read_to_string(path)?;
        assert!(text.contains("cafile = /dev/ca.pem"));
        assert!(text.contains("oidc_client_id = obsr-ci"));
        assert!(!text.contains(&run.secret));
        assert!(!text.contains(&run.token));
        assert!(!text.contains(&run.admin_token));
        Ok(())
    }
}
