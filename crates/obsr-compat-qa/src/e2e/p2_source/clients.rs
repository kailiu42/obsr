#[path = "clients_collaboration.rs"]
mod collaboration;
#[path = "clients_services.rs"]
mod services;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::{Method, StatusCode};
use roxmltree::Document;
use tokio::process::Command;
use tokio::time::timeout;

use crate::e2e::arch::oracle::{UPSTREAM, upstream};
use crate::e2e::{Run, exec};
use crate::{rewrite::Rewrites, xml};

const PYTHON_VERSION: &[u8] = b"1.28.0\n";
const CLI_TIMEOUT: Duration = Duration::from_secs(45);
const NS: &str = "ObsrP2Cli";
const ATTRIBUTE: &str = "ObsrP2Cli:Ordered";
const REPOSITORY: &str = "standard";
const AGGREGATE_REPOSITORY: &str = "aggregated";

#[derive(Clone, Copy)]
enum Client {
    Python,
    Rust,
    OraclePython,
    OracleRust,
}

impl Client {
    fn name(self) -> &'static str {
        match self {
            Self::Python => "kind-python",
            Self::Rust => "kind-rust",
            Self::OraclePython => "upstream-python",
            Self::OracleRust => "upstream-rust",
        }
    }

    fn user(self) -> &'static str {
        if self.is_oracle() {
            "alice"
        } else {
            "obsr-e2e"
        }
    }

    fn is_oracle(self) -> bool {
        matches!(self, Self::OraclePython | Self::OracleRust)
    }

    fn is_python(self) -> bool {
        matches!(self, Self::Python | Self::OraclePython)
    }
}

fn ascii_contains(data: &[u8], text: &[u8]) -> bool {
    data.windows(text.len()).any(|window| window == text)
}

fn check_conflict(stderr: &[u8]) -> bool {
    [
        b"branch target package already exists".as_slice(),
        b"double_branch_package",
    ]
    .iter()
    .any(|text| ascii_contains(stderr, text))
}

fn secure_oracle_command(run: &Run, lane: &Lane) -> Command {
    let binary = if lane.client.is_python() {
        &run.python_osc
    } else {
        &run.osc
    };
    let mut cmd = Command::new(binary);
    cmd.arg("--config")
        .arg(lane.home.join("upstream.oscrc"))
        .args(["-A", UPSTREAM])
        .env_remove("OSC_OIDC_CLIENT_SECRET")
        .env_remove("OSC_ACCESS_TOKEN")
        .env_remove("SSL_CERT_FILE")
        .env_remove("REQUESTS_CA_BUNDLE")
        .env_remove("CURL_CA_BUNDLE")
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1");
    cmd
}

fn projection_options(view: View, data: &[u8], lane: &Lane) -> Result<xml::Options> {
    let mut options = xml::Options::default();
    if matches!(view, View::CopyReceipt) {
        let actor = xml_value(data, "/revision/user")?;
        ensure!(
            actor == lane.client.user(),
            "copy revision identifies the wrong actor"
        );
        // Keep the revision/tree/content fields; only server wall time and
        // the independently provisioned actor differ by design.
        options.mask.extend([
            xml::Mask::Required("/revision/time".to_owned()),
            xml::Mask::Required("/revision/user".to_owned()),
        ]);
    }
    Ok(options)
}

fn project_stdout(mut data: Vec<u8>, view: View, lane: &Lane) -> Result<Vec<u8>> {
    let offset = match view {
        View::Exact => return Ok(data),
        View::AttributeXml => 0,
        View::CopyReceipt => {
            let Some(offset) = data
                .windows(b"<revision ".len())
                .position(|part| part == b"<revision ")
            else {
                return Ok(data);
            };
            offset
        }
    };
    let document = &data[offset..];
    let options = projection_options(view, document, lane)?;
    let normalized = xml::normalize(document, &options, &Rewrites::default())
        .map_err(|_| anyhow::anyhow!("CLI returned unrecognized XML"))?;
    data.truncate(offset);
    data.extend_from_slice(normalized.canonical.as_bytes());
    Ok(data)
}

struct Lane {
    client: Client,
    home: PathBuf,
    origin: String,
    target: String,
}

impl Lane {
    fn new(client: Client, scratch: &Path) -> Result<Self> {
        let home = scratch.join(client.name());
        fs::create_dir(&home)?;
        let prefix = match client {
            Client::Python => "obsr-e2e:p2-cli-python",
            Client::Rust => "obsr-e2e:p2-cli-rust",
            Client::OraclePython => "home:alice:obsr-e2e-p2-cli-python",
            Client::OracleRust => "home:alice:obsr-e2e-p2-cli-rust",
        };
        Ok(Self {
            client,
            home,
            origin: format!("{prefix}-origin"),
            target: format!("{prefix}-target"),
        })
    }

    fn command(&self, run: &Run) -> Command {
        let mut cmd = match self.client {
            Client::Python => run.python_command(),
            Client::Rust => run.osc_command(),
            Client::OraclePython | Client::OracleRust => secure_oracle_command(run, self),
        };
        if self.client.is_python() {
            cmd.env("HOME", &self.home)
                .env("XDG_CONFIG_HOME", self.home.join("config"));
        }
        // Rust osc uses an explicit config and private token state. Keep the
        // operator's HOME and XDG_CONFIG_HOME for Podman's rootless storage.
        cmd.env("XDG_CACHE_HOME", self.home.join("cache"))
            .env("XDG_STATE_HOME", self.home.join("state"))
            .env("LC_ALL", "C.UTF-8")
            .env("TERM", "dumb")
            .env("PAGER", "cat")
            .env("VC_MAILADDR", "source-probe@example.invalid")
            .env("VC_REALNAME", "Source probe");
        cmd
    }

    fn request(
        &self,
        run: &Run,
        method: Method,
        path: &str,
        admin: bool,
    ) -> reqwest::RequestBuilder {
        match self.client {
            Client::OraclePython | Client::OracleRust => {
                upstream(run, if admin { "Admin" } else { "alice" }, method, path)
            }
            _ if admin => run.admin_request(method, path),
            _ => run.request(method, path),
        }
    }

    async fn get(&self, run: &Run, path: &str) -> Result<Vec<u8>> {
        let response = self.request(run, Method::GET, path, false).send().await?;
        ensure!(
            response.status() == StatusCode::OK,
            "GET {path}: {}",
            response.status()
        );
        Ok(response.bytes().await?.to_vec())
    }

    async fn put(
        &self,
        run: &Run,
        path: &str,
        media: &str,
        data: impl Into<reqwest::Body>,
        admin: bool,
    ) -> Result<Vec<u8>> {
        let response = self
            .request(run, Method::PUT, path, admin)
            .header("Content-Type", media)
            .body(data)
            .send()
            .await?;
        ensure!(
            response.status().is_success(),
            "PUT {path}: {}",
            response.status()
        );
        Ok(response.bytes().await?.to_vec())
    }

    async fn remove(&self, run: &Run, path: &str) -> Result<()> {
        let status = self
            .request(run, Method::DELETE, path, true)
            .send()
            .await?
            .status();
        ensure!(
            status.is_success() || status == StatusCode::NOT_FOUND,
            "DELETE {path}: {status}"
        );
        Ok(())
    }

    async fn reset(&self, run: &Run) -> Result<()> {
        let target = self
            .remove(run, &format!("/source/{}?force=1", self.target))
            .await;
        let origin = self
            .remove(run, &format!("/source/{}?force=1", self.origin))
            .await;
        target.and(origin)
    }

    async fn projects(&self, run: &Run) -> Result<()> {
        self.reset(run).await?;
        for (project, repository) in [
            (&self.origin, REPOSITORY),
            (&self.target, AGGREGATE_REPOSITORY),
        ] {
            let meta = format!(
                "<project name=\"{project}\"><title>CLI source fixtures</title><description/>\
                 <person userid=\"{}\" role=\"maintainer\"/><publish><disable/></publish>\
                 <repository name=\"{repository}\"><arch>x86_64</arch></repository></project>",
                self.client.user()
            );
            self.put(
                run,
                &format!("/source/{project}/_meta"),
                "application/xml",
                meta,
                true,
            )
            .await?;
        }
        self.put(
            run,
            &format!("/source/{}/_config", self.origin),
            "text/plain",
            "Type: spec\n",
            false,
        )
        .await?;
        Ok(())
    }

    async fn package(&self, run: &Run, package: &str) -> Result<String> {
        let project = &self.origin;
        let path = format!("/source/{project}/{package}");
        let meta = format!(
            "<package project=\"{project}\" name=\"{package}\">\
             <title>{package}</title><description>Source CLI fixture</description></package>"
        );
        self.put(
            run,
            &format!("{path}/_meta"),
            "application/xml",
            meta,
            false,
        )
        .await?;
        Ok(path)
    }

    async fn revision(&self, run: &Run, path: &str) -> Result<String> {
        xml_value(&self.get(run, path).await?, "/directory/@rev")
    }

    async fn seed(&self, run: &Run, path: &str, data: impl Into<reqwest::Body>) -> Result<String> {
        xml_value(
            &self
                .put(run, path, "application/octet-stream", data, false)
                .await?,
            "/revision/@rev",
        )
    }

    async fn namespace(&self, run: &Run) -> Result<()> {
        let path = format!("/attribute/{NS}/_meta");
        self.remove(run, &path).await?;
        let user = self.client.user();
        self.put(
            run,
            &path,
            "application/xml",
            format!("<namespace name=\"{NS}\"><modifiable_by user=\"{user}\"/></namespace>"),
            true,
        )
        .await?;
        self.put(
            run,
            &format!("/attribute/{NS}/Ordered/_meta"),
            "application/xml",
            format!("<definition namespace=\"{NS}\" name=\"Ordered\"><default><value>default</value></default>\
                      <modifiable_by user=\"{user}\"/></definition>"),
            false,
        )
        .await?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum View {
    Exact,
    AttributeXml,
    CopyReceipt,
}

struct Observation {
    exit: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

struct Checks<'a> {
    run: &'a mut Run,
    lane: &'a Lane,
    observed: BTreeMap<String, Observation>,
    failures: &'a mut Vec<String>,
}

impl Checks<'_> {
    async fn command(&mut self, label: &str, cwd: &Path, args: &[&str]) -> Result<&[u8]> {
        self.invoke(label, cwd, args, View::Exact, Expected::Success, None)
            .await
    }

    async fn invoke(
        &mut self,
        label: &str,
        cwd: &Path,
        args: &[&str],
        view: View,
        expected: Expected,
        service_probes: Option<&Path>,
    ) -> Result<&[u8]> {
        if !self.lane.client.is_oracle() {
            self.run.refresh().await?;
        }
        let mut osc = self.lane.command(self.run);
        let mut sandbox;
        let cmd = if let Some(probes) = service_probes {
            // Only the upstream Python CLI executes these fixture programs.
            // The real Rust allowlist and container are never overridden.
            sandbox = Command::new("bwrap");
            sandbox
                .args([
                    "--die-with-parent",
                    "--ro-bind",
                    "/",
                    "/",
                    "--overlay-src",
                    "/usr/lib",
                    "--tmp-overlay",
                    "/usr/lib",
                    "--bind",
                ])
                .arg(&self.lane.home)
                .arg(&self.lane.home)
                .arg("--ro-bind")
                .arg(probes)
                .args(["/usr/lib/obs/service", "--"])
                .arg(osc.as_std().get_program())
                .args(osc.as_std().get_args());
            for (key, value) in osc.as_std().get_envs() {
                match value {
                    Some(value) => sandbox.env(key, value),
                    None => sandbox.env_remove(key),
                };
            }
            &mut sandbox
        } else {
            &mut osc
        };
        cmd.args(args)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let result = timeout(CLI_TIMEOUT, cmd.output())
            .await
            .with_context(|| format!("{label}: CLI deadline expired"))?
            .with_context(|| format!("{label}: could not start CLI"))?;
        let exit = result.status.code();
        let correct = match expected {
            Expected::Success => result.status.success(),
            Expected::Conflict => {
                exit.is_some_and(|code| code != 0) && check_conflict(&result.stderr)
            }
            Expected::UnknownLocalService(name) => {
                unknown_local_service(self.lane.client, name, exit, &result.stdout, &result.stderr)
            }
        };
        let cause = diagnostic(&result.stdout, &result.stderr);
        let stdout = if result.status.success() {
            project_stdout(result.stdout, view, self.lane)?
        } else {
            result.stdout
        };
        let stderr = if correct && matches!(expected, Expected::UnknownLocalService(_)) {
            // The pinned clients report different diagnostics for the same
            // rejection. Compare the outcome only after checking the exact one.
            b"unknown local source service\n".to_vec()
        } else {
            scope(result.stderr, self.lane)
        };
        let slot = self
            .observed
            .entry(label.to_owned())
            .or_insert_with(|| Observation {
                exit,
                stdout: scope(stdout, self.lane),
                stderr,
            });
        ensure!(correct, "{label}: unexpected exit {exit:?}{cause}");
        Ok(&slot.stdout)
    }

    fn record(&mut self, name: &str, result: Result<()>) {
        if let Err(error) = result {
            self.failures.push(format!(
                "{} {name}: {}",
                self.lane.client.name(),
                self.run.scrub(&error.to_string())
            ));
        }
    }

    async fn checkout(&mut self, label: &str, package: &str, flags: &[&str]) -> Result<PathBuf> {
        let cwd = self.lane.home.join(label);
        fs::create_dir(&cwd)?;
        let mut args = vec!["co"];
        args.extend_from_slice(flags);
        args.extend([self.lane.origin.as_str(), package]);
        self.command(label, &cwd, &args).await?;
        Ok(cwd.join(&self.lane.origin).join(package))
    }
}

#[derive(Clone, Copy)]
enum Expected {
    Success,
    Conflict,
    UnknownLocalService(&'static str),
}

fn unknown_local_service(
    client: Client,
    name: &str,
    exit: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
) -> bool {
    if exit != Some(1) || !stdout.is_empty() {
        return false;
    }
    if client.is_python() {
        // osc 1.28.0 prints PackageNotInstalled's single-element tuple.
        stderr
            == format!(
                "*** Error: Package ('obs-service-{name}',) is required for this operation\n"
            )
            .as_bytes()
    } else {
        stderr == b"unsupported source service\n"
    }
}

fn diagnostic(stdout: &[u8], stderr: &[u8]) -> &'static str {
    let has = |text: &str| {
        ascii_contains(stdout, text.as_bytes()) || ascii_contains(stderr, text.as_bytes())
    };
    if has("obs-service-") {
        " (native source service missing or failed)"
    } else if has("OBSR_OSC_SOURCE_SERVICES_IMAGE") || has("Podman") || has("podman") {
        " (local source-service image or Podman prerequisite)"
    } else if has("bwrap:") {
        " (bubblewrap fixture isolation unavailable)"
    } else {
        ""
    }
}

fn scope(data: Vec<u8>, lane: &Lane) -> Vec<u8> {
    // Fixture identifiers are the only text substitutions. Do not trim,
    // discard lines, rewrite error messages, or elide arbitrary hashes.
    let Ok(text) = std::str::from_utf8(&data) else {
        return data;
    };
    if !text.contains(&lane.origin) && !text.contains(&lane.target) {
        return data;
    }
    text.replace(&lane.origin, "@origin@")
        .replace(&lane.target, "@target@")
        .into_bytes()
}

fn xml_value(data: &[u8], selector: &str) -> Result<String> {
    xml::capture(data, selector).map_err(|_| anyhow::anyhow!("missing XML selector {selector}"))
}

fn document(data: &[u8]) -> Result<Document<'_>> {
    Document::parse(std::str::from_utf8(data)?).map_err(|_| anyhow::anyhow!("invalid response XML"))
}

fn wc_revision(wc: &Path) -> Result<String> {
    xml_value(&fs::read(wc.join(".osc/_files"))?, "/directory/@rev")
}

fn next_revision(before: &str, after: &str) -> Result<bool> {
    Ok(before.parse::<u64>()?.checked_add(1) == Some(after.parse()?))
}

fn compare(
    label: &str,
    left: &BTreeMap<String, Observation>,
    right: &BTreeMap<String, Observation>,
    failures: &mut Vec<String>,
) {
    for (name, a) in left {
        let Some(b) = right.get(name) else {
            if !name.starts_with("python-baseline-") {
                failures.push(format!("{label} {name}: no comparable command result"));
            }
            continue;
        };
        if a.exit != b.exit || a.stdout != b.stdout || a.stderr != b.stderr {
            failures.push(format!(
                "{label} {name}: exits {:?}/{:?}, stdout {}, stderr {}",
                a.exit,
                b.exit,
                if a.stdout == b.stdout {
                    "equal"
                } else {
                    "different"
                },
                if a.stderr == b.stderr {
                    "equal"
                } else {
                    "different"
                },
            ));
        }
    }
    for name in right.keys().filter(|name| !left.contains_key(*name)) {
        if !name.starts_with("python-baseline-") {
            failures.push(format!("{label} {name}: no comparable command result"));
        }
    }
}

async fn prepare_oracle(run: &Run, lane: &Lane) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let oracle = run.root.join("../../target/compat-oracle");
    let pin = fs::read(run.root.join("upstream/UPSTREAM_REF"))?;
    let head = exec::capture(
        Command::new("git")
            .arg("-C")
            .arg(oracle.join("open-build-service"))
            .args(["rev-parse", "HEAD"]),
        &lane.home,
    )
    .await?;
    ensure!(
        head.status.success() && head.stdout == pin,
        "start the pinned loopback OBS oracle with OBSR_COMPAT_P2_SOURCE=1"
    );
    let about = lane.get(run, "/about").await?;
    let advertised = xml_value(&about, "/about/commit")?;
    ensure!(
        advertised.len() >= 7 && pin.starts_with(advertised.as_bytes()),
        "upstream /about does not identify the pinned oracle"
    );
    let mut config = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(lane.home.join("upstream.oscrc"))?;
    if lane.client.is_python() {
        writeln!(
            config,
            "[general]\napiurl = {UPSTREAM}\nuse_keyring = 0\n[{UPSTREAM}]\nuser = alice\npass = opensuse"
        )?;
    } else {
        // Reuse the existing loopback-only development credential source.
        let request = upstream(run, "alice", Method::GET, "/about").build()?;
        let authorization = request
            .headers()
            .get(reqwest::header::AUTHORIZATION)
            .context("missing loopback oracle authentication")?
            .to_str()?;
        writeln!(
            config,
            "[general]\napiurl = {UPSTREAM}\n[{UPSTREAM}]\nallow_http = 1\noidc_token_store = file\n\
             http_headers =\n    Authorization: {authorization}"
        )?;
    }
    Ok(())
}

async fn exercise(
    run: &mut Run,
    lane: &Lane,
    failures: &mut Vec<String>,
) -> BTreeMap<String, Observation> {
    let mut checks = Checks {
        run,
        lane,
        observed: BTreeMap::new(),
        failures,
    };
    let setup = async {
        if lane.client.is_oracle() {
            prepare_oracle(checks.run, lane).await?;
        }
        if lane.client.is_python() {
            let version = checks
                .command("python-baseline-version", &lane.home, &["version"])
                .await?;
            ensure!(
                version == PYTHON_VERSION,
                "expected pinned Python osc 1.28.0"
            );
        }
        Ok(())
    }
    .await;
    if setup.is_err() {
        checks.record("prerequisites", setup);
        return checks.observed;
    }
    let setup = lane.projects(checks.run).await;
    if setup.is_ok() {
        let result = services::matrix(&mut checks).await;
        checks.record("local service mode matrix", result);
        let result = services::remote(&mut checks).await;
        checks.record("service rr/wait/merge", result);
        let result = services::remote_mixed(&mut checks).await;
        checks.record("mixed service rr/wait", result);
        let result = services::checkout_update(&mut checks).await;
        checks.record("checkout/update service flags", result);
        services::commit(&mut checks).await;
        collaboration::exercise(&mut checks).await;
    } else {
        checks.record("project setup", setup);
    }
    let cleanup = lane.reset(checks.run).await;
    checks.record("project cleanup", cleanup);
    checks.observed
}

impl Run {
    /// Run independent source workflows through the two clients and the loopback OBS oracle.
    pub(in crate::e2e) async fn p2_clients(&mut self) -> Result<()> {
        let scratch = self.private.join("p2-clients");
        fs::create_dir(&scratch)?;
        let mut failures = Vec::new();
        let python = Lane::new(Client::Python, &scratch)?;
        let rust = Lane::new(Client::Rust, &scratch)?;
        let oracle_python = Lane::new(Client::OraclePython, &scratch)?;
        let oracle_rust = Lane::new(Client::OracleRust, &scratch)?;
        let python = exercise(self, &python, &mut failures).await;
        let rust = exercise(self, &rust, &mut failures).await;
        let oracle_python = exercise(self, &oracle_python, &mut failures).await;
        let oracle_rust = exercise(self, &oracle_rust, &mut failures).await;
        compare("kind Python/Rust", &python, &rust, &mut failures);
        compare(
            "upstream Python/Rust",
            &oracle_python,
            &oracle_rust,
            &mut failures,
        );
        compare(
            "upstream/kind Python",
            &oracle_python,
            &python,
            &mut failures,
        );
        compare("upstream/kind Rust", &oracle_rust, &rust, &mut failures);
        // Never persist raw CLI streams, command lines, or working-copy stores.
        let mut report = format!(
            "Commands observed: kind Python {}, kind Rust {}, upstream Python {}, upstream Rust {}\n",
            python.len(),
            rust.len(),
            oracle_python.len(),
            oracle_rust.len()
        );
        for failure in &failures {
            report.push_str(failure);
            report.push('\n');
        }
        fs::write(self.artifacts.join("p2-clients.txt"), report)?;
        ensure!(
            failures.is_empty(),
            "P2 client failures ({}); see p2-clients.txt",
            failures.len()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Client, unknown_local_service};

    #[test]
    fn unknown_local_service_requires_the_pinned_client_diagnostic() {
        let name = "obsr_compat_missing_localonly";
        // From osc 5471c710's PackageNotInstalled and stderr formatter.
        let python = b"*** Error: Package ('obs-service-obsr_compat_missing_localonly',) is required for this operation\n";
        let rust = b"unsupported source service\n";
        for (client, expected, other) in [
            (Client::Python, python.as_slice(), rust.as_slice()),
            (Client::OraclePython, python.as_slice(), rust.as_slice()),
            (Client::Rust, rust.as_slice(), python.as_slice()),
            (Client::OracleRust, rust.as_slice(), python.as_slice()),
        ] {
            assert!(unknown_local_service(client, name, Some(1), b"", expected));
            assert!(!unknown_local_service(client, name, Some(1), b"", other));
            assert!(!unknown_local_service(
                client,
                name,
                Some(1),
                b"",
                b"connection refused\n"
            ));
            assert!(!unknown_local_service(client, name, Some(2), b"", expected));
            assert!(!unknown_local_service(
                client,
                name,
                Some(1),
                b"Sending probe.spec\n",
                expected
            ));
        }
        assert!(!unknown_local_service(
            Client::Python,
            "another_service",
            Some(1),
            b"",
            python
        ));
    }
}
