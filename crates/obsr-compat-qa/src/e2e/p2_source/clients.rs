#[path = "clients_collaboration.rs"]
mod collaboration;
#[path = "clients_services.rs"]
mod services;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::{Method, StatusCode, header};
use roxmltree::Document;
use tokio::time::timeout;

use crate::e2e::oracle::{prepare, response, upstream};
use crate::e2e::{Run, p2_source::cli_basis::Basis};
use crate::xml;

const CLI_TIMEOUT: Duration = Duration::from_secs(45);
const NS: &str = "ObsrP2Cli";
const ATTRIBUTE: &str = "ObsrP2Cli:Ordered";
const REPOSITORY: &str = "standard";
const AGGREGATE_REPOSITORY: &str = "aggregated";

#[derive(Clone, Copy)]
enum Surface {
    ObsrCli,
    ObsrHttp,
    UpstreamHttp,
}

impl Surface {
    fn name(self) -> &'static str {
        match self {
            Self::ObsrCli => "OBSR CLI",
            Self::ObsrHttp => "OBSR Bearer HTTP",
            Self::UpstreamHttp => "upstream Basic HTTP",
        }
    }

    fn user(self) -> &'static str {
        match self {
            Self::UpstreamHttp => "alice",
            Self::ObsrCli | Self::ObsrHttp => "obsr-e2e",
        }
    }
}

struct Lane {
    surface: Surface,
    origin: String,
    target: String,
}

impl Lane {
    fn new(surface: Surface) -> Self {
        let prefix = match surface {
            Surface::ObsrCli => "obsr-e2e:p2-cli-rust",
            Surface::ObsrHttp => "obsr-e2e:p2-http",
            Surface::UpstreamHttp => "home:alice:obsr-e2e-p2-http",
        };
        Self {
            surface,
            origin: format!("{prefix}-origin"),
            target: format!("{prefix}-target"),
        }
    }

    fn request(
        &self,
        run: &Run,
        method: Method,
        path: &str,
        admin: bool,
    ) -> reqwest::RequestBuilder {
        match self.surface {
            Surface::UpstreamHttp => {
                upstream(run, if admin { "Admin" } else { "alice" }, method, path)
            }
            _ if admin => run.admin_request(method, path),
            _ => run.request(method, path),
        }
    }

    async fn get(&self, run: &Run, path: &str) -> Result<Vec<u8>> {
        Ok(
            response(self.request(run, Method::GET, path, false), StatusCode::OK)
                .await?
                .bytes()
                .await?
                .to_vec(),
        )
    }

    async fn put(
        &self,
        run: &Run,
        path: &str,
        media: &str,
        data: impl Into<reqwest::Body>,
        admin: bool,
    ) -> Result<Vec<u8>> {
        Ok(response(
            self.request(run, Method::PUT, path, admin)
                .header(header::CONTENT_TYPE, media)
                .body(data),
            StatusCode::OK,
        )
        .await?
        .bytes()
        .await?
        .to_vec())
    }

    async fn post(&self, run: &Run, path: &str) -> Result<Vec<u8>> {
        Ok(
            response(self.request(run, Method::POST, path, false), StatusCode::OK)
                .await?
                .bytes()
                .await?
                .to_vec(),
        )
    }

    async fn remove(&self, run: &Run, path: &str) -> Result<()> {
        let status = self
            .request(run, Method::DELETE, path, true)
            .send()
            .await?
            .status();
        ensure!(
            status == StatusCode::OK || status == StatusCode::NOT_FOUND,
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
                "<project name=\"{project}\"><title>Source fixtures</title><description/>\
                 <person userid=\"{}\" role=\"maintainer\"/><publish><disable/></publish>\
                 <repository name=\"{repository}\"><arch>x86_64</arch></repository></project>",
                self.surface.user()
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
        self.create_package(run, &self.origin, package).await
    }

    async fn create_package(&self, run: &Run, project: &str, package: &str) -> Result<String> {
        let path = format!("/source/{project}/{package}");
        let meta = format!(
            "<package project=\"{project}\" name=\"{package}\">\
             <title>{package}</title><description>Source fixture</description></package>"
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
        let user = self.surface.user();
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

struct Observation {
    exit: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

struct Cli<'a> {
    run: &'a mut Run,
    lane: Lane,
    home: PathBuf,
    commands: usize,
}

impl Cli<'_> {
    async fn invoke(&mut self, label: &str, cwd: &Path, args: &[&str]) -> Result<Observation> {
        self.run.refresh().await?;
        let mut cmd = self.run.osc_command();
        cmd.env("XDG_CACHE_HOME", self.home.join("cache"))
            .env("XDG_STATE_HOME", self.home.join("state"))
            .env("LC_ALL", "C.UTF-8")
            .env("TERM", "dumb")
            .env("PAGER", "cat")
            .env("VC_MAILADDR", "source-probe@example.invalid")
            .env("VC_REALNAME", "Source probe")
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let result = timeout(CLI_TIMEOUT, cmd.output())
            .await
            .with_context(|| format!("{label}: CLI deadline expired"))?
            .with_context(|| format!("{label}: could not start CLI"))?;
        self.commands += 1;
        Ok(Observation {
            exit: result.status.code(),
            stdout: result.stdout,
            stderr: result.stderr,
        })
    }

    async fn checkout(&mut self, label: &str, package: &str, flags: &[&str]) -> Result<PathBuf> {
        let (path, observed) = self.checkout_observed(label, package, flags).await?;
        ensure!(
            observed.exit == Some(0),
            "{label}: unexpected exit {:?}{}",
            observed.exit,
            diagnostic(&observed)
        );
        Ok(path)
    }

    async fn checkout_observed(
        &mut self,
        label: &str,
        package: &str,
        flags: &[&str],
    ) -> Result<(PathBuf, Observation)> {
        let cwd = self.home.join(label);
        fs::create_dir(&cwd)?;
        let origin = self.lane.origin.clone();
        let mut args = vec!["co"];
        args.extend_from_slice(flags);
        args.extend([origin.as_str(), package]);
        let observed = self.invoke(label, &cwd, &args).await?;
        Ok((cwd.join(origin).join(package), observed))
    }
}

fn diagnostic(observed: &Observation) -> &'static str {
    let has = |text: &[u8]| {
        [&observed.stdout, &observed.stderr]
            .into_iter()
            .any(|stream| stream.windows(text.len()).any(|window| window == text))
    };
    if has(b"OBSR_OSC_SOURCE_SERVICES_IMAGE") || has(b"Podman") || has(b"podman") {
        " (local source-service image or Podman prerequisite)"
    } else {
        ""
    }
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

#[derive(Default)]
struct Report {
    lines: Vec<String>,
    failures: usize,
}

impl Report {
    fn record(&mut self, run: &Run, surface: Surface, name: &str, result: Result<()>) {
        let outcome = match result {
            Ok(()) => "pass".to_owned(),
            Err(error) => {
                self.failures += 1;
                format!("FAIL: {}", run.scrub(&format!("{error:#}")))
            }
        };
        self.lines
            .push(format!("{} {name}: {outcome}", surface.name()));
    }
}

impl Run {
    /// Compare Rust CLI behavior with frozen observations and match direct server workflows.
    pub(in crate::e2e) async fn p2_clients(&mut self) -> Result<()> {
        let basis = Basis::load(&self.root.join("tests/fixtures/p2-source"))?;
        let scratch = self.private.join("p2-clients");
        fs::create_dir(&scratch)?;
        prepare(
            self,
            &scratch.join("upstream"),
            &self.artifacts.join("p2-http"),
        )
        .await?;
        let pinned = fs::read_to_string(self.root.join("upstream/UPSTREAM_REF"))?;
        let upstream = Lane::new(Surface::UpstreamHttp);
        let about = upstream.get(self, "/about").await?;
        let advertised = xml_value(&about, "/about/commit")?;
        ensure!(
            advertised.len() >= 7 && pinned.trim_end().starts_with(&advertised),
            "upstream /about does not identify the pinned oracle"
        );

        let mut report = Report::default();
        let mut cli = Cli {
            run: self,
            lane: Lane::new(Surface::ObsrCli),
            home: scratch.join("rust"),
            commands: 0,
        };
        fs::create_dir(&cli.home)?;
        let setup = cli.lane.projects(cli.run).await;
        if setup.is_ok() {
            let result = services::matrix(&mut cli, &basis, &mut report).await;
            report.record(
                cli.run,
                Surface::ObsrCli,
                "local service mode matrix",
                result,
            );
            let result = services::checkout_update(&mut cli, &basis, &mut report).await;
            report.record(
                cli.run,
                Surface::ObsrCli,
                "checkout/update service flags",
                result,
            );
            services::commit(&mut cli, &basis, &mut report).await;
        } else {
            report.record(cli.run, Surface::ObsrCli, "project setup", setup);
        }
        let cleanup = cli.lane.reset(cli.run).await;
        report.record(cli.run, Surface::ObsrCli, "project cleanup", cleanup);
        let commands = cli.commands;

        let mut copy_receipts = [None, None];
        for (lane, receipt) in [upstream, Lane::new(Surface::ObsrHttp)]
            .into_iter()
            .zip(&mut copy_receipts)
        {
            self.refresh().await?;
            let setup = lane.projects(self).await;
            if setup.is_ok() {
                *receipt = collaboration::exercise(self, &lane, &mut report).await;
                let result = services::remote(self, &lane).await;
                report.record(self, lane.surface, "service run/wait/merge", result);
                let result = services::remote_mixed(self, &lane).await;
                report.record(self, lane.surface, "mixed service run/wait", result);
            } else {
                report.record(self, lane.surface, "project setup", setup);
            }
            let cleanup = lane.reset(self).await;
            report.record(self, lane.surface, "project cleanup", cleanup);
        }
        if let [Some(upstream), Some(obsr)] = copy_receipts {
            let result = if upstream == obsr {
                Ok(())
            } else {
                Err(anyhow::anyhow!(
                    "differs from upstream after masking time and actor"
                ))
            };
            report.record(self, Surface::ObsrHttp, "copy receipt parity", result);
        }
        // Keep the basis and named outcomes, not raw CLI streams.
        let mut output = format!(
            "OBSR Rust CLI commands: {commands}; frozen osc 1.28.0 mode samples: {}; frozen working-copy samples: {}\nMatched server workflows: upstream Basic HTTP / OBSR Bearer HTTP\nCLI differences: Rust omits the Python download meter and rejects missing local services with an allowlist diagnostic.\n",
            basis.samples.len(),
            basis.working_copy.len()
        );
        for line in &report.lines {
            output.push_str(line);
            output.push('\n');
        }
        fs::write(self.artifacts.join("p2-clients.txt"), output)?;
        ensure!(
            report.failures == 0,
            "P2 client failures ({}); see p2-clients.txt",
            report.failures
        );
        Ok(())
    }
}
