use std::{collections::BTreeMap, env, fs, future::Future, time::Duration};

use anyhow::{Context as _, Result, ensure};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::json;
use tokio::time::{sleep, timeout};

use super::super::lifecycle;
use super::{
    ARCH, Api, Evidence, Oracle, Osc, REPO, ReadDetail, RustOsc, Tools, Trace, canonical_xml,
    observe_rust_osc, observe_write, reads, remove_project, resource_writes, same, stock_reads,
    token_writes, web_json,
};

#[path = "sysrq.rs"]
mod sysrq;
pub(super) use sysrq::DispatchEvidence as SysrqDispatchEvidence;

const WRITE: &str = "obsr_build_write";
const EVALUATE: &str = "obsr_build_evaluate";
const PACKAGE: &str = "obsr-e2e-hello";
const LIVE: &str = "obsr-differential-live";
const SPEC: &str = include_str!("../../../e2e/fixtures/hello/obsr-e2e-hello.spec");
const SCRIPT: &str = include_str!("../../../e2e/fixtures/hello/hello.sh");
const TEXT: &str = "text/plain";
const EVALUATED_NAME: &str = "obsr-evaluated-only";
const BUILDINFO_TEXT_LIMIT: usize = 16 * 1024;
const WAIT: Duration = Duration::from_secs(45);

#[derive(Clone, Copy)]
pub(super) struct Target<'a> {
    pub(super) project: &'a str,
    pub(super) package: &'a str,
}

impl Target<'_> {
    fn build(self) -> String {
        format!("/build/{}/{REPO}/{ARCH}/{}", self.project, self.package)
    }

    fn source(self) -> String {
        format!("/source/{}/{}", self.project, self.package)
    }

    pub(super) fn resource_history(self) -> String {
        format!(
            "/ui-api/v1/projects/{}/packages/{}/repositories/{REPO}/{ARCH}/resources",
            self.project, self.package
        )
    }

    async fn submit(self, api: &Api<'_>, spec: &str) -> Result<()> {
        web_json(
            api,
            Method::POST,
            &format!("/ui-api/v1/projects/{}/packages", self.project),
            &json!({"name": self.package, "title": self.package, "description": ""}),
        )
        .await?;
        let path = self.source();
        let file = format!("{}.spec", self.package);
        for (file, body) in [("hello.sh", SCRIPT), (&file, spec)] {
            api.body(Method::PUT, &format!("{path}/{file}"), Some((TEXT, body)))
                .await?;
        }
        Ok(())
    }

    async fn status(self, api: &Api<'_>) -> Result<Option<String>> {
        let result = api
            .get(&format!(
                "/build/{}/_result?repository={REPO}&arch={ARCH}&package={}",
                self.project, self.package
            ))
            .await?;
        let doc = roxmltree::Document::parse(std::str::from_utf8(&result.bytes)?)?;
        let status = doc.descendants().find(|node| {
            node.has_tag_name("status")
                && node.attribute("package") == Some(self.package)
                && node.parent_element().is_some_and(|parent| {
                    parent.attribute("project") == Some(self.project)
                        && parent.attribute("repository") == Some(REPO)
                        && parent.attribute("arch") == Some(ARCH)
                })
        });
        Ok(status
            .and_then(|node| node.attribute("code"))
            .map(str::to_owned))
    }

    pub(super) async fn jobs(self, api: &Api<'_>) -> Result<Vec<(String, String)>> {
        let result = api
            .get(&format!(
                "/build/{}/{REPO}/{ARCH}/_jobhistory?package={}",
                self.project, self.package
            ))
            .await?;
        let doc = roxmltree::Document::parse(std::str::from_utf8(&result.bytes)?)?;
        ensure!(
            doc.root_element().has_tag_name("jobhistlist"),
            "invalid job history"
        );
        doc.root_element()
            .children()
            .filter(|node| node.has_tag_name("jobhist"))
            .map(|node| {
                ensure!(
                    node.attribute("package") == Some(self.package),
                    "unexpected job history package"
                );
                Ok((
                    node.attribute("code")
                        .context("job history has no outcome")?
                        .to_owned(),
                    node.attribute("srcmd5")
                        .context("job history has no source digest")?
                        .to_owned(),
                ))
            })
            .collect()
    }

    async fn source_digest(self, api: &Api<'_>) -> Result<String> {
        let source = api.get(&self.source()).await?;
        let doc = roxmltree::Document::parse(std::str::from_utf8(&source.bytes)?)?;
        let root = doc.root_element();
        ensure!(root.has_tag_name("directory"), "invalid source directory");
        Ok(root
            .attribute("srcmd5")
            .context("source directory has no digest")?
            .to_owned())
    }

    async fn binary(self, api: &Api<'_>) -> Result<Option<String>> {
        let listing = api.get(&self.build()).await?;
        let doc = roxmltree::Document::parse(std::str::from_utf8(&listing.bytes)?)?;
        ensure!(
            doc.root_element().has_tag_name("binarylist"),
            "invalid build artifact listing"
        );
        let mut rpms = doc
            .root_element()
            .children()
            .filter(|node| node.has_tag_name("binary"))
            .filter_map(|node| node.attribute("filename"))
            .filter(|name| name.starts_with(PACKAGE) && name.ends_with(".noarch.rpm"));
        let name = rpms.next().map(str::to_owned);
        ensure!(rpms.next().is_none(), "ambiguous fixture RPM");
        Ok(name)
    }

    pub(super) async fn settled(self, api: &Api<'_>) -> Result<Option<()>> {
        if !self.status(api).await?.as_deref().is_some_and(successful) {
            return Ok(None);
        }
        let completed = self
            .jobs(api)
            .await?
            .last()
            .is_some_and(|(code, _)| successful(code));
        Ok((completed && self.binary(api).await?.is_some()).then_some(()))
    }
}

fn successful(outcome: &str) -> bool {
    matches!(outcome, "succeeded" | "unchanged")
}

pub(super) async fn until<T, F: Future<Output = Result<Option<T>>>>(
    mut read: impl FnMut() -> F,
) -> Result<Option<T>> {
    timeout(WAIT, async {
        loop {
            if let Some(value) = read().await? {
                return Ok(Some(value));
            }
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .unwrap_or(Ok(None))
}

async fn seed(api: &Api<'_>, project: &str, base: &str) -> Result<()> {
    web_json(
        api,
        Method::POST,
        "/ui-api/v1/projects",
        &json!({
            "name": project, "title": "Build control differential fixture", "description": "",
            "repositories": [{"name": REPO, "archs": [ARCH],
                              "paths": [{"project": base, "repository": REPO}]}]
        }),
    )
    .await?;
    api.body(
        Method::POST,
        &format!("/source/{project}?cmd=createkey"),
        None,
    )
    .await?;
    let policy = format!("/ui-api/v1/projects/{project}/resource-policy");
    api.conditional(
        Method::PUT,
        &policy,
        &policy,
        Some((
            "application/json",
            r#"{"isolation_policy":"kvm","worker_pool":"qa-kvm"}"#,
        )),
    )
    .await?;
    Target {
        project,
        package: PACKAGE,
    }
    .submit(api, SPEC)
    .await
}

fn evaluated(xml: &str, project: &str) -> Result<usize> {
    let doc = roxmltree::Document::parse(xml)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("buildinfo")
            && root.attribute("project") == Some(project)
            && root.attribute("repository") == Some(REPO)
            && root.attribute("package") == Some(PACKAGE)
            && root
                .children()
                .any(|node| node.has_tag_name("arch") && node.text() == Some(ARCH))
            && !root.children().any(|node| node.has_tag_name("error")),
        "buildinfo did not resolve the uploaded, uncommitted recipe"
    );
    let output = root
        .children()
        .find(|node| node.has_tag_name("subpack") && node.text() == Some(EVALUATED_NAME))
        .context("buildinfo did not contain the uploaded recipe's output")?;
    let dependency = root
        .children()
        .find(|node| node.has_tag_name("bdep"))
        .context("buildinfo did not contain resolved dependencies")?;
    Ok(output.range().end.max(dependency.range().end))
}

async fn evaluate(
    api: &Api<'_>,
    tools: &Tools<'_>,
    target: Target<'_>,
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
    errors: &mut Vec<String>,
) -> Result<()> {
    let recipe = SPEC.replacen(PACKAGE, EVALUATED_NAME, 1);
    let path = target.source();
    let before = api.get(&path).await?;
    // Evaluation is read-only. Use the same target so even a partial XML
    // response can be compared byte for byte without rewriting project names.
    let expected = api
        .body(
            Method::POST,
            &format!("{}/_buildinfo", target.build()),
            Some((TEXT, &recipe)),
        )
        .await?;
    let expected = std::str::from_utf8(&expected.bytes)?;
    let evidence_end = evaluated(expected, target.project)?;
    let end = expected.floor_char_boundary(expected.len().min(BUILDINFO_TEXT_LIMIT));
    ensure!(
        end >= evidence_end,
        "bounded buildinfo would omit the uploaded recipe's output or resolved dependencies"
    );
    same(&before, &api.get(&path).await?)?;
    let reply = tools
        .call(
            EVALUATE,
            json!({
                "action": "buildinfo", "project": target.project, "repository": REPO, "arch": ARCH,
                "package": PACKAGE, "body": &recipe,
            }),
        )
        .await;
    let actual = reply.and_then(|reply| {
        let envelope = &reply["structuredContent"];
        ensure!(
            envelope["truncated"].as_bool() == Some(end < expected.len()),
            "MCP buildinfo truncation flag differs from the direct response"
        );
        ensure!(
            lifecycle::string(envelope, "/data/text")? == &expected[..end],
            "MCP buildinfo differs from the direct response within the text limit"
        );
        Ok(())
    });
    same(&before, &api.get(&path).await?)?;
    if let Some(osc) = osc {
        let comparison = async {
            let canonical = canonical_xml(expected.as_bytes(), &[])?;
            let file = format!("{PACKAGE}.spec");
            let cwd = osc.cwd();
            fs::write(cwd.join(&file), &recipe).context("write the evaluated recipe")?;
            let result = async {
                let reply = osc
                    .command(
                        cwd,
                        &["buildinfo", target.project, PACKAGE, REPO, ARCH, &file],
                    )
                    .await?;
                ensure!(
                    canonical_xml(&reply, &[])? == canonical,
                    "osc evaluated buildinfo differs"
                );
                same(&before, &api.get(&path).await?)
            }
            .await;
            observe_rust_osc(evidence, EVALUATE, "buildinfo", result.is_ok());
            result
        }
        .await;
        if let Err(error) = comparison {
            errors.push(format!("Rust osc evaluated buildinfo: {error:#}"));
        }
    }
    actual
}

#[derive(Clone, Copy)]
enum Command {
    Rebuild,
    RebuildPackages,
    Restart,
    Abort,
    Unpublish,
    Wipe,
}

#[derive(Clone, Copy)]
enum Surface<'a, 'tools> {
    Mcp(&'a Tools<'tools>),
    Xml,
    Web,
}

impl Command {
    fn action(self) -> &'static str {
        match self {
            Self::Rebuild => "rebuild",
            Self::RebuildPackages => "rebuild_packages",
            Self::Restart => "restart",
            Self::Abort => "abort",
            Self::Unpublish => "unpublish",
            Self::Wipe => "wipe",
        }
    }

    async fn apply(
        self,
        api: &Api<'_>,
        surface: Surface<'_, '_>,
        target: Target<'_>,
    ) -> Result<()> {
        let project = target.project;
        let package = target.package;
        if let Surface::Mcp(tools) = surface {
            let mut args = json!({"action": self.action(), "project": project});
            match self {
                Self::RebuildPackages => {
                    args["body"] = json!({"packages": [package], "repository": REPO, "arch": ARCH})
                        .to_string()
                        .into();
                }
                Self::Unpublish => args["repository"] = json!([REPO]),
                _ => {
                    args["repository"] = json!([REPO]);
                    args["arch"] = json!([ARCH]);
                    args["package"] = json!([package]);
                }
            }
            let preview = tools.call(WRITE, args.clone()).await?;
            args["confirmation_id"] = json!(lifecycle::string(
                &preview,
                "/structuredContent/data/confirmation/id"
            )?);
            let receipt = tools.call(WRITE, args).await?;
            let data = &receipt["structuredContent"]["data"];
            let outcome = match self {
                Self::Restart | Self::Abort => "accepted",
                _ => "applied",
            };
            ensure!(
                data["outcome"] == "completed"
                    && data["reports"] == json!([[{"outcome": outcome}]]),
                "MCP {} did not apply to the single fixture target: {}",
                self.action(),
                data["reports"]
            );
        } else if matches!(surface, Surface::Web) {
            let (path, body) = match self {
                Self::RebuildPackages => (
                    format!("/ui-api/v1/projects/{project}/rebuild"),
                    json!({"packages": [package], "repository": REPO, "arch": ARCH}),
                ),
                Self::Restart | Self::Abort | Self::Wipe => {
                    let command = match self {
                        Self::Restart => "restartbuild",
                        Self::Abort => "abortbuild",
                        _ => "wipebinaries",
                    };
                    (
                        format!("/ui-api/v1/projects/{project}/packages/{package}/{command}"),
                        json!({"repository": REPO, "arch": ARCH}),
                    )
                }
                _ => unreachable!("command has no Web comparator"),
            };
            let response = api
                .request(
                    Method::POST,
                    &path,
                    Some(("application/json", &body.to_string())),
                )
                .await?;
            ensure!(
                response.status() == StatusCode::ACCEPTED,
                "Web {} HTTP {}, expected 202",
                self.action(),
                response.status()
            );
        } else {
            let cmd = match self {
                Self::Restart => "restartbuild",
                Self::Abort => "abortbuild",
                _ => self.action(),
            };
            let mut path = format!("/build/{project}?cmd={cmd}&repository={REPO}");
            if !matches!(self, Self::Unpublish) {
                path.push_str(&format!("&arch={ARCH}&package={package}"));
            }
            api.body(Method::POST, &path, None).await?;
        }
        Ok(())
    }
}

pub(super) async fn rebuilt(
    api: &Api<'_>,
    target: Target<'_>,
    before: &[(String, String)],
) -> Result<String> {
    let last = before.last().context("rebuild requires a completed job")?;
    ensure!(
        successful(&last.0),
        "rebuild requires a successful baseline"
    );
    until(|| async {
        let mut after = target.jobs(api).await?;
        if after.len() == before.len() {
            return Ok(None);
        }
        ensure!(
            after.starts_with(before) && after.len() == before.len() + 1,
            "rebuild did not append one job"
        );
        let (outcome, digest) = &after[before.len()];
        ensure!(
            successful(outcome) && digest == &last.1,
            "rebuild did not complete successfully for the same sources"
        );
        Ok(target
            .settled(api)
            .await?
            .and_then(|()| after.pop().map(|(outcome, _)| outcome)))
    })
    .await?
    .context("no new persisted build history after rebuild")
}

async fn rebuild(
    api: &Api<'_>,
    tools: &Tools<'_>,
    targets: [Target<'_>; 2],
    command: Command,
) -> Result<()> {
    let [mcp, direct] = targets;
    let before = [mcp.jobs(api).await?, direct.jobs(api).await?];
    let [Some(mcp_prior), Some(direct_prior)] = before.each_ref().map(|jobs| jobs.last()) else {
        anyhow::bail!("rebuild requires completed twin builds");
    };
    ensure!(
        mcp_prior.1 == direct_prior.1,
        "build twins did not use the same sources"
    );
    let direct_surface = match command {
        Command::RebuildPackages => Surface::Web,
        _ => Surface::Xml,
    };
    // The disposable deployment can have a single build slot. Observe each
    // result before triggering the other project so its deadline measures
    // the rebuild, not time queued behind its comparison twin.
    command.apply(api, Surface::Mcp(tools), mcp).await?;
    let left = rebuilt(api, mcp, &before[0])
        .await
        .context("MCP rebuild fixture")?;
    ensure!(
        direct.jobs(api).await? == before[1],
        "MCP rebuild changed the direct fixture history"
    );
    command.apply(api, direct_surface, direct).await?;
    let right = rebuilt(api, direct, &before[1])
        .await
        .context("direct rebuild fixture")?;
    ensure!(left == right, "MCP and direct rebuild outcomes differ");
    Ok(())
}

async fn rebuild_osc(
    api: &Api<'_>,
    osc: &Osc<'_>,
    [mcp, direct]: [Target<'_>; 2],
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let (mcp_before, direct_before) = tokio::try_join!(mcp.jobs(api), direct.jobs(api))?;
    ensure!(
        direct_before
            .last()
            .is_some_and(|(outcome, _)| successful(outcome)),
        "osc rebuild requires a successful baseline"
    );
    let result = async {
        osc.command(
            osc.cwd(),
            &["rebuild", direct.project, direct.package, REPO, ARCH],
        )
        .await?;
        rebuilt(api, direct, &direct_before).await?;
        ensure!(
            mcp.jobs(api).await? == mcp_before,
            "osc rebuild changed the MCP fixture history"
        );
        Ok(())
    }
    .await;
    observe_rust_osc(evidence, WRITE, "rebuild", result.is_ok());
    result
}

async fn rpm(api: &Api<'_>, target: Target<'_>) -> Result<String> {
    target
        .binary(api)
        .await?
        .context("fixture has no built RPM")
}

async fn artifact(
    api: &Api<'_>,
    surface: Surface<'_, '_>,
    target: Target<'_>,
    name: &str,
    command: Command,
) -> Result<()> {
    let built_path = format!("{}/{name}", target.build());
    ensure!(
        target.binary(api).await?.as_deref() == Some(name) && present(api, &built_path).await?,
        "fixture RPM is unavailable before the command"
    );
    command.apply(api, surface, target).await?;
    match command {
        Command::Unpublish => {
            let path = published_path(target, name);
            until(|| async { Ok((!present(api, &path).await?).then_some(())) })
                .await?
                .context("unpublish left the released RPM visible")?;
            ensure!(
                target.binary(api).await?.as_deref() == Some(name)
                    && present(api, &built_path).await?,
                "unpublish removed the internal build output"
            );
        }
        Command::Wipe => {
            ensure!(
                target.binary(api).await?.is_none() && !present(api, &built_path).await?,
                "wipe left RPMs in the build output"
            );
        }
        _ => unreachable!("artifact effects apply only to wipe and unpublish"),
    }
    Ok(())
}

fn published_path(target: Target<'_>, name: &str) -> String {
    format!("/published/{}/{REPO}/noarch/{name}", target.project)
}

async fn present(api: &Api<'_>, path: &str) -> Result<bool> {
    let reply = api.request(Method::GET, path, None).await?;
    match reply.status() {
        StatusCode::OK => Ok(true),
        StatusCode::NOT_FOUND => Ok(false),
        status => anyhow::bail!("artifact readback HTTP {status}"),
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
struct Attempt {
    job_id: i64,
    attempt: u32,
}

#[derive(Deserialize)]
struct RecordedAttempt {
    #[serde(flatten)]
    identity: Attempt,
    outcome: String,
}

#[derive(Deserialize)]
struct ResourceHistory {
    current: Option<Attempt>,
    builds: Vec<RecordedAttempt>,
}

async fn resource_history(api: &Api<'_>, target: Target<'_>) -> Result<ResourceHistory> {
    Ok(serde_json::from_slice(
        &api.get(&target.resource_history()).await?.bytes,
    )?)
}

async fn building(api: &Api<'_>, target: Target<'_>) -> Result<Option<Attempt>> {
    if target.status(api).await?.as_deref() == Some("building") {
        Ok(resource_history(api, target).await?.current)
    } else {
        Ok(None)
    }
}

struct LiveEffects {
    restart: Result<()>,
    abort: Result<()>,
}

async fn live(
    api: &Api<'_>,
    surface: Surface<'_, '_>,
    target: Target<'_>,
) -> Result<Option<LiveEffects>> {
    let spec = SPEC
        .replace(PACKAGE, LIVE)
        .replace("%build\n", "%build\nsleep 30\n");
    target.submit(api, &spec).await?;
    let Some(original) = until(|| building(api, target)).await? else {
        return Ok(None);
    };
    let restart = async {
        Command::Restart.apply(api, surface, target).await?;
        let replacement = until(|| async {
            Ok(building(api, target)
                .await?
                .filter(|attempt| attempt.job_id != original.job_id))
        })
        .await?
        .context("restart did not create a distinct replacement job")?;
        ensure!(
            target.jobs(api).await?.is_empty(),
            "restart recorded an outcome instead of discarding the old build"
        );
        Ok::<_, anyhow::Error>(replacement)
    }
    .await;
    let abort = async {
        let active = building(api, target)
            .await?
            .context("abort requires an active fixture job")?;
        let digest = target.source_digest(api).await?;
        if let Ok(replacement) = &restart {
            ensure!(active == *replacement, "replacement changed before abort");
        }
        ensure!(
            target.jobs(api).await?.is_empty(),
            "abort requires an active fixture with no prior build outcome"
        );
        Command::Abort.apply(api, surface, target).await?;
        until(|| async {
            let status = target.status(api).await?;
            let jobs = target.jobs(api).await?;
            let history = resource_history(api, target).await?;
            ensure!(
                !status.as_deref().is_some_and(successful),
                "live fixture completed instead of being aborted"
            );
            ensure!(
                history.current.is_none_or(|attempt| attempt == active),
                "abort started an unexpected replacement attempt"
            );
            ensure!(
                history
                    .builds
                    .iter()
                    .all(|row| row.identity == active && row.outcome == "failed"),
                "unexpected attempt or outcome in abort telemetry"
            );
            let recorded = match jobs.as_slice() {
                [] => false,
                [(code, source)] if code == "failed" && source == &digest => true,
                _ => anyhow::bail!("abort produced unexpected job history: {jobs:?}"),
            };
            // A killed worker submits a failed result without resource telemetry.
            // The import's job-history row, not the telemetry list, is durable.
            Ok(
                (recorded && history.current.is_none() && status.as_deref() == Some("failed"))
                    .then_some(()),
            )
        })
        .await?
        .context("abort did not leave a persisted failure for the selected attempt")
    }
    .await;
    Ok(Some(LiveEffects {
        restart: restart.map(|_| ()),
        abort,
    }))
}

fn record(
    evidence: &mut BTreeMap<String, Evidence>,
    errors: &mut Vec<String>,
    tool: &str,
    action: &str,
    result: Result<()>,
) {
    if let Err(error) = &result {
        errors.push(format!("{action}: {error:#}"));
    }
    observe_write(evidence, tool, action, result);
}

async fn saved_buildinfo(
    api: &Api<'_>,
    tools: &Tools<'_>,
    target: Target<'_>,
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
    traces: &mut Vec<Trace>,
) -> Result<()> {
    let read = reads()
        .find(|read| read.tool == "obsr_build_read" && read.action == "buildinfo_get")
        .context("saved buildinfo is missing from the read inventory")?;
    let mut detail = ReadDetail::default();
    let comparison = stock_reads::compare(
        api,
        tools,
        read,
        traces,
        &mut detail,
        Some((target.project, target.package)),
    )
    .await;
    let mut entry = Evidence {
        effect: "read",
        comparison,
        rust_osc: RustOsc::expected(true),
        sysrq_dispatch: None,
    };
    let osc_result = if let Some(osc) = osc {
        let oracle = Oracle {
            method: Method::GET,
            path: format!("{}/_buildinfo", target.build()),
            args: serde_json::Value::Null,
        };
        match api.get(&oracle.path).await {
            Ok(direct) => {
                let result = osc.oracle(&oracle, &direct).await;
                entry.rust_osc = RustOsc::observed(result.is_ok());
                result
            }
            Err(error) => Err(error),
        }
    } else {
        Ok(())
    };
    let passed = entry.passed(true);
    let rust_osc = entry.rust_osc;
    evidence.insert(super::key(read.tool, read.action), entry);
    osc_result.context("saved buildinfo Rust osc comparison")?;
    ensure!(
        passed,
        "saved buildinfo: {comparison} ({:?}), Rust osc: {rust_osc:?}",
        detail.reason
    );
    Ok(())
}

async fn exercise(
    api: &Api<'_>,
    endpoints: (&Tools<'_>, &Tools<'_>),
    fixtures: [Target<'_>; 3],
    base: &str,
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
    traces: &mut Vec<Trace>,
) -> Result<()> {
    let (tools, ro) = endpoints;
    let [mcp, direct, web] = fixtures;
    let targets = [mcp, direct];
    let (left, right) = tokio::join!(
        seed(api, mcp.project, base),
        seed(api, direct.project, base)
    );
    left?;
    right?;
    let mut errors = Vec::new();
    let result = evaluate(api, tools, mcp, osc, evidence, &mut errors).await;
    record(evidence, &mut errors, EVALUATE, "buildinfo", result);

    let (left, right) = tokio::join!(until(|| mcp.settled(api)), until(|| direct.settled(api)));
    let settled = [left?, right?];
    if settled.iter().all(Option::is_some) {
        if let Err(error) = saved_buildinfo(api, ro, mcp, osc, evidence, traces).await {
            errors.push(format!("{error:#}"));
        }
        if let Err(error) = resource_writes::run_profile(api, tools, targets, evidence).await {
            errors.push(format!("{error:#}"));
        }
        if let Err(error) = token_writes::run_trigger(api, tools, targets, osc, evidence).await {
            errors.push(format!("{error:#}"));
        }
        for command in [Command::Rebuild, Command::RebuildPackages] {
            let result = rebuild(api, tools, targets, command).await;
            record(evidence, &mut errors, WRITE, command.action(), result);
        }
        if let Some(osc) = osc
            && let Err(error) = rebuild_osc(api, osc, targets, evidence).await
        {
            errors.push(format!("Rust osc rebuild: {error:#}"));
        }
        let names = [rpm(api, mcp).await?, rpm(api, direct).await?];
        let [left_path, right_path] = [
            published_path(mcp, &names[0]),
            published_path(direct, &names[1]),
        ];
        let (left, right) = tokio::join!(
            until(|| async { Ok(present(api, &left_path).await?.then_some(())) }),
            until(|| async { Ok(present(api, &right_path).await?.then_some(())) }),
        );
        let published = [left?, right?];
        if published.iter().all(Option::is_some) {
            let (left, right) = tokio::join!(
                artifact(api, Surface::Mcp(tools), mcp, &names[0], Command::Unpublish),
                artifact(api, Surface::Xml, direct, &names[1], Command::Unpublish),
            );
            record(evidence, &mut errors, WRITE, "unpublish", left.and(right));
        }
        seed(api, web.project, base)
            .await
            .context("seed Web build control fixture")?;
        let (left, right, browser) = tokio::join!(
            artifact(api, Surface::Mcp(tools), mcp, &names[0], Command::Wipe),
            artifact(api, Surface::Xml, direct, &names[1], Command::Wipe),
            async {
                until(|| web.settled(api))
                    .await?
                    .context("Web fixture did not produce a completed build")?;
                let (mcp_digest, xml_digest, web_digest) = tokio::try_join!(
                    mcp.source_digest(api),
                    direct.source_digest(api),
                    web.source_digest(api),
                )?;
                ensure!(
                    mcp_digest == xml_digest && mcp_digest == web_digest,
                    "wipe fixtures did not share the same source digest"
                );
                let name = rpm(api, web).await?;
                artifact(api, Surface::Web, web, &name, Command::Wipe).await
            },
        );
        record(
            evidence,
            &mut errors,
            WRITE,
            "wipe",
            left.context("MCP fixture")
                .and(right.context("XML fixture"))
                .and(browser.context("Web fixture")),
        );

        let mut restart = Ok(());
        let mut abort = Ok(());
        let mut all_active = true;
        // Act on each fixture as soon as it starts so one worker can serve all three.
        for (surface, target, label) in [
            (Surface::Mcp(tools), mcp, "MCP fixture"),
            (Surface::Xml, direct, "XML fixture"),
            (Surface::Web, web, "Web fixture"),
        ] {
            let target = Target {
                package: LIVE,
                ..target
            };
            if let Some(effects) = live(api, surface, target).await.context(label)? {
                restart = restart.and(effects.restart.context(label));
                abort = abort.and(effects.abort.context(label));
            } else {
                all_active = false;
            }
        }
        for (action, result) in [("restart", restart), ("abort", abort)] {
            if all_active || result.is_err() {
                record(evidence, &mut errors, WRITE, action, result);
            }
        }
        // The dispatch probe keeps its target running long enough to check the
        // queue. Run it last so it cannot occupy the stock rebuild worker.
        if sysrq::enabled() {
            let result = sysrq::run(api, endpoints, targets).await.map(|dispatch| {
                if let Some(row) = evidence.get_mut(&super::key(WRITE, "send_sysrq")) {
                    row.sysrq_dispatch = Some(dispatch);
                }
            });
            record(evidence, &mut errors, WRITE, "send_sysrq", result);
        }
    }
    ensure!(errors.is_empty(), "{}", errors.join("; "));
    Ok(())
}

pub(super) async fn run_saved_readonly(
    api: &Api<'_>,
    ro: &Tools<'_>,
    project: &str,
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
    traces: &mut Vec<Trace>,
) -> Result<()> {
    let Ok(base) = env::var("OBSR_MCP_RPM_BASE") else {
        return Ok(());
    };
    if !present(api, &format!("/source/{base}/_meta")).await? {
        // Routes-only comparison has no build root or worker.
        return Ok(());
    }
    let project = format!("{project}-saved-buildinfo");
    ensure!(
        !present(api, &format!("/source/{project}/_meta")).await?,
        "saved buildinfo fixture already exists: {project}"
    );
    let target = Target {
        project: &project,
        package: PACKAGE,
    };
    let result = async {
        seed(api, &project, &base).await?;
        until(|| target.settled(api))
            .await?
            .context("saved buildinfo fixture did not produce a completed build")?;
        saved_buildinfo(api, ro, target, osc, evidence, traces).await
    }
    .await;
    match (result, remove_project(api, &project).await) {
        (result, Ok(())) => result,
        (Ok(()), Err(error)) => Err(error.context("remove saved buildinfo fixture")),
        (Err(result), Err(cleanup)) => Err(result.context(format!(
            "saved buildinfo fixture cleanup also failed: {cleanup:#}"
        ))),
    }
}

pub(super) async fn run(
    api: &Api<'_>,
    endpoints: (&Tools<'_>, &Tools<'_>),
    projects: [&str; 2],
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
    traces: &mut Vec<Trace>,
) -> Result<()> {
    let Ok(base) = env::var("OBSR_MCP_RPM_BASE") else {
        return Ok(());
    };
    if !present(api, &format!("/source/{base}/_meta")).await? {
        // Compare mode does not seed a build root or deploy a worker.
        return Ok(());
    }
    let [mcp, direct] = projects;
    let names = [
        format!("{mcp}-build-control"),
        format!("{direct}-build-control"),
        format!("{direct}-build-control-web"),
    ];
    for name in &names {
        ensure!(
            !present(api, &format!("/source/{name}/_meta")).await?,
            "build fixture already exists: {name}"
        );
    }
    let targets = names.each_ref().map(|project| Target {
        project,
        package: PACKAGE,
    });
    let result = exercise(api, endpoints, targets, &base, osc, evidence, traces).await;
    let mut cleanup = Ok(());
    for name in &names {
        cleanup = cleanup.and(
            remove_project(api, name)
                .await
                .with_context(|| format!("remove build control fixture {name}")),
        );
    }
    match (result, cleanup) {
        (result, Ok(())) => result,
        (Ok(()), Err(error)) => Err(error),
        (Err(result), Err(cleanup)) => {
            Err(result.context(format!("build control cleanup also failed: {cleanup:#}")))
        }
    }
}
