use std::{collections::BTreeMap, time::Duration};

use anyhow::{Context as _, Result, bail, ensure};
use md5::{Digest as _, Md5};
use reqwest::{Method, StatusCode, header};
use roxmltree::{Document, Node};
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};

use super::{Api, Evidence, Osc, Tools, XML, assert_absent, key, observe_osc, observe_write};
use crate::checksum::lowercase_hex;

const TOOL: &str = "obsr_service_write";
const LEGACY: &str = "service-write-legacy";
const WEB: &str = "service-write-web";
const ARCHIVE: &[u8] =
    include_bytes!("../../../scenarios/p2-source/data/services/service-input.tar");
const DEFINITION: &str = r#"<services><service name="extract_file" mode="serveronly"><param name="archive">service-input.tar</param><param name="files">q0/payload.txt</param></service></services>"#;
const INPUT: &str = "service-input.tar";
const OUTPUT: &str = "payload.txt";
const GENERATED: &str = "_service:extract_file:payload.txt";
const PAYLOAD: &[u8] = b"The source-service chain preserves these bytes.\n";
const INPUTS: &[(&str, &[u8])] = &[("_service", DEFINITION.as_bytes()), (INPUT, ARCHIVE)];
const MERGED: &[(&str, &[u8])] = &[(OUTPUT, PAYLOAD), (INPUT, ARCHIVE)];
const RUNNER: &str = "requires a healthy, preflight-passing OBSR source service runner with \
    serviceRunner.enabled, srcstore.enabled, and extract_file enabled in the digest-pinned \
    offline source-services image; see deploy/helm/obsr/README.md#server-side-source-services";

struct Completed {
    id: u64,
    mark: String,
    digest: String,
}

struct Fixture<'a, 'b> {
    api: &'a Api<'b>,
    project: &'a str,
    package: &'static str,
    source: String,
    status: String,
}

fn parse(bytes: &[u8]) -> Result<Document<'_>> {
    Ok(Document::parse(std::str::from_utf8(bytes)?)?)
}

fn digest(files: &[(&str, &[u8])], mark: Option<&str>) -> String {
    let mut hash = Md5::new();
    if let Some(mark) = mark {
        hash.update(mark);
        hash.update(b"  /SERVICE\n");
    }
    for (name, bytes) in files {
        hash.update(lowercase_hex(&Md5::digest(bytes)));
        hash.update(b"  ");
        hash.update(name);
        hash.update(b"\n");
    }
    lowercase_hex(&hash.finalize())
}

fn check_entries(root: Node<'_, '_>, expected: &[(&str, &[u8])]) -> Result<()> {
    let mut entries = root.children().filter(|node| node.has_tag_name("entry"));
    for (name, bytes) in expected {
        let entry = entries.next().context("missing service tree entry")?;
        ensure!(
            entry.attribute("name") == Some(*name)
                && entry.attribute("md5") == Some(lowercase_hex(&Md5::digest(bytes)).as_str())
                && entry.attribute("size").and_then(|n| n.parse().ok()) == Some(bytes.len()),
            "service tree entry differs: {name}"
        );
    }
    ensure!(entries.next().is_none(), "unexpected service tree entry");
    Ok(())
}

fn revision_receipt(bytes: &[u8], rev: u64, digest: &str) -> Result<()> {
    let doc = parse(bytes)?;
    check_revision(doc.root_element(), rev, digest)
}

fn check_revision(root: Node<'_, '_>, rev: u64, digest: &str) -> Result<()> {
    ensure!(
        root.has_tag_name("revision")
            && root.attribute("rev").and_then(|n| n.parse().ok()) == Some(rev)
            && root
                .children()
                .find(|n| n.has_tag_name("srcmd5"))
                .and_then(|n| n.text())
                == Some(digest),
        "source history or receipt does not identify the expected revision {rev}"
    );
    Ok(())
}

impl<'a, 'b> Fixture<'a, 'b> {
    fn new(api: &'a Api<'b>, project: &'a str, package: &'static str) -> Self {
        Self {
            api,
            project,
            package,
            source: format!("/source/{project}/{package}"),
            status: format!("/ui-api/v1/projects/{project}/packages/{package}/services"),
        }
    }

    async fn seed(&self) -> Result<Completed> {
        let metadata = format!("{}/_meta", self.source);
        assert_absent(self.api, &metadata).await?;
        self.api
            .body(
                Method::PUT,
                &metadata,
                Some((
                    XML,
                    "<package><title>Offline service probe</title></package>",
                )),
            )
            .await?;
        // The selected program reads only this existing synthetic archive.
        let archive = self
            .api
            .builder(Method::PUT, &format!("{}/{INPUT}", self.source), None)
            .await?
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(ARCHIVE)
            .send()
            .await
            .context("upload offline service input archive")?;
        revision_receipt(
            &Api::representation(archive).await?.bytes,
            1,
            &digest(&[(INPUT, ARCHIVE)], None),
        )?;
        self.api
            .body(
                Method::PUT,
                &format!("{}/_service", self.source),
                Some((XML, DEFINITION)),
            )
            .await?;
        self.completed(2).await
    }

    async fn status(&self) -> Result<Value> {
        Ok(serde_json::from_slice(
            &self.api.get(&self.status).await?.bytes,
        )?)
    }

    async fn completed(&self, rev: u64) -> Result<Completed> {
        let mut last_state = "unobserved";
        let run = timeout(Duration::from_secs(30), async {
            loop {
                let status = self.status().await?;
                ensure!(
                    status["revision"] == rev,
                    "unexpected source service HEAD revision"
                );
                last_state = match status["state"].as_str() {
                    Some("succeeded") => return Ok(status),
                    Some("queued") => "queued",
                    Some("running") => "running",
                    Some("failed") => bail!(
                        "offline extract_file fixture reached failed state: {}",
                        status["error"]
                            .as_str()
                            .unwrap_or("no public failure reason")
                    ),
                    _ => bail!("service HEAD does not contain a scheduled run"),
                };
                sleep(Duration::from_millis(500)).await;
            }
        })
        .await
        .with_context(|| {
            format!(
                "offline extract_file fixture did not settle (last state: {last_state}); {RUNNER}"
            )
        })?
        .context(RUNNER)?;
        let id = run["runId"]
            .as_u64()
            .filter(|id| *id > 0)
            .context("missing service run ID")?;
        let mark = run["mark"]
            .as_str()
            .filter(|s| {
                s.len() == 32
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
            .context("missing service mark")?;
        ensure!(
            run["steps"] == json!([{"name": "extract_file", "mode": "serveronly"}])
                && run["canMerge"] == true
                && run["error"].is_null(),
            "unexpected successful offline service state"
        );
        let digest = digest(INPUTS, Some(mark));
        let raw = self.api.get(&self.source).await?;
        let doc = parse(&raw.bytes)?;
        let root = doc.root_element();
        ensure!(
            root.has_tag_name("directory")
                && root.attribute("rev").and_then(|n| n.parse().ok()) == Some(rev)
                && root.attribute("srcmd5") == Some(digest.as_str())
                && root.children().any(|node| {
                    node.has_tag_name("serviceinfo")
                        && node.attribute("code") == Some("succeeded")
                        && node.attribute("xsrcmd5") == Some(mark)
                }),
            "raw source revision does not identify the successful service result"
        );
        check_entries(root, INPUTS)?;
        let stored = self.api.get(&format!("{}?rev={mark}", self.source)).await?;
        let doc = parse(&stored.bytes)?;
        let root = doc.root_element();
        ensure!(
            root.has_tag_name("directory")
                && root.attribute("rev") == Some(mark)
                && root.attribute("srcmd5") == Some(mark)
                && root.children().any(|node| {
                    node.has_tag_name("serviceinfo")
                        && node.attribute("lsrcmd5") == Some(digest.as_str())
                }),
            "stored service result is not linked to its original revision"
        );
        check_entries(
            root,
            &[
                ("_service", DEFINITION.as_bytes()),
                (GENERATED, PAYLOAD),
                (INPUT, ARCHIVE),
            ],
        )?;
        for (name, expected) in INPUTS.iter().copied().chain([(GENERATED, PAYLOAD)]) {
            let file = self
                .api
                .get(&format!("{}/{name}?rev={mark}", self.source))
                .await?;
            ensure!(
                file.bytes == expected,
                "stored service file bytes differ: {name}"
            );
        }
        Ok(Completed {
            id,
            mark: mark.to_owned(),
            digest,
        })
    }

    async fn rerun(&self, before: &Completed) -> Result<Completed> {
        let run = self.completed(3).await?;
        ensure!(
            run.id != before.id && run.mark != before.mark && run.digest != before.digest,
            "rerun reused an earlier result"
        );
        Ok(run)
    }

    async fn merged(&self, seed: &Completed, run: &Completed) -> Result<()> {
        let status = self.status().await?;
        ensure!(
            status["revision"] == 4
                && status["state"] == "idle"
                && status["runId"].is_null()
                && status["mark"].is_null()
                && status["canMerge"] == false,
            "merged HEAD still carries a service run"
        );
        let expected = digest(MERGED, None);
        let raw = self.api.get(&self.source).await?;
        let doc = parse(&raw.bytes)?;
        let root = doc.root_element();
        ensure!(
            root.has_tag_name("directory")
                && root.attribute("rev") == Some("4")
                && root.attribute("srcmd5") == Some(expected.as_str())
                && !root.children().any(|node| node.has_tag_name("serviceinfo")),
            "merge did not commit an ordinary source revision"
        );
        check_entries(root, MERGED)?;
        for (name, bytes) in MERGED {
            let file = self
                .api
                .get(&format!("{}/{name}?rev=4", self.source))
                .await?;
            ensure!(file.bytes == *bytes, "merged file bytes differ: {name}");
        }
        let history = self.api.get(&format!("{}/_history", self.source)).await?;
        let doc = parse(&history.bytes)?;
        ensure!(
            doc.root_element().has_tag_name("revisionlist"),
            "missing revision history"
        );
        let mut revisions = doc
            .root_element()
            .children()
            .filter(|n| n.has_tag_name("revision"));
        let first = digest(&[(INPUT, ARCHIVE)], None);
        for (rev, expected) in (1..=4).zip([first.as_str(), &seed.digest, &run.digest, &expected]) {
            let node = revisions
                .next()
                .context("missing service revision in history")?;
            check_revision(node, rev, expected)?;
        }
        ensure!(
            revisions.next().is_none(),
            "unexpected extra service revision"
        );
        Ok(())
    }

    async fn mcp(&self, tools: &Tools<'_>, action: &str, run: Option<&Completed>) -> Result<Value> {
        let mut args = json!({
            "action": action,
            "project": self.project,
            "package": self.package
        });
        if let Some(run) = run {
            args["if_match"] = json!("3");
            args["expected_mark"] = json!(run.mark);
        }
        let reply = tools.call(TOOL, args).await?;
        let envelope = &reply["structuredContent"];
        ensure!(
            envelope["truncated"] == false && envelope["next_cursor"].is_null(),
            "incomplete MCP service receipt"
        );
        Ok(reply)
    }
}

async fn matched_run(
    tools: &Tools<'_>,
    pair: &[Fixture<'_, '_>; 2],
    before: &[Completed; 2],
    web: bool,
    action: &str,
) -> Result<[Completed; 2]> {
    let mcp = async {
        let reply = pair[0].mcp(tools, action, None).await?;
        ensure!(
            reply["structuredContent"]["data"] == json!({}),
            "unexpected MCP run acceptance"
        );
        pair[0].rerun(&before[0]).await
    };
    let direct = async {
        direct_run(&pair[1], web).await?;
        pair[1].rerun(&before[1]).await
    };
    let (mcp, direct) = tokio::join!(mcp, direct);
    Ok([mcp.context("MCP run")?, direct.context("direct run")?])
}

async fn direct_run(direct: &Fixture<'_, '_>, web: bool) -> Result<()> {
    if web {
        let response = direct
            .api
            .request(Method::POST, &format!("{}/runs", direct.status), None)
            .await?;
        ensure!(
            response.status() == StatusCode::ACCEPTED,
            "Web service run HTTP {}",
            response.status()
        );
    } else {
        let reply = direct
            .api
            .body(
                Method::POST,
                &format!("{}?cmd=runservice", direct.source),
                None,
            )
            .await?;
        let doc = parse(&reply.bytes)?;
        let node = doc.root_element();
        ensure!(
            node.has_tag_name("status") && node.attribute("code") == Some("ok"),
            "legacy run did not return an OK status"
        );
    }
    Ok(())
}

async fn matched_merge(
    tools: &Tools<'_>,
    pair: &[Fixture<'_, '_>; 2],
    before: &[Completed; 2],
    runs: &[Completed; 2],
    web: bool,
    action: &str,
) -> Result<()> {
    let expected = digest(MERGED, None);
    let mcp = async {
        let reply = pair[0].mcp(tools, action, Some(&runs[0])).await?;
        let receipt = &reply["structuredContent"];
        if web {
            ensure!(
                receipt["data"] == json!({"revision": 4}) && receipt["revision"] == "\"4\"",
                "MCP merge did not identify the new source revision"
            );
        } else {
            let text = receipt["data"]["text"]
                .as_str()
                .context("missing MCP legacy merge revision XML")?;
            revision_receipt(text.as_bytes(), 4, &expected)?;
        }
        pair[0].merged(&before[0], &runs[0]).await
    };
    let direct = async {
        direct_merge(&pair[1], &runs[1], web, &expected).await?;
        pair[1].merged(&before[1], &runs[1]).await
    };
    let (mcp, direct) = tokio::join!(mcp, direct);
    mcp.context("MCP merge")?;
    direct.context("direct merge")
}

async fn direct_merge(
    direct: &Fixture<'_, '_>,
    run: &Completed,
    web: bool,
    expected: &str,
) -> Result<()> {
    if web {
        let body = json!({"expectedRev": 3, "expectedMark": run.mark}).to_string();
        let reply = direct
            .api
            .body(
                Method::POST,
                &format!("{}/merge", direct.status),
                Some(("application/json", &body)),
            )
            .await?;
        ensure!(
            serde_json::from_slice::<Value>(&reply.bytes)? == json!({"revision": 4}),
            "Web merge receipt differs"
        );
    } else {
        let reply = direct
            .api
            .body(
                Method::POST,
                &format!("{}?cmd=mergeservice", direct.source),
                None,
            )
            .await?;
        revision_receipt(&reply.bytes, 4, expected)?;
    }
    Ok(())
}

async fn osc_pair(fixture: Fixture<'_, '_>, osc: &Osc<'_>, python: bool) -> (bool, Result<()>) {
    let cwd = osc.cwd(python);
    let rerun = async {
        let before = fixture.seed().await?;
        osc.command(
            python,
            &cwd,
            &["service", "remoterun", fixture.project, fixture.package],
        )
        .await?;
        let run = fixture.rerun(&before).await?;
        Ok((before, run))
    }
    .await;
    let (before, run) = match rerun {
        Ok(states) => states,
        Err(error) => return (false, Err(error)),
    };
    let merged = async {
        osc.command(
            python,
            &cwd,
            &["service", "merge", fixture.project, fixture.package],
        )
        .await?;
        fixture.merged(&before, &run).await
    }
    .await;
    (true, merged)
}

pub(super) async fn run(
    api: &Api<'_>,
    tools: &Tools<'_>,
    projects: [&str; 2],
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let mut errors = Vec::new();
    // Probe once using the first real lane. If its auto-run cannot settle,
    // queuing more identical Jobs cannot establish the write oracles.
    let first = Fixture::new(api, projects[0], LEGACY);
    let first_seed = match first.seed().await {
        Ok(seed) => seed,
        Err(error) => {
            for action in [
                "run",
                "merge",
                "run_source_services",
                "merge_source_services",
            ] {
                if let Some(row) = evidence.get_mut(&key(TOOL, action)) {
                    row.comparison = "service_fixture_not_ready";
                }
            }
            return Err(error).context("offline source service prerequisite fixture");
        }
    };
    for (package, seed, run_action, merge_action) in [
        (LEGACY, Some(first_seed), "run", "merge"),
        (WEB, None, "run_source_services", "merge_source_services"),
    ] {
        let pair = projects.map(|project| Fixture::new(api, project, package));
        let web = seed.is_none();
        let seeded = match seed {
            Some(a) => pair[1].seed().await.map(|b| [a, b]),
            None => tokio::try_join!(pair[0].seed(), pair[1].seed()).map(|(a, b)| [a, b]),
        };
        let mut run_matched = false;
        let outcome = async {
            let before = seeded.context("seed paired source service fixtures")?;
            let runs = matched_run(tools, &pair, &before, web, run_action).await?;
            run_matched = true;
            matched_merge(tools, &pair, &before, &runs, web, merge_action).await
        }
        .await;
        if let Err(error) = &outcome {
            let action = if run_matched {
                merge_action
            } else {
                run_action
            };
            errors.push(format!("{TOOL}.{action}: {error:#}"));
        }
        if run_matched {
            observe_write(evidence, TOOL, run_action, Ok(()));
            observe_write(evidence, TOOL, merge_action, outcome);
        } else {
            observe_write(evidence, TOOL, run_action, outcome);
            if let Some(row) = evidence.get_mut(&key(TOOL, merge_action)) {
                row.comparison = "blocked_by_service_run";
            }
        }
    }
    if let Some(osc) = osc {
        let outcomes = tokio::join!(
            osc_pair(
                Fixture::new(api, projects[1], "service-write-osc-rust"),
                osc,
                false,
            ),
            osc_pair(
                Fixture::new(api, projects[1], "service-write-osc-python"),
                osc,
                true,
            ),
        );
        for (index, (ran, merged)) in [outcomes.0, outcomes.1].into_iter().enumerate() {
            observe_osc(evidence, TOOL, "run", index, ran);
            observe_osc(evidence, TOOL, "merge", index, merged.is_ok());
            if let Err(error) = merged {
                let action = if ran { "merge" } else { "remoterun" };
                let consumer = ["obsr-osc", "Python osc"][index];
                errors.push(format!("{consumer} service {action}: {error:#}"));
            }
        }
    }
    ensure!(errors.is_empty(), "{}", errors.join("; "));
    Ok(())
}
