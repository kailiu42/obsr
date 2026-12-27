use std::collections::BTreeMap;

use anyhow::{Context as _, Result, ensure};
use reqwest::{Method, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{
    Api, Evidence, Oracle, Osc, Read, ReadDetail, Representation, Tools, Trace, assert_absent, key,
    mcp_text, project_body, reads, remove_project, rpc_read, web_json,
};

const TOOL: &str = "obsr_yocto_read";
const REVISION: u64 = 2;
const INITIAL_COMMENT: &str = "initial-read-fixture";
const HEAD_COMMENT: &str = "latest-read-fixture";

async fn seed<'a>(
    api: &Api<'_>,
    [composition, bitbake]: [&'a str; 2],
    owned: &mut Vec<&'a str>,
) -> Result<[String; 2]> {
    for (project, role) in [(composition, "composition"), (bitbake, "bitbake")] {
        assert_absent(api, &format!("/source/{project}/_meta")).await?;
        // Track even an ambiguous POST failure, but never delete a pre-existing project.
        owned.push(project);
        let mut body = project_body(project);
        body["repositories"] = json!([]);
        web_json(api, Method::POST, "/ui-api/v1/projects", &body)
            .await
            .with_context(|| format!("create {role} project"))?;
        let view = web_json(
            api,
            Method::PUT,
            &format!("/ui-api/v1/projects/{project}/yocto"),
            &json!({"role": role}),
        )
        .await
        .with_context(|| format!("install {role} role"))?;
        ensure!(
            serde_json::from_slice::<Value>(&view.bytes)? == json!({"role": role}),
            "direct API did not install the {role} role"
        );
    }

    // No SCM source, repositories or packages are needed to validate these references.
    let yaml = format!(
        "version: 1\nrelease: kirkstone\nbitbake: {{ project: {bitbake} }}\ndistro: poky\n\
         repositories: {{ standard: {{ machine: qemux86 }} }}\ntargets: [core-image-minimal]\n"
    );
    let source = format!("/source/{composition}/_yocto");
    api.body(
        Method::PUT,
        &format!("{source}?comment={INITIAL_COMMENT}"),
        Some(("text/plain", &yaml)),
    )
    .await
    .context("seed XML config revision")?;
    // Change the original bytes without changing the parsed inputs. A read
    // must return the stored head, not reserialized YAML or the initial revision.
    let head = format!("# latest differential read fixture\n{yaml}");
    let config = format!("/ui-api/v1/projects/{composition}/yocto/config");
    let body = json!({"content": head, "comment": HEAD_COMMENT}).to_string();
    api.conditional(
        Method::PUT,
        &config,
        &config,
        Some(("application/json", &body)),
    )
    .await
    .context("seed BFF config revision")?;
    Ok([head, yaml])
}

struct Expected<'a> {
    yaml: &'a str,
    document: Value,
    etag: String,
    hashes: [String; 2],
}

impl<'a> Expected<'a> {
    fn new(configs: [&'a str; 2]) -> Self {
        let yaml = configs[0];
        let hashes = configs
            .map(|config| crate::checksum::lowercase_hex(&Sha256::digest(config.as_bytes())));
        let sha = &hashes[0];
        Self {
            yaml,
            document: json!({"content": yaml, "rev": REVISION, "sha256": sha}),
            etag: format!("\"{REVISION}-{sha}\""),
            hashes,
        }
    }
}

async fn direct(
    api: &Api<'_>,
    path: &str,
    etag: Option<&str>,
    status: &mut Option<u16>,
) -> Result<Representation> {
    let response = api.request(Method::GET, path, None).await?;
    *status = Some(response.status().as_u16());
    ensure!(
        response.status() == StatusCode::OK,
        "direct config HTTP {}",
        response.status()
    );
    if let Some(etag) = etag {
        ensure!(
            response
                .headers()
                .get(header::ETAG)
                .and_then(|tag| tag.to_str().ok())
                == Some(etag),
            "direct config validator differs from the seeded revision"
        );
    }
    Api::representation(response).await
}

fn check_direct(before: &Representation, action: &str, expected: &Expected<'_>) -> Result<()> {
    let matches = match action {
        "get_config" => before.mime == "text/plain" && before.bytes == expected.yaml.as_bytes(),
        "config_history" => {
            let doc = roxmltree::Document::parse(std::str::from_utf8(&before.bytes)?)?;
            let root = doc.root_element();
            let mut revisions = root.children().filter(|node| node.is_element());
            matches!(before.mime.as_str(), "text/xml" | "application/xml")
                && root.has_tag_name("history")
                && root.attribute("next_before").is_none()
                && ["2", "1"]
                    .into_iter()
                    .zip(&expected.hashes)
                    .zip([HEAD_COMMENT, INITIAL_COMMENT])
                    .all(|((rev, hash), comment)| {
                        revisions.next().is_some_and(|entry| {
                            entry.has_tag_name("revision")
                                && entry.attribute("rev") == Some(rev)
                                && entry.attribute("sha256") == Some(hash.as_str())
                                && entry.children().any(|node| {
                                    node.has_tag_name("comment") && node.text() == Some(comment)
                                })
                        })
                    })
                && revisions.next().is_none()
        }
        _ => {
            before.mime == "application/json"
                && serde_json::from_slice::<Value>(&before.bytes)? == expected.document
        }
    };
    ensure!(matches, "direct response differs from the seeded fixture");
    Ok(())
}

fn compare_mcp(
    envelope: &Value,
    data: &Value,
    direct: &Representation,
    etag: Option<&str>,
    expected: &Expected<'_>,
) -> Result<()> {
    ensure!(
        etag.is_none_or(|tag| envelope["revision"].as_str() == Some(tag))
            && envelope["truncated"] == false
            && envelope.get("next_cursor").is_none(),
        "MCP config validator or page completeness differs"
    );
    let matches = if direct.mime == "application/json" {
        data == &expected.document
    } else {
        mcp_text(data).is_some_and(|text| text.as_bytes() == direct.bytes.as_slice())
            && data["byte_offset"] == 0
            && data["total_known"] == true
            && data["total_bytes"].as_u64() == Some(direct.bytes.len() as u64)
    };
    ensure!(matches, "MCP config body differs from the direct response");
    Ok(())
}

struct Observation<'a> {
    trace_log: &'a mut Vec<Trace>,
    detail: &'a mut ReadDetail,
    evidence: &'a mut Evidence,
}

async fn observe(
    api: &Api<'_>,
    tools: &Tools<'_>,
    operation: Read,
    project: &str,
    expected: &Expected<'_>,
    osc: Option<&Osc<'_>>,
    row: Observation<'_>,
) -> Result<()> {
    let oracle = Oracle {
        method: Method::GET,
        path: operation.target.replace("{project}", project),
        args: json!({"action": operation.action, "project": project}),
    };
    let etag = (operation.action != "config_history").then_some(expected.etag.as_str());
    row.evidence.comparison = "direct_failed";
    let before = direct(api, &oracle.path, etag, &mut row.detail.direct_http).await?;
    row.evidence.comparison = "invalid_oracle_setup";
    check_direct(&before, operation.action, expected)?;
    let reply = rpc_read(tools, operation, &oracle.args, row.trace_log, row.detail).await;
    if let (Some(osc), Some(status)) = (osc, row.evidence.osc.as_mut()) {
        for (index, python) in [false, true].into_iter().enumerate() {
            status[index] = osc.oracle(python, &oracle, &before).await.is_ok();
        }
    }
    // Re-read after every ingress attempt, including a rejected or lost reply.
    row.evidence.comparison = "read_state_unverified";
    let after = direct(api, &oracle.path, etag, &mut None)
        .await
        .context("verify post-ingress Yocto state")?;
    row.evidence.comparison = "read_changed_state";
    ensure!(
        before.mime == after.mime && before.bytes == after.bytes,
        "direct Yocto state changed across read-only ingress"
    );
    row.evidence.comparison = "mcp_failed";
    let reply = reply?;
    let data = reply.data()?;
    row.evidence.comparison = "different";
    compare_mcp(
        &reply.body["result"]["structuredContent"],
        data,
        &before,
        etag,
        expected,
    )?;
    row.evidence.comparison = "matched";
    Ok(())
}

pub(super) async fn run(
    api: &Api<'_>,
    tools: &Tools<'_>,
    base_project: &str,
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
    details: &mut BTreeMap<String, ReadDetail>,
    traces: &mut Vec<Trace>,
) -> Result<()> {
    let composition = format!("{base_project}-composition");
    let bitbake = format!("{base_project}-bitbake");
    let mut owned = Vec::new();
    let mut errors = Vec::new();
    match seed(api, [&composition, &bitbake], &mut owned).await {
        Ok(configs) => {
            let expected = Expected::new(configs.each_ref().map(String::as_str));
            for operation in reads().filter(|op| {
                op.tool == TOOL
                    && matches!(
                        op.action,
                        "get_config" | "get_yocto_config" | "config_history"
                    )
            }) {
                let name = key(operation.tool, operation.action);
                let mut detail = ReadDetail {
                    scope: Some(if operation.action == "config_history" {
                        "seeded_yocto_config_revision_history"
                    } else {
                        "seeded_yocto_config_head_and_validator"
                    }),
                    ..ReadDetail::default()
                };
                let mut observed = Evidence {
                    effect: "read",
                    comparison: "invalid_oracle_setup",
                    osc: evidence
                        .get(&name)
                        .and_then(|row| row.osc)
                        .map(|_| [false; 2]),
                    rust_osc: None,
                    sysrq_dispatch: None,
                };
                if let Err(error) = observe(
                    api,
                    tools,
                    operation,
                    &composition,
                    &expected,
                    osc,
                    Observation {
                        trace_log: traces,
                        detail: &mut detail,
                        evidence: &mut observed,
                    },
                )
                .await
                {
                    errors.push(format!("{name}: {error:#}"));
                }
                evidence.insert(name.clone(), observed);
                details.insert(name, detail);
            }
        }
        Err(error) => errors.push(format!("Yocto config read fixture setup: {error:#}")),
    }
    // Remove the composition first so its BitBake reference cannot block cleanup.
    for project in owned {
        if let Err(error) = remove_project(api, project).await {
            errors.push(format!(
                "Yocto config read fixture cleanup ({project}): {error:#}"
            ));
        }
    }
    ensure!(errors.is_empty(), "{}", errors.join("; "));
    Ok(())
}
