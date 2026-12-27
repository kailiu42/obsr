use std::collections::BTreeMap;

use anyhow::{Context as _, Result, anyhow, ensure};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    ARCH, Api, Evidence, Osc, PACKAGE, REPO, Tools, XML,
    build_writes::{Target, until},
    canonical_xml, mcp_text, observe_write,
};

const RESOURCE_READ: &str = "obsr_resource_read";
const RESOURCE_WRITE: &str = "obsr_resource_write";
const RESET_PROFILE: &str = "reset_build_resource_profile";
const INSTANCE_READ: &str = "obsr_instance_read";
const INSTANCE_WRITE: &str = "obsr_instance_write";
const JSON: &str = "application/json";
const OPTIONS: &str = "/ui-api/v1/resource-options";
const CONFIG_JSON: &str = "/ui-api/v1/configuration";
const CONFIG_XML: &str = "/configuration";
const ABSENT: &str = "\"0\"";

async fn direct_json(api: &Api<'_>, path: &str) -> Result<Value> {
    Ok(serde_json::from_slice(&api.get(path).await?.bytes)?)
}

async fn mcp_read(tools: &Tools<'_>, tool: &str, args: Value) -> Result<Value> {
    let mut reply = tools.call(tool, args).await?;
    let envelope = reply["structuredContent"].take();
    ensure!(
        envelope["truncated"] != true && envelope["next_cursor"].is_null(),
        "incomplete MCP readback"
    );
    Ok(envelope)
}

fn revision(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|tag| tag.len() > 2 && tag.starts_with('"') && tag.ends_with('"'))
        .context("missing strong MCP validator")
}

async fn policy(
    api: &Api<'_>,
    tools: &Tools<'_>,
    projects: [&str; 2],
    package: bool,
    requested: &Value,
    inherited: &Value,
    effective: &Value,
) -> Result<()> {
    let (read, write) = if package {
        ("get_package_resource_policy", "put_package_resource_policy")
    } else {
        ("get_project_resource_policy", "put_project_resource_policy")
    };
    let paths = projects.map(|project| {
        if package {
            format!("/ui-api/v1/projects/{project}/packages/{PACKAGE}/resource-policy")
        } else {
            format!("/ui-api/v1/projects/{project}/resource-policy")
        }
    });
    let mut selector = json!({"action": read, "project": projects[0]});
    if package {
        selector["package"] = json!(PACKAGE);
    }
    let before = mcp_read(tools, RESOURCE_READ, selector.clone()).await?;
    let before_tag = revision(&before["revision"])?;
    let direct_before = direct_json(api, &paths[1]).await?;
    ensure!(
        before["data"] == direct_json(api, &paths[0]).await?
            && before["data"] == direct_before
            && direct_before.get("policy") == Some(&Value::Null)
            && direct_before.get("project_policy") == Some(inherited),
        "resource policy twins do not start from the expected baseline"
    );

    let body = requested.to_string();
    let mut args = selector.clone();
    args["action"] = json!(write);
    args["if_match"] = json!(before_tag);
    args["body"] = json!(body);
    let receipt = tools.call(RESOURCE_WRITE, args).await?;
    ensure!(
        direct_json(api, &paths[1]).await? == direct_before,
        "MCP changed the direct resource-policy twin"
    );
    api.conditional(Method::PUT, &paths[1], &paths[1], Some((JSON, &body)))
        .await?;

    let after = mcp_read(tools, RESOURCE_READ, selector).await?;
    let after_tag = revision(&after["revision"])?;
    let mut mcp = direct_json(api, &paths[0]).await?;
    let mut direct = direct_json(api, &paths[1]).await?;
    let receipt = &receipt["structuredContent"];
    ensure!(
        after_tag != before_tag
            && receipt["revision"] == after_tag
            && receipt["data"] == mcp
            && after["data"] == mcp,
        "MCP resource policy receipt, validator or readback differs from BFF state"
    );
    for value in [&mut mcp, &mut direct] {
        let timestamp = value
            .as_object_mut()
            .context("invalid resource policy document")?
            .remove("updated_at");
        ensure!(
            timestamp
                .as_ref()
                .and_then(Value::as_str)
                .is_some_and(|time| !time.is_empty())
                && value["updated_by"]
                    .as_str()
                    .is_some_and(|actor| !actor.is_empty())
                && value.get("policy") == Some(requested)
                && value.get("project_policy") == Some(inherited)
                && value.get("effective") == Some(effective)
                && value["permissions"]["edit"] == true
                && value["permissions"]["admin_fields"] == true,
            "resource policy write did not install the expected overrides and effective policy"
        );
    }
    ensure!(mcp == direct, "resource policy twins differ");
    Ok(())
}

async fn capability_options(api: &Api<'_>, tools: &Tools<'_>) -> Result<BTreeMap<String, String>> {
    let direct = direct_json(api, OPTIONS).await?;
    let mut reply = mcp_read(
        tools,
        RESOURCE_READ,
        json!({"action": "get_resource_options"}),
    )
    .await?;
    let mut mcp = reply["data"].take();
    let versions = mcp
        .as_object_mut()
        .and_then(|options| options.remove("capability_versions"))
        .context("missing capability validators")?;
    let capabilities = direct["capabilities"]
        .as_array()
        .context("missing BFF capability registry")?;
    let entries = versions
        .as_object()
        .context("invalid capability validators")?;
    ensure!(
        mcp == direct && entries.len() == capabilities.len(),
        "MCP capability registry differs from BFF state"
    );
    capabilities
        .iter()
        .map(|label| {
            let name = label.as_str().context("invalid capability label")?;
            Ok((name.to_owned(), revision(&versions[name])?.to_owned()))
        })
        .collect()
}

async fn direct_capability(api: &Api<'_>, method: Method, path: &str) -> Result<()> {
    let status = api.request(method, path, None).await?.status();
    ensure!(
        status == StatusCode::NO_CONTENT,
        "BFF capability HTTP {status}"
    );
    Ok(())
}

async fn capabilities(
    api: &Api<'_>,
    tools: &Tools<'_>,
    evidence: &mut BTreeMap<String, Evidence>,
    errors: &mut Vec<String>,
) -> Result<()> {
    let id = Uuid::new_v4().simple();
    let names = [format!("obsr-diff-{id}-mcp"), format!("obsr-diff-{id}-bff")];
    let paths = names
        .each_ref()
        .map(|name| format!("/ui-api/v1/resource-capabilities/{name}"));
    let baseline = capability_options(api, tools).await?;
    ensure!(
        names.iter().all(|name| !baseline.contains_key(name)),
        "synthetic capability names already exist"
    );

    let create = "put_resource_capability";
    let mut expected = baseline.clone();
    let created = async {
        tools
            .call(
                RESOURCE_WRITE,
                json!({"action": create, "name": names[0], "if_match": ABSENT}),
            )
            .await?;
        let after = capability_options(api, tools).await?;
        expected.insert(
            names[0].clone(),
            after.get(&names[0]).context("MCP label absent")?.clone(),
        );
        ensure!(after == expected, "MCP registered a different capability");
        direct_capability(api, Method::PUT, &paths[1]).await?;
        let after = capability_options(api, tools).await?;
        expected.insert(
            names[1].clone(),
            after.get(&names[1]).context("BFF label absent")?.clone(),
        );
        ensure!(after == expected, "BFF registered a different capability");
        Ok(())
    }
    .await;
    if record(evidence, errors, RESOURCE_WRITE, create, created) {
        let delete = "delete_resource_capability";
        let deleted = async {
            let tag = expected
                .remove(&names[0])
                .context("MCP label has no validator")?;
            tools
                .call(
                    RESOURCE_WRITE,
                    json!({"action": delete, "name": names[0], "if_match": tag}),
                )
                .await?;
            ensure!(
                capability_options(api, tools).await? == expected,
                "MCP removal changed the wrong capability registry entries"
            );
            direct_capability(api, Method::DELETE, &paths[1]).await?;
            ensure!(
                capability_options(api, tools).await? == baseline,
                "BFF removal did not restore the capability registry"
            );
            Ok(())
        }
        .await;
        if record(evidence, errors, RESOURCE_WRITE, delete, deleted) {
            return Ok(());
        }
    }

    // Also clean up if a request applied but the write or readback was reported as failed.
    let first = direct_capability(api, Method::DELETE, &paths[0]).await;
    let second = direct_capability(api, Method::DELETE, &paths[1]).await;
    first.and(second).context("synthetic capability cleanup")?;
    ensure!(
        capability_options(api, tools).await? == baseline,
        "capability registry differs after cleanup"
    );
    Ok(())
}

#[derive(PartialEq, Eq)]
struct Configuration {
    json: Value,
    xml: String,
}

impl Configuration {
    async fn read(api: &Api<'_>) -> Result<Self> {
        Ok(Self {
            json: direct_json(api, CONFIG_JSON).await?,
            xml: canonical_xml(&api.get(CONFIG_XML).await?.bytes, &[])?,
        })
    }
}

async fn configuration(
    api: &Api<'_>,
    tools: &Tools<'_>,
    evidence: &mut BTreeMap<String, Evidence>,
    errors: &mut Vec<String>,
) -> Result<()> {
    // The Kind runner owns this instance. Patch only display text, never infrastructure settings.
    let baseline = Configuration::read(api).await?;
    let original = baseline.json["description"]
        .as_str()
        .context("missing original instance description")?;
    let restore_body = json!({"description": original}).to_string();
    let restore = async || {
        api.body(Method::PUT, CONFIG_JSON, Some((JSON, &restore_body)))
            .await?;
        ensure!(
            Configuration::read(api).await? == baseline,
            "restored instance configuration differs from the original"
        );
        Ok::<(), anyhow::Error>(())
    };
    let description = format!("OBSR differential {}", Uuid::new_v4().simple());
    let mut expected = baseline.json.clone();
    expected["description"] = json!(description);
    for (action, read, path, mime, body) in [
        (
            "put_configuration",
            "get_configuration",
            CONFIG_JSON,
            JSON,
            json!({"description": description}).to_string(),
        ),
        (
            "update_configuration",
            "configuration",
            CONFIG_XML,
            XML,
            format!("<configuration><description>{description}</description></configuration>"),
        ),
    ] {
        let selector = json!({"action": read});
        let before = mcp_read(tools, INSTANCE_READ, selector.clone()).await?;
        let tag = revision(&before["revision"])?;
        let applied = async {
            let receipt = tools
                .call(
                    INSTANCE_WRITE,
                    json!({"action": action, "if_match": tag, "body": body}),
                )
                .await?;
            let actual = Configuration::read(api).await?;
            let xml = roxmltree::Document::parse(&actual.xml)?;
            let after = mcp_read(tools, INSTANCE_READ, selector).await?;
            let after_tag = revision(&after["revision"])?;
            ensure!(
                actual.json == expected
                    && xml.root_element().has_tag_name("configuration")
                    && xml
                        .root_element()
                        .children()
                        .find(|node| node.has_tag_name("description"))
                        .and_then(|node| node.text())
                        == Some(description.as_str())
                    && after_tag != tag
                    && receipt["structuredContent"]["revision"] == after_tag,
                "instance write changed unexpected state or did not advance the validator"
            );
            if mime == XML {
                let data = &after["data"];
                let text = mcp_text(data).context("missing MCP configuration XML")?;
                ensure!(
                    data["byte_offset"].as_u64() == Some(0)
                        && data["total_bytes"].as_u64() == Some(text.len() as u64)
                        && canonical_xml(text.as_bytes(), &[])? == actual.xml,
                    "MCP XML configuration differs from authoritative state"
                );
            } else {
                ensure!(
                    after["data"] == actual.json,
                    "MCP JSON configuration differs from BFF state"
                );
            }
            restore().await?;
            // The legacy XML and browser JSON endpoints don't expose write validators.
            // Replay against the restored singleton so a direct no-op cannot match.
            api.body(Method::PUT, path, Some((mime, &body))).await?;
            ensure!(
                Configuration::read(api).await? == actual,
                "direct instance write has a different effect"
            );
            Ok(())
        }
        .await;
        // Never start another configuration edit if restoration cannot be verified.
        let restored = restore().await;
        let cleanup_ok = restored.is_ok();
        record(
            evidence,
            errors,
            INSTANCE_WRITE,
            action,
            applied.and(restored.context("instance configuration cleanup")),
        );
        ensure!(cleanup_ok, "instance configuration was not restored");
    }
    Ok(())
}

fn record(
    evidence: &mut BTreeMap<String, Evidence>,
    errors: &mut Vec<String>,
    tool: &str,
    action: &str,
    outcome: Result<()>,
) -> bool {
    let matched = outcome.is_ok();
    if let Err(error) = &outcome {
        errors.push(format!("{action}: {error:#}"));
    }
    observe_write(evidence, tool, action, outcome);
    matched
}

async fn learned_profile(api: &Api<'_>, path: &str) -> Result<Value> {
    until(|| async {
        let resources = direct_json(api, path).await?;
        let learned = resources["profile"]["sample_count"]
            .as_u64()
            .is_some_and(|count| count > 0);
        if !learned {
            return Ok(None);
        }
        ensure!(
            resources.get("current") == Some(&Value::Null)
                && resources["builds"].as_array().is_some_and(|builds| {
                    builds.iter().any(|build| {
                        build["outcome"] == "succeeded"
                            && build["job_id"].as_i64().is_some_and(|id| id > 0)
                    })
                }),
            "learned resource profile does not have completed RPM build telemetry"
        );
        Ok(Some(resources))
    })
    .await?
    .context("completed RPM build did not produce a learned resource profile")
}

pub(super) async fn run_profile(
    api: &Api<'_>,
    tools: &Tools<'_>,
    targets: [Target<'_>; 2],
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let result = async {
        let [mcp, direct] = targets.map(Target::resource_history);
        let (mut mcp_before, mut direct_before) =
            tokio::try_join!(learned_profile(api, &mcp), learned_profile(api, &direct))?;
        let receipt = tools
            .call(
                RESOURCE_WRITE,
                json!({
                    "action": RESET_PROFILE,
                    "project": targets[0].project, "package": targets[0].package,
                    "repository": REPO, "arch": ARCH,
                }),
            )
            .await?;
        ensure!(
            receipt["structuredContent"]["data"]["outcome"] == "committed",
            "MCP did not commit the resource profile reset"
        );
        mcp_before["profile"] = Value::Null;
        let (mcp_after, direct_after) =
            tokio::try_join!(direct_json(api, &mcp), direct_json(api, &direct))?;
        ensure!(
            mcp_after == mcp_before && direct_after == direct_before,
            "MCP did not remove only its learned profile while retaining both build histories"
        );

        let response = api
            .request(Method::DELETE, &format!("{direct}/profile"), None)
            .await?;
        ensure!(
            response.status() == StatusCode::NO_CONTENT,
            "BFF resource profile reset returned HTTP {}",
            response.status()
        );
        direct_before["profile"] = Value::Null;
        let (mcp_after, direct_after) =
            tokio::try_join!(direct_json(api, &mcp), direct_json(api, &direct))?;
        ensure!(
            mcp_after == mcp_before && direct_after == direct_before,
            "BFF did not remove only its learned profile while retaining both build histories"
        );
        Ok(())
    }
    .await;
    observe_write(
        evidence,
        RESOURCE_WRITE,
        RESET_PROFILE,
        result
            .as_ref()
            .map(|_| ())
            .map_err(|_| anyhow!("profile reset comparison failed")),
    );
    result.context(RESET_PROFILE)
}

pub(super) async fn run(
    api: &Api<'_>,
    tools: &Tools<'_>,
    projects: [&str; 2],
    _osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let mut errors = Vec::new();
    let project = json!({
        "isolation_policy": "vm", "worker_pool": null, "capabilities": [],
        "max_jobs": 4, "cap_cpu": 2000, "cap_memory": null, "cap_disk": null,
    });
    let package = json!({
        "isolation_policy": "kvm", "worker_pool": null, "capabilities": [],
        "max_jobs": 2, "cap_cpu": null, "cap_memory": 1073741824_u64, "cap_disk": null,
    });
    let mut effective = package.clone();
    effective["cap_cpu"] = project["cap_cpu"].clone();
    record(
        evidence,
        &mut errors,
        RESOURCE_WRITE,
        "put_project_resource_policy",
        policy(
            api,
            tools,
            projects,
            false,
            &project,
            &Value::Null,
            &project,
        )
        .await,
    );
    record(
        evidence,
        &mut errors,
        RESOURCE_WRITE,
        "put_package_resource_policy",
        policy(api, tools, projects, true, &package, &project, &effective).await,
    );
    if let Err(error) = capabilities(api, tools, evidence, &mut errors).await {
        errors.push(format!("resource capability fixture: {error:#}"));
    }
    if let Err(error) = configuration(api, tools, evidence, &mut errors).await {
        errors.push(format!("instance configuration fixture: {error:#}"));
    }
    ensure!(errors.is_empty(), "{}", errors.join("; "));
    Ok(())
}
