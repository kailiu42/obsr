use anyhow::{Context as _, Result, ensure};
use reqwest::Method;
use roxmltree::{Document, Node};
use serde::Deserialize;
use serde_json::{Value, json};

use super::super::{private_read, required};
use super::{ARCH, Api, REPO, Read, ReadDetail, Representation, Tools, Trace, rpc_read};

const STOCK_ADMIN_LOGIN: &str = "admin";

async fn direct(api: &Api<'_>, path: &str, detail: &mut ReadDetail) -> Result<Representation> {
    let response = api.request(Method::GET, path, None).await?;
    detail.direct_http = Some(response.status().as_u16());
    Api::representation(response).await
}

fn json_body(body: &Representation) -> Result<Value> {
    ensure!(body.mime == "application/json", "expected direct JSON");
    Ok(serde_json::from_slice(&body.bytes)?)
}

fn xml_body(body: &Representation) -> Result<Document<'_>> {
    ensure!(
        matches!(body.mime.as_str(), "application/xml" | "text/xml"),
        "expected direct XML"
    );
    Ok(Document::parse(std::str::from_utf8(&body.bytes)?)?)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalEvidence<'a> {
    fixture: &'a str,
    login: &'a str,
    // The private shell handoff uses text so JSON tools cannot round a bigint.
    subject_id: &'a str,
}

fn stock_subject_id(fixture: &str, evidence: &str) -> Result<i64> {
    let evidence: PrincipalEvidence<'_> =
        serde_json::from_str(evidence).context("invalid private principal evidence")?;
    ensure!(
        fixture.strip_prefix("obsr-mcp-").is_some_and(|nonce| {
            nonce.len() == 16
                && nonce
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        }) && evidence.fixture == fixture
            && evidence.login == STOCK_ADMIN_LOGIN,
        "principal evidence is not for this stock fixture administrator"
    );
    let id = evidence.subject_id.as_bytes();
    ensure!(
        matches!(id, [b'1'..=b'9', digits @ ..] if digits.iter().all(u8::is_ascii_digit)),
        "principal evidence lacks a canonical positive subject ID"
    );
    evidence
        .subject_id
        .parse()
        .context("principal evidence subject ID exceeds the bigint range")
}

fn principal(session: &Value, subject_id: i64) -> Result<Value> {
    let admin = session["user"]["is_admin"]
        .as_bool()
        .context("BFF session lacks administrator status")?;
    ensure!(
        session["user"]["login"] == STOCK_ADMIN_LOGIN && admin,
        "BFF session is not the stock administrator"
    );
    Ok(json!({"subject_id": subject_id, "admin": admin, "dev_allowed": false}))
}

fn resource_options(mut public: Value, mcp: &Value) -> Result<bool> {
    let options = public
        .as_object_mut()
        .context("invalid BFF resource options")?;
    let versions = mcp["capability_versions"]
        .as_object()
        .context("MCP resource options lack capability versions")?;
    let capabilities = options
        .get("capabilities")
        .and_then(Value::as_array)
        .context("BFF resource options lack capabilities")?;
    ensure!(
        versions.len() == capabilities.len()
            && capabilities.iter().all(|name| {
                name.as_str()
                    .and_then(|name| versions.get(name))
                    .and_then(Value::as_str)
                    .and_then(|tag| tag.strip_prefix('"')?.strip_suffix('"'))
                    .is_some_and(|tag| {
                        !tag.is_empty()
                            && tag.bytes().all(|byte| matches!(byte, b'!' | b'#'..=b'~'))
                    })
            })
            && options.get("worker_pools").is_some_and(|pools| {
                pools
                    .as_array()
                    .is_some_and(|pools| pools.iter().all(Value::is_string))
            }),
        "invalid MCP capability versions or BFF worker pools"
    );
    let empty = capabilities.is_empty();
    if empty {
        options.insert("capability_versions".into(), json!({}));
        ensure!(
            public == *mcp,
            "MCP resource options differ from the empty registry"
        );
    } else {
        ensure!(
            mcp.as_object()
                .is_some_and(|fields| fields.len() == options.len() + 1)
                && options
                    .iter()
                    .all(|(name, value)| mcp.get(name) == Some(value)),
            "MCP resource options differ from BFF options"
        );
    }
    // An empty public registry independently proves the map is empty. For
    // populated registries the opaque validators are not available through BFF.
    Ok(empty)
}

fn child_text<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.children()
        .find(|child| child.has_tag_name(name))
        .and_then(|child| child.text())
}

fn saved_buildinfo(
    history: &Document<'_>,
    resources: &Value,
    inputs: &Document<'_>,
    project: &str,
    package: &str,
) -> Result<Value> {
    let history = history.root_element();
    let mut jobs = history
        .children()
        .filter(|node| node.has_tag_name("jobhist"));
    let job = jobs
        .next()
        .context("public history lacks an imported build")?;
    let [attempt] = resources["builds"]
        .as_array()
        .context("BFF lacks build attempts")?
        .as_slice()
    else {
        anyhow::bail!("fixture must have exactly one recorded attempt");
    };
    let job_id = attempt["job_id"]
        .as_i64()
        .filter(|&id| id > 0)
        .context("invalid public job ID")?;
    let attempt_number = attempt["attempt"]
        .as_u64()
        .filter(|&number| number > 0 && u32::try_from(number).is_ok())
        .context("invalid public attempt number")?;
    let endtime: i64 = job
        .attribute("endtime")
        .context("missing completed attempt time")?
        .parse()?;
    let worker = job
        .attribute("workerid")
        .context("missing imported worker")?;
    ensure!(
        history.has_tag_name("jobhistlist")
            && jobs.next().is_none()
            && job.attribute("package") == Some(package)
            && job.attribute("code") == Some("succeeded")
            && resources.get("current") == Some(&Value::Null)
            && attempt["outcome"] == "succeeded"
            && attempt["worker_id"] == worker
            && attempt["finished_at"] == endtime,
        "public job history and telemetry do not identify one imported attempt"
    );

    let srcmd5 = job
        .attribute("srcmd5")
        .context("missing imported source checksum")?;
    let rev = job
        .attribute("rev")
        .context("missing imported source revision")?;
    let versrel = job
        .attribute("versrel")
        .context("missing imported version")?;
    let bcnt: i32 = job
        .attribute("bcnt")
        .context("missing imported build counter")?
        .parse()?;
    let input = inputs.root_element();
    ensure!(
        input.has_tag_name("buildinfo")
            && input.attribute("project") == Some(project)
            && input.attribute("repository") == Some(REPO)
            && input.attribute("package") == Some(package)
            && !input.children().any(|node| node.has_tag_name("error"))
            && child_text(input, "srcmd5") == Some(srcmd5)
            && child_text(input, "rev") == Some(rev)
            && child_text(input, "versrel") == Some(versrel),
        "public build inputs do not describe the imported fixture revision"
    );
    let arch = child_text(input, "arch").or_else(|| input.attribute("arch"));
    let recipe = child_text(input, "file").or_else(|| child_text(input, "specfile"));
    ensure!(
        arch == Some(ARCH) && recipe.is_some_and(|name| !name.is_empty()),
        "missing public architecture or recipe"
    );
    let debuginfo = match child_text(input, "debuginfo") {
        Some("1") => Some(true),
        // The public XML renders false even when the scheduler omits it from
        // saved inputs. The fixture has a native, unmodified scheduled build.
        None | Some("0") => None,
        Some(_) => anyhow::bail!("invalid public debuginfo flag"),
    };
    let buildtime = child_text(input, "buildtime")
        .map(str::parse::<u64>)
        .transpose()?;
    Ok(json!({
        "job_id": job_id,
        "attempt": attempt_number,
        "state": "done",
        "srcmd5": srcmd5,
        "rev": rev,
        "verifymd5": job.attribute("verifymd5"),
        "versrel": versrel,
        "bcnt": bcnt,
        "buildinfo": {
            "arch": arch,
            "hostarch": child_text(input, "hostarch"),
            "crossarch": child_text(input, "crossarch"),
            "recipe": recipe,
            "buildtime": buildtime,
            "debuginfo": debuginfo,
        },
    }))
}

async fn build_oracle(
    api: &Api<'_>,
    detail: &mut ReadDetail,
    project: &str,
    package: &str,
) -> Result<Value> {
    let build = format!("/build/{project}/{REPO}/{ARCH}");
    let resources = format!(
        "/ui-api/v1/projects/{project}/packages/{package}/repositories/{REPO}/{ARCH}/resources?limit=2"
    );
    let history = direct(
        api,
        &format!("{build}/_jobhistory?package={package}&limit=2"),
        detail,
    )
    .await?;
    let resources = direct(api, &resources, detail).await?;
    let inputs = direct(api, &format!("{build}/{package}/_buildinfo"), detail).await?;
    saved_buildinfo(
        &xml_body(&history)?,
        &json_body(&resources)?,
        &xml_body(&inputs)?,
        project,
        package,
    )
}

pub(super) async fn compare(
    api: &Api<'_>,
    tools: &Tools<'_>,
    operation: Read,
    traces: &mut Vec<Trace>,
    detail: &mut ReadDetail,
    build: Option<(&str, &str)>,
) -> &'static str {
    let mut args = json!({"action": operation.action});
    let expected = match operation.action {
        "current_principal" => {
            detail.scope = Some("stock_admin_session_and_owned_postgres_identity");
            let Ok(evidence) = private_read("current-principal.json") else {
                detail.reason = Some("missing_stock_principal_evidence");
                return "missing_read_fixture";
            };
            let Ok(subject_id) = required("OBSR_MCP_PROJECT")
                .and_then(|fixture| stock_subject_id(&fixture, &evidence))
            else {
                detail.reason = Some("invalid_stock_principal_evidence");
                return "invalid_oracle_setup";
            };
            direct(api, "/ui-api/v1/session", detail)
                .await
                .and_then(|body| principal(&json_body(&body)?, subject_id))
        }
        "get_resource_options" => {
            detail.scope = Some("bff_resource_registry");
            direct(api, "/ui-api/v1/resource-options", detail)
                .await
                .and_then(|body| json_body(&body))
        }
        "buildinfo_get" => {
            let Some((project, package)) = build else {
                detail.reason = Some("completed_build_with_imported_attempt");
                return "missing_read_fixture";
            };
            detail.scope = Some("single_imported_attempt_and_public_build_inputs");
            let expected = build_oracle(api, detail, project, package).await;
            let Ok(value) = &expected else {
                detail.reason = Some("saved_attempt_or_build_inputs_not_independently_identified");
                return "direct_failed";
            };
            args["project"] = json!(project);
            args["repository"] = json!(REPO);
            args["arch"] = json!(ARCH);
            args["package"] = json!(package);
            args["job_id"] = json!(value["job_id"].to_string());
            args["attempt"] = json!(value["attempt"].to_string());
            expected
        }
        _ => unreachable!("not a stock read override"),
    };
    let mcp = rpc_read(tools, operation, &args, traces, detail)
        .await
        .and_then(|mut reply| {
            reply.data()?;
            let envelope = &mut reply.body["result"]["structuredContent"];
            ensure!(
                envelope["truncated"] != true && envelope["next_cursor"].is_null(),
                "incomplete MCP stock read"
            );
            Ok(envelope["data"].take())
        });
    let (expected, mcp) = match (expected, mcp) {
        (Ok(expected), Ok(mcp)) => (expected, mcp),
        (Ok(_), Err(_)) => return "mcp_failed",
        (Err(_), Ok(_)) => return "direct_failed",
        (Err(_), Err(_)) => return "both_failed",
    };
    let reason = match operation.action {
        "get_resource_options" => match resource_options(expected, &mcp) {
            Ok(true) => return "matched",
            Ok(false) => "capability_versions_not_exposed_by_bff",
            Err(_) => return "different",
        },
        "buildinfo_get" | "current_principal" if expected == mcp => return "matched",
        _ => return "different",
    };
    detail.reason = Some(reason);
    "partial_projection"
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "obsr-mcp-0123456789abcdef";

    #[test]
    fn principal_projects_exact_bigint_and_requires_the_public_admin_session() -> Result<()> {
        let evidence = json!({
            "fixture": FIXTURE,
            "login": "admin",
            "subject_id": "9007199254740993",
        });
        let subject_id = stock_subject_id(FIXTURE, &evidence.to_string())?;
        let mut session = json!({"user": {"login": "admin", "is_admin": true}});
        let expected = principal(&session, subject_id)?;
        assert_eq!(
            expected,
            json!({"subject_id": 9007199254740993_i64, "admin": true, "dev_allowed": false})
        );
        session["user"]["is_admin"] = json!(false);
        assert!(principal(&session, subject_id).is_err());
        session["user"] = json!({"login": "other", "is_admin": true});
        assert!(principal(&session, subject_id).is_err());
        Ok(())
    }

    #[test]
    fn principal_rejects_invalid_ids_and_nonfixture_evidence() {
        let evidence = |fixture: &str, login: &str, id: Value| {
            json!({"fixture": fixture, "login": login, "subject_id": id}).to_string()
        };
        for id in [
            "",
            "0",
            "-1",
            "+1",
            "01",
            "1\n",
            "1.0",
            "9223372036854775808",
        ] {
            assert!(stock_subject_id(FIXTURE, &evidence(FIXTURE, "admin", json!(id))).is_err());
        }
        assert!(stock_subject_id(FIXTURE, &evidence(FIXTURE, "admin", json!(1))).is_err());
        assert!(stock_subject_id(FIXTURE, &evidence(FIXTURE, "alice", json!("1"))).is_err());
        assert!(
            stock_subject_id(
                FIXTURE,
                &evidence("obsr-mcp-fedcba9876543210", "admin", json!("1"))
            )
            .is_err()
        );
        assert!(
            stock_subject_id("production", &evidence("production", "admin", json!("1"))).is_err()
        );
    }

    #[test]
    fn resource_options_do_not_promote_unobservable_validators() -> Result<()> {
        let populated = json!({"capabilities": ["kvm"], "worker_pools": ["default"]});
        let mut mcp = json!({
            "capabilities": ["kvm"],
            "worker_pools": ["default"],
            "capability_versions": {"kvm": "\"opaque\""},
        });
        assert!(!resource_options(populated.clone(), &mcp)?);
        mcp["worker_pools"] = json!(["other"]);
        assert!(resource_options(populated, &mcp).is_err());

        let empty = json!({"capabilities": [], "worker_pools": ["default"]});
        let mut mcp = empty.clone();
        assert!(resource_options(empty.clone(), &mcp).is_err());
        mcp["capability_versions"] = json!({});
        assert!(resource_options(empty, &mcp)?);
        Ok(())
    }

    #[test]
    fn saved_attempt_requires_matching_public_history_and_source() -> Result<()> {
        let history = Document::parse(
            r#"<jobhistlist><jobhist package="pkg" code="succeeded" rev="3"
                 srcmd5="abcdef0123456789abcdef0123456789" versrel="2-1" bcnt="1"
                 endtime="42" workerid="worker-a"/></jobhistlist>"#,
        )?;
        let inputs = format!(
            r#"<buildinfo project="project" repository="{REPO}" package="pkg">
                 <arch>{ARCH}</arch><srcmd5>abcdef0123456789abcdef0123456789</srcmd5>
                 <rev>3</rev><versrel>2-1</versrel><bcnt>2</bcnt>
                 <file>pkg.spec</file><debuginfo>0</debuginfo>
               </buildinfo>"#
        );
        let mut resources = json!({
            "current": null,
            "builds": [{
                "job_id": 91, "attempt": 1, "outcome": "succeeded",
                "finished_at": 42, "worker_id": "worker-a",
            }],
        });
        let project = |inputs: &str, resources: &Value| {
            saved_buildinfo(
                &history,
                resources,
                &Document::parse(inputs)?,
                "project",
                "pkg",
            )
        };
        let saved = project(&inputs, &resources)?;
        assert_eq!(saved["job_id"], 91);
        // The advisory counter for a new build must not replace the imported counter.
        assert_eq!(saved["bcnt"], 1);
        assert!(project(&inputs.replace("<rev>3", "<rev>4"), &resources).is_err());
        resources["builds"][0]["finished_at"] = json!(43);
        assert!(project(&inputs, &resources).is_err());
        Ok(())
    }
}
