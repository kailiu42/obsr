use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail, ensure};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use super::{
    Api, Evidence, MAX_PAGES, Osc, Tools, assert_absent, observe_osc, observe_write,
    remove_project, web_json,
};

const WRITE: &str = "obsr_yocto_write";
const READ: &str = "obsr_yocto_read";
const PUT_CONFIG: &str = "put_config";
const DOMAINS: &str = "/ui-api/v1/yocto/domains";
const ABSENT: &str = "\"0\"";

struct Outcomes<'a> {
    evidence: &'a mut BTreeMap<String, Evidence>,
    errors: Vec<String>,
}

impl Outcomes<'_> {
    fn add(&mut self, label: &str, result: Result<()>) {
        if let Err(error) = result {
            self.errors.push(format!("{label}: {error:#}"));
        }
    }

    fn write(&mut self, action: &str, result: Result<()>) -> bool {
        let matched = result.is_ok();
        if let Err(error) = &result {
            self.errors.push(format!("{action}: {error:#}"));
        }
        observe_write(self.evidence, WRITE, action, result);
        matched
    }
}

fn role_path(project: &str) -> String {
    format!("/ui-api/v1/projects/{project}/yocto")
}

fn source_path(project: &str) -> String {
    format!("/source/{project}/_yocto")
}

async fn get_json(api: &Api<'_>, path: &str) -> Result<Value> {
    let response = api.get(path).await?;
    ensure!(response.mime == "application/json", "expected BFF JSON");
    Ok(serde_json::from_slice(&response.bytes)?)
}

async fn read_revision(tools: &Tools<'_>, action: &str, project: &str) -> Result<String> {
    let result = tools
        .call(READ, json!({"action": action, "project": project}))
        .await?;
    Ok(result["structuredContent"]["revision"]
        .as_str()
        .context("missing MCP Yocto revision")?
        .to_owned())
}

async fn xml_command(
    api: &Api<'_>,
    method: Method,
    path: &str,
    body: Option<(&str, &str)>,
) -> Result<()> {
    let result = api.body(method, path, body).await?;
    check_xml_success(&result.bytes)
}

fn check_xml_success(bytes: &[u8]) -> Result<()> {
    let doc = roxmltree::Document::parse(std::str::from_utf8(bytes)?)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("status") && root.attribute("code") == Some("ok"),
        "expected an OBS success status"
    );
    Ok(())
}

async fn role(
    api: &Api<'_>,
    tools: &Tools<'_>,
    [mcp, direct]: [&str; 2],
    action: &str,
    role: &str,
) -> Result<()> {
    for name in [mcp, direct] {
        ensure!(
            get_json(api, &role_path(name)).await? == json!({"role": null}),
            "role fixture was not empty"
        );
    }
    let if_match = read_revision(tools, "get_yocto_role", mcp).await?;
    let mut args = json!({"action": action, "project": mcp, "if_match": if_match});
    if action == "set_role" {
        args["role"] = json!(role);
        tools.call(WRITE, args).await?;
        xml_command(
            api,
            Method::POST,
            &format!("{}?cmd=setrole&role={role}", source_path(direct)),
            None,
        )
        .await?;
    } else {
        let body = json!({"role": role});
        args["body"] = json!(body.to_string());
        tools.call(WRITE, args).await?;
        web_json(api, Method::PUT, &role_path(direct), &body).await?;
    }
    for name in [mcp, direct] {
        ensure!(
            get_json(api, &role_path(name)).await? == json!({"role": role}),
            "requested Yocto role was not installed"
        );
    }
    Ok(())
}

fn domain_entry<'a>(registry: &'a Value, name: &str) -> Result<Option<&'a Value>> {
    Ok(registry
        .as_array()
        .context("expected a Yocto domain registry array")?
        .iter()
        .find(|entry| entry["name"] == name))
}

async fn domain_revision(tools: &Tools<'_>, name: &str) -> Result<String> {
    let mut args = json!({"action": "list_yocto_domains"});
    for _ in 0..MAX_PAGES {
        let result = tools.call(READ, args.clone()).await?;
        let page = &result["structuredContent"];
        if let Some(entry) = domain_entry(&page["data"], name)? {
            return Ok(entry["version"]
                .as_str()
                .context("missing MCP domain validator")?
                .to_owned());
        }
        let Some(cursor) = page["next_cursor"].as_str() else {
            bail!("synthetic domain missing from MCP registry");
        };
        args["cursor"] = json!(cursor);
    }
    bail!("MCP domain registry exceeded comparison page limit")
}

async fn direct_domain(
    api: &Api<'_>,
    method: Method,
    path: &str,
    body: Option<&str>,
    expected: StatusCode,
) -> Result<()> {
    let status = api
        .request(method, path, body.map(|body| ("application/json", body)))
        .await?
        .status();
    ensure!(
        status == expected,
        "BFF domain HTTP {status}, expected {expected}"
    );
    Ok(())
}

async fn check_domains(
    api: &Api<'_>,
    names: [&str; 2],
    parent: Option<&str>,
    quota: u64,
    active: u64,
) -> Result<()> {
    let registry = get_json(api, DOMAINS).await?;
    for name in names {
        let expected = json!({
            "name": name, "parent": parent, "quota_bytes": quota,
            "active_project_count": active, "archived_project_count": 0,
        });
        ensure!(
            domain_entry(&registry, name)? == Some(&expected),
            "unexpected persisted Yocto domain settings or project counts"
        );
    }
    Ok(())
}

async fn project_domain(
    api: &Api<'_>,
    tools: &Tools<'_>,
    [mcp, direct]: [&str; 2],
    names: [&str; 2],
    quota: u64,
) -> Result<()> {
    let action = "put_yocto_project_domain";
    for (domains, active) in [(names.map(Some), 1), ([None; 2], 0)] {
        let [mcp_domain, direct_domain] = domains;
        let if_match = read_revision(tools, "get_yocto_role", mcp).await?;
        tools
            .call(
                WRITE,
                json!({
                    "action": action, "project": mcp, "if_match": if_match,
                    "body": json!({"domain": mcp_domain}).to_string(),
                }),
            )
            .await?;
        web_json(
            api,
            Method::PUT,
            &format!("{}/domain", role_path(direct)),
            &json!({"domain": direct_domain}),
        )
        .await?;
        for (project, domain) in [(mcp, mcp_domain), (direct, direct_domain)] {
            let mut expected = json!({"role": "composition"});
            if let Some(domain) = domain {
                expected["domain"] = json!(domain);
            }
            ensure!(
                get_json(api, &role_path(project)).await? == expected,
                "project domain assignment or clearing was not persisted"
            );
        }
        check_domains(api, names, None, quota, active).await?;
    }
    Ok(())
}

async fn clear_fixture_domain(api: &Api<'_>, project: &str, domain: &str) -> Result<()> {
    let path = role_path(project);
    if get_json(api, &path).await?["domain"] == domain {
        web_json(
            api,
            Method::PUT,
            &format!("{path}/domain"),
            &json!({"domain": null}),
        )
        .await?;
        ensure!(
            get_json(api, &path).await?.get("domain").is_none(),
            "synthetic project domain cleanup did not persist"
        );
    }
    Ok(())
}

async fn domain_cycle(
    api: &Api<'_>,
    tools: &Tools<'_>,
    projects: Option<[&str; 2]>,
    prefix: &str,
    outcomes: &mut Outcomes<'_>,
) -> Result<()> {
    const INITIAL: u64 = 4096;
    const UPDATED: u64 = 8192;
    let parent = format!("{prefix}-parent");
    let mcp = format!("{prefix}-mcp");
    let direct = format!("{prefix}-bff");
    let names = [mcp.as_str(), direct.as_str()];
    let direct_path = format!("{DOMAINS}/{direct}");
    let baseline = get_json(api, DOMAINS).await?;
    for name in [&parent, &mcp, &direct] {
        ensure!(
            domain_entry(&baseline, name)?.is_none(),
            "synthetic domain already existed"
        );
    }

    let create = "create_yocto_domain";
    let created = outcomes.write(
        create,
        async {
            let body = json!({"name": mcp, "quota_bytes": INITIAL}).to_string();
            tools
                .call(WRITE, json!({"action": create, "body": body}))
                .await?;
            let body = json!({"name": direct, "quota_bytes": INITIAL}).to_string();
            direct_domain(api, Method::POST, DOMAINS, Some(&body), StatusCode::CREATED).await?;
            check_domains(api, names, None, INITIAL, 0).await
        }
        .await,
    );
    if created {
        if let Some(projects) = projects
            && !outcomes.write(
                "put_yocto_project_domain",
                project_domain(api, tools, projects, names, INITIAL).await,
            )
        {
            for (project, domain) in projects.into_iter().zip(names) {
                outcomes.add(
                    "project domain cleanup",
                    clear_fixture_domain(api, project, domain).await,
                );
            }
        }
        let update = "update_yocto_domain";
        outcomes.write(
            update,
            async {
                let body = json!({"name": parent}).to_string();
                direct_domain(api, Method::POST, DOMAINS, Some(&body), StatusCode::CREATED).await?;
                let if_match = domain_revision(tools, &mcp).await?;
                let body = json!({"parent": parent, "quota_bytes": UPDATED}).to_string();
                tools
                    .call(
                        WRITE,
                        json!({
                            "action": update, "name": mcp, "if_match": if_match, "body": body,
                        }),
                    )
                    .await?;
                direct_domain(
                    api,
                    Method::PUT,
                    &direct_path,
                    Some(&body),
                    StatusCode::NO_CONTENT,
                )
                .await?;
                check_domains(api, names, Some(&parent), UPDATED, 0).await
            }
            .await,
        );
        let delete = "delete_yocto_domain";
        outcomes.write(
            delete,
            async {
                let if_match = domain_revision(tools, &mcp).await?;
                tools
                    .call(
                        WRITE,
                        json!({"action": delete, "name": mcp, "if_match": if_match}),
                    )
                    .await?;
                direct_domain(
                    api,
                    Method::DELETE,
                    &direct_path,
                    None,
                    StatusCode::NO_CONTENT,
                )
                .await?;
                let registry = get_json(api, DOMAINS).await?;
                for name in names {
                    ensure!(
                        domain_entry(&registry, name)?.is_none(),
                        "deleted domain remains listed"
                    );
                }
                Ok(())
            }
            .await,
        );
    }

    // The parent can only be removed after both children. Check the registry
    // even after a failed write, since its response may have been lost.
    let registry = get_json(api, DOMAINS)
        .await
        .context("domain cleanup lookup")?;
    for name in [mcp.as_str(), direct.as_str(), parent.as_str()] {
        if domain_entry(&registry, name)?.is_some() {
            outcomes.add(
                "domain cleanup",
                direct_domain(
                    api,
                    Method::DELETE,
                    &format!("{DOMAINS}/{name}"),
                    None,
                    StatusCode::NO_CONTENT,
                )
                .await,
            );
        }
    }
    let registry = get_json(api, DOMAINS)
        .await
        .context("domain cleanup readback")?;
    for name in [&mcp, &direct, &parent] {
        ensure!(
            domain_entry(&registry, name)?.is_none(),
            "synthetic domain was not removed"
        );
    }
    Ok(())
}

struct ConfigEdit {
    yaml: String,
    comment: String,
    revision: u64,
}

impl ConfigEdit {
    fn new(bitbake: &str, revision: u64) -> Self {
        Self {
            yaml: format!(
                "# differential revision {revision}\nversion: 1\nrelease: kirkstone\n\
                 bitbake: {{ project: {bitbake} }}\ndistro: poky\n\
                 repositories: {{ standard: {{ machine: qemux86 }} }}\ntargets: [core-image-minimal]\n"
            ),
            comment: format!("differential-revision-{revision}"),
            revision,
        }
    }

    fn source(&self, project: &str) -> String {
        format!("{}?comment={}", source_path(project), self.comment)
    }

    async fn readback(&self, api: &Api<'_>, projects: &[&str]) -> Result<()> {
        let Self {
            yaml,
            comment,
            revision,
        } = self;
        let sha256 = crate::checksum::lowercase_hex(&Sha256::digest(yaml.as_bytes()));
        let document = json!({"content": yaml, "rev": revision, "sha256": sha256});
        let rev = revision.to_string();
        for project in projects {
            ensure!(
                get_json(api, &format!("{}/config", role_path(project))).await? == document,
                "BFF config readback differs from the intended revision"
            );
            let source = source_path(project);
            let raw = api.get(&source).await?;
            ensure!(
                raw.mime == "text/plain" && raw.bytes == yaml.as_bytes(),
                "source config readback did not preserve the submitted bytes"
            );
            let history = api.get(&format!("{source}/history")).await?;
            let doc = roxmltree::Document::parse(std::str::from_utf8(&history.bytes)?)?;
            let root = doc.root_element();
            let mut entries = root.children().filter(|node| node.is_element());
            let latest = entries
                .next()
                .context("missing XML config history revision")?;
            ensure!(
                root.has_tag_name("history")
                    && latest.has_tag_name("revision")
                    && latest.attribute("rev") == Some(rev.as_str())
                    && latest.attribute("sha256") == Some(sha256.as_str())
                    && latest.children().any(|node| {
                        node.has_tag_name("comment") && node.text() == Some(comment.as_str())
                    })
                    && entries.count() as u64 + 1 == *revision,
                "unexpected XML config history"
            );
        }
        Ok(())
    }
}

async fn config_edit(
    api: &Api<'_>,
    tools: &Tools<'_>,
    [mcp, direct]: [&str; 2],
    action: &str,
    config: &ConfigEdit,
) -> Result<()> {
    let direct_config = format!("{}/config", role_path(direct));
    let if_match = if config.revision == 1 {
        for project in [mcp, direct] {
            assert_absent(api, &format!("{}/config", role_path(project))).await?;
        }
        ABSENT.to_owned()
    } else {
        read_revision(tools, "get_yocto_config", mcp).await?
    };
    tools
        .call(
            WRITE,
            json!({
                "action": action, "project": mcp, "if_match": if_match,
                "body": config.yaml, "comment": config.comment,
            }),
        )
        .await?;
    if action == PUT_CONFIG {
        xml_command(
            api,
            Method::PUT,
            &config.source(direct),
            Some(("text/plain", &config.yaml)),
        )
        .await?;
    } else {
        let payload = json!({"content": config.yaml, "comment": config.comment}).to_string();
        api.conditional(
            Method::PUT,
            &direct_config,
            &direct_config,
            Some(("application/json", &payload)),
        )
        .await?;
    }
    config.readback(api, &[mcp, direct]).await
}

async fn create_fixture<'a>(
    api: &Api<'_>,
    project: &'a str,
    owned: &mut Vec<&'a str>,
) -> Result<()> {
    assert_absent(api, &format!("/source/{project}/_meta")).await?;
    owned.push(project);
    let mut body = super::project_body(project);
    body["repositories"] = json!([]);
    web_json(api, Method::POST, "/ui-api/v1/projects", &body).await?;
    Ok(())
}

async fn osc_config_edit(
    api: &Api<'_>,
    osc: &Osc<'_>,
    python: bool,
    project: &str,
    config: &ConfigEdit,
) -> Result<()> {
    web_json(
        api,
        Method::PUT,
        &role_path(project),
        &json!({"role": "composition"}),
    )
    .await?;
    assert_absent(api, &format!("{}/config", role_path(project))).await?;
    let reply = osc
        .command(
            python,
            &osc.cwd(python),
            &[
                "api",
                "-X",
                "PUT",
                "-a",
                "Content-Type",
                "text/plain",
                "-d",
                &config.yaml,
                &config.source(project),
            ],
        )
        .await?;
    check_xml_success(&reply)?;
    config.readback(api, &[project]).await
}

pub(super) async fn run(
    api: &Api<'_>,
    tools: &Tools<'_>,
    _projects: [&str; 2],
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let prefix = format!("obsr-diff-yocto-{}", Uuid::new_v4().simple());
    let composition = [
        format!("{prefix}-compose-mcp"),
        format!("{prefix}-compose-bff"),
    ];
    let bitbake = [
        format!("{prefix}-bitbake-mcp"),
        format!("{prefix}-bitbake-xml"),
    ];
    let osc_projects = [
        format!("{prefix}-compose-osc-rust"),
        format!("{prefix}-compose-osc-python"),
    ];
    let composition = composition.each_ref().map(String::as_str);
    let bitbake = bitbake.each_ref().map(String::as_str);
    let mut outcomes = Outcomes {
        evidence,
        errors: Vec::new(),
    };
    let mut owned = Vec::new();
    let setup = async {
        // Role installation requires no packages. Keep repository paths and
        // SCM sources empty too, so these projects cannot trigger fetch or planning.
        for project in composition.into_iter().chain(bitbake) {
            create_fixture(api, project, &mut owned).await?;
        }
        Ok(())
    }
    .await;
    let ready = setup.is_ok();
    outcomes.add("empty Yocto project fixtures", setup);

    let mut role_ready = false;
    if ready {
        role_ready = outcomes.write(
            "put_yocto_role",
            role(api, tools, composition, "put_yocto_role", "composition").await,
        );
        let bitbake_ready = outcomes.write(
            "set_role",
            role(api, tools, bitbake, "set_role", "bitbake").await,
        );
        if role_ready && bitbake_ready {
            // All twins reference the same local BitBake project, so their
            // original YAML and digests must agree byte-for-byte.
            let config = ConfigEdit::new(bitbake[0], 1);
            let initial = outcomes.write(
                PUT_CONFIG,
                config_edit(api, tools, composition, PUT_CONFIG, &config).await,
            );
            if let Some(osc) = osc {
                for (index, (python, project)) in
                    [false, true].into_iter().zip(&osc_projects).enumerate()
                {
                    let result = async {
                        create_fixture(api, project, &mut owned).await?;
                        osc_config_edit(api, osc, python, project, &config).await
                    }
                    .await;
                    observe_osc(outcomes.evidence, WRITE, PUT_CONFIG, index, result.is_ok());
                    outcomes.add(
                        if python {
                            "Python osc put_config"
                        } else {
                            "Rust osc put_config"
                        },
                        result,
                    );
                }
            }
            if initial {
                outcomes.write(
                    "put_yocto_config",
                    config_edit(
                        api,
                        tools,
                        composition,
                        "put_yocto_config",
                        &ConfigEdit::new(bitbake[0], 2),
                    )
                    .await,
                );
            }
        }
    }
    let domains = domain_cycle(
        api,
        tools,
        role_ready.then_some(composition),
        &prefix,
        &mut outcomes,
    )
    .await;
    outcomes.add("Yocto domain fixtures", domains);
    // Delete every composition before the BitBake projects it can reference.
    for bitbake_role in [false, true] {
        for &project in owned
            .iter()
            .filter(|project| bitbake.contains(project) == bitbake_role)
        {
            outcomes.add("Yocto project cleanup", remove_project(api, project).await);
        }
    }
    ensure!(outcomes.errors.is_empty(), "{}", outcomes.errors.join("; "));
    Ok(())
}
