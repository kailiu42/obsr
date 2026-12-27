use std::collections::BTreeMap;

use anyhow::{Context as _, Result, ensure};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{Api, Evidence, Osc, PACKAGE, Tools, confirmed, observe_write, same, web_json};

const ADMIN: &str = "obsr_scm_admin_write";
const SCM: &str = "obsr_scm_write";
const ORIGINS: &str = "/ui-api/v1/egress/origins";
const CREDENTIALS: &str = "/ui-api/v1/scm/credentials";
const DOMAINS: &str = "/ui-api/v1/yocto/domains";
const PORT: u16 = 443;
const PREFIX: &str = "/differential";

async fn registry(api: &Api<'_>, path: &str) -> Result<Vec<Value>> {
    let body = api.get(path).await?;
    serde_json::from_slice(&body.bytes).context("invalid SCM fixture registry")
}

fn origin<'a>(entries: &'a [Value], host: &str) -> Option<&'a Value> {
    entries
        .iter()
        .find(|entry| entry["host"] == host && entry["port"] == PORT)
}

fn named<'a>(entries: &'a [Value], name: &str) -> Option<&'a Value> {
    entries.iter().find(|entry| entry["name"] == name)
}

async fn write(
    api: &Api<'_>,
    method: Method,
    path: &str,
    body: Option<&str>,
    expected: &[StatusCode],
) -> Result<()> {
    let status = api
        .request(method, path, body.map(|body| ("application/json", body)))
        .await?
        .status();
    ensure!(
        expected.contains(&status),
        "SCM fixture write HTTP {status}"
    );
    Ok(())
}

fn origin_path(host: &str) -> String {
    format!("{ORIGINS}?host={host}&port={PORT}")
}

async fn no_origins(api: &Api<'_>, hosts: [&str; 2]) -> Result<()> {
    let entries = registry(api, ORIGINS).await?;
    ensure!(
        hosts.iter().all(|host| origin(&entries, host).is_none()),
        "synthetic origins are present in the allowlist"
    );
    Ok(())
}

async fn check_origins(api: &Api<'_>, [mcp, direct]: [&str; 2]) -> Result<()> {
    let entries = registry(api, ORIGINS).await?;
    let creator = |host| -> Result<&str> {
        let entry = origin(&entries, host).context("synthetic origin was not persisted")?;
        ensure!(
            entry["created_at"]
                .as_i64()
                .is_some_and(|timestamp| timestamp > 0),
            "synthetic origin lacks a creation time"
        );
        entry["created_by"]
            .as_str()
            .filter(|login| !login.is_empty())
            .context("synthetic origin lacks a creator")
    };
    ensure!(creator(mcp)? == creator(direct)?, "origin creators differ");
    Ok(())
}

async fn egress(
    api: &Api<'_>,
    tools: &Tools<'_>,
    hosts @ [mcp, direct]: [&str; 2],
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    no_origins(api, hosts).await?;
    let add = "add_egress_origin";
    let body = |host| json!({"host": host, "port": PORT}).to_string();
    observe_write(
        evidence,
        ADMIN,
        add,
        async {
            tools
                .call(ADMIN, json!({"action": add, "body": body(mcp)}))
                .await?;
            let entries = registry(api, ORIGINS).await?;
            ensure!(
                origin(&entries, mcp).is_some() && origin(&entries, direct).is_none(),
                "MCP add did not affect only its fixture origin"
            );
            write(
                api,
                Method::POST,
                ORIGINS,
                Some(&body(direct)),
                &[StatusCode::CREATED],
            )
            .await?;
            check_origins(api, hosts).await
        }
        .await,
    );
    let remove = "remove_egress_origin";
    observe_write(
        evidence,
        ADMIN,
        remove,
        async {
            check_origins(api, hosts).await?;
            tools
                .call(
                    ADMIN,
                    json!({"action": remove, "host": mcp, "port": PORT.to_string()}),
                )
                .await?;
            let entries = registry(api, ORIGINS).await?;
            ensure!(
                origin(&entries, mcp).is_none() && origin(&entries, direct).is_some(),
                "MCP removal did not affect only its fixture origin"
            );
            write(
                api,
                Method::DELETE,
                &origin_path(direct),
                None,
                &[StatusCode::NO_CONTENT],
            )
            .await?;
            no_origins(api, hosts).await
        }
        .await,
    );
    let mut cleanup = Ok(());
    for host in hosts {
        cleanup = cleanup.and(
            write(
                api,
                Method::DELETE,
                &origin_path(host),
                None,
                &[StatusCode::NO_CONTENT],
            )
            .await,
        );
    }
    cleanup.and(no_origins(api, hosts).await)
}

struct Credential<'a> {
    name: String,
    host: String,
    project: &'a str,
    domain: String,
}

impl Credential<'_> {
    fn registration(&self) -> Value {
        json!({"name": self.name, "host": self.host, "port": PORT, "path_prefix": PREFIX})
    }

    fn path(&self) -> String {
        format!("{CREDENTIALS}/{}", self.name)
    }
}

#[derive(Clone, Copy)]
enum Grant {
    Project,
    Domain,
}

impl Grant {
    fn action(self, add: bool) -> &'static str {
        match (self, add) {
            (Self::Project, true) => "grant_project_scm_credential",
            (Self::Project, false) => "revoke_project_scm_credential",
            (Self::Domain, true) => "grant_domain_scm_credential",
            (Self::Domain, false) => "revoke_domain_scm_credential",
        }
    }

    fn mcp_args(self, credential: &Credential<'_>, add: bool) -> Value {
        let action = self.action(add);
        let name = &credential.name;
        match self {
            Self::Project => json!({"action": action, "name": name, "project": credential.project}),
            Self::Domain => json!({"action": action, "name": name, "domain": credential.domain}),
        }
    }

    fn path(self, credential: &Credential<'_>) -> String {
        let (kind, target) = match self {
            Self::Project => ("projects", credential.project),
            Self::Domain => ("domains", credential.domain.as_str()),
        };
        format!("{}/grants/{kind}/{target}", credential.path())
    }
}

async fn check_credentials(
    api: &Api<'_>,
    fixtures: &[Credential<'_>; 2],
    grants: [(bool, bool); 2],
) -> Result<()> {
    let entries = registry(api, CREDENTIALS).await?;
    for (fixture, (project, domain)) in fixtures.iter().zip(grants) {
        let observed = named(&entries, &fixture.name).context("credential scope not persisted")?;
        let mut expected = fixture.registration();
        expected["project_grants"] = json!(project.then_some(fixture.project).as_slice());
        expected["domain_grants"] = json!(domain.then_some(fixture.domain.as_str()).as_slice());
        ensure!(
            observed == &expected,
            "credential scope or persisted project/domain grants differ"
        );
    }
    Ok(())
}

async fn credentials(
    api: &Api<'_>,
    tools: &Tools<'_>,
    fixtures @ [mcp, direct]: &[Credential<'_>; 2],
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let entries = registry(api, CREDENTIALS).await?;
    let domains = registry(api, DOMAINS).await?;
    for fixture in fixtures {
        ensure!(
            named(&entries, &fixture.name).is_none() && named(&domains, &fixture.domain).is_none(),
            "synthetic credential or domain already exists"
        );
    }

    let register = "register_scm_credential";
    observe_write(
        evidence,
        ADMIN,
        register,
        async {
            tools
                .call(
                    ADMIN,
                    json!({"action": register, "body": mcp.registration().to_string()}),
                )
                .await?;
            write(
                api,
                Method::POST,
                CREDENTIALS,
                Some(&direct.registration().to_string()),
                &[StatusCode::CREATED],
            )
            .await?;
            check_credentials(api, fixtures, [(false, false); 2]).await
        }
        .await,
    );

    // Exercise the project cycle independently of domain fixture provisioning.
    let mut domains_ready = Ok(());
    for (grant, add, before, after) in [
        (Grant::Project, true, (false, false), (true, false)),
        (Grant::Project, false, (true, false), (false, false)),
        (Grant::Domain, true, (false, false), (false, true)),
        (Grant::Domain, false, (false, true), (false, false)),
    ] {
        if matches!(grant, Grant::Domain) && add {
            domains_ready = async {
                for fixture in fixtures {
                    write(
                        api,
                        Method::POST,
                        DOMAINS,
                        Some(&json!({"name": fixture.domain}).to_string()),
                        &[StatusCode::CREATED],
                    )
                    .await?;
                }
                Ok(())
            }
            .await;
        }
        observe_write(
            evidence,
            ADMIN,
            grant.action(add),
            async {
                check_credentials(api, fixtures, [before; 2]).await?;
                tools.call(ADMIN, grant.mcp_args(mcp, add)).await?;
                check_credentials(api, fixtures, [after, before]).await?;
                write(
                    api,
                    if add { Method::PUT } else { Method::DELETE },
                    &grant.path(direct),
                    None,
                    &[StatusCode::NO_CONTENT],
                )
                .await?;
                check_credentials(api, fixtures, [after; 2]).await
            }
            .await,
        );
    }

    let delete = "delete_scm_credential";
    observe_write(
        evidence,
        ADMIN,
        delete,
        async {
            check_credentials(api, fixtures, [(false, false); 2]).await?;
            confirmed(tools, ADMIN, json!({"action": delete, "name": mcp.name})).await?;
            let entries = registry(api, CREDENTIALS).await?;
            ensure!(
                named(&entries, &mcp.name).is_none() && named(&entries, &direct.name).is_some(),
                "MCP deletion did not affect only its fixture credential"
            );
            write(
                api,
                Method::DELETE,
                &direct.path(),
                None,
                &[StatusCode::NO_CONTENT],
            )
            .await?;
            let entries = registry(api, CREDENTIALS).await?;
            ensure!(
                fixtures
                    .iter()
                    .all(|fixture| named(&entries, &fixture.name).is_none()),
                "deleted synthetic credential remains registered"
            );
            Ok(())
        }
        .await,
    );
    let mut cleanup = Ok(());
    for fixture in fixtures {
        for path in [fixture.path(), format!("{DOMAINS}/{}", fixture.domain)] {
            cleanup = cleanup.and(
                write(
                    api,
                    Method::DELETE,
                    &path,
                    None,
                    &[StatusCode::NO_CONTENT, StatusCode::NOT_FOUND],
                )
                .await,
            );
        }
    }
    let entries = registry(api, CREDENTIALS).await?;
    let domains = registry(api, DOMAINS).await?;
    ensure!(
        fixtures.iter().all(|fixture| {
            named(&entries, &fixture.name).is_none() && named(&domains, &fixture.domain).is_none()
        }),
        "credential or domain survived fixture cleanup"
    );
    cleanup.and(domains_ready)
}

async fn registration(api: &Api<'_>, path: &str, url: Option<&str>) -> Result<()> {
    let reply: Value = serde_json::from_slice(&api.get(path).await?.bytes)?;
    let source = reply.get("source").context("missing direct SCM status")?;
    ensure!(
        match url {
            Some(url) => source["url"] == url,
            None => source.is_null(),
        },
        "direct SCM status differs from the requested registration"
    );
    Ok(())
}

async fn scmsync(
    api: &Api<'_>,
    tools: &Tools<'_>,
    projects: [&str; 2],
    host: &str,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    // A changed registration may queue a job, but the SCM proxy requires an
    // exact allowed origin. Never authorize this separate reserved DNS name,
    // supply a credential, or invoke an explicit sync.
    ensure!(
        origin(&registry(api, ORIGINS).await?, host).is_none(),
        "SCM registration fixture is already allowed for egress"
    );
    let url = format!("https://{host}{PREFIX}/fixture.git#main");
    for (scope, package) in [("package", Some(PACKAGE)), ("project", None)] {
        let action = format!("put_{scope}_scmsync");
        let paths = projects.map(|project| match package {
            Some(package) => format!("/ui-api/v1/projects/{project}/packages/{package}/scmsync"),
            None => format!("/ui-api/v1/projects/{project}/scmsync"),
        });
        let meta = projects.map(|project| match package {
            Some(package) => format!("/source/{project}/{package}/_meta"),
            None => format!("/source/{project}/_meta"),
        });
        for path in &paths {
            registration(api, path, None).await?;
        }
        let before = [api.get(&meta[0]).await?, api.get(&meta[1]).await?];
        let body = json!({"url": url});
        let mut args = json!({
            "action": action, "project": projects[0],
            "if_match": "\"0\"", "body": body.to_string(),
        });
        if let Some(package) = package {
            args["package"] = json!(package);
        }
        observe_write(
            evidence,
            SCM,
            &action,
            async {
                tools.call(SCM, args).await?;
                registration(api, &paths[0], Some(&url)).await?;
                registration(api, &paths[1], None).await?;
                web_json(api, Method::PUT, &paths[1], &body).await?;
                for (path, meta_path) in paths.iter().zip(&meta) {
                    registration(api, path, Some(&url)).await?;
                    let current = api.get(meta_path).await?;
                    let doc = roxmltree::Document::parse(std::str::from_utf8(&current.bytes)?)?;
                    let mut links = doc
                        .root_element()
                        .children()
                        .filter(|node| node.has_tag_name("scmsync"));
                    ensure!(
                        links.next().and_then(|node| node.text()) == Some(url.as_str())
                            && links.next().is_none(),
                        "legacy metadata lacks the unique registered SCM URL"
                    );
                }
                Ok(())
            }
            .await,
        );
        let mut cleanup = Ok(());
        for ((path, meta), before) in paths.iter().zip(&meta).zip(&before) {
            cleanup = cleanup.and(
                async {
                    web_json(api, Method::PUT, path, &json!({"url": null})).await?;
                    registration(api, path, None).await?;
                    same(before, &api.get(meta).await?)
                }
                .await,
            );
        }
        cleanup?;
    }
    Ok(())
}

pub(super) async fn run(
    api: &Api<'_>,
    tools: &Tools<'_>,
    projects: [&str; 2],
    _osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let ids = projects.map(|project| {
        let hash = Sha256::digest(project.as_bytes());
        crate::checksum::lowercase_hex(&hash[..12])
    });
    let hosts = ids.each_ref().map(|id| format!("obsr-egress-{id}.invalid"));
    let fixtures = std::array::from_fn(|index| Credential {
        name: format!("obsr-scm-{}", ids[index]),
        host: format!("obsr-credential-{}.invalid", ids[index]),
        project: projects[index],
        domain: format!("obsr-scm-grant-{}", ids[index]),
    });
    let egress = egress(api, tools, hosts.each_ref().map(String::as_str), evidence).await;
    let credentials = credentials(api, tools, &fixtures, evidence).await;
    let host = format!("obsr-scmsync-{}.invalid", ids[0]);
    let scmsync = scmsync(api, tools, projects, &host, evidence).await;
    egress.and(credentials).and(scmsync)
}
