use std::collections::BTreeMap;

use anyhow::{Context as _, Result, ensure};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use super::{
    Api, Evidence, Osc, PACKAGE, Representation, SOURCE, Tools, assert_absent, assert_source,
    canonical_xml, confirmed, create_direct, direct_commit, mcp_revision, observe_write,
    project_body, remove_project, same, web_json,
};

const TOOL: &str = "obsr_project_write";
const COMMENT: &str = "differential-fixture";

#[derive(Clone, Copy)]
enum Scope {
    Project,
    Package,
}

impl Scope {
    fn source(self, project: &str) -> String {
        match self {
            Self::Project => format!("/source/{project}"),
            Self::Package => format!("/source/{project}/{PACKAGE}"),
        }
    }

    fn meta(self, project: &str) -> String {
        format!("{}/_meta", self.source(project))
    }

    fn command(self, project: &str, command: &str) -> String {
        format!("{}?cmd={command}&comment={COMMENT}", self.source(project))
    }

    fn action(self, command: &str) -> String {
        let object = match self {
            Self::Project => "project",
            Self::Package => "package",
        };
        format!("{command}_{object}")
    }

    fn arguments(self, project: &str, action: &str) -> Value {
        let mut args = json!({"action": action, "project": project, "comment": COMMENT});
        if matches!(self, Self::Package) {
            args["package"] = json!(PACKAGE);
        }
        args
    }

    fn name_mask(self) -> &'static str {
        match self {
            Self::Project => "/project/@name",
            Self::Package => "/package/@project",
        }
    }
}

fn locked(meta: &Representation) -> Result<bool> {
    let doc = roxmltree::Document::parse(std::str::from_utf8(&meta.bytes)?)?;
    Ok(doc
        .root_element()
        .children()
        .filter(|node| node.has_tag_name("lock"))
        .flat_map(|node| node.children())
        .any(|node| node.has_tag_name("enable") && node.attributes().len() == 0))
}

async fn lock_cycle(
    api: &Api<'_>,
    tools: &Tools<'_>,
    [mcp, direct]: [&str; 2],
    scope: Scope,
    evidence: &mut BTreeMap<String, Evidence>,
) {
    let lock = scope.action("lock");
    let unlock = scope.action("unlock");
    let mcp_path = scope.meta(mcp);
    let direct_path = scope.meta(direct);
    let before = async {
        let before = [api.get(&mcp_path).await?, api.get(&direct_path).await?];
        for meta in &before {
            ensure!(!locked(meta)?, "lock fixture was already locked");
        }
        Ok::<_, anyhow::Error>(before)
    }
    .await;
    let [mcp_before, direct_before] = match before {
        Ok(before) => before,
        Err(error) => {
            observe_write(evidence, TOOL, &lock, Err(error));
            return;
        }
    };

    let mcp_lock = tools.call(TOOL, scope.arguments(mcp, &lock)).await;
    let direct_lock = api
        .body(Method::POST, &scope.command(direct, "lock"), None)
        .await;
    // Capture both locked states before attempting either unlock. Even if one
    // lock failed, try to undo an applied lock on the other twin.
    let mcp_locked = api.get(&mcp_path).await;
    let direct_locked = api.get(&direct_path).await;
    observe_write(
        evidence,
        TOOL,
        &lock,
        (|| {
            mcp_lock?;
            direct_lock?;
            let mcp_locked = mcp_locked
                .as_ref()
                .ok()
                .context("missing MCP lock readback")?;
            let direct_locked = direct_locked
                .as_ref()
                .ok()
                .context("missing direct lock readback")?;
            ensure!(
                locked(mcp_locked)? && locked(direct_locked)?,
                "lock flag was not installed"
            );
            let mask = [scope.name_mask()];
            ensure!(
                canonical_xml(&mcp_locked.bytes, &mask)?
                    == canonical_xml(&direct_locked.bytes, &mask)?,
                "locked twin metadata differs"
            );
            Ok(())
        })(),
    );

    let mcp_unlock = tools.call(TOOL, scope.arguments(mcp, &unlock)).await;
    let direct_unlock = api
        .body(Method::POST, &scope.command(direct, "unlock"), None)
        .await;
    observe_write(
        evidence,
        TOOL,
        &unlock,
        async {
            mcp_unlock?;
            direct_unlock?;
            ensure!(
                locked(&mcp_locked?)? && locked(&direct_locked?)?,
                "unlock did not start from locked metadata"
            );
            same(&mcp_before, &api.get(&mcp_path).await?)?;
            same(&direct_before, &api.get(&direct_path).await?)
        }
        .await,
    );
}

async fn assert_archived(api: &Api<'_>, project: &str, scope: Scope) -> Result<()> {
    assert_absent(api, &scope.meta(project)).await?;
    let (path, name) = match scope {
        Scope::Project => ("/source?deleted=1".to_owned(), project),
        Scope::Package => (format!("/source/{project}?deleted=1"), PACKAGE),
    };
    let listing = api.get(&path).await?;
    let doc = roxmltree::Document::parse(std::str::from_utf8(&listing.bytes)?)?;
    ensure!(
        doc.root_element().has_tag_name("directory")
            && doc
                .root_element()
                .children()
                .any(|node| { node.has_tag_name("entry") && node.attribute("name") == Some(name) }),
        "deleted object is missing from the archive listing"
    );
    Ok(())
}

async fn archive(
    api: &Api<'_>,
    project: &str,
    scope: Scope,
) -> Result<(Representation, Option<Representation>)> {
    let target = api.get(&scope.meta(project)).await?;
    let package = if matches!(scope, Scope::Project) {
        Some(api.get(&Scope::Package.meta(project)).await?)
    } else {
        None
    };
    assert_source(api, project, SOURCE, "1").await?;
    api.body(Method::DELETE, &scope.source(project), None)
        .await?;
    assert_archived(api, project, scope).await?;
    if package.is_some() {
        assert_absent(api, &Scope::Package.meta(project)).await?;
    }
    Ok((target, package))
}

async fn undelete_twins(
    api: &Api<'_>,
    tools: &Tools<'_>,
    [mcp, direct]: [&str; 2],
    scope: Scope,
) -> Result<()> {
    let mcp_before = archive(api, mcp, scope).await?;
    let direct_before = archive(api, direct, scope).await?;
    let action = scope.action("undelete");
    let mcp_restore = tools.call(TOOL, scope.arguments(mcp, &action)).await;
    let direct_restore = api
        .body(Method::POST, &scope.command(direct, "undelete"), None)
        .await;
    mcp_restore?;
    direct_restore?;
    for (project, (target, package)) in [(mcp, mcp_before), (direct, direct_before)] {
        same(&target, &api.get(&scope.meta(project)).await?)?;
        if let Some(package) = package {
            same(&package, &api.get(&Scope::Package.meta(project)).await?)?;
        }
        assert_source(api, project, SOURCE, "1").await?;
    }
    Ok(())
}

async fn delete_empty(api: &Api<'_>, tools: &Tools<'_>, [mcp, direct]: [&str; 2]) -> Result<()> {
    let mcp_result = async {
        let revision = mcp_revision(tools, mcp, false, "get_project_meta").await?;
        confirmed(
            tools,
            TOOL,
            json!({"action": "delete_empty_project", "project": mcp, "if_match": revision}),
        )
        .await
    }
    .await;
    let direct_result = api
        .body(
            Method::POST,
            &format!("/source/{direct}?cmd=deleteifempty"),
            None,
        )
        .await;
    mcp_result?;
    direct_result?;
    for project in [mcp, direct] {
        assert_archived(api, project, Scope::Project).await?;
    }
    Ok(())
}

async fn cleanup_project(api: &Api<'_>, project: &str) -> Result<()> {
    let scope = Scope::Project;
    let current = api.request(Method::GET, &scope.meta(project), None).await?;
    if current.status() == StatusCode::NOT_FOUND {
        return Ok(());
    }
    if locked(&Api::representation(current).await?)? {
        api.body(Method::POST, &scope.command(project, "unlock"), None)
            .await?;
    }
    remove_project(api, project).await
}

pub(super) async fn run(
    api: &Api<'_>,
    tools: &Tools<'_>,
    projects: [&str; 2],
    _osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    // None of these source command selectors has a typed osc consumer in
    // operations.json. Generic osc api transport is not a mapped oracle.
    let packages = projects.map(|name| format!("{name}-pkg-life"));
    let parents = projects.map(|name| format!("{name}-prj-life"));
    let empty = projects.map(|name| format!("{name}-empty"));
    let owned = || packages.iter().chain(&parents).chain(&empty);
    for project in owned() {
        assert_absent(api, &Scope::Project.meta(project)).await?;
    }
    let mut probes = Ok(());
    for (scope, fixtures) in [(Scope::Package, &packages), (Scope::Project, &parents)] {
        let pair = fixtures.each_ref().map(String::as_str);
        let result = async {
            for project in pair {
                create_direct(api, project).await?;
                direct_commit(api, project, 0, SOURCE).await?;
            }
            lock_cycle(api, tools, pair, scope, evidence).await;
            observe_write(
                evidence,
                TOOL,
                &scope.action("undelete"),
                undelete_twins(api, tools, pair, scope).await,
            );
            Ok(())
        }
        .await;
        probes = probes.and(result);
    }

    let empty_pair = empty.each_ref().map(String::as_str);
    let empty_result = async {
        for project in empty_pair {
            web_json(
                api,
                Method::POST,
                "/ui-api/v1/projects",
                &project_body(project),
            )
            .await?;
        }
        observe_write(
            evidence,
            TOOL,
            "delete_empty_project",
            delete_empty(api, tools, empty_pair).await,
        );
        Ok(())
    }
    .await;

    let mut cleanup = Ok(());
    for project in owned() {
        cleanup = cleanup.and(
            cleanup_project(api, project)
                .await
                .with_context(|| format!("project write fixture cleanup: {project}")),
        );
    }
    cleanup.and(probes).and(empty_result)
}
