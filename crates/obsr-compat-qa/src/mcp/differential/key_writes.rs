use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, anyhow, ensure};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    Api, Evidence, Osc, Tools, assert_absent, confirmed, observe_osc, observe_write,
    remove_project, web_json,
};

const TOOL: &str = "obsr_key_write";
const SHORT_DAYS: u32 = 2;
const EXTENDED_DAYS: u32 = 900;
const SECONDS_PER_DAY: u64 = 86_400;
const CLOCK_TOLERANCE: u64 = 120;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    Project,
    Ancestor,
}

#[derive(Deserialize)]
struct PublicKey {
    fingerprint: String,
    algorithm: String,
    expires_at: u64,
    source: Source,
    source_project: String,
}

impl PublicKey {
    fn same_identity(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
            && self.algorithm == other.algorithm
            && self.source_project == other.source_project
    }
}

fn public_path(project: &str) -> String {
    format!("/source/{project}/_pubkey")
}

fn web_path(project: &str) -> String {
    format!("/ui-api/v1/projects/{project}/key")
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

async fn public_key(api: &Api<'_>, project: &str) -> Result<PublicKey> {
    #[derive(Deserialize)]
    struct KeyResponse {
        key: PublicKey,
    }

    let body = api.get(&web_path(project)).await?;
    let KeyResponse { key } = serde_json::from_slice(&body.bytes)
        .map_err(|_| anyhow!("effective project key lacks public metadata"))?;
    let own = key.source == Source::Project;
    ensure!(
        (key.source_project == project) == own
            && !key.fingerprint.is_empty()
            && !key.algorithm.is_empty()
            && key.expires_at > now()?,
        "inconsistent effective key ownership, identity, or expiry"
    );
    let public = api
        .request(Method::GET, &public_path(project), None)
        .await?;
    let expected = if own {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    };
    ensure!(
        public.status() == expected,
        "legacy project public-key presence disagrees with effective key ownership"
    );
    Ok(key)
}

fn inherited(key: &PublicKey, ancestor: &PublicKey) -> Result<()> {
    ensure!(
        key.source == Source::Ancestor
            && key.same_identity(ancestor)
            && key.expires_at == ancestor.expires_at,
        "project did not inherit the unchanged fixture ancestor key"
    );
    Ok(())
}

fn requested_expiry(key: &PublicKey, days: u32) -> Result<()> {
    let expected = now()? + u64::from(days) * SECONDS_PER_DAY;
    ensure!(
        key.expires_at.abs_diff(expected) <= CLOCK_TOLERANCE,
        "key expiry did not reflect the requested duration"
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum Action {
    Create,
    Extend,
    Delete,
    WebCreate,
    WebExtend,
    WebDelete,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Create => "create_key",
            Self::Extend => "extend_key",
            Self::Delete => "delete_pubkey",
            Self::WebCreate | Self::WebExtend => "change_project_key",
            Self::WebDelete => "delete_project_key",
        }
    }

    fn web_body(self) -> Option<Value> {
        match self {
            Self::WebCreate => Some(json!({"action": "create"})),
            Self::WebExtend => Some(json!({"action": "extend", "days": EXTENDED_DAYS})),
            _ => None,
        }
    }

    async fn mcp(self, tools: &Tools<'_>, project: &str) -> Result<()> {
        let mut args = json!({"action": self.name(), "project": project});
        if let Some(body) = self.web_body() {
            args["body"] = json!(body.to_string());
        }
        if matches!(self, Self::Extend) {
            tools.call(TOOL, args).await?;
            Ok(())
        } else {
            confirmed(tools, TOOL, args).await
        }
    }

    async fn direct(self, api: &Api<'_>, project: &str) -> Result<()> {
        match self {
            Self::Create | Self::Extend => {
                let command = if matches!(self, Self::Create) {
                    "createkey"
                } else {
                    "extendkey"
                };
                api.body(
                    Method::POST,
                    &format!("/source/{project}?cmd={command}"),
                    None,
                )
                .await?;
            }
            Self::Delete => {
                api.body(Method::DELETE, &public_path(project), None)
                    .await?;
            }
            Self::WebCreate | Self::WebExtend => {
                let body = self.web_body().context("missing web key edit")?;
                web_json(api, Method::POST, &web_path(project), &body).await?;
            }
            Self::WebDelete => {
                api.body(Method::DELETE, &web_path(project), None).await?;
            }
        }
        Ok(())
    }

    fn check(self, before: &PublicKey, after: &PublicKey, ancestor: &PublicKey) -> Result<()> {
        match self {
            Self::Create | Self::WebCreate => {
                ensure!(
                    after.source == Source::Project && after.fingerprint != before.fingerprint,
                    "creation did not install a new project-owned key"
                );
            }
            Self::Extend | Self::WebExtend => {
                ensure!(
                    before.source == Source::Project
                        && after.source == Source::Project
                        && after.same_identity(before)
                        && after.expires_at > before.expires_at,
                    "extension did not advance expiry of the same project key"
                );
                if matches!(self, Self::WebExtend) {
                    requested_expiry(after, EXTENDED_DAYS)?;
                }
            }
            Self::Delete | Self::WebDelete => {
                ensure!(
                    before.source == Source::Project,
                    "deletion fixture had no own key"
                );
                inherited(after, ancestor)?;
            }
        }
        Ok(())
    }
}

async fn shorten(api: &Api<'_>, project: &str, before: &PublicKey) -> Result<PublicKey> {
    // The default duration is also used by creation. Seed a shorter expiry
    // so the default signkey extension is observable without a clock delay.
    api.body(
        Method::POST,
        &format!("/source/{project}?cmd=extendkey&days={SHORT_DAYS}"),
        None,
    )
    .await?;
    let after = public_key(api, project).await?;
    ensure!(
        before.source == Source::Project
            && after.source == Source::Project
            && after.same_identity(before)
            && after.expires_at < before.expires_at,
        "could not prepare the short-lived key for the default extension"
    );
    requested_expiry(&after, SHORT_DAYS)?;
    Ok(after)
}

async fn compare(
    api: &Api<'_>,
    tools: &Tools<'_>,
    [mcp, direct]: [&str; 2],
    [before_mcp, before_direct]: [&PublicKey; 2],
    ancestor: &PublicKey,
    action: Action,
) -> Result<[PublicKey; 2]> {
    action.mcp(tools, mcp).await?;
    action.direct(api, direct).await?;
    let after_mcp = public_key(api, mcp).await?;
    let after_direct = public_key(api, direct).await?;
    action.check(before_mcp, &after_mcp, ancestor)?;
    action.check(before_direct, &after_direct, ancestor)?;
    // Compare only stable metadata across independently generated keys.
    // Fingerprints are used above only to track identity within each fixture.
    ensure!(
        after_mcp.algorithm == after_direct.algorithm
            && after_mcp.expires_at.abs_diff(after_direct.expires_at) <= CLOCK_TOLERANCE,
        "twin project keys differ in algorithm or expiry"
    );
    Ok([after_mcp, after_direct])
}

async fn create_project(api: &Api<'_>, project: &str) -> Result<()> {
    web_json(
        api,
        Method::POST,
        "/ui-api/v1/projects",
        &json!({
            "name": project,
            "title": "Differential keys",
            "description": "Disposable key fixture",
            "repositories": [],
        }),
    )
    .await?;
    Ok(())
}

async fn exercise_twins(
    api: &Api<'_>,
    tools: &Tools<'_>,
    projects: [&str; 2],
    ancestor: &PublicKey,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    for project in projects {
        create_project(api, project).await?;
    }
    let mut keys = [
        public_key(api, projects[0]).await?,
        public_key(api, projects[1]).await?,
    ];
    for observed in &keys {
        inherited(observed, ancestor)?;
    }
    for action in [
        Action::Create,
        Action::Extend,
        Action::Delete,
        Action::WebCreate,
        Action::WebDelete,
    ] {
        let result = async {
            if matches!(action, Action::Extend) {
                for (project, key) in projects.into_iter().zip(&mut keys) {
                    *key = shorten(api, project, key).await?;
                }
            }
            keys = compare(api, tools, projects, keys.each_ref(), ancestor, action).await?;
            // The web edit accepts both create and extend bodies under one action.
            if matches!(action, Action::WebCreate) {
                keys = compare(
                    api,
                    tools,
                    projects,
                    keys.each_ref(),
                    ancestor,
                    Action::WebExtend,
                )
                .await?;
            }
            Ok::<_, anyhow::Error>(())
        }
        .await
        .with_context(|| action.name());
        observe_write(
            evidence,
            TOOL,
            action.name(),
            result
                .as_ref()
                .map(|_| ())
                .map_err(|_| anyhow!("key comparison failed")),
        );
        result?;
    }
    Ok(())
}

async fn exercise_osc(
    api: &Api<'_>,
    osc: &Osc<'_>,
    project: &str,
    ancestor: &PublicKey,
    index: usize,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let python = index == 1;
    let cwd = osc.cwd(python);
    create_project(api, project).await?;
    let mut before = public_key(api, project).await?;
    inherited(&before, ancestor)?;
    for (action, flag) in [
        (Action::Create, "--create"),
        (Action::Extend, "--extend"),
        (Action::Delete, "--delete"),
    ] {
        if matches!(action, Action::Extend) {
            before = shorten(api, project, &before).await?;
        }
        osc.command(python, &cwd, &["signkey", flag, project])
            .await
            .with_context(|| format!("osc {}", action.name()))?;
        let after = public_key(api, project).await?;
        action.check(&before, &after, ancestor)?;
        observe_osc(evidence, TOOL, action.name(), index, true);
        before = after;
    }
    Ok(())
}

async fn cleanup(api: &Api<'_>, project: &str) -> Result<()> {
    #[derive(Deserialize)]
    struct Permissions {
        delete: bool,
    }

    #[derive(Deserialize)]
    struct KeyResponse {
        permissions: Permissions,
    }

    let retire = async {
        let response = api.request(Method::GET, &web_path(project), None).await?;
        if response.status() != StatusCode::NOT_FOUND {
            let response = Api::representation(response).await?;
            let view: KeyResponse = serde_json::from_slice(&response.bytes)?;
            // When the instance enforces keys, the fixture root's sole key
            // cannot be retired independently of project removal.
            if view.permissions.delete {
                Action::WebDelete.direct(api, project).await?;
            }
        }
        Ok(())
    }
    .await;
    retire.and(remove_project(api, project).await)
}

pub(super) async fn run(
    api: &Api<'_>,
    tools: &Tools<'_>,
    projects: [&str; 2],
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    // An isolated keyed parent makes retirement legal even on instances
    // that enforce project keys, without changing instance-wide settings.
    let root = format!("{}-keys", projects[1]);
    let mcp = format!("{root}:mcp");
    let direct = format!("{root}:direct");
    let consumers = osc.map(|_| [format!("{root}:rust"), format!("{root}:python")]);
    let children = [&mcp, &direct]
        .into_iter()
        .chain(consumers.iter().flatten());
    for project in children.clone().chain([&root]) {
        assert_absent(api, &format!("/source/{project}/_meta")).await?;
    }

    let mut outcome = async {
        create_project(api, &root).await?;
        Action::Create.direct(api, &root).await?;
        let ancestor = public_key(api, &root).await?;
        ensure!(
            ancestor.source == Source::Project,
            "fixture ancestor lacks its own key"
        );
        let mut comparisons =
            exercise_twins(api, tools, [&mcp, &direct], &ancestor, evidence).await;
        if let Some((osc, consumers)) = osc.zip(consumers.as_ref()) {
            for (index, project) in consumers.iter().enumerate() {
                let observed = exercise_osc(api, osc, project, &ancestor, index, evidence).await;
                comparisons = comparisons.and(observed);
            }
        }
        comparisons
    }
    .await;
    for project in children.chain([&root]) {
        outcome = outcome.and(cleanup(api, project).await);
    }
    outcome
}
