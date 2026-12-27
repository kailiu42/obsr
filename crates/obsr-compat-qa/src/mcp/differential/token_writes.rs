use std::{collections::BTreeMap, env, process::Stdio, str, time::Duration};

use anyhow::{Context as _, Result, anyhow, ensure};
use reqwest::{Method, StatusCode, header};
use roxmltree::Document;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _},
    process::Command,
    time::timeout,
};
use uuid::Uuid;

use super::{
    ARCH, Api, Evidence, Osc, PACKAGE, REPO, Tools,
    build_writes::{Target, rebuilt},
    observe_osc, observe_rust_osc, observe_write,
};
use crate::token::ERROR_CODE;

const TOOL: &str = "obsr_token_write";
const CREATE: &str = "create_token";
const EDIT: &str = "edit_token";
const REVOKE: &str = "revoke_token";
const TRIGGER: &str = "trigger";
const OWNER: &str = "admin";
const TOKENS: &str = "/person/admin/token";
const OPERATION: &str = "rebuild";
const INITIAL: &str = "Differential token";
const UPDATED: &str = "Differential token edited";
const EDIT_BODY: &str = r#"<token description="Differential token edited" enabled="false"/>"#;
const XML: &str = "application/xml";

// Token payloads never reach the generic representation comparator or diagnostic output.
fn token_xml(bytes: &[u8]) -> Result<Document<'_>> {
    let text = str::from_utf8(bytes).map_err(|_| anyhow!("non-UTF-8 token response"))?;
    Document::parse(text).map_err(|_| anyhow!("invalid token response XML"))
}

fn require_private(response: &reqwest::Response, status: StatusCode) -> Result<()> {
    ensure!(
        response.status() == status
            && response
                .headers()
                .get(header::CACHE_CONTROL)
                .is_some_and(|value| value == "no-store"),
        "token handoff or issuance returned an unexpected status or cache policy"
    );
    Ok(())
}

fn check_secret(secret: &str) -> Result<()> {
    ensure!(
        (16..=255).contains(&secret.len())
            && secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')),
        "invalid operation token credential"
    );
    Ok(())
}

fn handoff(preview: &Value, purpose: &str) -> Result<Uuid> {
    let data = &preview["structuredContent"]["data"];
    let handoff = &data["handoff"];
    let id = handoff["id"]
        .as_str()
        .and_then(|id| Uuid::parse_str(id).ok())
        .context("missing or invalid token handoff ID")?;
    ensure!(
        data["outcome"] == "pending_authorization"
            && handoff["purpose"] == purpose
            && handoff["client_path"] == format!("/obsr/v1/handoffs/{id}"),
        "MCP did not return the expected token handoff"
    );
    Ok(id)
}

fn no_credential(value: &Value, secret: &str) -> Result<()> {
    ensure!(
        !value.to_string().contains(secret),
        "token handoff exposed the operation credential outside trusted issuance"
    );
    Ok(())
}

enum TokenState {
    Fresh,
    Edited,
    Triggered,
}

struct FixtureToken<'a> {
    project: &'a str,
    package: &'a str,
    id: Option<i64>,
}

impl<'a> FixtureToken<'a> {
    fn new(project: &'a str, package: &'a str) -> Self {
        Self {
            project,
            package,
            id: None,
        }
    }

    fn create_path(&self, api: &Api<'_>) -> Result<String> {
        let mut url = api.client.url(TOKENS)?;
        url.query_pairs_mut().extend_pairs([
            ("cmd", "create"),
            ("operation", OPERATION),
            ("project", self.project),
            ("package", self.package),
            ("description", INITIAL),
        ]);
        let query = url.query().context("token create query missing")?;
        Ok(format!("{TOKENS}?{query}"))
    }

    fn id(&self) -> Result<i64> {
        self.id.context("fixture token was not created")
    }

    fn path(&self) -> Result<String> {
        Ok(format!("{TOKENS}/{}", self.id()?))
    }

    fn remember_id(&mut self, id: Option<i64>) -> Result<i64> {
        let id = id
            .filter(|id| *id > 0)
            .context("invalid fixture token ID")?;
        self.id = Some(id);
        Ok(id)
    }

    fn read_created_xml<T>(
        &mut self,
        bytes: &[u8],
        credential: impl FnOnce(&str) -> T,
    ) -> Result<T> {
        let doc = token_xml(bytes)?;
        let root = doc.root_element();
        ensure!(
            root.has_tag_name("status") && root.attribute("code") == Some("ok"),
            "token creation did not return a success status"
        );
        let field = |name| {
            root.children()
                .find(|node| node.has_tag_name("data") && node.attribute("name") == Some(name))
                .and_then(|node| node.text())
        };
        self.remember_id(field("id").and_then(|id| id.parse().ok()))?;
        let secret = field("token").context("creation response omitted token credential")?;
        check_secret(secret)?;
        Ok(credential(secret))
    }

    async fn create_mcp(&mut self, api: &Api<'_>, tools: &Tools<'_>) -> Result<String> {
        let mut args = json!({
            "action": CREATE, "login": OWNER, "operation": OPERATION,
            "description": INITIAL, "project": self.project, "package": self.package,
        });
        let preview = tools.call(TOOL, args.clone()).await?;
        let id = handoff(&preview, "token_create")?;
        let path = format!("/obsr/v1/handoffs/{id}");
        let response = api.request(Method::GET, &path, None).await?;
        require_private(&response, StatusCode::OK)?;
        let view: Value = response
            .json()
            .await
            .map_err(|_| anyhow!("invalid trusted token handoff preview"))?;
        let summary = &view["summary"];
        ensure!(
            view["id"] == id.to_string()
                && view["purpose"] == "token_create"
                && summary["login"] == OWNER
                && summary["operation"] == OPERATION
                && summary["parameters"]["project"] == self.project
                && summary["parameters"]["package"] == self.package
                && summary["parameters"]["description"] == INITIAL,
            "trusted token handoff does not identify the requested fixture"
        );
        let response = api
            .request(Method::POST, &format!("{path}/token"), None)
            .await?;
        let private = require_private(&response, StatusCode::OK);
        let mut issued: Value = response
            .json()
            .await
            .map_err(|_| anyhow!("invalid trusted token issuance receipt"))?;
        let token_id = self.remember_id(issued["id"].as_i64())?;
        private?;
        let Value::String(secret) = issued["token"].take() else {
            return Err(anyhow!("trusted issuance omitted the operation credential"));
        };
        check_secret(&secret)?;

        args["handoff_id"] = json!(id.to_string());
        let receipt = tools.call(TOOL, args).await?;
        let data = &receipt["structuredContent"]["data"];
        ensure!(
            data["outcome"] == "committed"
                && data["id"] == token_id
                && data["login"] == OWNER
                && data["operation"] == OPERATION
                && data["description"] == INITIAL
                && data["enabled"] == true,
            "MCP creation receipt differs from trusted token issuance"
        );
        for value in [&preview, &view, &receipt] {
            no_credential(value, &secret)?;
        }
        Ok(secret)
    }

    async fn create_direct<T>(
        &mut self,
        api: &Api<'_>,
        credential: impl FnOnce(&str) -> T,
    ) -> Result<T> {
        let response = api
            .request(Method::POST, &self.create_path(api)?, None)
            .await?;
        let private = require_private(&response, StatusCode::OK);
        let body = Api::representation(response).await?;
        let result = self.read_created_xml(&body.bytes, credential)?;
        private?;
        Ok(result)
    }

    async fn readback(&self, api: &Api<'_>, state: Option<TokenState>) -> Result<()> {
        let id = self.id()?;
        // Read as the owner, not via the MCP token directory, which is redacted.
        let body = api.get(TOKENS).await?;
        let doc = token_xml(&body.bytes)?;
        let root = doc.root_element();
        ensure!(
            root.has_tag_name("directory")
                && root
                    .attribute("count")
                    .and_then(|n| n.parse::<usize>().ok())
                    == Some(
                        root.children()
                            .filter(|node| node.has_tag_name("entry"))
                            .count()
                    ),
            "invalid authoritative token directory"
        );
        let mut entries = root.children().filter(|node| {
            node.has_tag_name("entry")
                && node.attribute("id").and_then(|id| id.parse::<i64>().ok()) == Some(id)
        });
        let Some(state) = state else {
            ensure!(
                entries.next().is_none(),
                "revoked fixture token is still listed"
            );
            return Ok(());
        };
        let (description, enabled) = match state {
            TokenState::Fresh | TokenState::Triggered => (INITIAL, "true"),
            TokenState::Edited => (UPDATED, "false"),
        };
        let triggered = matches!(state, TokenState::Triggered);
        let entry = entries
            .next()
            .context("fixture token absent from owner list")?;
        ensure!(
            entries.next().is_none()
                && entry.attribute("kind") == Some(OPERATION)
                && entry.attribute("description") == Some(description)
                && entry.attribute("enabled") == Some(enabled)
                && entry.attribute("project") == Some(self.project)
                && entry.attribute("package") == Some(self.package)
                && entry.attribute("string") == Some("********")
                && entry
                    .attribute("triggered_at")
                    .is_some_and(|time| time.is_empty() != triggered),
            "authoritative token metadata differs from requested fixture state"
        );
        Ok(())
    }

    async fn authorize_trigger(
        &self,
        api: &Api<'_>,
        tools: &Tools<'_>,
        secret: &str,
    ) -> Result<Value> {
        let mut args = json!({
            "action": TRIGGER, "id": self.id()?.to_string(), "project": self.project,
            "package": self.package, "repository": REPO, "arch": ARCH,
        });
        let preview = tools.call(TOOL, args.clone()).await?;
        no_credential(&preview, secret)?;
        let id = handoff(&preview, TRIGGER)?;
        let path = format!("/obsr/v1/handoffs/{id}");
        let response = api.request(Method::GET, &path, None).await?;
        require_private(&response, StatusCode::OK)?;
        let view: Value = response
            .json()
            .await
            .map_err(|_| anyhow!("invalid trusted trigger handoff preview"))?;
        no_credential(&view, secret)?;
        let summary = &view["summary"];
        ensure!(
            view["id"] == id.to_string()
                && view["purpose"] == TRIGGER
                && summary["operation"] == OPERATION
                && summary["target"]["project"] == self.project
                && summary["target"]["package"] == self.package
                && summary["parameters"]["repository"] == REPO
                && summary["parameters"]["arch"] == ARCH,
            "trusted trigger handoff does not identify the requested build target"
        );
        #[derive(Serialize)]
        struct Credential<'a> {
            token: &'a str,
        }
        let response = api
            .builder(Method::POST, &format!("{path}/credential"), None)
            .await?
            .json(&Credential { token: secret })
            .send()
            .await
            .map_err(|_| anyhow!("trusted trigger authorization request failed"))?;
        require_private(&response, StatusCode::NO_CONTENT)?;
        args["handoff_id"] = json!(id.to_string());
        Ok(args)
    }

    async fn trigger_direct(&self, api: &Api<'_>, secret: &str) -> Result<()> {
        let mut url = api.client.url("/trigger/rebuild")?;
        url.query_pairs_mut().extend_pairs([
            ("project", self.project),
            ("package", self.package),
            ("repository", REPO),
            ("arch", ARCH),
        ]);
        let mut authorization = header::HeaderValue::from_str(&format!("Token {secret}"))
            .map_err(|_| anyhow!("invalid operation credential header"))?;
        authorization.set_sensitive(true);
        let response = api
            .client
            .http()
            .post(url)
            .header(header::AUTHORIZATION, authorization)
            .send()
            .await
            .map_err(|_| anyhow!("public operation trigger request failed"))?;
        ensure!(
            response.status() == StatusCode::OK,
            "public trigger did not succeed"
        );
        let body = Api::representation(response).await?;
        ensure!(
            !String::from_utf8_lossy(&body.bytes).contains(secret),
            "public trigger exposed the operation credential"
        );
        let doc = token_xml(&body.bytes)?;
        let root = doc.root_element();
        ensure!(
            root.has_tag_name("status") && root.attribute("code") == Some("ok"),
            "public trigger did not return a success status"
        );
        Ok(())
    }

    async fn trigger_osc(&self, osc: &Osc<'_>, secret: &str) -> Result<()> {
        let executable = env::var_os("OBSR_MCP_OSC").unwrap_or_else(|| "obsr-osc".into());
        let mut child = Command::new(executable)
            .kill_on_drop(true)
            .arg("--config")
            .arg(osc.private.path().join("rust.oscrc"))
            .args([
                "token",
                "--trigger-stdin",
                self.project,
                self.package,
                "--repo",
                REPO,
                "--arch",
                ARCH,
            ])
            .current_dir(osc.cwd(false))
            .env("LC_ALL", "C")
            .env("XDG_STATE_HOME", osc.private.path())
            .env_remove("OSC_ACCESS_TOKEN")
            .env_remove("OSC_OIDC_CLIENT_SECRET")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| anyhow!("cannot start native osc token trigger"))?;
        let mut stdin = child.stdin.take().context("missing osc stdin pipe")?;
        let stdout = child.stdout.take().context("missing osc stdout pipe")?;
        let stderr = child.stderr.take().context("missing osc stderr pipe")?;
        timeout(Duration::from_secs(30), async {
            // EOF terminates the credential; no other stdin input is needed.
            stdin
                .write_all(secret.as_bytes())
                .await
                .map_err(|_| anyhow!("could not write the osc credential pipe"))?;
            drop(stdin);
            let (status, (), ()) = tokio::try_join!(
                async {
                    child
                        .wait()
                        .await
                        .map_err(|_| anyhow!("could not wait for native osc token trigger"))
                },
                check_osc_output(stdout, secret),
                check_osc_output(stderr, secret),
            )?;
            ensure!(
                status.success(),
                "native osc token trigger exited with {status}"
            );
            Ok(())
        })
        .await
        .map_err(|_| anyhow!("native osc token trigger timed out"))?
    }

    async fn revoke_direct(&self, api: &Api<'_>) -> Result<()> {
        let response = api.request(Method::DELETE, &self.path()?, None).await?;
        ensure!(
            response.status() == StatusCode::OK,
            "direct token revocation did not succeed"
        );
        Ok(())
    }

    async fn revoked(&self, api: &Api<'_>) -> Result<()> {
        self.readback(api, None).await?;
        // Absence alone would also pass if listing merely hid this token.
        let response = api
            .request(Method::PUT, &self.path()?, Some((XML, EDIT_BODY)))
            .await?;
        ensure!(
            response.status() == StatusCode::FORBIDDEN
                && response
                    .headers()
                    .get(ERROR_CODE)
                    .is_some_and(|code| code == "invalid_token"),
            "revoked token was not rejected by owner management"
        );
        Ok(())
    }

    async fn cleanup(&self, api: &Api<'_>) -> Result<()> {
        if self.id.is_some() && self.readback(api, None).await.is_err() {
            self.revoke_direct(api).await?;
            self.readback(api, None).await?;
        }
        Ok(())
    }
}

async fn check_osc_output(mut stream: impl AsyncRead + Unpin, secret: &str) -> Result<()> {
    // Inspect the two streams separately, never echoing or persisting either.
    // Keep one extra byte to distinguish an exact-limit response from overflow.
    let mut bytes = [0; 4096 + 1];
    let mut len = 0;
    while len < bytes.len() {
        let count = stream
            .read(&mut bytes[len..])
            .await
            .map_err(|_| anyhow!("could not read native osc token trigger output"))?;
        if count == 0 {
            ensure!(
                !bytes[..len]
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "native osc token trigger exposed the operation credential"
            );
            return Ok(());
        }
        len += count;
    }
    Err(anyhow!(
        "native osc token trigger exceeded its output limit"
    ))
}

fn record<T>(
    evidence: &mut BTreeMap<String, Evidence>,
    action: &str,
    outcome: Result<T>,
) -> Result<T> {
    observe_write(
        evidence,
        TOOL,
        action,
        outcome
            .as_ref()
            .map(|_| ())
            .map_err(|_| anyhow!("token comparison failed")),
    );
    outcome.with_context(|| format!("{TOOL}.{action}"))
}

async fn compare_twins(
    api: &Api<'_>,
    tools: &Tools<'_>,
    mcp: &mut FixtureToken<'_>,
    direct: &mut FixtureToken<'_>,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let created = async {
        mcp.create_mcp(api, tools).await?;
        direct.create_direct(api, |_| ()).await?;
        ensure!(
            mcp.id()? != direct.id()?,
            "fixture tokens are not independent"
        );
        mcp.readback(api, Some(TokenState::Fresh)).await?;
        direct.readback(api, Some(TokenState::Fresh)).await
    }
    .await;
    record(evidence, CREATE, created)?;

    let updated = async {
        tools
            .call(
                TOOL,
                json!({
                    "action": EDIT, "login": OWNER, "id": mcp.id()?.to_string(), "body": EDIT_BODY,
                }),
            )
            .await?;
        mcp.readback(api, Some(TokenState::Edited)).await?;
        direct.readback(api, Some(TokenState::Fresh)).await?;
        api.body(Method::PUT, &direct.path()?, Some((XML, EDIT_BODY)))
            .await?;
        direct.readback(api, Some(TokenState::Edited)).await
    }
    .await;
    record(evidence, EDIT, updated)?;

    let revoked = async {
        tools
            .call(
                TOOL,
                json!({"action": REVOKE, "login": OWNER, "id": mcp.id()?.to_string()}),
            )
            .await?;
        mcp.revoked(api).await?;
        direct.readback(api, Some(TokenState::Edited)).await?;
        direct.revoke_direct(api).await?;
        direct.revoked(api).await
    }
    .await;
    record(evidence, REVOKE, revoked)
}

async fn compare_osc(
    api: &Api<'_>,
    osc: &Osc<'_>,
    project: &str,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let mut result = Ok(());
    for (index, python) in [false, true].into_iter().enumerate() {
        let cwd = osc.cwd(python);
        let mut token = FixtureToken::new(project, PACKAGE);
        // Use the API subcommand so both consumers send the same query. The
        // issuance response stays in captured memory, never in CLI arguments.
        let created = async {
            let body = osc
                .command(
                    python,
                    &cwd,
                    &["api", "-X", "POST", &token.create_path(api)?],
                )
                .await?;
            token.read_created_xml(&body, |_| ())?;
            token.readback(api, Some(TokenState::Fresh)).await
        }
        .await;
        observe_osc(evidence, TOOL, CREATE, index, created.is_ok());
        if created.is_ok() {
            let revoked = async {
                let path = token.path()?;
                api.body(Method::PUT, &path, Some((XML, EDIT_BODY))).await?;
                token.readback(api, Some(TokenState::Edited)).await?;
                osc.command(python, &cwd, &["api", "-X", "DELETE", &path])
                    .await?;
                token.revoked(api).await
            }
            .await;
            observe_osc(evidence, TOOL, REVOKE, index, revoked.is_ok());
        }
        result = result.and(token.cleanup(api).await);
    }
    result
}

pub(super) async fn run(
    api: &Api<'_>,
    tools: &Tools<'_>,
    projects: [&str; 2],
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let [mut mcp, mut direct] = projects.map(|project| FixtureToken::new(project, PACKAGE));
    let outcome = compare_twins(api, tools, &mut mcp, &mut direct, evidence).await;
    let mcp_cleanup = mcp.cleanup(api).await;
    let direct_cleanup = direct.cleanup(api).await;
    outcome.and(mcp_cleanup).and(direct_cleanup)?;
    if let Some(osc) = osc {
        compare_osc(api, osc, projects[1], evidence).await?;
    }
    Ok(())
}

type JobHistory = Vec<(String, String)>;

async fn expect_history(
    api: &Api<'_>,
    target: Target<'_>,
    expected: &[(String, String)],
) -> Result<()> {
    ensure!(
        target.settled(api).await?.is_some() && target.jobs(api).await? == expected,
        "build twin did not retain the expected completed history and RPM"
    );
    Ok(())
}

async fn trigger_history(
    api: &Api<'_>,
    target: Target<'_>,
    mut before: JobHistory,
) -> Result<JobHistory> {
    let outcome = rebuilt(api, target, &before).await?;
    let (_, digest) = before.last().context("missing rebuild baseline")?;
    before.push((outcome, digest.clone()));
    Ok(before)
}

async fn compare_triggers(
    api: &Api<'_>,
    tools: &Tools<'_>,
    [mcp, direct]: [Target<'_>; 2],
    [mcp_token, direct_token]: [&mut FixtureToken<'_>; 2],
) -> Result<[JobHistory; 2]> {
    let mcp_secret = mcp_token.create_mcp(api, tools).await?;
    let direct_secret = direct_token.create_direct(api, str::to_owned).await?;
    ensure!(
        mcp_token.id()? != direct_token.id()?,
        "trigger tokens are not independent"
    );
    let (mcp_before, direct_before) = tokio::try_join!(mcp.jobs(api), direct.jobs(api))?;
    ensure!(
        matches!(
            (mcp_before.last(), direct_before.last()),
            (Some((_, left)), Some((_, right))) if left == right
        ),
        "trigger requires completed builds for twin source versions"
    );
    tokio::try_join!(
        expect_history(api, mcp, &mcp_before),
        expect_history(api, direct, &direct_before),
    )?;

    let args = mcp_token.authorize_trigger(api, tools, &mcp_secret).await?;
    mcp_token.readback(api, Some(TokenState::Fresh)).await?;
    expect_history(api, mcp, &mcp_before)
        .await
        .context("authorizing the handoff altered the build before MCP committed it")?;
    let receipt = tools
        .call(TOOL, args)
        .await
        .map_err(|_| anyhow!("MCP token trigger did not return a successful receipt"))?;
    no_credential(&receipt, &mcp_secret)?;
    ensure!(
        receipt["structuredContent"]["data"]["outcome"] == "committed",
        "MCP token trigger did not commit"
    );
    mcp_token.readback(api, Some(TokenState::Triggered)).await?;
    let mcp_after = trigger_history(api, mcp, mcp_before).await?;

    direct_token.readback(api, Some(TokenState::Fresh)).await?;
    expect_history(api, direct, &direct_before)
        .await
        .context("MCP token trigger altered the public API build twin")?;
    direct_token.trigger_direct(api, &direct_secret).await?;
    direct_token
        .readback(api, Some(TokenState::Triggered))
        .await?;
    let direct_after = trigger_history(api, direct, direct_before).await?;
    ensure!(
        mcp_after.last() == direct_after.last(),
        "public API and MCP token trigger outcomes differ"
    );
    expect_history(api, mcp, &mcp_after)
        .await
        .context("public API token trigger altered the MCP build twin")?;
    Ok([mcp_after, direct_after])
}

pub(super) async fn run_trigger(
    api: &Api<'_>,
    tools: &Tools<'_>,
    targets: [Target<'_>; 2],
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let [mut mcp_token, mut direct_token] =
        targets.map(|target| FixtureToken::new(target.project, target.package));
    let outcome = compare_triggers(api, tools, targets, [&mut mcp_token, &mut direct_token]).await;
    let left = mcp_token
        .cleanup(api)
        .await
        .context("MCP trigger token cleanup");
    let right = direct_token
        .cleanup(api)
        .await
        .context("direct trigger token cleanup");
    let [mcp_history, direct_history] = record(
        evidence,
        TRIGGER,
        outcome.and_then(|history| left.and(right).map(|()| history)),
    )?;

    if let Some(osc) = osc {
        let [mcp, direct] = targets;
        // The public rebuild must complete before osc reuses that target.
        // Its exact post-API history is the osc baseline, not a fresh snapshot
        // that could absorb an unexpected extra job from an earlier trigger.
        let mut token = FixtureToken::new(direct.project, direct.package);
        let outcome = async {
            let secret = token.create_direct(api, str::to_owned).await?;
            ensure!(
                token.id()? != mcp_token.id()? && token.id()? != direct_token.id()?,
                "native osc did not receive an independent trigger token"
            );
            token.readback(api, Some(TokenState::Fresh)).await?;
            expect_history(api, direct, &direct_history).await?;
            token.trigger_osc(osc, &secret).await?;
            token.readback(api, Some(TokenState::Triggered)).await?;
            let osc_history = trigger_history(api, direct, direct_history).await?;
            ensure!(
                osc_history.last() == mcp_history.last(),
                "native osc and MCP token trigger outcomes differ"
            );
            tokio::try_join!(
                expect_history(api, mcp, &mcp_history),
                expect_history(api, direct, &osc_history),
            )?;
            Ok(())
        }
        .await;
        let cleanup = token
            .cleanup(api)
            .await
            .context("native osc trigger token cleanup");
        let outcome = outcome.and(cleanup);
        observe_rust_osc(evidence, TOOL, TRIGGER, outcome.is_ok());
        outcome.context("native osc token trigger comparison")?;
    }
    Ok(())
}
