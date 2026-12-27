use anyhow::{Context, Result, ensure};
use reqwest::{Method, Response, StatusCode, header};
use serde_json::{Value, json};

use super::client::{Client, Reply};

const LOGIN: &str = "alice";
const TOKEN: &str = "obsr_token_write";
const PROJECT: &str = "obsr_project_write";
const SCM: &str = "obsr_scm_admin_write";
const CONFIRM_PACKAGE: &str = "confirm-fixture";
const CANARY: &str = "synthetic-handoff-secret-marker-xxxxxxxxxxx";

#[derive(Clone, Copy)]
pub(super) struct Session<'a> {
    pub(super) client: &'a Client,
    pub(super) token: &'a str,
}

impl Session<'_> {
    pub(super) async fn call(self, tool: &str, action: &str, mut args: Value) -> Result<Reply> {
        args["action"] = json!(action);
        self.client
            .rpc(
                "/",
                Some(self.token),
                "tools/call",
                json!({"name": tool, "arguments": args}),
            )
            .await
            .with_context(|| format!("{tool}/{action} request failed"))
    }

    pub(super) async fn ok(self, tool: &str, action: &str, args: Value) -> Result<Value> {
        let reply = self.call(tool, action, args).await?;
        success(reply, action)
    }

    pub(super) async fn create_project(self, project: &str) -> Result<()> {
        let body = json!({
            "name": project,
            "title": "MCP contract fixture",
            "description": "",
            "repositories": [{"name": "standard", "archs": ["x86_64"], "paths": []}],
        });
        self.ok(PROJECT, "create_project", json!({"body": body.to_string()}))
            .await?;
        Ok(())
    }

    pub(super) async fn create_package(self, project: &str, package: &str) -> Result<()> {
        let body = json!({"name": package, "title": "MCP fixture", "description": ""});
        self.ok(
            PROJECT,
            "create_package",
            json!({"project": project, "body": body.to_string()}),
        )
        .await?;
        Ok(())
    }

    pub(super) async fn delete_project(self, project: &str) -> Result<()> {
        let meta = self
            .ok(
                "obsr_meta_read",
                "get_project_meta",
                json!({"project": project}),
            )
            .await?;
        let revision = field(&meta, "revision")?;
        let preview = self
            .cleanup_delete(|| json!({"project": project, "if_match": revision}))
            .await?;
        let confirmation_id = confirmation(&preview)?;
        let result = self.cleanup_delete(|| {
            json!({"project": project, "if_match": revision, "confirmation_id": confirmation_id})
        }).await?;
        ensure!(
            result["data"]["outcome"] == "committed",
            "fixture cleanup did not commit"
        );
        let missing = self
            .call(
                "obsr_meta_read",
                "get_project_meta",
                json!({"project": project}),
            )
            .await?;
        read_rejected(&missing, StatusCode::NOT_FOUND, "not_found")
    }

    async fn cleanup_delete(self, args: impl Fn() -> Value) -> Result<Value> {
        let mut reply = self.call(PROJECT, "delete_project", args()).await?;
        if reply.status == StatusCode::TOO_MANY_REQUESTS {
            // An outer 429 is admission rejection, not an outcome from a
            // dispatched write. Never repeat an ambiguous timeout or tool error.
            let seconds = reply
                .headers
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse().ok())
                .filter(|seconds| (1..=60).contains(seconds))
                .context("cleanup admission rejection lacked a bounded Retry-After")?;
            tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
            reply = self.call(PROJECT, "delete_project", args()).await?;
        }
        success(reply, "delete_project")
    }
}

pub(super) fn success(mut reply: Reply, case: &str) -> Result<Value> {
    let content = &reply.body["result"]["structuredContent"];
    // Check the result envelope before taking its payload; never log an untrusted body.
    ensure!(
        reply.status == StatusCode::OK
            && content.is_object()
            && content["trace_id"]
                .as_str()
                .is_some_and(|id| !id.is_empty()),
        "{case}: expected a structured HTTP 200 result, got {}",
        reply.status,
    );
    ensure!(
        reply.body["result"]["isError"] != true,
        "{case}: tool reported failure"
    );
    Ok(reply.body["result"]["structuredContent"].take())
}

pub(super) fn rejected(reply: &Reply, code: &str) -> Result<()> {
    ensure!(
        reply.status == StatusCode::OK
            && reply.body["result"]["isError"] == true
            && reply.body["result"]["structuredContent"]["data"]["code"] == code,
        "expected tool rejection {code}; HTTP {}",
        reply.status,
    );
    Ok(())
}

pub(super) fn read_rejected(reply: &Reply, status: StatusCode, code: &str) -> Result<()> {
    let result = &reply.body["result"];
    let content = &result["structuredContent"];
    ensure!(
        reply.status == StatusCode::OK
            && result["isError"] == true
            && content["code"] == code
            && content["upstream_status"] == status.as_u16()
            && content.get("data").is_none(),
        "expected safe read rejection {status} ({code}); HTTP {}",
        reply.status,
    );
    Ok(())
}

pub(super) fn invalid_arguments(reply: &Reply) -> Result<()> {
    ensure!(
        reply.body["error"]["code"] == -32602,
        "expected MCP invalid arguments; HTTP {}",
        reply.status,
    );
    Ok(())
}

pub(super) fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .with_context(|| format!("missing {key}"))
}

pub(super) fn fixture_project(project: &str, suffix: &str) -> String {
    let prefix = project.strip_prefix("home:alice:").unwrap_or(project);
    format!("home:{LOGIN}:{prefix}:{suffix}")
}

pub(super) async fn api_request(
    client: &Client,
    base: &str,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Response> {
    let mut request = client
        .http()
        .request(method, format!("{}{path}", base.trim_end_matches('/')))
        .bearer_auth(token);
    if let Some(body) = body {
        request = request.json(&body);
    }
    Ok(request.send().await.map_err(reqwest::Error::without_url)?)
}

fn status(response: &Response, expected: StatusCode, case: &str) -> Result<()> {
    ensure!(
        response.status() == expected,
        "{case}: expected {expected}, got {}",
        response.status()
    );
    Ok(())
}

fn no_store(response: &Response) -> Result<()> {
    ensure!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .is_some_and(|h| h == "no-store"),
        "handoff response must not be cached",
    );
    Ok(())
}

fn handoff_path(id: &str) -> Result<String> {
    ensure!(
        id.len() == 36
            && id.bytes().enumerate().all(|(i, c)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    c == b'-'
                } else {
                    c.is_ascii_hexdigit()
                }
            }),
        "invalid handoff identifier",
    );
    Ok(format!("/obsr/v1/handoffs/{id}"))
}

fn pending<'a>(receipt: &'a Value, purpose: &str) -> Result<&'a str> {
    let data = &receipt["data"];
    let handoff = &data["handoff"];
    let id = field(handoff, "id")?;
    ensure!(
        data["outcome"] == "pending_authorization"
            && handoff["purpose"] == purpose
            && handoff["client_path"] == handoff_path(id)?
            && field(handoff, "expires_at").is_ok()
            && data.get("token").is_none(),
        "expected a pending handoff with no credential",
    );
    Ok(id)
}

fn confirmation(receipt: &Value) -> Result<&str> {
    let data = &receipt["data"];
    ensure!(
        data["outcome"] == "confirmation_required",
        "missing confirmation preview"
    );
    let preview = &data["confirmation"];
    ensure!(
        field(preview, "expires_at").is_ok()
            && field(preview, "effect").is_ok()
            && preview["targets"]
                .as_array()
                .is_some_and(|targets| !targets.is_empty())
            && preview["version"].is_object(),
        "confirmation preview lacks target, version, effect, or expiry",
    );
    field(preview, "id")
}

fn no_credential(value: &Value, secret: &str) -> Result<()> {
    let wire = value.to_string();
    ensure!(
        !wire.contains(secret) && !wire.contains(CANARY),
        "handoff response exposed a credential",
    );
    Ok(())
}

struct Trusted<'a> {
    owner: Session<'a>,
    api_base: &'a str,
    api_token: &'a str,
    other_api_token: &'a str,
}

impl Trusted<'_> {
    async fn request(
        &self,
        method: Method,
        bearer: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Response> {
        api_request(self.owner.client, self.api_base, bearer, method, path, body).await
    }

    async fn token_exchange(&self, project: &str) -> Result<()> {
        let mut args =
            json!({"login": LOGIN, "operation": "rebuild", "description": "MCP contract"});
        let preview = self.owner.ok(TOKEN, "create_token", args.clone()).await?;
        let id = pending(&preview, "token_create")?;
        let path = handoff_path(id)?;
        let collect = format!("{path}/token");
        let view = self
            .request(Method::GET, self.api_token, &path, None)
            .await?;
        status(&view, StatusCode::OK, "owner handoff lookup")?;
        no_store(&view)?;
        let view: Value = view
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid token handoff preview JSON"))?;
        ensure!(
            view["id"] == id
                && view["purpose"] == "token_create"
                && view["summary"]["login"] == LOGIN
                && view["summary"]["operation"] == "rebuild",
            "trusted handoff preview does not identify the requested operation",
        );
        for (bearer, expected) in [
            (self.other_api_token, StatusCode::NOT_FOUND),
            (self.owner.token, StatusCode::UNAUTHORIZED),
        ] {
            let read = self.request(Method::GET, bearer, &path, None).await?;
            status(
                &read,
                expected,
                "handoff lookup without matching API identity",
            )?;
            let take = self.request(Method::POST, bearer, &collect, None).await?;
            status(
                &take,
                expected,
                "handoff collection without matching API identity",
            )?;
        }
        args["handoff_id"] = json!(id);
        let waited = self.owner.ok(TOKEN, "create_token", args.clone()).await?;
        ensure!(
            pending(&waited, "token_create")? == id,
            "pending token handoff changed"
        );
        let issue = self
            .request(Method::POST, self.api_token, &collect, None)
            .await?;
        status(&issue, StatusCode::OK, "trusted token collection")?;
        no_store(&issue)?;
        let issued: Value = issue
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid trusted token receipt JSON"))?;
        let token_id = issued["id"]
            .as_i64()
            .context("trusted receipt has no token ID")?;
        let result = async {
            let secret = field(&issued, "token")?;
            for content in [&preview, &view, &waited] {
                no_credential(content, secret)?;
            }
            let replay = self
                .request(Method::POST, self.api_token, &collect, None)
                .await?;
            status(
                &replay,
                StatusCode::NOT_FOUND,
                "token collection must be single-use",
            )?;
            let reply = self.owner.call(TOKEN, "create_token", args.clone()).await?;
            no_credential(&reply.body, secret)?;
            let result = success(reply, "complete token creation")?;
            ensure!(
                result["data"]["outcome"] == "committed" && result["data"]["id"] == token_id,
                "MCP token creation receipt did not match the trusted token ID",
            );
            let replay = self.owner.call(TOKEN, "create_token", args).await?;
            no_credential(&replay.body, secret)?;
            rejected(&replay, "handoff_invalid")?;
            self.trigger_exchange(project, token_id, secret).await
        }
        .await;
        let revoked = self
            .owner
            .ok(
                TOKEN,
                "revoke_token",
                json!({"login": LOGIN, "id": token_id.to_string()}),
            )
            .await;
        result?;
        revoked?;
        Ok(())
    }

    async fn trigger_exchange(&self, project: &str, token_id: i64, secret: &str) -> Result<()> {
        let mut args = json!({"project": project, "id": token_id.to_string()});
        let reply = self.owner.call(TOKEN, "trigger", args.clone()).await?;
        no_credential(&reply.body, secret)?;
        let preview = success(reply, "trigger preview")?;
        let id = pending(&preview, "trigger")?;
        let path = handoff_path(id)?;
        let lookup = self
            .request(Method::GET, self.api_token, &path, None)
            .await?;
        status(&lookup, StatusCode::OK, "trigger authorization lookup")?;
        no_store(&lookup)?;
        let lookup: Value = lookup
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid trigger handoff preview JSON"))?;
        no_credential(&lookup, secret)?;
        ensure!(
            lookup["summary"]["target"]["project"] == project
                && lookup["summary"]["operation"] == "rebuild",
            "trigger handoff preview names the wrong target or operation",
        );
        args["handoff_id"] = json!(id);
        let reply = self.owner.call(TOKEN, "trigger", args.clone()).await?;
        no_credential(&reply.body, secret)?;
        let waited = success(reply, "pending trigger")?;
        ensure!(
            pending(&waited, "trigger")? == id,
            "pending trigger handoff changed"
        );
        let credential = format!("{path}/credential");
        let submit = |bearer, value| {
            self.request(
                Method::POST,
                bearer,
                &credential,
                Some(json!({"token": value})),
            )
        };
        let wrong = submit(self.api_token, CANARY).await?;
        status(
            &wrong,
            StatusCode::FORBIDDEN,
            "unrecognized operation credential",
        )?;
        let body = wrong.bytes().await.map_err(reqwest::Error::without_url)?;
        let body = String::from_utf8_lossy(&body);
        ensure!(
            !body.contains(CANARY) && !body.contains(secret),
            "credential rejection leaked input"
        );
        let foreign = submit(self.other_api_token, CANARY).await?;
        status(
            &foreign,
            StatusCode::NOT_FOUND,
            "foreign trigger authorization",
        )?;
        let accepted = submit(self.api_token, secret).await?;
        status(
            &accepted,
            StatusCode::NO_CONTENT,
            "trusted trigger authorization",
        )?;
        no_store(&accepted)?;
        let replay = submit(self.api_token, secret).await?;
        status(
            &replay,
            StatusCode::NOT_FOUND,
            "trigger authorization must be single-use",
        )?;
        let mut changed = args.clone();
        changed["repository"] = json!("standard");
        let reply = self.owner.call(TOKEN, "trigger", changed).await?;
        no_credential(&reply.body, secret)?;
        rejected(&reply, "handoff_invalid")?;
        let reply = self.owner.call(TOKEN, "trigger", args.clone()).await?;
        no_credential(&reply.body, secret)?;
        let completed = success(reply, "complete trigger")?;
        ensure!(
            completed["data"]["outcome"] == "committed",
            "trigger did not commit"
        );
        let replay = self.owner.call(TOKEN, "trigger", args).await?;
        no_credential(&replay.body, secret)?;
        rejected(&replay, "handoff_invalid")
    }

    async fn confirm_delete(&self, admin: Session<'_>, project: &str) -> Result<()> {
        let owner = self.owner;
        let target = json!({"project": project, "package": CONFIRM_PACKAGE});
        let meta = owner
            .ok("obsr_meta_read", "get_package_meta", target.clone())
            .await?;
        let mut args = target;
        args["if_match"] = json!(field(&meta, "revision")?);
        let mut self_reported = args.clone();
        self_reported["confirm"] = json!(true);
        invalid_arguments(&owner.call(PROJECT, "delete_package", self_reported).await?)?;
        let preview = owner.ok(PROJECT, "delete_package", args.clone()).await?;
        ensure!(
            preview["data"]["confirmation"]["targets"]
                == json!([{
                    "project": project, "package": CONFIRM_PACKAGE,
                }])
                && preview["data"]["confirmation"]["version"]["etag"] == args["if_match"],
            "delete preview did not bind the target and metadata revision",
        );
        args["confirmation_id"] = json!(confirmation(&preview)?);
        let admin_replay = admin.call(PROJECT, "delete_package", args.clone()).await?;
        rejected(&admin_replay, "confirmation_invalid")?;
        let mut changed = args.clone();
        changed["comment"] = json!("different confirmation parameters");
        let stale = owner.call(PROJECT, "delete_package", changed).await?;
        rejected(&stale, "confirmation_stale")?;
        let path = format!("/source/{project}/{CONFIRM_PACKAGE}/_meta");
        let original = self
            .request(Method::GET, self.api_token, &path, None)
            .await?;
        status(
            &original,
            StatusCode::OK,
            "preview and rejected replays preserve the target",
        )?;
        let result = owner.ok(PROJECT, "delete_package", args.clone()).await?;
        ensure!(
            result["data"]["outcome"] == "committed",
            "confirmed delete did not commit"
        );
        let removed = self
            .request(Method::GET, self.api_token, &path, None)
            .await?;
        status(
            &removed,
            StatusCode::NOT_FOUND,
            "confirmed delete removes the target",
        )?;
        rejected(
            &owner.call(PROJECT, "delete_package", args).await?,
            "confirmation_invalid",
        )
    }
}

async fn scm_metadata(admin: Session<'_>, project: &str) -> Result<()> {
    let name = project.replace(':', "-");
    let description = json!({
        "name": name, "host": "fixture.invalid", "port": 443, "path_prefix": "/fixture",
    });
    let reply = admin
        .call(
            SCM,
            "register_scm_credential",
            json!({"body": description.to_string()}),
        )
        .await?;
    let receipt = success(reply, "register SCM metadata")?;
    let observed = async {
        ensure!(
            receipt["data"]
                .as_object()
                .is_some_and(|data| data.is_empty()),
            "SCM registration returned more than its empty acknowledgement",
        );
        let list = admin
            .ok(
                "obsr_scm_read",
                "list_scm_credentials",
                json!({"page_limit":100}),
            )
            .await?;
        let mut expected = description;
        expected["project_grants"] = json!([]);
        expected["domain_grants"] = json!([]);
        ensure!(
            list["data"]
                .as_array()
                .is_some_and(|items| items.contains(&expected)),
            "SCM credential listing does not contain the registered metadata",
        );
        Ok(())
    }
    .await;
    let cleanup = async {
        let mut args = json!({"name": name});
        let preview = admin.ok(SCM, "delete_scm_credential", args.clone()).await?;
        args["confirmation_id"] = json!(confirmation(&preview)?);
        admin.ok(SCM, "delete_scm_credential", args).await?;
        Ok(())
    }
    .await;
    observed.and(cleanup)
}

pub(super) async fn run(
    client: &Client,
    api_base: &str,
    mcp_token: &str,
    api_token: &str,
    other_api_token: &str,
    admin_mcp_token: &str,
    project: &str,
) -> Result<()> {
    let owner = Session {
        client,
        token: mcp_token,
    };
    let admin = Session {
        client,
        token: admin_mcp_token,
    };
    let project = fixture_project(project, "handoff");
    owner.create_project(&project).await?;
    let trusted = Trusted {
        owner,
        api_base,
        api_token,
        other_api_token,
    };
    let tested = async {
        owner.create_package(&project, CONFIRM_PACKAGE).await?;
        trusted.token_exchange(&project).await?;
        trusted.confirm_delete(admin, &project).await
    }
    .await;
    let cleanup = owner.delete_project(&project).await;
    tested.and(cleanup)?;
    scm_metadata(admin, &project).await
}

pub(super) async fn start_expiry(client: &Client, mcp_token: &str) -> Result<String> {
    let owner = Session {
        client,
        token: mcp_token,
    };
    let receipt = owner
        .ok(TOKEN, "create_token", json!({"login": LOGIN}))
        .await?;
    Ok(pending(&receipt, "token_create")?.to_owned())
}

pub(super) async fn verify_expiry(
    client: &Client,
    api_base: &str,
    mcp_token: &str,
    api_token: &str,
    id: &str,
) -> Result<()> {
    let path = handoff_path(id)?;
    for (method, path) in [
        (Method::GET, path.clone()),
        (Method::POST, format!("{path}/token")),
    ] {
        let reply = api_request(client, api_base, api_token, method, &path, None).await?;
        status(&reply, StatusCode::NOT_FOUND, "expired handoff")?;
    }
    let reply = Session {
        client,
        token: mcp_token,
    }
    .call(
        TOKEN,
        "create_token",
        json!({"login": LOGIN, "handoff_id": id}),
    )
    .await?;
    rejected(&reply, "handoff_invalid")
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::{Json, Router, response::IntoResponse, routing::post};

    use super::*;

    #[tokio::test]
    async fn cleanup_retries_admission_but_never_an_unknown_timeout() -> Result<()> {
        for first in [StatusCode::TOO_MANY_REQUESTS, StatusCode::GATEWAY_TIMEOUT] {
            let calls = Arc::new(AtomicUsize::new(0));
            let count = calls.clone();
            let app = Router::new().route("/", post(move |Json(message): Json<Value>| {
                let count = count.clone();
                async move {
                    if count.fetch_add(1, Ordering::SeqCst) == 0 {
                        return (first, [(reqwest::header::RETRY_AFTER, "1")]).into_response();
                    }
                    Json(json!({
                        "jsonrpc":"2.0", "id":message["id"], "result":{
                            "structuredContent":{"trace_id":uuid::Uuid::nil(),"data":{"outcome":"committed"}}
                        }
                    })).into_response()
                }
            }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let client = Client::new(&format!("http://{}", listener.local_addr()?), None)?;
            let server = tokio::spawn(async move { axum::serve(listener, app).await });
            let session = Session {
                client: &client,
                token: "local-test",
            };
            let result = session
                .cleanup_delete(|| json!({"project":"disposable-fixture"}))
                .await;
            server.abort();
            if first == StatusCode::TOO_MANY_REQUESTS {
                assert_eq!(result?["data"]["outcome"], "committed");
                assert_eq!(calls.load(Ordering::SeqCst), 2);
            } else {
                assert!(result.is_err());
                assert_eq!(calls.load(Ordering::SeqCst), 1);
            }
        }
        Ok(())
    }
}
