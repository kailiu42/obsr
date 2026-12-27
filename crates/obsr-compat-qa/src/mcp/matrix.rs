//! Independently specified authorization cells and their redacted observations.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
};

use anyhow::{Context, Result, anyhow, ensure};
use reqwest::{StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    auth::{Audience, Authority, BffSession, CredentialClass, Identity, Role},
    client::{Client, Reply, VERSION},
};

const PHASES: [&str; 4] = ["both", "readonly", "dev-alice", "dev-admin"];
const METADATA: &str = "/.well-known/oauth-protected-resource";
const BASE_TOOL: &str = "obsr_instance_read";
const DIAG_TOOL: &str = "obsr_diag_read";
const DEV_TOOL: &str = "obsr_diag_dev_read";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Credential {
    Anonymous,
    ApiAudience,
    RwOnRo,
    RoOnRw,
    IdToken,
    RefreshToken,
    Cookie,
    Url,
    Machine,
    Bob,
    Alice,
    Admin,
    Fresh,
    Expired,
    RevokedAlice,
}

impl Credential {
    const ALL: [Self; 14] = [
        Self::Anonymous,
        Self::ApiAudience,
        Self::RwOnRo,
        Self::RoOnRw,
        Self::IdToken,
        Self::RefreshToken,
        Self::Cookie,
        Self::Url,
        Self::Machine,
        Self::Bob,
        Self::Alice,
        Self::Admin,
        Self::Fresh,
        Self::Expired,
    ];
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Endpoint {
    Rw,
    Ro,
}

impl Endpoint {
    const ALL: [Self; 2] = [Self::Rw, Self::Ro];

    fn path(self) -> &'static str {
        match self {
            Self::Rw => "/",
            Self::Ro => "/readonly",
        }
    }

    fn audience(self) -> Audience {
        match self {
            Self::Rw => Audience::ReadWrite,
            Self::Ro => Audience::ReadOnly,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Operation {
    List,
    About,
    Principal,
    Diagnostic,
    DevDiagnostic,
    ProjectRead,
    ProjectWrite,
    ProjectCursor,
}

impl Operation {
    fn method(self) -> &'static str {
        match self {
            Self::List => "tools/list",
            _ => "tools/call",
        }
    }

    fn params(self) -> Value {
        let (name, action) = match self {
            Self::List => return json!({}),
            Self::About => (BASE_TOOL, "about"),
            Self::Principal => (BASE_TOOL, "current_principal"),
            Self::Diagnostic => (DIAG_TOOL, "workers"),
            Self::DevDiagnostic => (DEV_TOOL, "pg_activity"),
            Self::ProjectRead | Self::ProjectWrite | Self::ProjectCursor => {
                unreachable!("fixture operations take project-specific arguments")
            }
        };
        json!({"name": name, "arguments": {"action": action}})
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Access {
    Skip,
    Anonymous,
    InvalidToken,
    BadRequest,
    Member,
    Admin,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Exposure {
    Open,
    Absent,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Phase {
    endpoints: [Exposure; 2],
    #[serde(default)]
    expiry: bool,
    #[serde(default)]
    admin_dev: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Matrix {
    credentials: BTreeMap<Credential, [Access; 2]>,
    phases: BTreeMap<String, Phase>,
    project: ProjectExpectations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectExpectations {
    ordinary_read: Outcome,
    maintainer_write: Outcome,
    maintainer_read: Outcome,
    maintainer_cursor: Outcome,
    revoked_read: Outcome,
    revoked_cursor: Outcome,
}

impl ProjectExpectations {
    fn cells(&self) -> [(Credential, Endpoint, Operation, Outcome); 6] {
        [
            (
                Credential::Bob,
                Endpoint::Ro,
                Operation::ProjectRead,
                self.ordinary_read,
            ),
            (
                Credential::Alice,
                Endpoint::Rw,
                Operation::ProjectWrite,
                self.maintainer_write,
            ),
            (
                Credential::Alice,
                Endpoint::Ro,
                Operation::ProjectRead,
                self.maintainer_read,
            ),
            (
                Credential::Alice,
                Endpoint::Ro,
                Operation::ProjectCursor,
                self.maintainer_cursor,
            ),
            (
                Credential::RevokedAlice,
                Endpoint::Ro,
                Operation::ProjectRead,
                self.revoked_read,
            ),
            (
                Credential::RevokedAlice,
                Endpoint::Ro,
                Operation::ProjectCursor,
                self.revoked_cursor,
            ),
        ]
    }

    fn key(identity: Credential, endpoint: Endpoint, operation: Operation) -> Key {
        Key {
            phase: "both".to_owned(),
            endpoint,
            identity,
            operation,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Outcome {
    Anonymous,
    InvalidToken,
    BadRequest,
    NotFound,
    MemberReadCatalog,
    MemberWriteCatalog,
    AdminReadCatalog,
    AdminWriteCatalog,
    DevReadCatalog,
    DevWriteCatalog,
    MemberPrincipal,
    AdminPrincipal,
    DevPrincipal,
    HiddenTool,
    ObjectDenied,
    Success,
}

#[derive(Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Key {
    phase: String,
    endpoint: Endpoint,
    identity: Credential,
    operation: Operation,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Evidence {
    #[serde(flatten)]
    key: Key,
    expected: Outcome,
    actual: Option<Outcome>,
    http_status: u16,
    rpc_error: Option<i64>,
    upstream_status: Option<u64>,
    trace_id: Option<String>,
}

impl Matrix {
    fn load() -> Result<Self> {
        let matrix: Self = toml::from_str(include_str!("../../mcp/matrix.toml"))
            .context("parse MCP authorization expectations")?;
        ensure!(
            matrix.credentials.keys().copied().eq(Credential::ALL),
            "matrix credential coverage is incomplete"
        );
        ensure!(
            matrix.phases.len() == PHASES.len()
                && PHASES
                    .iter()
                    .all(|phase| matrix.phases.contains_key(*phase)),
            "matrix deployment coverage is incomplete"
        );
        Ok(matrix)
    }

    fn cells(&self, phase: &str) -> Result<BTreeMap<Key, Outcome>> {
        let deployment = self
            .phases
            .get(phase)
            .with_context(|| format!("unknown authorization matrix phase {phase}"))?;
        let mut cells = BTreeMap::new();
        for (endpoint, exposure) in Endpoint::ALL.into_iter().zip(deployment.endpoints) {
            for (identity, access) in &self.credentials {
                if matches!(identity, Credential::Fresh | Credential::Expired) && !deployment.expiry
                {
                    continue;
                }
                let access = access[usize::from(endpoint == Endpoint::Ro)];
                if access == Access::Skip {
                    continue;
                }
                let mut add = |operation, outcome| {
                    let outcome = if exposure == Exposure::Absent {
                        Outcome::NotFound
                    } else {
                        outcome
                    };
                    cells.insert(
                        Key {
                            phase: phase.to_owned(),
                            endpoint,
                            identity: *identity,
                            operation,
                        },
                        outcome,
                    );
                };
                let (catalog, principal) = match access {
                    Access::Member => match endpoint {
                        Endpoint::Rw => (Outcome::MemberWriteCatalog, Outcome::MemberPrincipal),
                        Endpoint::Ro => (Outcome::MemberReadCatalog, Outcome::MemberPrincipal),
                    },
                    Access::Admin => match (endpoint, deployment.admin_dev) {
                        (Endpoint::Rw, false) => {
                            (Outcome::AdminWriteCatalog, Outcome::AdminPrincipal)
                        }
                        (Endpoint::Ro, false) => {
                            (Outcome::AdminReadCatalog, Outcome::AdminPrincipal)
                        }
                        (Endpoint::Rw, true) => (Outcome::DevWriteCatalog, Outcome::DevPrincipal),
                        (Endpoint::Ro, true) => (Outcome::DevReadCatalog, Outcome::DevPrincipal),
                    },
                    Access::Anonymous | Access::InvalidToken | Access::BadRequest => {
                        let outcome = match access {
                            Access::Anonymous => Outcome::Anonymous,
                            Access::InvalidToken => Outcome::InvalidToken,
                            _ => Outcome::BadRequest,
                        };
                        add(Operation::List, outcome);
                        add(Operation::About, outcome);
                        continue;
                    }
                    Access::Skip => unreachable!("skip entries were filtered above"),
                };
                add(Operation::List, catalog);
                add(Operation::About, Outcome::Success);
                // Both expiry rows exercise the same identity and operations.
                if *identity != Credential::Fresh {
                    add(Operation::Principal, principal);
                    add(
                        Operation::Diagnostic,
                        if access == Access::Admin {
                            Outcome::Success
                        } else {
                            Outcome::HiddenTool
                        },
                    );
                    add(
                        Operation::DevDiagnostic,
                        if access == Access::Admin && deployment.admin_dev {
                            Outcome::Success
                        } else {
                            Outcome::HiddenTool
                        },
                    );
                }
            }
        }
        Ok(cells)
    }
}

struct Credentials {
    api: Identity,
    id_token: Identity,
    refresh_token: Identity,
    endpoints: [EndpointCredentials; 2],
}

struct EndpointCredentials {
    machine: Identity,
    bob: Identity,
    alice: Identity,
    admin: Identity,
}

impl Credentials {
    async fn new(auth: &Authority) -> Result<Self> {
        // Existing BFF login is the public identity-provisioning flow, and
        // verifies the expected OBSR role before the MCP-specific probes.
        tokio::try_join!(
            auth.bff(Role::Bob),
            auth.bff(Role::Alice),
            auth.bff(Role::Admin)
        )?;
        let (api, (id_token, refresh_token), rw, ro) = tokio::try_join!(
            auth.human(Role::Alice, Audience::Api),
            auth.non_access(Role::Alice, Audience::ReadWrite),
            EndpointCredentials::new(auth, Audience::ReadWrite),
            EndpointCredentials::new(auth, Audience::ReadOnly),
        )?;
        Ok(Self {
            api,
            id_token,
            refresh_token,
            endpoints: [rw, ro],
        })
    }

    fn endpoint(&self, endpoint: Endpoint) -> &EndpointCredentials {
        &self.endpoints[usize::from(endpoint == Endpoint::Ro)]
    }

    fn identity(&self, key: &Key) -> Result<Option<&Identity>> {
        let audience = key.endpoint.audience();
        let endpoint = self.endpoint(key.endpoint);
        let (identity, class) = match key.identity {
            Credential::ApiAudience => (
                &self.api,
                CredentialClass::Human(Role::Alice, Audience::Api),
            ),
            Credential::IdToken => (&self.id_token, CredentialClass::IdToken),
            Credential::RefreshToken => (&self.refresh_token, CredentialClass::RefreshToken),
            Credential::RwOnRo => (
                &self.endpoints[0].alice,
                CredentialClass::Human(Role::Alice, Audience::ReadWrite),
            ),
            Credential::RoOnRw => (
                &self.endpoints[1].alice,
                CredentialClass::Human(Role::Alice, Audience::ReadOnly),
            ),
            Credential::Machine => (&endpoint.machine, CredentialClass::Machine(audience)),
            Credential::Bob => (&endpoint.bob, CredentialClass::Human(Role::Bob, audience)),
            Credential::Alice
            | Credential::Fresh
            | Credential::Expired
            | Credential::RevokedAlice => (
                &endpoint.alice,
                CredentialClass::Human(Role::Alice, audience),
            ),
            Credential::Admin => (
                &endpoint.admin,
                CredentialClass::Human(Role::Admin, audience),
            ),
            Credential::Anonymous | Credential::Cookie | Credential::Url => return Ok(None),
        };
        ensure!(
            identity.class() == class,
            "credential class does not match the authorization cell"
        );
        Ok(Some(identity))
    }
}

impl EndpointCredentials {
    async fn new(auth: &Authority, audience: Audience) -> Result<Self> {
        let (machine, bob, alice, admin) = tokio::try_join!(
            auth.machine(audience),
            auth.human(Role::Bob, audience),
            auth.human(Role::Alice, audience),
            auth.human(Role::Admin, audience),
        )?;
        Ok(Self {
            machine,
            bob,
            alice,
            admin,
        })
    }
}

pub(super) async fn run(client: &Client, auth: &Authority, phase: &str) -> Result<Vec<Evidence>> {
    let matrix = Matrix::load()?;
    let cells = matrix.cells(phase)?;
    let credentials = Credentials::new(auth).await?;
    let (expired, active): (BTreeMap<_, _>, BTreeMap<_, _>) = cells
        .into_iter()
        .partition(|(key, _)| key.identity == Credential::Expired);
    let (mut evidence, expired) = tokio::try_join!(
        async {
            let mut active = observe_all(client, &credentials, active).await?;
            if phase == "both" {
                active.extend(project_roles(client, auth, &credentials, &matrix.project).await?);
            }
            Ok::<_, anyhow::Error>(active)
        },
        async {
            if !expired.is_empty() {
                tokio::try_join!(
                    credentials.endpoints[0].alice.wait_expired(),
                    credentials.endpoints[1].alice.wait_expired(),
                )?;
            }
            observe_all(client, &credentials, expired).await
        },
    )?;
    evidence.extend(expired);
    Ok(evidence)
}

async fn observe_all(
    client: &Client,
    credentials: &Credentials,
    cells: BTreeMap<Key, Outcome>,
) -> Result<Vec<Evidence>> {
    let mut evidence = Vec::with_capacity(cells.len());
    for (key, expected) in cells {
        let observation = observe(client, credentials, key, expected).await?;
        evidence.push(observation);
    }
    Ok(evidence)
}

async fn observe(
    client: &Client,
    credentials: &Credentials,
    key: Key,
    expected: Outcome,
) -> Result<Evidence> {
    let path = key.endpoint.path();
    let token = credentials.identity(&key)?.map(Identity::token);
    let reply = match key.identity {
        Credential::Cookie | Credential::Url => non_header_request(client, &key).await?,
        _ => {
            client
                .rpc(path, token, key.operation.method(), key.operation.params())
                .await?
        }
    };
    let trace_id = header_trace(&reply);
    let rpc_error = reply.body.pointer("/error/code").and_then(Value::as_i64);
    let upstream_status = reply
        .body
        .pointer("/result/structuredContent/upstream_status")
        .and_then(Value::as_u64);
    let actual = match reply.status {
        StatusCode::UNAUTHORIZED => {
            let origin = client.url(path)?.origin().ascii_serialization();
            let suffix = if key.endpoint == Endpoint::Ro {
                path
            } else {
                ""
            };
            let challenge =
                format!(r#"Bearer realm="obsr", resource_metadata="{origin}{METADATA}{suffix}""#);
            let invalid = format!(r#"{challenge}, error="invalid_token""#);
            let mut challenges = reply.headers.get_all(header::WWW_AUTHENTICATE).iter();
            match (
                challenges.next().and_then(|value| value.to_str().ok()),
                challenges.next(),
            ) {
                (Some(value), None) if value == challenge => Some(Outcome::Anonymous),
                (Some(value), None) if value == invalid => Some(Outcome::InvalidToken),
                _ => None,
            }
        }
        StatusCode::BAD_REQUEST if rpc_error.is_none() => Some(Outcome::BadRequest),
        StatusCode::NOT_FOUND if rpc_error.is_none() => Some(Outcome::NotFound),
        StatusCode::OK if rpc_error == Some(-32602) && reply.body.get("result").is_none() => {
            Some(Outcome::HiddenTool)
        }
        StatusCode::OK if rpc_error.is_none() && key.operation == Operation::List => {
            catalog(client, path, token, &reply).await?
        }
        StatusCode::OK if rpc_error.is_none() => call_result(&key, &reply.body, trace_id),
        _ => None,
    };
    Ok(Evidence {
        key,
        expected,
        actual,
        http_status: reply.status.as_u16(),
        rpc_error,
        upstream_status,
        trace_id: trace_id.map(|trace| trace.to_string()),
    })
}

fn header_trace(reply: &Reply) -> Option<Uuid> {
    Uuid::try_parse(reply.headers.get("x-request-id")?.to_str().ok()?).ok()
}

fn call_result(key: &Key, body: &Value, trace: Option<Uuid>) -> Option<Outcome> {
    let envelope = body.pointer("/result/structuredContent")?;
    if body.pointer("/result/isError").and_then(Value::as_bool) == Some(true)
        || Uuid::try_parse(envelope["trace_id"].as_str()?).ok()? != trace?
    {
        return None;
    }
    let data = envelope.get("data")?;
    match key.operation {
        Operation::List => None,
        Operation::About
            if ["title", "description", "revision"]
                .iter()
                .all(|key| data[*key].as_str().is_some_and(|value| !value.is_empty())) =>
        {
            Some(Outcome::Success)
        }
        Operation::About => None,
        Operation::Principal if data["subject_id"].as_u64()? > 0 => {
            match (data["admin"].as_bool()?, data["dev_allowed"].as_bool()?) {
                (false, false) => Some(Outcome::MemberPrincipal),
                (true, false) => Some(Outcome::AdminPrincipal),
                (true, true) => Some(Outcome::DevPrincipal),
                _ => None,
            }
        }
        Operation::Principal => None,
        Operation::Diagnostic | Operation::DevDiagnostic if data.is_object() => {
            Some(Outcome::Success)
        }
        Operation::Diagnostic | Operation::DevDiagnostic => None,
        Operation::ProjectRead | Operation::ProjectWrite | Operation::ProjectCursor => {
            if data.is_null() {
                None
            } else {
                Some(Outcome::Success)
            }
        }
    }
}

async fn catalog(
    client: &Client,
    path: &str,
    token: Option<&str>,
    first: &Reply,
) -> Result<Option<Outcome>> {
    let mut next_page;
    let mut page = first;
    let mut cursors = BTreeSet::new();
    let mut last = None;
    let mut base = false;
    let mut admin = false;
    let mut dev = false;
    let mut writes = false;
    for _ in 0..32 {
        if page.status != StatusCode::OK
            || page.body.get("error").is_some()
            || header_trace(page).is_none()
        {
            return Ok(None);
        }
        let Some(tools) = page.body.pointer("/result/tools").and_then(Value::as_array) else {
            return Ok(None);
        };
        if tools.is_empty() || tools.len() > 12 {
            return Ok(None);
        }
        for tool in tools {
            let Some(name) = tool["name"].as_str() else {
                return Ok(None);
            };
            if last.as_deref().is_some_and(|last| last >= name) {
                return Ok(None);
            }
            last.get_or_insert_with(String::new).replace_range(.., name);
            base |= name == BASE_TOOL;
            admin |= name == DIAG_TOOL;
            dev |= name == DEV_TOOL;
            // Build evaluation is read-only as a tool annotation, but its
            // request is still restricted to the rw transport.
            let is_write = name.ends_with("_write");
            if tool
                .pointer("/annotations/readOnlyHint")
                .and_then(Value::as_bool)
                != Some(!is_write)
            {
                return Ok(None);
            }
            writes |= is_write || name == "obsr_build_evaluate";
        }
        let Some(cursor) = page
            .body
            .pointer("/result/nextCursor")
            .and_then(Value::as_str)
        else {
            return Ok(match (base, admin, dev, writes) {
                (true, false, false, false) => Some(Outcome::MemberReadCatalog),
                (true, false, false, true) => Some(Outcome::MemberWriteCatalog),
                (true, true, false, false) => Some(Outcome::AdminReadCatalog),
                (true, true, false, true) => Some(Outcome::AdminWriteCatalog),
                (true, true, true, false) => Some(Outcome::DevReadCatalog),
                (true, true, true, true) => Some(Outcome::DevWriteCatalog),
                _ => None,
            });
        };
        if tools.len() != 12 || !cursors.insert(cursor.to_owned()) {
            return Ok(None);
        }
        // Store only the current reply and the cursors needed to reject cycles.
        let following = client
            .rpc(path, token, "tools/list", json!({"cursor": cursor}))
            .await?;
        next_page = following;
        page = &next_page;
    }
    Ok(None)
}

async fn non_header_request(client: &Client, key: &Key) -> Result<Reply> {
    let mut url = client.url(key.endpoint.path())?;
    let mut params = key.operation.params();
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "obsr-compat-qa", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    if key.identity == Credential::Url {
        url.query_pairs_mut()
            .append_pair("access_token", "synthetic-fixture-credential");
    }
    let mut request = client
        .http()
        .post(url)
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("Mcp-Protocol-Version", VERSION)
        .header("Mcp-Method", key.operation.method());
    if let Some(name) = params["name"].as_str() {
        request = request.header("Mcp-Name", name);
    }
    if key.identity == Credential::Cookie {
        request = request.header(
            header::COOKIE,
            "__Host-obsr_session=synthetic-fixture-credential",
        );
    }
    let reply = request
        .json(&json!({"jsonrpc":"2.0", "id":1, "method":key.operation.method(), "params":params}))
        .send()
        .await
        .map_err(|_| anyhow!("MCP credential transport probe request failed"))?;
    let status = reply.status();
    let headers = reply.headers().clone();
    let body = if status == StatusCode::OK {
        reply
            .json()
            .await
            .map_err(|_| anyhow!("MCP credential transport probe returned invalid JSON"))?
    } else {
        Value::Null
    };
    Ok(Reply {
        status,
        headers,
        body,
    })
}

async fn project_roles(
    client: &Client,
    auth: &Authority,
    credentials: &Credentials,
    expected: &ProjectExpectations,
) -> Result<Vec<Evidence>> {
    let prefix = env::var("OBSR_MCP_PROJECT")
        .context("missing OBSR_MCP_PROJECT for the maintainer matrix fixture")?;
    ensure!(
        !prefix.is_empty()
            && prefix.len() <= 200
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-+_.:".contains(&b)),
        "invalid OBSR_MCP_PROJECT fixture prefix"
    );
    let project = format!("{prefix}:matrix-{}", Uuid::new_v4().simple());
    let admin = auth.bff(Role::Admin).await?;
    let admin_api = auth.human(Role::Admin, Audience::Api).await?;
    let path = format!("/ui-api/v1/projects/{project}");
    let create = admin.http().put(auth.api_url(&format!("/source/{project}/_meta"))?)
        .bearer_auth(admin_api.token())
        .header(header::CONTENT_TYPE, "application/xml")
        .header(header::IF_NONE_MATCH, "*")
        .body(format!(
            r#"<project name="{project}"><title>MCP role matrix</title><description>Disposable private fixture</description><access><disable/></access></project>"#
        ));
    let result = async {
        project_request(create, StatusCode::OK, "create private project").await?;
        let roles = format!("{path}/roles");
        set_maintainer(&admin, &roles, true).await?;
        let first_package = json!({"name": "seed", "title": "Seed package", "description": "Role matrix fixture"});
        project_request(
            bff_write(&admin, reqwest::Method::POST, &format!("{path}/packages"))?.json(&first_package),
            StatusCode::CREATED, "create seed package",
        ).await?;

        let mut cursor = None;
        let mut rows = Vec::new();
        for (identity, endpoint, operation, outcome) in expected.cells() {
            if identity == Credential::RevokedAlice && operation == Operation::ProjectRead {
                set_maintainer(&admin, &roles, false).await?;
            }
            let key = ProjectExpectations::key(identity, endpoint, operation);
            let args = match operation {
                Operation::ProjectWrite => {
                    let body = json!({"name": "maintainer", "title": "Maintainer package", "description": "Created via MCP"});
                    json!({"name":"obsr_project_write", "arguments":{
                        "action":"create_package", "project":project, "body":body.to_string(),
                    }})
                }
                Operation::ProjectRead => json!({"name":"obsr_project_read", "arguments":{
                    "action":"list_packages", "project":project, "page_limit":1,
                }}),
                Operation::ProjectCursor => {
                    let Some(cursor) = cursor.as_deref() else { continue };
                    json!({"name":"obsr_project_read", "arguments":{
                        "action":"list_packages", "project":project, "page_limit":1, "cursor":cursor,
                    }})
                }
                _ => unreachable!("project matrix contains only fixture operations"),
            };
            let token = credentials.identity(&key)?.map(Identity::token);
            let reply = client.rpc(endpoint.path(), token, operation.method(), args).await?;
            if identity == Credential::Alice && operation == Operation::ProjectRead {
                cursor = reply.body.pointer("/result/structuredContent/next_cursor")
                    .and_then(Value::as_str).filter(|value| !value.is_empty()).map(str::to_owned);
            }
            let mut row = project_evidence(reply, key, outcome);
            if identity == Credential::Alice && operation == Operation::ProjectRead && cursor.is_none() {
                row.actual = None;
            }
            rows.push(row);
        }
        Ok::<_, anyhow::Error>(rows)
    }.await;

    let cleanup = async {
        let deleted = bff_write(&admin, reqwest::Method::DELETE, &path)?
            .send()
            .await
            .map_err(|_| anyhow!("could not clean up private role matrix project"))?;
        ensure!(
            matches!(
                deleted.status(),
                StatusCode::NO_CONTENT | StatusCode::NOT_FOUND
            ),
            "private role matrix cleanup returned HTTP {}",
            deleted.status()
        );
        project_request(
            admin.http().get(admin.url(&path)?),
            StatusCode::NOT_FOUND,
            "verify private project cleanup",
        )
        .await?;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    match (result, cleanup) {
        (Ok(rows), Ok(())) => Ok(rows),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(error.context(cleanup)),
    }
}

async fn set_maintainer(admin: &BffSession, path: &str, grant: bool) -> Result<()> {
    let current = project_request(
        admin.http().get(admin.url(path)?),
        StatusCode::OK,
        "read fixture roles",
    )
    .await?;
    let etag = current
        .headers()
        .get(header::ETAG)
        .context("fixture roles response omitted ETag")?
        .clone();
    let mut roles: Value = current
        .json()
        .await
        .map_err(|_| anyhow!("fixture role list was not JSON"))?;
    let users = roles["users"]
        .as_array_mut()
        .context("fixture roles response omitted users")?;
    users.retain(|binding| binding["login"].as_str() != Some("alice"));
    if grant {
        users.push(json!({"login": "alice", "role": "maintainer"}));
    }
    let updated = project_request(
        bff_write(admin, reqwest::Method::PUT, path)?
            .header(header::IF_MATCH, etag)
            .json(&roles),
        StatusCode::OK,
        "update Alice fixture maintainer role",
    )
    .await?;
    let value: Value = updated
        .json()
        .await
        .map_err(|_| anyhow!("updated fixture role list was not JSON"))?;
    let users = value["users"]
        .as_array()
        .context("updated fixture roles response omitted users")?;
    ensure!(
        users
            .iter()
            .any(|binding| binding["login"].as_str() == Some("alice")
                && binding["role"].as_str() == Some("maintainer"))
            == grant,
        "fixture did not apply the Alice maintainer role update"
    );
    Ok(())
}

fn bff_write(
    session: &BffSession,
    method: reqwest::Method,
    path: &str,
) -> Result<reqwest::RequestBuilder> {
    let url = session.url(path)?;
    let origin = url.origin().ascii_serialization();
    Ok(session
        .http()
        .request(method, url)
        .header(header::ORIGIN, origin)
        .header("X-CSRF-Token", session.csrf()))
}

async fn project_request(
    request: reqwest::RequestBuilder,
    expected: StatusCode,
    action: &str,
) -> Result<reqwest::Response> {
    let reply = request
        .send()
        .await
        .map_err(|_| anyhow!("{action} request failed"))?;
    ensure!(
        reply.status() == expected,
        "{action} returned HTTP {}, expected {expected}",
        reply.status()
    );
    Ok(reply)
}

fn project_evidence(reply: Reply, key: Key, expected: Outcome) -> Evidence {
    let trace_id = header_trace(&reply);
    let upstream_status = reply
        .body
        .pointer("/result/structuredContent/upstream_status")
        .and_then(Value::as_u64);
    let rpc_error = reply.body.pointer("/error/code").and_then(Value::as_i64);
    let actual = match reply.status {
        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => Some(Outcome::ObjectDenied),
        StatusCode::OK if rpc_error.is_none() => {
            if matches!(upstream_status, Some(403 | 404))
                && reply
                    .body
                    .pointer("/result/isError")
                    .and_then(Value::as_bool)
                    == Some(true)
            {
                Some(Outcome::ObjectDenied)
            } else {
                call_result(&key, &reply.body, trace_id)
            }
        }
        _ => None,
    };
    Evidence {
        key,
        expected,
        actual,
        http_status: reply.status.as_u16(),
        rpc_error,
        upstream_status,
        trace_id: trace_id.map(|trace| trace.to_string()),
    }
}

fn expected_cells() -> Result<BTreeMap<Key, Outcome>> {
    let matrix = Matrix::load()?;
    let mut expected = BTreeMap::new();
    for phase in PHASES {
        expected.extend(matrix.cells(phase)?);
    }
    expected.extend(matrix.project.cells().into_iter().map(
        |(identity, endpoint, operation, outcome)| {
            (
                ProjectExpectations::key(identity, endpoint, operation),
                outcome,
            )
        },
    ));
    Ok(expected)
}

impl Outcome {
    fn status_matches(self, row: &Evidence) -> bool {
        match self {
            Self::Anonymous | Self::InvalidToken => {
                row.http_status == 401 && row.rpc_error.is_none()
            }
            Self::BadRequest => row.http_status == 400 && row.rpc_error.is_none(),
            Self::NotFound => row.http_status == 404 && row.rpc_error.is_none(),
            Self::ObjectDenied => {
                row.rpc_error.is_none()
                    && (matches!(row.http_status, 403 | 404)
                        || row.http_status == 200 && matches!(row.upstream_status, Some(403 | 404)))
            }
            Self::HiddenTool => row.http_status == 200 && row.rpc_error == Some(-32602),
            _ => row.http_status == 200 && row.rpc_error.is_none() && row.upstream_status.is_none(),
        }
    }
}

pub(super) fn evaluate(evidence: &[Evidence]) -> Result<()> {
    let mut expected = expected_cells()?;
    let mut failures = Vec::new();
    for row in evidence {
        let key = &row.key;
        let Some(expect) = expected.remove(key) else {
            failures.push(format!("unexpected or duplicate cell: {key:?}"));
            continue;
        };
        if row.expected != expect
            || row.actual != Some(expect)
            || !expect.status_matches(row)
            || (expect != Outcome::NotFound
                && !row
                    .trace_id
                    .as_deref()
                    .is_some_and(|trace| Uuid::try_parse(trace).is_ok()))
        {
            failures.push(format!(
                "{key:?}: expected {expect:?}, observed {:?} (HTTP {}, RPC {:?}, upstream {:?}, trace {:?})",
                row.actual, row.http_status, row.rpc_error, row.upstream_status, row.trace_id,
            ));
        }
    }
    failures.extend(expected.keys().map(|key| format!("missing cell: {key:?}")));
    ensure!(
        failures.is_empty(),
        "MCP authorization matrix:\n{}",
        failures.join("\n")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn build_evaluation_requires_rw_without_claiming_a_mutation() -> Result<()> {
        let client = Client::new("http://127.0.0.1", None)?;
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            "x-request-id",
            reqwest::header::HeaderValue::from_str(&Uuid::nil().to_string())?,
        );
        let reply = Reply {
            status: StatusCode::OK,
            headers,
            body: json!({"result":{"tools":[
                {"name":"obsr_build_evaluate","annotations":{"readOnlyHint":true}},
                {"name":BASE_TOOL,"annotations":{"readOnlyHint":true}}
            ]}}),
        };
        assert_eq!(
            catalog(&client, "/", None, &reply).await?,
            Some(Outcome::MemberWriteCatalog)
        );
        Ok(())
    }

    #[test]
    fn matrix_rejects_absent_repeated_and_mismatched_observations() {
        let mut evidence: Vec<_> = expected_cells()
            .expect("matrix fixture")
            .into_iter()
            .map(|(key, outcome)| {
                let (http_status, rpc_error) = match outcome {
                    Outcome::InvalidToken | Outcome::Anonymous => (401, None),
                    Outcome::BadRequest => (400, None),
                    Outcome::NotFound | Outcome::ObjectDenied => (404, None),
                    Outcome::HiddenTool => (200, Some(-32602)),
                    _ => (200, None),
                };
                Evidence {
                    key,
                    expected: outcome,
                    actual: Some(outcome),
                    http_status,
                    rpc_error,
                    upstream_status: None,
                    trace_id: Some(Uuid::nil().to_string()),
                }
            })
            .collect();
        evaluate(&evidence).expect("all required observations present");
        let missing = evidence.pop().expect("non-empty matrix");
        assert!(
            evaluate(&evidence)
                .expect_err("missing observation")
                .to_string()
                .contains("missing cell")
        );
        evidence.push(missing);
        evidence[0].actual = None;
        assert!(
            evaluate(&evidence)
                .expect_err("unrecognized outcome")
                .to_string()
                .contains("observed None")
        );
        evidence[0].actual = Some(evidence[0].expected);
        evidence[0].http_status = 500;
        assert!(
            evaluate(&evidence)
                .expect_err("mismatched HTTP response")
                .to_string()
                .contains("HTTP 500")
        );
        let repeated = serde_json::from_value(
            serde_json::to_value(&evidence[0]).expect("serialize observation"),
        )
        .expect("deserialize observation");
        evidence.push(repeated);
        assert!(
            evaluate(&evidence)
                .expect_err("duplicate observation")
                .to_string()
                .contains("duplicate cell")
        );
    }
}
