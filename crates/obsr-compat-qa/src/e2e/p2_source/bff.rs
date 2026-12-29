use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{
    Body, Certificate, Client, Method, RequestBuilder, Response, StatusCode, Url,
    header::{self, HeaderValue},
    redirect, retry,
};
use roxmltree::Document;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};

use crate::e2e::Run;

const PROJECT: &str = "obsr-e2e:p2-bff";
const USER: &str = "alice";
const LOGIN: &str = "/ui-api/v1/auth/login";
const CALLBACK: &str = "/ui-api/v1/auth/callback";
const SESSION: &str = "/ui-api/v1/session";
const LOGOUT: &str = "/ui-api/v1/auth/logout";
const IDP_AUTH: &str = "/realms/obsr/protocol/openid-connect/auth";
const IDP_FORM: &str = "/realms/obsr/login-actions/authenticate";
const REQUEST_LIMIT: Duration = Duration::from_secs(20);
const STREAM_LIFETIME: Duration = Duration::from_secs(90);
const SETTLE_LIMIT: Duration = Duration::from_secs(120);
const FIXTURE_LIMIT: Duration = Duration::from_secs(600);
const POLL_INTERVAL: Duration = Duration::from_millis(500);
const SSE_LIMIT: usize = 16 * 1024;

const ARCHIVE: &[u8] =
    include_bytes!("../../../scenarios/p2-source/data/services/service-input.tar");
const SERVICE: &str = r#"<services><service name="extract_file">
  <param name="archive">service-input.tar</param>
  <param name="files">q0/payload.txt</param>
</service></services>"#;
const PAYLOAD: &str = "The source-service chain preserves these bytes.\n";
const EDIT: &str = "A newer checked-in source edit must survive the stale merge.\n";

impl Run {
    pub(in crate::e2e) async fn p2_bff(&mut self) -> Result<()> {
        // The existing admin login first checks the e2e-owned kind cluster.
        ensure!(
            !self.admin_token.is_empty(),
            "BFF requires the kind admin login"
        );
        let browser = Browser::login(self).await?;
        let check = timeout(FIXTURE_LIMIT, self.bff_fixture(&browser))
            .await
            .context("source-service BFF fixture timed out")
            .and_then(|result| result);
        let (project, session) = tokio::join!(self.delete_bff_project(), browser.logout());
        let cleanup = project.and(session);
        match (check, cleanup) {
            (Err(error), Err(cleanup)) => {
                Err(error.context(format!("BFF cleanup also failed: {cleanup:#}")))
            }
            (Err(error), _) => Err(error),
            (Ok(()), result) => result,
        }
    }

    async fn delete_bff_project(&mut self) -> Result<()> {
        let path = format!("/source/{PROJECT}?force=1");
        let operation = "delete BFF project";
        let mut response = send(self.admin_request(Method::DELETE, &path), operation).await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            // A timed-out fixture can outlive the admin access token.
            drop(response);
            self.login_admin().await?;
            response = send(self.admin_request(Method::DELETE, &path), operation).await?;
        }
        ensure!(
            matches!(response.status(), StatusCode::OK | StatusCode::NOT_FOUND),
            "delete BFF project: HTTP {}",
            response.status()
        );
        Ok(())
    }

    async fn bff_fixture(&mut self, browser: &Browser) -> Result<()> {
        self.delete_bff_project().await?;
        xml_put(
            self.admin_request(Method::PUT, &format!("/source/{PROJECT}/_meta")),
            format!(
                r#"<project name="{PROJECT}"><title>Source service BFF</title><description/>
                   <person userid="{USER}" role="maintainer"/></project>"#
            ),
            "create BFF project",
        )
        .await?;

        Package::new(self, browser, "lifecycle")
            .lifecycle()
            .await
            .context("BFF service lifecycle")?;
        Package::new(self, browser, "concurrent")
            .concurrent()
            .await
            .context("concurrent BFF source service commands")
    }
}

pub(in crate::e2e) struct Browser {
    client: Client,
    ui: Url,
    cookie: HeaderValue,
    csrf: HeaderValue,
}

impl Browser {
    pub(in crate::e2e) async fn login(run: &Run) -> Result<Self> {
        Self::login_as(run, USER, "OBSR_ALICE_PASSWORD").await
    }

    pub(super) async fn login_as(run: &Run, user: &str, credential: &str) -> Result<Self> {
        let api = crate::http::credential_url(&run.api)?;
        let host = api.host_str().context("BFF API hostname is missing")?;
        let domain = host
            .strip_prefix("api.")
            .or_else(|| (host == "127.0.0.1").then_some("localhost"))
            .context("BFF requires the disposable API hostname or a loopback address")?;
        ensure!(
            api.scheme() == "https" && api.path() == "/",
            "BFF requires the disposable HTTPS API origin"
        );
        let port = api
            .port_or_known_default()
            .context("BFF API port is missing")?;
        let build_host = format!("build.{domain}");
        let idp_host = format!("id.{domain}");
        let ui = Url::parse(&format!("https://{build_host}:{port}"))?;
        let idp = Url::parse(&format!("https://{idp_host}:{port}"))?;
        let ca = run.ca.as_deref().context("kind BFF requires the kind CA")?;
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let client = Client::builder()
            .no_proxy()
            .retry(retry::never())
            .redirect(redirect::Policy::none())
            .resolve(&build_host, loopback)
            .resolve(&idp_host, loopback)
            .tls_certs_merge(Certificate::from_pem_bundle(&fs::read(ca)?)?)
            .timeout(REQUEST_LIMIT)
            .build()?;

        let begin = request(
            client.get(ui.join(LOGIN)?),
            StatusCode::SEE_OTHER,
            "start BFF login",
        )
        .await?;
        let authorization = redirect_to(&begin, &idp, IDP_AUTH)?;
        let state_cookie = cookies(&begin, Some("__Host-obsr_login"))?;
        let login = request(
            client.get(authorization),
            StatusCode::OK,
            "read kind login form",
        )
        .await?;
        let idp_cookies = cookies(&login, None)?;
        let page = login.text().await.map_err(reqwest::Error::without_url)?;
        let action = login_action(&page).context("kind login form has no action")?;
        let form = same_endpoint(&idp, IDP_FORM, &action)?;
        let password = fixture_password(run, credential)?;
        let accepted = send(
            client
                .post(form)
                .header(header::COOKIE, idp_cookies)
                .form(&[("username", user), ("password", password.as_str())]),
            "submit kind login",
        )
        .await?;
        ensure!(
            accepted.status().is_redirection(),
            "kind login did not redirect to the BFF"
        );
        let callback = redirect_to(&accepted, &ui, CALLBACK)?;
        let callback = request(
            client.get(callback).header(header::COOKIE, state_cookie),
            StatusCode::SEE_OTHER,
            "finish BFF login",
        )
        .await?;
        let cookie = cookies(&callback, Some("__Host-obsr_session"))?;
        let session: Value = read_json(
            request(
                client
                    .get(ui.join(SESSION)?)
                    .header(header::COOKIE, &cookie),
                StatusCode::OK,
                "read BFF session",
            )
            .await?,
        )
        .await?;
        ensure!(
            session["user"]["login"] == user,
            "BFF session belongs to the wrong fixture user"
        );
        let csrf = session["csrf_token"]
            .as_str()
            .filter(|token| !token.is_empty())
            .context("BFF session has no CSRF token")?;
        Ok(Self {
            client,
            ui,
            cookie,
            csrf: sensitive_header(csrf)?,
        })
    }

    pub(in crate::e2e) async fn set_worker_policy(
        run: &Run,
        projects: &[&str],
        isolation: &str,
        pool: &str,
    ) -> Result<()> {
        ensure!(
            !run.admin_token.is_empty(),
            "worker policy requires managed admin login"
        );
        ensure!(
            !pool.trim().is_empty(),
            "worker policy requires a named pool"
        );
        let browser = Self::login_as(run, "admin", "OBSR_ADMIN_PASSWORD").await?;
        let evidence_path = run
            .artifacts
            .join(format!("{}.worker-policy.tsv", run.step));
        let result = browser
            .set_policies(&evidence_path, projects, isolation, pool)
            .await;
        let cleanup = browser.logout().await;
        result.and(cleanup)
    }

    async fn set_policies(
        &self,
        evidence_path: &Path,
        projects: &[&str],
        isolation: &str,
        pool: &str,
    ) -> Result<()> {
        use std::io::Write as _;

        let mut evidence = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(evidence_path)?;
        for project in projects {
            let path = format!("/ui-api/v1/projects/{project}/resource-policy");
            let current = request(
                self.request(Method::GET, &path),
                StatusCode::OK,
                "read fixture policy",
            )
            .await?;
            let etag = current
                .headers()
                .get(header::ETAG)
                .context("fixture policy ETag absent")?
                .clone();
            let mut document: Value = read_json(current).await?;
            let current_policy = document
                .get_mut("policy")
                .context("fixture policy absent")?;
            let mut policy = match current_policy.take() {
                Value::Null => serde_json::Map::new(),
                Value::Object(policy) => policy,
                _ => bail!("unexpected fixture policy document"),
            };
            policy.insert("isolation_policy".into(), json!(isolation));
            policy.insert("worker_pool".into(), json!(pool));
            request(
                self.request(Method::PUT, &path)
                    .header(header::IF_MATCH, etag)
                    .header("x-csrf-token", &self.csrf)
                    .json(&policy),
                StatusCode::OK,
                "set fixture policy",
            )
            .await?;
            let saved: Value = read_json(
                request(
                    self.request(Method::GET, &path),
                    StatusCode::OK,
                    "read effective fixture policy",
                )
                .await?,
            )
            .await?;
            let effective = &saved["effective"];
            ensure!(
                effective["isolation_policy"] == isolation && effective["worker_pool"] == pool,
                "{project}: expected effective worker policy {isolation}/{pool}, got {:?}/{:?}",
                effective["isolation_policy"],
                effective["worker_pool"]
            );
            writeln!(evidence, "{project}\t{isolation}\t{pool}")?;
        }
        Ok(())
    }

    pub(in crate::e2e) fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.unauthenticated_request(method, path)
            .header(header::COOKIE, &self.cookie)
    }

    pub(super) fn unauthenticated_request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client.request(
            method,
            format!("{}{path}", self.ui.as_str().trim_end_matches('/')),
        )
    }

    fn post(&self, path: &str) -> RequestBuilder {
        self.request(Method::POST, path)
            .header("x-csrf-token", &self.csrf)
    }

    pub(in crate::e2e) async fn logout(&self) -> Result<()> {
        request(self.post(LOGOUT), StatusCode::OK, "close BFF session").await?;
        Ok(())
    }
}

fn fixture_password(run: &Run, key: &str) -> Result<String> {
    let path = match &run.pod_worker {
        Some(config) => config.work().join("private/credentials.env"),
        None => run.root.join("../../deploy/kind/.state/credentials.env"),
    };
    let file = File::open(path).context("open disposable cluster credentials")?;
    for line in BufReader::new(file).lines() {
        let line = line.context("read disposable kind credentials")?;
        if let Some((name, password)) = line.split_once('=')
            && name == key
        {
            ensure!(
                !password.is_empty() && password.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "invalid disposable fixture credential"
            );
            return Ok(password.to_owned());
        }
    }
    bail!("disposable fixture credential not found")
}

fn redirect_to(response: &Response, origin: &Url, path: &str) -> Result<Url> {
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|header| header.to_str().ok())
        .context("kind login redirect is missing its Location")?;
    same_endpoint(origin, path, location)
}

fn same_endpoint(origin: &Url, path: &str, location: &str) -> Result<Url> {
    let url = origin
        .join(location)
        .context("invalid kind login target URL")?;
    ensure!(
        url.origin() == origin.origin()
            && url.path() == path
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "unexpected kind login target (expected {path})"
    );
    Ok(url)
}

fn login_action(html: &str) -> Option<String> {
    // Parse only the named form from the disposable Keycloak login page.
    let start = html[..html.find("id=\"kc-form-login\"")?].rfind('<')?;
    let (form, _) = html[start..].split_once('>')?;
    let attributes = form.strip_prefix("<form ")?;
    let action = attributes.strip_prefix("action=\"").or_else(|| {
        attributes
            .split_once(" action=\"")
            .map(|(_, action)| action)
    })?;
    Some(action.split_once('"')?.0.replace("&amp;", "&"))
}

fn cookies(response: &Response, name: Option<&str>) -> Result<HeaderValue> {
    let mut cookies = String::new();
    for value in response.headers().get_all(header::SET_COOKIE) {
        let pair = value
            .to_str()
            .context("invalid kind login cookie")?
            .split(';')
            .next()
            .context("invalid kind login cookie")?;
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if value.is_empty() || name.is_some_and(|name| name != key) {
            continue;
        }
        if !cookies.is_empty() {
            ensure!(name.is_none(), "duplicate named kind login cookie");
            cookies.push_str("; ");
        }
        cookies.push_str(pair);
    }
    ensure!(
        !cookies.is_empty(),
        "kind login did not set the expected cookie"
    );
    sensitive_header(&cookies)
}

fn sensitive_header(value: &str) -> Result<HeaderValue> {
    let mut header = HeaderValue::from_str(value).context("invalid kind login header")?;
    header.set_sensitive(true);
    Ok(header)
}

struct Package<'a> {
    run: &'a Run,
    browser: &'a Browser,
    name: &'static str,
    source: String,
    services: String,
}

impl<'a> Package<'a> {
    fn new(run: &'a Run, browser: &'a Browser, name: &'static str) -> Self {
        Self {
            run,
            browser,
            name,
            source: format!("/source/{PROJECT}/{name}"),
            services: format!("/ui-api/v1/projects/{PROJECT}/packages/{name}/services"),
        }
    }

    async fn seed(&self) -> Result<()> {
        let name = self.name;
        xml_put(
            self.run
                .admin_request(Method::PUT, &format!("{}/_meta", self.source)),
            format!(
                r#"<package project="{PROJECT}" name="{name}"><title>Source-service input</title>
                   <description/></package>"#
            ),
            "create BFF package",
        )
        .await?;
        self.status().await?.require_idle(None)?;
        self.put("service-input.tar", ARCHIVE).await?;
        self.put("_service", SERVICE).await
    }

    async fn lifecycle(&self) -> Result<()> {
        self.seed().await?;
        let baseline = self.settled(2).await?;
        let mut events = self.events(None).await?;
        events.expect(ServiceEvent::Reset).await?;

        self.rerun().await?;
        events.expect(ServiceEvent::Invalidate).await?;
        let rerun = self.status().await?;
        ensure!(rerun.revision == Some(3), "/runs did not advance HEAD");
        let (baseline_id, baseline_mark) = baseline.identity()?;
        let (rerun_id, rerun_mark) = rerun.identity()?;
        ensure!(
            rerun_id != baseline_id && rerun_mark != baseline_mark,
            "/runs reused the previous run identity"
        );
        drop(events);

        // A write while disconnected must be recovered by GET, not by a replay cursor.
        self.put("edit.txt", EDIT).await?;
        let mut reconnected = self.events(Some("older-cursor")).await?;
        reconnected.expect(ServiceEvent::Reset).await?;
        let current = self.status().await?;
        ensure!(
            current.revision == Some(4),
            "GET after reconnect missed the newer source edit"
        );
        drop(reconnected);

        let fresh = self.settled(4).await?;
        let before = self.directory("").await?;
        before.require_result(4, fresh.identity()?.1)?;
        require_stale(self.merge(2, baseline_mark).await?).await?;
        ensure!(
            self.status().await? == fresh,
            "stale merge changed the BFF state"
        );
        ensure!(
            self.directory("").await? == before,
            "stale merge changed the XML source tree"
        );
        self.require_file("edit.txt", EDIT).await?;

        require_merged(self.merge(4, fresh.identity()?.1).await?, 5).await?;
        self.require_merged_head(5, Some(EDIT)).await
    }

    async fn concurrent(&self) -> Result<()> {
        self.seed().await?;
        let baseline = self.settled(2).await?;
        let original = self.directory("").await?;
        // Both requests are for the same package, and each accepted rerun owns a revision.
        let (left, right) = tokio::join!(self.rerun(), self.rerun());
        left?;
        right?;
        let earlier = self.directory("?rev=3").await?;
        let head = self.settled(4).await?;
        let (_, mark) = head.identity()?;
        let newest = self.directory("").await?;
        newest.require_result(4, mark)?;
        // A still-running revision does not expose its service mark in raw XML.
        ensure!(
            earlier.revision == 3
                && earlier.service_state.is_some()
                && earlier.srcmd5 != original.srcmd5
                && earlier.srcmd5 != newest.srcmd5
                && mark != baseline.identity()?.1,
            "concurrent reruns did not create distinct immutable revisions"
        );

        let (left, right) = tokio::join!(self.merge(4, mark), self.merge(4, mark));
        let (left, right) = (left?, right?);
        let (winner, loser) = if left.status() == StatusCode::OK {
            (left, right)
        } else {
            (right, left)
        };
        require_merged(winner, 5).await?;
        require_stale(loser).await?;
        self.require_merged_head(5, None).await
    }

    async fn status(&self) -> Result<ServiceStatus> {
        read_json(
            request(
                self.browser.request(Method::GET, &self.services),
                StatusCode::OK,
                "read BFF source services",
            )
            .await?,
        )
        .await
    }

    async fn settled(&self, revision: u64) -> Result<ServiceStatus> {
        timeout(SETTLE_LIMIT, async {
            loop {
                let status = self.status().await?;
                ensure!(
                    status.revision == Some(revision),
                    "expected BFF revision {revision}, got {:?}",
                    status.revision
                );
                match status.state {
                    ServiceState::Queued | ServiceState::Running => {
                        ensure!(
                            status.can_run && !status.can_merge,
                            "unsettled run is mergeable or cannot be rerun"
                        );
                        sleep(POLL_INTERVAL).await;
                    }
                    ServiceState::Succeeded => {
                        status.identity()?;
                        ensure!(
                            status.can_run
                                && status.can_merge
                                && status.error.is_none()
                                && matches!(status.steps.as_slice(), [step]
                                    if step.name == "extract_file" && step.mode.is_none()),
                            "BFF succeeded state has incorrect capabilities or steps"
                        );
                        return Ok(status);
                    }
                    state => {
                        bail!("BFF revision {revision} entered {state:?} instead of succeeding")
                    }
                }
            }
        })
        .await
        .with_context(|| {
            format!("source service revision {revision} did not settle on the kind runner")
        })?
    }

    async fn rerun(&self) -> Result<()> {
        let response = request(
            self.browser.post(&format!("{}/runs", self.services)),
            StatusCode::ACCEPTED,
            "accept BFF run request",
        )
        .await?;
        ensure!(
            response.bytes().await?.is_empty(),
            "BFF /runs returned a body instead of a receipt"
        );
        Ok(())
    }

    async fn events(&self, last_event_id: Option<&str>) -> Result<Events> {
        let mut req = self
            .browser
            .request(Method::GET, &format!("{}/events", self.services))
            .header(header::ACCEPT, "text/event-stream");
        if let Some(id) = last_event_id {
            req = req.header("last-event-id", id);
        }
        let operation = "open source service event stream";
        let response = timeout(REQUEST_LIMIT, req.timeout(STREAM_LIFETIME).send())
            .await
            .context(operation)?
            .map_err(reqwest::Error::without_url)
            .context(operation)?;
        expect_status(&response, StatusCode::OK, operation)?;
        ensure!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                == Some("text/event-stream"),
            "source service events are not an SSE response"
        );
        Ok(Events {
            response,
            pending: Vec::new(),
        })
    }

    async fn merge(&self, revision: u64, mark: &str) -> Result<Response> {
        send(
            self.browser
                .post(&format!("{}/merge", self.services))
                .json(&json!({"expectedRev": revision, "expectedMark": mark})),
            "merge BFF service result",
        )
        .await
    }

    async fn put(&self, file: &str, body: impl Into<Body>) -> Result<()> {
        request(
            self.run
                .admin_request(Method::PUT, &format!("{}/{file}", self.source))
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(body),
            StatusCode::OK,
            "commit BFF source file",
        )
        .await?;
        Ok(())
    }

    async fn source(&self, suffix: &str) -> Result<String> {
        Ok(request(
            self.run
                .admin_request(Method::GET, &format!("{}{suffix}", self.source)),
            StatusCode::OK,
            "read BFF package through OBS",
        )
        .await?
        .text()
        .await?)
    }

    async fn directory(&self, query: &str) -> Result<Directory> {
        Directory::parse(&self.source(query).await?)
    }

    async fn require_file(&self, name: &str, contents: &str) -> Result<()> {
        ensure!(
            self.source(&format!("/{name}")).await? == contents,
            "OBS file {name} has unexpected contents"
        );
        Ok(())
    }

    async fn require_merged_head(&self, revision: u64, edit: Option<&str>) -> Result<()> {
        self.status().await?.require_idle(Some(revision))?;
        let merged = self.directory("").await?;
        ensure!(
            merged.revision == revision && merged.service_state.is_none() && merged.mark.is_none(),
            "merged OBS HEAD has an unexpected revision or retains service state"
        );
        let expected = ["edit.txt", "payload.txt", "service-input.tar"];
        let names = if edit.is_some() {
            &expected[..]
        } else {
            &expected[1..]
        };
        ensure!(
            merged
                .entries
                .keys()
                .map(String::as_str)
                .eq(names.iter().copied()),
            "merged OBS HEAD does not contain exactly the expected unprefixed files"
        );
        self.require_file("payload.txt", PAYLOAD).await?;
        if let Some(edit) = edit {
            self.require_file("edit.txt", edit).await?;
        }
        Ok(())
    }
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct ServiceStatus {
    revision: Option<u64>,
    run_id: Option<u64>,
    mark: Option<String>,
    state: ServiceState,
    steps: Vec<ServiceStep>,
    error: Option<String>,
    can_run: bool,
    can_merge: bool,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum ServiceState {
    Idle,
    Queued,
    Running,
    Succeeded,
    Failed,
}

#[derive(Deserialize, PartialEq, Eq)]
struct ServiceStep {
    name: String,
    mode: Option<String>,
}

impl ServiceStatus {
    fn identity(&self) -> Result<(u64, &str)> {
        let id = self
            .run_id
            .filter(|id| *id > 0)
            .context("BFF run ID missing")?;
        let mark = self
            .mark
            .as_deref()
            .filter(|mark| {
                mark.len() == 32
                    && mark
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            .context("BFF run mark missing or invalid")?;
        Ok((id, mark))
    }

    fn require_idle(&self, revision: Option<u64>) -> Result<()> {
        ensure!(
            self.state == ServiceState::Idle
                && self.revision == revision
                && self.run_id.is_none()
                && self.mark.is_none()
                && self.steps.is_empty()
                && self.error.is_none()
                && !self.can_run
                && !self.can_merge,
            "BFF did not report idle HEAD at revision {revision:?} without a run"
        );
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
struct Directory {
    revision: u64,
    srcmd5: String,
    service_state: Option<String>,
    mark: Option<String>,
    entries: BTreeMap<String, String>,
}

impl Directory {
    fn parse(xml: &str) -> Result<Self> {
        let doc = Document::parse(xml).context("invalid OBS source directory XML")?;
        let directory = doc.root_element();
        ensure!(
            directory.has_tag_name("directory"),
            "OBS response is not a source directory"
        );
        let revision = directory
            .attribute("rev")
            .context("OBS directory revision missing")?
            .parse()?;
        let srcmd5 = directory
            .attribute("srcmd5")
            .context("OBS directory digest missing")?;
        let service = directory
            .children()
            .find(|child| child.has_tag_name("serviceinfo"));
        let entries = directory
            .children()
            .filter(|child| child.has_tag_name("entry"))
            .map(|entry| {
                let name = entry
                    .attribute("name")
                    .context("OBS source entry missing name")?;
                let md5 = entry
                    .attribute("md5")
                    .context("OBS source entry missing digest")?;
                Ok((name.to_owned(), md5.to_owned()))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            revision,
            srcmd5: srcmd5.to_owned(),
            service_state: service
                .and_then(|node| node.attribute("code"))
                .map(str::to_owned),
            mark: service
                .and_then(|node| node.attribute("xsrcmd5"))
                .map(str::to_owned),
            entries,
        })
    }

    fn require_result(&self, revision: u64, mark: &str) -> Result<()> {
        ensure!(
            self.revision == revision
                && self.service_state.as_deref() == Some("succeeded")
                && self.mark.as_deref() == Some(mark),
            "OBS XML does not show the successful BFF result at revision {revision}"
        );
        Ok(())
    }
}

async fn require_stale(response: Response) -> Result<()> {
    expect_status(&response, StatusCode::CONFLICT, "reject stale BFF merge")?;
    let problem: Value = read_json(response).await?;
    ensure!(
        problem["code"] == "source_service_stale",
        "BFF returned the wrong merge conflict"
    );
    Ok(())
}

async fn require_merged(response: Response, revision: u64) -> Result<()> {
    expect_status(&response, StatusCode::OK, "accept fresh BFF merge")?;
    let merged: Value = read_json(response).await?;
    ensure!(
        merged["revision"] == revision,
        "BFF merge did not return revision {revision}"
    );
    Ok(())
}

async fn xml_put(req: RequestBuilder, xml: String, operation: &str) -> Result<()> {
    request(
        req.header(header::CONTENT_TYPE, "application/xml")
            .body(xml),
        StatusCode::OK,
        operation,
    )
    .await?;
    Ok(())
}

async fn send(req: RequestBuilder, operation: &str) -> Result<Response> {
    req.timeout(REQUEST_LIMIT)
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .with_context(|| operation.to_owned())
}

async fn request(req: RequestBuilder, expected: StatusCode, operation: &str) -> Result<Response> {
    let response = send(req, operation).await?;
    expect_status(&response, expected, operation)?;
    Ok(response)
}

fn expect_status(response: &Response, expected: StatusCode, operation: &str) -> Result<()> {
    ensure!(
        response.status() == expected,
        "{operation}: expected HTTP {expected}, got {}",
        response.status()
    );
    Ok(())
}

async fn read_json<T: serde::de::DeserializeOwned>(response: Response) -> Result<T> {
    response
        .json()
        .await
        .map_err(reqwest::Error::without_url)
        .context("read public JSON response")
}

#[derive(Debug, PartialEq, Eq)]
enum ServiceEvent {
    Reset,
    Invalidate,
}

struct Events {
    response: Response,
    pending: Vec<u8>,
}

impl Events {
    async fn expect(&mut self, expected: ServiceEvent) -> Result<()> {
        let event = timeout(REQUEST_LIMIT, self.next())
            .await
            .with_context(|| format!("timed out waiting for source service SSE {expected:?}"))??;
        ensure!(
            event == expected,
            "expected SSE {expected:?}, got {event:?}"
        );
        Ok(())
    }

    async fn next(&mut self) -> Result<ServiceEvent> {
        loop {
            if let Some(event) = take_event(&mut self.pending)? {
                return Ok(event);
            }
            let chunk = self
                .response
                .chunk()
                .await?
                .context("source service SSE closed")?;
            ensure!(
                self.pending.len() + chunk.len() <= SSE_LIMIT,
                "source service SSE frame exceeded the read limit"
            );
            self.pending.extend_from_slice(&chunk);
        }
    }
}

fn take_event(buffer: &mut Vec<u8>) -> Result<Option<ServiceEvent>> {
    let mut start = 0;
    let mut end = 0;
    for line in buffer.split_inclusive(|&byte| byte == b'\n') {
        end += line.len();
        if !matches!(line, b"\n" | b"\r\n") {
            continue;
        }
        let event = parse_event(&buffer[start..end])?;
        start = end;
        if event.is_some() {
            buffer.drain(..start);
            return Ok(event);
        }
    }
    buffer.drain(..start);
    Ok(None)
}

fn parse_event(frame: &[u8]) -> Result<Option<ServiceEvent>> {
    let mut event = None;
    let mut data = None::<Cow<'_, str>>;
    let mut id = "";
    for line in std::str::from_utf8(frame)?.lines() {
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => event = Some(value),
            "id" => id = value,
            "data" => match &mut data {
                Some(data) => {
                    let data = data.to_mut();
                    data.push('\n');
                    data.push_str(value);
                }
                None => data = Some(Cow::Borrowed(value)),
            },
            _ => {}
        }
    }
    let Some(data) = data else {
        return Ok(None); // A heartbeat comment is not an application event.
    };
    ensure!(id.is_empty(), "source service SSE exposed a replay cursor");
    ensure!(
        serde_json::from_str::<Value>(&data)? == json!({}),
        "source service SSE must only signal that clients need to refetch"
    );
    Ok(Some(match event {
        Some("reset") => ServiceEvent::Reset,
        Some("invalidate") => ServiceEvent::Invalidate,
        _ => bail!("source service SSE returned an unexpected event type"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn package_worker_policy_requires_effective_isolation_and_pool() -> Result<()> {
        use std::sync::{Arc, Mutex};

        use axum::{Json, Router, extract::Path as ProjectPath, http::HeaderMap, routing::get};

        let work = tempfile::tempdir()?;
        fs::write(
            work.path().join("deploy.env"),
            "API_URL=https://api.localhost\n\
             BUILD_NAMESPACE=build\nPOD_WORKER_DEPLOYMENT=worker\n\
             POD_WORKER_POOL=fixture-pool\nDISK_OVERHEAD_MIB=512\n",
        )?;
        let projects = [
            "obsr-e2e:hello",
            "obsr-e2e:arch",
            "obsr-e2e:debian",
            "obsr-e2e:alpine",
        ];
        for (mode, expected, effective) in [
            ("userns", "any", None),
            ("kata", "vm", None),
            ("kata", "vm", Some(("any", "fixture-pool"))),
            ("kata", "vm", Some(("vm", "other-pool"))),
        ] {
            fs::write(work.path().join("mode"), mode)?;
            let config = crate::e2e::pod_worker::Config::load(work.path())?;
            let policies = Arc::new(Mutex::new(BTreeMap::<String, Value>::new()));
            let read_policies = policies.clone();
            let app = Router::new().route(
                "/ui-api/v1/projects/{project}/resource-policy",
                get(move |ProjectPath(project): ProjectPath<String>| {
                    let policy = read_policies
                        .lock()
                        .expect("read policies")
                        .get(&project)
                        .cloned();
                    async move {
                        let saved = policy.as_ref().map(|policy| {
                            effective.map_or_else(
                                || policy.clone(),
                                |(isolation, pool)| {
                                    json!({"isolation_policy": isolation, "worker_pool": pool})
                                },
                            )
                        });
                        (
                            [(header::ETAG, "\"policy\"")],
                            Json(json!({"policy": policy, "effective": saved})),
                        )
                    }
                })
                .put(
                    move |ProjectPath(project): ProjectPath<String>,
                          headers: HeaderMap,
                          Json(policy): Json<Value>| {
                        assert_eq!(headers[header::IF_MATCH], "\"policy\"");
                        assert_eq!(
                            policy,
                            json!({"isolation_policy": expected, "worker_pool": "fixture-pool"}),
                            "{project}"
                        );
                        policies
                            .lock()
                            .expect("write policy")
                            .insert(project, policy.clone());
                        // The write response echoes the request even if effective policy differs.
                        async move { Json(json!({"policy": policy, "effective": policy})) }
                    },
                ),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let browser = Browser {
                client: Client::builder().no_proxy().build()?,
                ui: Url::parse(&format!("http://{}", listener.local_addr()?))?,
                cookie: HeaderValue::from_static("fixture=session"),
                csrf: HeaderValue::from_static("fixture"),
            };
            let server = tokio::spawn(async move { axum::serve(listener, app).await });
            for project in projects {
                let evidence = work.path().join("policy.tsv");
                fs::write(&evidence, "")?;
                let result = browser
                    .set_policies(&evidence, &[project], config.isolation(), config.pool())
                    .await;
                if let Some((isolation, pool)) = effective {
                    let detail = result
                        .expect_err("accepted the wrong effective policy")
                        .to_string();
                    assert!(
                        detail.contains(&format!("got {:?}/{:?}", json!(isolation), json!(pool))),
                        "{detail}"
                    );
                    assert_eq!(fs::read_to_string(&evidence)?, "");
                } else {
                    result?;
                    assert_eq!(
                        fs::read_to_string(&evidence)?,
                        format!("{project}\t{expected}\tfixture-pool\n"),
                    );
                }
            }
            server.abort();
        }
        Ok(())
    }

    #[test]
    fn sse_keeps_partial_frames_and_ignores_heartbeat_comments() {
        let mut wire = b": heartbeat\r\n\r\nevent: reset\r\ndata: {\r\ndata: }\r".to_vec();
        assert_eq!(take_event(&mut wire).expect("partial reset"), None);
        wire.extend_from_slice(b"\n\r\nevent: invalidate\ndata: {}\n\n");
        assert_eq!(
            take_event(&mut wire).expect("reset"),
            Some(ServiceEvent::Reset)
        );
        assert_eq!(
            take_event(&mut wire).expect("invalidate"),
            Some(ServiceEvent::Invalidate)
        );
    }

    #[test]
    fn sse_rejects_replay_ids_and_nonempty_payloads() {
        for frame in [
            "event: reset\nid: 7\ndata: {}\n\n",
            "event: invalidate\ndata: {\"revision\":4}\n\n",
        ] {
            assert!(
                take_event(&mut frame.as_bytes().to_vec()).is_err(),
                "{frame:?}"
            );
        }
    }

    #[test]
    fn credentials_are_only_submitted_to_the_expected_idp_form() {
        let idp = Url::parse("https://id.example.test:8443").expect("fixture origin");
        let path = "/realms/obsr/login-actions/authenticate";
        let action = login_action(&format!(
            r#"<form action="/other"></form><form action="{path}?a=b&amp;c=d" id="kc-form-login">"#
        ))
        .expect("selected login form");
        let target = same_endpoint(&idp, path, &action).expect("approved login target");
        assert_eq!(target.query(), Some("a=b&c=d"));
        for target in [
            format!("https://other.example.test:8443{path}"),
            format!("http://id.example.test:8443{path}"),
            "/realms/other/login-actions/authenticate".into(),
        ] {
            assert!(same_endpoint(&idp, path, &target).is_err(), "{target}");
        }
    }
}
