use std::{collections::HashSet, net::IpAddr, path::Path, time::Duration};

use obsr_config::components::McpDevKubernetesConfig;
use reqwest::{Certificate, Client, StatusCode, redirect::Policy};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{io::AsyncReadExt, sync::OnceCell};
use url::Url;

use super::redact;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const ACTION_TIMEOUT: Duration = Duration::from_secs(25);
const JSON_BYTES: usize = 4 * 1024 * 1024;
const LIST_LIMIT: usize = 100;
const MAX_LIST_REQUESTS: usize = 16;
const BUILD_CONTAINERS: &[&str] = &["fetch", "build", "transfer"];
const SERVICE_CONTAINERS: &[&str] = &["receive", "service", "send"];

pub(super) struct Kube {
    config: McpDevKubernetesConfig,
    transport: OnceCell<Transport>,
}

pub(super) struct KubePage {
    pub(super) result: Value,
    pub(super) next_cursor: Option<String>,
    pub(super) truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum KubeError {
    BadRequest,
    Forbidden,
    NotFound,
    Unavailable,
}

struct Transport {
    origin: Url,
    client: Client,
}

#[derive(Clone, Copy)]
enum Action {
    Pods,
    Events,
    Log,
}

#[derive(Clone, Copy)]
enum Route<'a> {
    Pods,
    Pod(&'a str),
    Log(&'a str),
    Events,
}

#[derive(Clone, Copy)]
enum Workload {
    Build,
    SourceService,
}

impl Workload {
    fn name(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::SourceService => "source_service",
        }
    }

    fn containers(self) -> &'static [&'static str] {
        match self {
            Self::Build => BUILD_CONTAINERS,
            Self::SourceService => SERVICE_CONTAINERS,
        }
    }
}

#[derive(Deserialize)]
struct ObjectList {
    items: Vec<Value>,
    #[serde(default)]
    metadata: ListMetadata,
}

#[derive(Default, Deserialize)]
struct ListMetadata {
    #[serde(default, rename = "continue")]
    continuation: String,
}

impl Kube {
    pub(super) fn new(config: McpDevKubernetesConfig) -> Self {
        Self {
            config,
            transport: OnceCell::new(),
        }
    }

    pub(super) async fn read(&self, action: &str, query: &str) -> Result<KubePage, KubeError> {
        let action = match action {
            "pods" => Action::Pods,
            "events" => Action::Events,
            "container_log" => Action::Log,
            _ => return Err(KubeError::BadRequest),
        };
        let params = Params::parse(action, query)?;
        let namespace = params.namespace.as_str();
        if !self.config.namespaces.iter().any(|ns| ns == namespace) {
            return Err(KubeError::Forbidden);
        }
        tokio::time::timeout(ACTION_TIMEOUT, async {
            match action {
                Action::Pods => self.pods(namespace, &params).await,
                Action::Events => self.events(namespace, &params).await,
                Action::Log => self.log(namespace, &params).await,
            }
        })
        .await
        .map_err(|_| KubeError::Unavailable)?
    }

    async fn pods(&self, namespace: &str, params: &Params) -> Result<KubePage, KubeError> {
        let mut rows = self
            .owned_pods(namespace, params.pod_uid.as_deref())
            .await?;
        // The wire timestamps are UTC, with optional fractional seconds.
        rows.sort_unstable_by(|a, b| {
            (timestamp_key(&a["created_at"]), uid(a))
                .cmp(&(timestamp_key(&b["created_at"]), uid(b)))
        });
        page(rows, params, uid, |row| row)
    }

    async fn owned_pods(
        &self,
        namespace: &str,
        pod_uid: Option<&str>,
    ) -> Result<Vec<Value>, KubeError> {
        let names = if self.config.build_owner.is_some() {
            "app.kubernetes.io/name in (obsr-build,obsr-source-service-job)"
        } else {
            "app.kubernetes.io/name=obsr-source-service-job"
        };
        self.list(
            namespace,
            Route::Pods,
            Some(("labelSelector", names)),
            |pod| {
                let owned = self.owned_pod(namespace, &pod)?;
                if pod_uid.is_some_and(|uid| uid != owned.uid) {
                    return None;
                }
                owned.project(&pod)
            },
        )
        .await
    }

    async fn events(&self, namespace: &str, params: &Params) -> Result<KubePage, KubeError> {
        let pods = self
            .owned_pods(namespace, params.pod_uid.as_deref())
            .await?;
        let mut objects = HashSet::new();
        for pod in &pods {
            objects.insert(("Pod", name(pod), uid(pod)));
            let job = &pod["owner_job"];
            objects.insert(("Job", name(job), uid(job)));
        }
        let selector = params
            .pod_uid
            .as_ref()
            .map(|uid| format!("involvedObject.uid={uid}"));
        let mut rows = self
            .list(
                namespace,
                Route::Events,
                selector.as_deref().map(|s| ("fieldSelector", s)),
                |event| project_event(&event, namespace, &objects, params.pod_uid.as_deref()),
            )
            .await?;
        rows.sort_unstable_by(|a, b| {
            (timestamp_key(&a.1["last_seen"]), a.0.as_str())
                .cmp(&(timestamp_key(&b.1["last_seen"]), b.0.as_str()))
        });
        page(rows, params, |row| &row.0, |(_, event)| event)
    }

    async fn log(&self, namespace: &str, params: &Params) -> Result<KubePage, KubeError> {
        let pod = params.pod.as_deref().ok_or(KubeError::BadRequest)?;
        let uid = params.pod_uid.as_deref().ok_or(KubeError::BadRequest)?;
        let container = params.container.as_deref().ok_or(KubeError::BadRequest)?;
        self.check_log_pod(namespace, pod, uid, container).await?;
        let mut query = vec![
            ("container", container),
            ("sinceSeconds", "600"),
            ("tailLines", "200"),
            ("limitBytes", "65536"),
        ];
        if params.previous {
            query.push(("previous", "true"));
        }
        let response = self.get(namespace, Route::Log(pod), &query).await?;
        let bytes = response_bytes(response, redact::MAX_BYTES, true).await?;
        // Kubernetes' log subresource has no UID precondition. Do not publish bytes
        // until the name resolves to the same authorized Pod after the body is read.
        self.check_log_pod(namespace, pod, uid, container).await?;
        let output = redact::log(&bytes);
        Ok(KubePage {
            truncated: output.truncated,
            result: json!(output),
            next_cursor: None,
        })
    }

    async fn check_log_pod(
        &self,
        namespace: &str,
        pod: &str,
        expected_uid: &str,
        container: &str,
    ) -> Result<(), KubeError> {
        let response = self.get(namespace, Route::Pod(pod), &[]).await?;
        let object: Value = response_json(response).await?;
        let owned = self
            .owned_pod(namespace, &object)
            .ok_or(KubeError::NotFound)?;
        if owned.name != pod
            || owned.uid != expected_uid
            || !owned.workload.containers().contains(&container)
            || spec_container(&object, container).is_none()
        {
            return Err(KubeError::NotFound);
        }
        Ok(())
    }

    fn owned_pod<'a>(&self, namespace: &str, pod: &'a Value) -> Option<OwnedPod<'a>> {
        let metadata = &pod["metadata"];
        if metadata["namespace"].as_str()? != namespace {
            return None;
        }
        let labels = &metadata["labels"];
        let workload = match labels["app.kubernetes.io/name"].as_str()? {
            "obsr-build"
                if labels["obsr.build/owner"].as_str()?
                    == self.config.build_owner.as_deref()? =>
            {
                Workload::Build
            }
            "obsr-source-service-job"
                if labels["app.kubernetes.io/instance"].as_str()? == self.config.release =>
            {
                Workload::SourceService
            }
            _ => return None,
        };
        let mut controllers = metadata["ownerReferences"]
            .as_array()?
            .iter()
            .filter(|owner| owner["controller"].as_bool() == Some(true));
        let owner = controllers.next()?;
        if owner["kind"] != "Job" || controllers.next().is_some() {
            return None;
        }
        Some(OwnedPod {
            workload,
            name: object_name(metadata["name"].as_str()?)?,
            uid: identifier(metadata["uid"].as_str()?)?,
            owner_name: object_name(owner["name"].as_str()?)?,
            owner_uid: identifier(owner["uid"].as_str()?)?,
        })
    }

    async fn list<T>(
        &self,
        namespace: &str,
        route: Route<'_>,
        selector: Option<(&str, &str)>,
        mut project: impl FnMut(Value) -> Option<T>,
    ) -> Result<Vec<T>, KubeError> {
        let mut rows = Vec::new();
        let mut continuation = String::new();
        let limit = LIST_LIMIT.to_string();
        for _ in 0..MAX_LIST_REQUESTS {
            let mut query = vec![("limit", limit.as_str())];
            query.extend(selector);
            if !continuation.is_empty() {
                query.push(("continue", continuation.as_str()));
            }
            let response = self.get(namespace, route, &query).await?;
            let list: ObjectList = response_json(response).await?;
            if list.items.len() > LIST_LIMIT
                || list.metadata.continuation.len() > 4096
                || (!continuation.is_empty() && list.metadata.continuation == continuation)
            {
                return Err(KubeError::Unavailable);
            }
            rows.extend(list.items.into_iter().filter_map(&mut project));
            if list.metadata.continuation.is_empty() {
                return Ok(rows);
            }
            continuation = list.metadata.continuation;
        }
        // A partial scan cannot safely implement the requested sort/cursor order.
        Err(KubeError::Unavailable)
    }

    async fn get(
        &self,
        namespace: &str,
        route: Route<'_>,
        query: &[(&str, &str)],
    ) -> Result<reqwest::Response, KubeError> {
        let transport = self.transport.get_or_try_init(|| self.connect()).await?;
        let mut url = transport.origin.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| KubeError::Unavailable)?;
            path.clear().extend(["api", "v1", "namespaces", namespace]);
            match route {
                Route::Pods => path.push("pods"),
                Route::Pod(pod) => path.extend(["pods", pod]),
                Route::Log(pod) => path.extend(["pods", pod, "log"]),
                Route::Events => path.push("events"),
            };
        }
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        // Read on every GET so Kubernetes' projected token rotations take effect.
        let bytes = read_file(&self.config.token_file, 16 * 1024).await?;
        let token = std::str::from_utf8(&bytes)
            .map_err(|_| KubeError::Unavailable)?
            .trim();
        if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(KubeError::Unavailable);
        }
        let response = transport
            .client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| KubeError::Unavailable)?;
        match response.status() {
            StatusCode::OK => Ok(response),
            StatusCode::NOT_FOUND if matches!(route, Route::Pod(_) | Route::Log(_)) => {
                Err(KubeError::NotFound)
            }
            _ => Err(KubeError::Unavailable),
        }
    }

    async fn connect(&self) -> Result<Transport, KubeError> {
        let origin = match &self.config.api_url {
            Some(url) => url.clone(),
            None => {
                // The in-cluster service environment uses an IP address (IPv4 or IPv6).
                let ip = std::env::var("KUBERNETES_SERVICE_HOST")
                    .ok()
                    .and_then(|host| host.parse::<IpAddr>().ok())
                    .ok_or(KubeError::Unavailable)?;
                let port = std::env::var("KUBERNETES_SERVICE_PORT")
                    .ok()
                    .and_then(|port| port.parse::<u16>().ok())
                    .filter(|&port| port != 0)
                    .ok_or(KubeError::Unavailable)?;
                Url::parse(&format!("https://{}", std::net::SocketAddr::new(ip, port)))
                    .map_err(|_| KubeError::Unavailable)?
            }
        };
        if origin.scheme() != "https"
            || origin.host().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            return Err(KubeError::Unavailable);
        }
        let pem = read_file(&self.config.ca_file, 128 * 1024).await?;
        let roots = Certificate::from_pem_bundle(&pem).map_err(|_| KubeError::Unavailable)?;
        if roots.is_empty() {
            return Err(KubeError::Unavailable);
        }
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .timeout(REQUEST_TIMEOUT)
            .tls_certs_only(roots)
            .build()
            .map_err(|_| KubeError::Unavailable)?;
        Ok(Transport { origin, client })
    }
}

struct OwnedPod<'a> {
    workload: Workload,
    name: &'a str,
    uid: &'a str,
    owner_name: &'a str,
    owner_uid: &'a str,
}

impl OwnedPod<'_> {
    fn project(&self, pod: &Value) -> Option<Value> {
        let created_at = timestamp(&pod["metadata"]["creationTimestamp"])?;
        let status = &pod["status"];
        let phase = status["phase"]
            .as_str()
            .filter(|value| matches!(*value, "Pending" | "Running" | "Succeeded" | "Failed"))
            .unwrap_or("Unknown");
        let containers: Vec<_> = self
            .workload
            .containers()
            .iter()
            .filter_map(|name| {
                let statuses = spec_container(pod, name)?;
                let entry = statuses
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|entry| entry["name"] == *name)
                    .unwrap_or(&Value::Null);
                let state = &entry["state"];
                let (state_name, reason, exit_code) = if state["terminated"].is_object() {
                    (
                        "terminated",
                        state["terminated"]["reason"].as_str().map(reason),
                        state["terminated"]["exitCode"]
                            .as_i64()
                            .and_then(|v| i32::try_from(v).ok()),
                    )
                } else if state["waiting"].is_object() {
                    (
                        "waiting",
                        state["waiting"]["reason"].as_str().map(reason),
                        None,
                    )
                } else if state["running"].is_object() {
                    ("running", None, None)
                } else {
                    ("unknown", None, None)
                };
                Some(json!({
                    "name": name,
                    "ready": entry["ready"].as_bool().unwrap_or(false),
                    "restart_count": count(&entry["restartCount"], 0),
                    "state": state_name,
                    "reason": reason,
                    "exit_code": exit_code,
                }))
            })
            .collect();
        Some(json!({
            "name": self.name,
            "uid": self.uid,
            "workload": self.workload.name(),
            "owner_job": {"name": self.owner_name, "uid": self.owner_uid},
            "phase": phase,
            "created_at": created_at,
            "containers": containers,
        }))
    }
}

fn spec_container<'a>(pod: &'a Value, name: &str) -> Option<&'a Value> {
    [
        ("initContainers", "initContainerStatuses"),
        ("containers", "containerStatuses"),
    ]
    .into_iter()
    .find(|(spec, _)| {
        pod["spec"][spec]
            .as_array()
            .is_some_and(|entries| entries.iter().any(|entry| entry["name"] == name))
    })
    .map(|(_, statuses)| &pod["status"][statuses])
}

fn project_event(
    event: &Value,
    namespace: &str,
    objects: &HashSet<(&str, &str, &str)>,
    pod_uid: Option<&str>,
) -> Option<(String, Value)> {
    let metadata = &event["metadata"];
    let involved = &event["involvedObject"];
    if metadata["namespace"].as_str()? != namespace
        || involved["namespace"]
            .as_str()
            .is_some_and(|ns| ns != namespace)
    {
        return None;
    }
    let event_uid = identifier(metadata["uid"].as_str()?)?;
    let kind = involved["kind"].as_str()?;
    let name = involved["name"].as_str()?;
    let uid = involved["uid"].as_str()?;
    if !objects.contains(&(kind, name, uid)) || pod_uid.is_some_and(|pod| pod != uid) {
        return None;
    }
    let first = timestamp(&event["firstTimestamp"])
        .or_else(|| timestamp(&event["eventTime"]))
        .or_else(|| timestamp(&metadata["creationTimestamp"]));
    let last = timestamp(&event["series"]["lastObservedTime"])
        .or_else(|| timestamp(&event["lastTimestamp"]))
        .or(first);
    let kind_of_event = event["type"]
        .as_str()
        .filter(|value| matches!(*value, "Normal" | "Warning"))
        .unwrap_or("Other");
    Some((
        event_uid.to_owned(),
        json!({
            "type": kind_of_event,
            "reason": reason(event["reason"].as_str().unwrap_or_default()),
            "count": count(&event["series"]["count"], count(&event["count"], 1)),
            "first_seen": first,
            "last_seen": last,
            "involved": {"kind": kind, "name": name, "uid": uid},
        }),
    ))
}

#[derive(Default)]
struct Params {
    namespace: String,
    pod: Option<String>,
    pod_uid: Option<String>,
    container: Option<String>,
    previous: bool,
    cursor: Option<String>,
    limit: usize,
}

impl Params {
    fn parse(action: Action, query: &str) -> Result<Self, KubeError> {
        if query.len() > 4096 {
            return Err(KubeError::BadRequest);
        }
        let mut params = Self::default();
        let log = matches!(action, Action::Log);
        let mut seen = HashSet::new();
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            let field = match key.as_ref() {
                "namespace" if !value.is_empty() => {
                    params.namespace = value.into_owned();
                    "namespace"
                }
                "pod_uid" if identifier(&value).is_some() => {
                    params.pod_uid = Some(value.into_owned());
                    "pod_uid"
                }
                "pod" if log && object_name(&value).is_some() => {
                    params.pod = Some(value.into_owned());
                    "pod"
                }
                "container" if log && dns_label(&value) => {
                    params.container = Some(value.into_owned());
                    "container"
                }
                "previous" if log => {
                    params.previous = match value.as_ref() {
                        "true" => true,
                        "false" => false,
                        _ => return Err(KubeError::BadRequest),
                    };
                    "previous"
                }
                "cursor" if !log && identifier(&value).is_some() => {
                    params.cursor = Some(value.into_owned());
                    "cursor"
                }
                "page_limit" if !log => {
                    params.limit = value.parse::<usize>().map_err(|_| KubeError::BadRequest)?;
                    if !(1..=100).contains(&params.limit) {
                        return Err(KubeError::BadRequest);
                    }
                    "page_limit"
                }
                _ => return Err(KubeError::BadRequest),
            };
            if !seen.insert(field) {
                return Err(KubeError::BadRequest);
            }
        }
        if params.namespace.is_empty()
            || (log
                && (params.pod.is_none() || params.pod_uid.is_none() || params.container.is_none()))
        {
            return Err(KubeError::BadRequest);
        }
        if params.limit == 0 {
            params.limit = 100;
        }
        Ok(params)
    }
}

fn dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    bytes.len() <= 63
        && bytes.first().is_some_and(alnum)
        && bytes.last().is_some_and(alnum)
        && bytes.iter().all(|b| alnum(b) || *b == b'-')
}

fn object_name(value: &str) -> Option<&str> {
    (value.len() <= 253 && value.split('.').all(dns_label)).then_some(value)
}

fn identifier(value: &str) -> Option<&str> {
    (!value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
    .then_some(value)
}

fn reason(value: &str) -> &str {
    if !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        value
    } else {
        "other"
    }
}

fn timestamp(value: &Value) -> Option<&str> {
    let value = value.as_str()?;
    let raw = value.strip_suffix('Z')?;
    let bytes = raw.as_bytes();
    if !(19..=29).contains(&bytes.len()) {
        return None;
    }
    for (index, &byte) in bytes.iter().enumerate() {
        let expected = match index {
            4 | 7 => b'-',
            10 => b'T',
            13 | 16 => b':',
            19 if bytes.len() > 20 => b'.',
            _ if byte.is_ascii_digit() => continue,
            _ => return None,
        };
        if expected != byte {
            return None;
        }
    }
    (bytes.len() != 20).then_some(value)
}

fn timestamp_key(value: &Value) -> &str {
    value.as_str().unwrap_or_default().trim_end_matches('Z')
}

fn name(value: &Value) -> &str {
    value["name"].as_str().unwrap_or_default()
}

fn uid(value: &Value) -> &str {
    value["uid"].as_str().unwrap_or_default()
}

fn count(value: &Value, default: u32) -> u32 {
    value
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(default)
}

fn page<T>(
    rows: Vec<T>,
    params: &Params,
    boundary: impl Fn(&T) -> &str,
    project: impl FnMut(T) -> Value,
) -> Result<KubePage, KubeError> {
    let start = match params.cursor.as_deref() {
        Some(cursor) => {
            rows.iter()
                .position(|row| boundary(row) == cursor)
                .ok_or(KubeError::BadRequest)?
                + 1
        }
        None => 0,
    };
    let end = rows.len().min(start + params.limit);
    let truncated = end < rows.len();
    let next_cursor = truncated.then(|| boundary(&rows[end - 1]).to_owned());
    let items = rows
        .into_iter()
        .skip(start)
        .take(end - start)
        .map(project)
        .collect();
    Ok(KubePage {
        result: Value::Object(
            [("items".into(), Value::Array(items))]
                .into_iter()
                .collect(),
        ),
        next_cursor,
        truncated,
    })
}

async fn read_file(path: &Path, max: usize) -> Result<Vec<u8>, KubeError> {
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| KubeError::Unavailable)?;
    let mut bytes = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| KubeError::Unavailable)?;
    if bytes.len() > max {
        return Err(KubeError::Unavailable);
    }
    Ok(bytes)
}

async fn response_json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, KubeError> {
    let body = response_bytes(response, JSON_BYTES, false).await?;
    serde_json::from_slice(&body).map_err(|_| KubeError::Unavailable)
}

async fn response_bytes(
    mut response: reqwest::Response,
    max: usize,
    truncate: bool,
) -> Result<Vec<u8>, KubeError> {
    if !truncate && response.content_length().is_some_and(|n| n > max as u64) {
        return Err(KubeError::Unavailable);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| KubeError::Unavailable)? {
        let remaining = max - bytes.len();
        if chunk.len() > remaining && !truncate {
            return Err(KubeError::Unavailable);
        }
        bytes.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        if truncate && bytes.len() == max {
            break;
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(dir: &Path) -> McpDevKubernetesConfig {
        serde_json::from_value(json!({
            "namespaces": ["jobs"],
            "release": "local",
            "build_owner": "worker",
            "ca_file": dir.join("ca.crt"),
            "token_file": dir.join("token"),
        }))
        .expect("load Kubernetes diagnostic fixture configuration")
    }

    fn build_pod() -> Value {
        json!({
            "metadata": {
                "name": "a-build", "namespace": "jobs", "uid": "pod-uid",
                "creationTimestamp": "2026-12-24T00:00:01Z",
                "labels": {"app.kubernetes.io/name": "obsr-build", "obsr.build/owner": "worker"},
                "ownerReferences": [{"controller": true, "kind": "Job",
                                      "name": "a-job", "uid": "job-uid"}],
            },
            "spec": {
                "initContainers": [{"name": "build"}],
                "containers": [{"name": "transfer"}, {"name": "unknown-sidecar"}],
            },
            "status": {
                "phase": "Failed",
                "initContainerStatuses": [{
                    "name": "build", "restartCount": 2,
                    "state": {"terminated": {"exitCode": 1, "reason": "bad reason", "message": "raw"}},
                }],
            },
        })
    }

    #[test]
    fn projects_only_authorized_workloads_and_known_containers() {
        let kube = Kube::new(config(Path::new("unused")));
        let mut pod = build_pod();
        let owned = kube.owned_pod("jobs", &pod).expect("owned build");
        let projected = owned.project(&pod).expect("project pod");
        assert_eq!(
            projected,
            json!({
                "name": "a-build", "uid": "pod-uid", "workload": "build",
                "owner_job": {"name": "a-job", "uid": "job-uid"},
                "phase": "Failed", "created_at": "2026-12-24T00:00:01Z",
                "containers": [
                    {"name": "build", "ready": false, "restart_count": 2, "state": "terminated",
                     "reason": "other", "exit_code": 1},
                    {"name": "transfer", "ready": false, "restart_count": 0, "state": "unknown",
                     "reason": null, "exit_code": null},
                ],
            })
        );
        assert!(kube.owned_pod("wrong-namespace", &pod).is_none());
        pod["metadata"]["labels"]["obsr.build/owner"] = json!("wrong-owner");
        assert!(kube.owned_pod("jobs", &pod).is_none());
        pod["metadata"]["labels"] = json!({
            "app.kubernetes.io/name": "obsr-source-service-job",
            "app.kubernetes.io/instance": "another-release",
        });
        assert!(kube.owned_pod("jobs", &pod).is_none());
        pod["metadata"]["labels"]["app.kubernetes.io/instance"] = json!("local");
        assert_eq!(
            kube.owned_pod("jobs", &pod)
                .expect("own release")
                .workload
                .name(),
            "source_service"
        );
        pod["metadata"]["ownerReferences"].as_array_mut().expect("owners").push(
            json!({"controller": true, "kind": "Deployment", "name": "other", "uid": "other-uid"}),
        );
        assert!(kube.owned_pod("jobs", &pod).is_none());
    }

    #[test]
    fn event_checks_kind_name_uid_and_omits_message() {
        let objects = HashSet::from([("Pod", "a-build", "pod-uid"), ("Job", "a-job", "job-uid")]);
        let mut event = json!({
            "metadata": {"namespace": "jobs", "uid": "event-uid"},
            "type": "Warning", "reason": "Backoff", "count": 3, "message": "sensitive",
            "firstTimestamp": "2026-12-24T00:00:00Z", "lastTimestamp": "2026-12-24T00:00:01Z",
            "involvedObject": {"kind": "Job", "name": "a-job", "uid": "job-uid", "namespace": "jobs"},
        });
        let (boundary, row) = project_event(&event, "jobs", &objects, None).expect("owned Job");
        assert_eq!(boundary, "event-uid");
        assert_eq!(
            row,
            json!({
                "type": "Warning", "reason": "Backoff", "count": 3,
                "first_seen": "2026-12-24T00:00:00Z", "last_seen": "2026-12-24T00:00:01Z",
                "involved": {"kind": "Job", "name": "a-job", "uid": "job-uid"},
            })
        );
        assert!(project_event(&event, "jobs", &objects, Some("pod-uid")).is_none());
        event["involvedObject"]["name"] = json!("wrong-job");
        assert!(project_event(&event, "jobs", &objects, None).is_none());
    }

    #[tokio::test]
    async fn checks_query_and_namespace_before_source_availability() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let kube = Kube::new(config(dir.path()));
        assert_eq!(
            kube.read("pods", "namespace=unlisted").await.err(),
            Some(KubeError::Forbidden)
        );
        for query in [
            "namespace=jobs&watch=true",
            "namespace=jobs&namespace=jobs",
            "namespace=jobs&page_limit=0",
            "namespace=jobs&page_limit=101",
        ] {
            assert_eq!(
                kube.read("pods", query).await.err(),
                Some(KubeError::BadRequest)
            );
        }
        assert_eq!(
            kube.read(
                "container_log",
                "namespace=jobs&pod=%2e%2e&pod_uid=pod-uid&container=build"
            )
            .await
            .err(),
            Some(KubeError::BadRequest),
        );
        assert_eq!(
            kube.read("pods", "namespace=jobs").await.err(),
            Some(KubeError::Unavailable)
        );
    }

    #[tokio::test]
    async fn log_checks_uid_after_read_and_reloads_projected_token_per_request() {
        use rcgen::{CertifiedKey, generate_simple_self_signed};
        use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
        use tokio::{
            io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
            net::TcpListener,
        };
        use tokio_rustls::TlsAcceptor;

        let dir = tempfile::tempdir().expect("temporary directory");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind TLS mock");
        let addr = listener.local_addr().expect("TLS address");
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["127.0.0.1".into()]).expect("TLS identity");
        let mut config = config(dir.path());
        config.api_url = Some(Url::parse(&format!("https://{addr}")).expect("TLS origin"));
        let ca_file = config.ca_file.clone();
        let token_file = config.token_file.clone();
        let kube = Kube::new(config);
        // Credentials are projected after service construction.
        tokio::fs::write(&ca_file, cert.pem()).await.expect("CA");
        tokio::fs::write(&token_file, "initial-token")
            .await
            .expect("token");
        let server = ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .expect("TLS server");
        let mut replacement = build_pod();
        replacement["metadata"]["uid"] = json!("different-uid");
        let requests = [
            (
                "/api/v1/namespaces/jobs/pods/a-build",
                "initial-token",
                build_pod().to_string(),
            ),
            (
                "/api/v1/namespaces/jobs/pods/a-build/log?container=build&sinceSeconds=600&tailLines=200&limitBytes=65536&previous=true",
                "rotated-token",
                "must never be returned\n".to_owned(),
            ),
            (
                "/api/v1/namespaces/jobs/pods/a-build",
                "rotated-token",
                replacement.to_string(),
            ),
        ];
        let mock = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(std::sync::Arc::new(server));
            for (target, token, body) in requests {
                let (tcp, _) = listener.accept().await.expect("connect");
                let tls = acceptor.accept(tcp).await.expect("TLS handshake");
                let mut reader = BufReader::new(tls);
                let mut line = String::new();
                reader.read_line(&mut line).await.expect("request line");
                assert_eq!(line, format!("GET {target} HTTP/1.1\r\n"));
                let mut authorization = None;
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).await.expect("header"), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((key, value)) = line.split_once(':')
                        && key.eq_ignore_ascii_case("authorization")
                    {
                        authorization = Some(value.trim().to_owned());
                    }
                }
                assert_eq!(authorization, Some(format!("Bearer {token}")));
                tokio::fs::write(&token_file, "rotated-token")
                    .await
                    .expect("rotate token");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len(),
                );
                reader
                    .get_mut()
                    .write_all(response.as_bytes())
                    .await
                    .expect("send response");
                reader.get_mut().shutdown().await.expect("close response");
            }
        });
        assert_eq!(
            kube.read(
                "container_log",
                "namespace=jobs&pod=a-build&pod_uid=pod-uid&container=build&previous=true"
            )
            .await
            .err(),
            Some(KubeError::NotFound),
        );
        tokio::time::timeout(REQUEST_TIMEOUT, mock)
            .await
            .expect("all requests arrived")
            .expect("mock requests");
    }
}
