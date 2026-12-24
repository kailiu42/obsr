use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use anyhow::Result;
use axum::{Json, Router, extract::State, routing::post};
use obsr_scratch::{
    admission::{self, Access, Reservation},
    protocol::{Error, Id, Reserve},
};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use super::transport::{self, Kube, KubeConfig, Tls};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Config {
    enabled: bool,
    tls: Tls,
    kube: KubeConfig,
    admission: admission::Config,
    client_cert: PathBuf,
    client_key: PathBuf,
    node_ca: PathBuf,
    nodes: BTreeMap<String, Endpoint>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    uid: String,
    url: Url,
}

struct Webhook {
    kube: Kube,
    admission: admission::Config,
    client: Client,
    nodes: BTreeMap<String, Endpoint>,
}

pub(super) async fn run(config: Config) -> Result<()> {
    anyhow::ensure!(
        config.enabled && !config.nodes.is_empty(),
        "scratch admission is not enabled"
    );
    for endpoint in config.nodes.values() {
        transport::validate_url(&endpoint.url)?;
    }
    let webhook = Arc::new(Webhook {
        kube: Kube::new(config.kube)?,
        admission: config.admission,
        client: transport::client(
            &config.node_ca,
            Some((&config.client_cert, &config.client_key)),
        )?,
        nodes: config.nodes,
    });
    transport::serve(
        config.tls,
        Router::new()
            .route("/validate", post(validate))
            .with_state(webhook),
    )
    .await
}

async fn validate(State(webhook): State<Arc<Webhook>>, Json(review): Json<Value>) -> Json<Value> {
    let endpoint = scheduling_hint(&review).and_then(|node| webhook.nodes.get(node));
    let access = ReadAccess {
        webhook: &webhook,
        endpoint,
    };
    Json(admission::validate(review, &webhook.admission, &access).await)
}

fn scheduling_hint(review: &Value) -> Option<&str> {
    // Only a routing hint: the validator subsequently checks the full selector and the live Node.
    let spec = [
        "/request/object/spec/template/spec",
        "/request/object/spec",
        "/request/oldObject/spec/template/spec",
        "/request/oldObject/spec",
    ]
    .into_iter()
    .find_map(|pointer| review.pointer(pointer))?;
    let fields = spec.pointer("/affinity/nodeAffinity/requiredDuringSchedulingIgnoredDuringExecution/nodeSelectorTerms/0/matchFields")?
        .as_array()?;
    fields
        .iter()
        .find(|field| field.get("key").and_then(Value::as_str) == Some("metadata.name"))?
        .pointer("/values/0")?
        .as_str()
}

struct ReadAccess<'a> {
    webhook: &'a Webhook,
    endpoint: Option<&'a Endpoint>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    request: Reserve,
    #[serde(rename = "jobUID")]
    job_uid: Option<String>,
}

impl Access for ReadAccess<'_> {
    async fn lookup(&self, id: Id) -> Result<Reservation, Error> {
        let endpoint = self.endpoint.ok_or(Error::Conflict)?;
        let mut url = endpoint.url.clone();
        url.path_segments_mut()
            .map_err(|_| Error::Unavailable)?
            .pop_if_empty()
            .extend(["v1", "reservations", &id.to_string()]);
        let response = self
            .webhook
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        if !response.status().is_success() {
            return Err(match response.status().as_u16() {
                403 => Error::Forbidden,
                409 => Error::Conflict,
                410 => Error::Expired,
                _ => Error::Unavailable,
            });
        }
        let value: Lookup = response.json().await.map_err(|_| Error::Unavailable)?;
        if value.request.node_uid != endpoint.uid {
            return Err(Error::Conflict);
        }
        Ok(Reservation {
            request: value.request,
            job_uid: value.job_uid,
        })
    }

    async fn get_job(&self, namespace: &str, name: &str) -> Result<Value, Error> {
        self.webhook.kube.job(namespace, name).await
    }

    async fn get_node(&self, uid: &str) -> Result<Value, Error> {
        let name = self
            .webhook
            .nodes
            .iter()
            .find(|(_, endpoint)| endpoint.uid == uid)
            .map(|(name, _)| name)
            .ok_or(Error::Conflict)?;
        let node = self.webhook.kube.node(name).await?;
        if node.pointer("/metadata/uid").and_then(Value::as_str) != Some(uid) {
            return Err(Error::Conflict);
        }
        Ok(node)
    }
}
