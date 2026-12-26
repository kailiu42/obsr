//! Per-domain cache claims and per-Pod ephemeral planning work.

use anyhow::{Result, ensure};
use obsr_kube::{Error, STRICT_CREATE, decode};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::job::{DOMAIN, EPHEMERAL, JobClient, uid};

pub(crate) struct DomainClaim {
    pub(crate) domain_id: i64,
    pub(crate) name: String,
    pub(crate) uid: String,
}

pub(crate) fn name(domain_id: i64) -> String {
    format!("obsr-planner-d{domain_id}")
}

fn spec(storage_class: &str, size: &str, mode: &str) -> Value {
    json!({
        "storageClassName": storage_class,
        "accessModes": [mode],
        "volumeMode": "Filesystem",
        "resources": {"requests": {"storage": size}},
    })
}

pub(crate) fn work_volume(kube: &JobClient) -> Value {
    work_volume_with_size(kube, &kube.config().work_size)
}

pub(crate) fn fetch_work_volume(kube: &JobClient) -> Value {
    work_volume_with_size(kube, &kube.config().fetch_work_size)
}

fn work_volume_with_size(kube: &JobClient, size: &str) -> Value {
    let config = kube.config();
    let mut labels = kube.labels();
    labels[EPHEMERAL] = json!("true");
    json!({
        "name": "work",
        "ephemeral": {"volumeClaimTemplate": {
            "metadata": {"labels": labels},
            "spec": spec(&config.work_storage_class, size, "ReadWriteOnce"),
        }},
    })
}

fn labels(kube: &JobClient, domain_id: i64) -> Value {
    let mut labels = kube.labels();
    labels[DOMAIN] = json!(domain_id.to_string());
    labels
}

pub(crate) fn template(kube: &JobClient, domain_id: i64) -> Value {
    let config = kube.config();
    json!({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": name(domain_id), "namespace": config.namespace, "labels": labels(kube, domain_id),
        },
        "spec": spec(&config.domain_storage_class, &config.domain_size, "ReadWriteOncePod"),
    })
}

pub(crate) async fn ensure(kube: &JobClient, domain_id: i64) -> Result<()> {
    ensure!(domain_id > 0, "invalid planner PVC domain");
    let desired = template(kube, domain_id);
    let claims = kube.core("persistentvolumeclaims");
    let path = format!("{claims}/{}", name(domain_id));
    let observed = match kube.get_optional(&path).await? {
        Some(claim) => claim,
        None => match kube
            .client
            .request(Method::POST, &claims, STRICT_CREATE, Some(&desired), None)
            .await
        {
            Ok(response) => decode(response).await?,
            Err(Error::Status(StatusCode::CONFLICT)) => kube.client.get(&path).await?,
            Err(error) => return Err(error.into()),
        },
    };
    identity(kube, &observed, domain_id)?;
    let actual = &observed["spec"];
    for field in ["storageClassName", "accessModes", "volumeMode"] {
        ensure!(
            actual[field] == desired["spec"][field],
            "planner domain PVC has unexpected {field}"
        );
    }
    ensure!(
        actual["dataSource"].is_null()
            && actual["dataSourceRef"].is_null()
            && (actual["selector"].is_null() || actual["selector"] == json!({}))
            && observed["metadata"]["deletionTimestamp"].is_null()
            && observed["status"]["phase"] != "Lost",
        "planner domain PVC is not a live provisioned cache"
    );
    Ok(())
}

/// List only persistent domain claims; per-Pod ephemeral claims have no domain label.
pub(crate) async fn list(kube: &JobClient) -> Result<Vec<DomainClaim>> {
    let selector = format!("{},{DOMAIN}", kube.label_selector());
    kube.client
        .list(
            &kube.core("persistentvolumeclaims"),
            &[("labelSelector", &selector)],
            None,
        )
        .await?
        .into_iter()
        .map(|claim| {
            let domain = claim["metadata"]["labels"][DOMAIN]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("planner claim has no domain label"))?
                .parse()?;
            identity(kube, &claim, domain)
        })
        .collect()
}

/// Delete an idle, removed domain's cache claim without affecting a replacement.
pub(crate) async fn delete(kube: &JobClient, claim: &DomainClaim) -> Result<()> {
    let path = kube.core(&format!("persistentvolumeclaims/{}", claim.name));
    kube.client.delete_foreground(&path, &claim.uid, 0).await?;
    Ok(())
}

fn identity(kube: &JobClient, claim: &Value, domain_id: i64) -> Result<DomainClaim> {
    let actual = &claim["metadata"];
    let name = name(domain_id);
    ensure!(
        domain_id > 0
            && actual["name"] == name
            && actual["namespace"] == kube.config().namespace
            && actual["labels"] == labels(kube, domain_id)
            && (actual["ownerReferences"].is_null() || actual["ownerReferences"] == json!([])),
        "unexpected planner domain PVC identity"
    );
    Ok(DomainClaim {
        domain_id,
        name,
        uid: uid(claim)?.to_owned(),
    })
}
