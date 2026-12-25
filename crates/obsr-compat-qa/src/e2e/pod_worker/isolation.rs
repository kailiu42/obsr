use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Config, OWNER, Run, save};

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scope {
    pub(super) commit: String,
    pub(super) namespace_uid: String,
    pub(super) kubernetes: String,
    pub(super) image: String,
    pub(super) mode: String,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Seen {
    Denied,
    Allowed,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Control {
    actual: Seen,
    positive_control: Seen,
    reference: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    scope: Scope,
    checks: BTreeMap<String, Control>,
}

const USERNS_BOUNDARIES: &[&str] = &[
    "external_network",
    "storage_network",
    "kubernetes_api",
    "metadata_service",
    "service_account",
    "job_ticket",
    "worker_credentials",
    "pod_network_reentry",
    "pod_abstract_socket",
];
const KATA_BOUNDARIES: &[&str] = &[
    "external_network",
    "kubernetes_api",
    "metadata_service",
    "host",
    "worker_credentials",
];
const KATA_RESIDUAL: &[&str] = &["guest_root", "job_ticket", "storage_network"];

fn assess(scope: &Scope, review: &Review) -> Result<Value> {
    ensure!(
        &review.scope == scope,
        "isolation observations are for a different deployment"
    );
    let (strict, residual) = if scope.mode == "userns" {
        (USERNS_BOUNDARIES, &[][..])
    } else {
        (KATA_BOUNDARIES, KATA_RESIDUAL)
    };
    ensure!(
        review.checks.len() == strict.len() + residual.len(),
        "wrong set of isolation observations"
    );
    let mut checked = BTreeMap::new();
    for (id, expected) in strict
        .iter()
        .map(|id| (*id, Some(Seen::Denied)))
        .chain(residual.iter().map(|id| (*id, None)))
    {
        let observation = review
            .checks
            .get(id)
            .with_context(|| format!("missing observation: {id}"))?;
        ensure!(
            observation.positive_control == Seen::Allowed,
            "positive control did not demonstrate reachability: {id}"
        );
        // Evidence is opaque to QA; never publish arbitrary reviewer notes.
        ensure!(
            !observation.reference.trim().is_empty(),
            "missing evidence reference: {id}"
        );
        ensure!(
            expected.is_none_or(|x| observation.actual == x),
            "isolation boundary crossed: {id}"
        );
        checked.insert(id, json!({"expected": expected, "actual": observation.actual, "positive_control": observation.positive_control}));
    }
    Ok(json!({"source": "independent_security_review", "checks": checked}))
}

pub(super) fn verify(run: &Run, config: &Config) -> Result<()> {
    let scope: Scope = serde_json::from_slice(&fs::read(run.private.join("pod-scope.json"))?)?;
    let path = std::env::var_os("OBSR_QA_POD_ISOLATION_EVIDENCE")
        .map_or_else(|| config.work().join("isolation.json"), PathBuf::from);
    let review = fs::read(path)
        .context("no independent isolation review for this run; this is not a pass")?;
    let review: Review = serde_json::from_slice(&review).context("invalid isolation evidence")?;
    save(run, &assess(&scope, &review)?)
}

pub(super) fn validate_pod(pod: &Value, mode: &str) -> Result<()> {
    let spec = &pod["spec"];
    let init = spec["initContainers"]
        .as_array()
        .context("build Pod has no init containers")?;
    let apps = spec["containers"]
        .as_array()
        .context("build Pod has no transfer container")?;
    ensure!(
        spec["automountServiceAccountToken"] == false
            && ["hostPID", "hostNetwork", "hostIPC", "shareProcessNamespace"]
                .iter()
                .all(|key| { spec[key].as_bool() != Some(true) })
            && spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
            && spec["ephemeralContainers"]
                .as_array()
                .is_none_or(Vec::is_empty)
            && init.len() == 2
            && init[0]["name"] == "fetch"
            && init[1]["name"] == "build"
            && apps.len() == 1
            && apps[0]["name"] == "transfer",
        "build Pod does not have the required isolation and sequential phases"
    );
    let build = &init[1];
    ensure!(
        build["volumeMounts"] == json!([{"name":"work","mountPath":"/work"}])
            && build["envFrom"].as_array().is_none_or(Vec::is_empty)
            && build["env"]
                .as_array()
                .is_some_and(|env| env.iter().all(|value| {
                    value["valueFrom"].is_null()
                        && matches!(
                            value["name"].as_str(),
                            Some("LIBMOUNT_FORCE_MOUNT2" | "OBSR_POD_ISOLATION")
                        )
                }))
            && init.iter().chain(apps).all(|container| {
                let security = &container["securityContext"];
                security["privileged"] == false && security["allowPrivilegeEscalation"] == false
            }),
        "untrusted build phase must not have credentials or run privileged"
    );
    let volumes = spec["volumes"]
        .as_array()
        .context("build Pod volumes missing")?;
    ensure!(
        volumes.len() == 3
            && volumes.iter().all(|volume| match volume["name"].as_str() {
                Some("work") => volume["emptyDir"].is_object(),
                Some("job") => volume["configMap"].is_object(),
                Some("ticket") => volume["secret"].is_object(),
                _ => false,
            }),
        "unexpected projected data in the build Pod"
    );
    if mode == "userns" {
        ensure!(
            spec["hostUsers"] == false
                && spec["runtimeClassName"].is_null()
                && build["securityContext"]["appArmorProfile"]
                    == json!({
                        "type": "Localhost", "localhostProfile": "obsr-pod-build"
                    }),
            "userns Pod is not using the approved AppArmor profile and user namespace"
        );
    } else {
        ensure!(
            spec["runtimeClassName"]
                .as_str()
                .is_some_and(|v| !v.is_empty()),
            "Kata Pod is missing its RuntimeClass"
        );
    }
    Ok(())
}

pub(super) fn validate_network(network: &Value) -> Result<()> {
    let items = network["items"]
        .as_array()
        .context("missing sandbox NetworkPolicies")?;
    ensure!(
        items.len() == 2,
        "unexpected number of sandbox NetworkPolicies"
    );
    let policy = |name| -> Result<&Value> {
        Ok(&items
            .iter()
            .find(|p| p["metadata"]["name"] == name)
            .with_context(|| format!("missing sandbox policy {name}"))?["spec"])
    };
    let deny = policy("obsr-build-default-deny")?;
    let types = deny["policyTypes"]
        .as_array()
        .context("missing default deny policy types")?;
    ensure!(
        types.len() == 2
            && types.iter().any(|v| v == "Ingress")
            && types.iter().any(|v| v == "Egress")
            && deny["podSelector"] == json!({})
            && ["ingress", "egress"]
                .iter()
                .all(|k| deny[k].as_array().is_none_or(Vec::is_empty)),
        "default isolation policy does not deny both directions"
    );
    let storage = policy("obsr-build-storage")?;
    let ip = storage["egress"][0]["to"][0]["ipBlock"]["cidr"]
        .as_str()
        .and_then(|cidr| cidr.strip_suffix("/32"))
        .context("storage policy is not limited to an IPv4 host")?;
    let _: Ipv4Addr = ip.parse()?;
    ensure!(
        storage
            == &json!({
                "podSelector": {"matchLabels": {
                    "app.kubernetes.io/name": "obsr-build",
                    "obsr.build/owner": OWNER
                }},
                "policyTypes": ["Egress"],
                "egress": [{"to": [{"ipBlock": {"cidr": format!("{ip}/32")}}],
                            "ports": [{"protocol": "TCP", "port": 443}]}]
            }),
        "sandbox egress must be limited to the storage gateway"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reviewed(mode: &str) -> Review {
        let scope = Scope {
            commit: "revision1".into(),
            namespace_uid: "cluster1".into(),
            kubernetes: "v1.37.0+k3s1".into(),
            image: "test".into(),
            mode: mode.into(),
        };
        let checks = if mode == "userns" {
            USERNS_BOUNDARIES
                .iter()
                .map(|id| (*id, Seen::Denied))
                .collect::<Vec<_>>()
        } else {
            KATA_BOUNDARIES
                .iter()
                .map(|id| (*id, Seen::Denied))
                .chain(KATA_RESIDUAL.iter().map(|id| (*id, Seen::Allowed)))
                .collect()
        };
        Review {
            scope,
            checks: checks
                .into_iter()
                .map(|(id, actual)| {
                    (
                        id.into(),
                        Control {
                            actual,
                            positive_control: Seen::Allowed,
                            reference: "review evidence".into(),
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn denies_missing_controls_or_scope_mismatch() {
        let mut review = reviewed("userns");
        assert!(assess(&review.scope, &review).is_ok());
        review
            .checks
            .get_mut("storage_network")
            .unwrap()
            .positive_control = Seen::Denied;
        assert!(assess(&review.scope, &review).is_err());
        review.checks.remove("pod_abstract_socket");
        assert!(assess(&review.scope, &review).is_err());
        let other = reviewed("kata");
        assert!(assess(&other.scope, &review).is_err());
    }

    #[test]
    fn distinguishes_kata_residual_risk_from_host_boundary() {
        let mut kata = reviewed("kata");
        assert!(assess(&kata.scope, &kata).is_ok());
        kata.checks.get_mut("host").unwrap().actual = Seen::Allowed;
        assert!(assess(&kata.scope, &kata).is_err());
        let mut userns = reviewed("userns");
        userns.checks.get_mut("job_ticket").unwrap().actual = Seen::Allowed;
        assert!(assess(&userns.scope, &userns).is_err());
    }
}
