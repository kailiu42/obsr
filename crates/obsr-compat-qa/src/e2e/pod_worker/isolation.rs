use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Config, Run, save};

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scope {
    pub(super) commit: String,
    pub(super) namespace_uid: String,
    pub(super) kubernetes: String,
    pub(super) image: String,
    pub(super) mode: String,
    pub(super) node_uid: String,
    pub(super) profile_digest: String,
    pub(super) runtime: String,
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
    let mounts = |container: &Value, expected: &[(&str, &str, bool)]| {
        container["volumeMounts"].as_array().is_some_and(|actual| {
            actual.len() == expected.len()
                && actual
                    .iter()
                    .zip(expected)
                    .all(|(mount, (name, path, ro))| {
                        mount["name"] == *name
                            && mount["mountPath"] == *path
                            && mount["readOnly"].as_bool().unwrap_or(false) == *ro
                            && mount["subPath"].is_null()
                            && mount["subPathExpr"].is_null()
                            && matches!(mount["mountPropagation"].as_str(), None | Some("None"))
                            && matches!(
                                mount["recursiveReadOnly"].as_str(),
                                None | Some("Disabled")
                            )
                    })
        })
    };
    ensure!(
        mounts(
            build,
            &[
                ("work", "/work", false),
                ("input", "/input", true),
                ("output", "/output", false)
            ]
        ) && mounts(
            &init[0],
            &[
                ("input", "/input", false),
                ("job", "/job", true),
                ("ticket", "/ticket", true)
            ]
        ) && mounts(
            &apps[0],
            &[
                ("output", "/output", true),
                ("job", "/job", true),
                ("ticket", "/ticket", true)
            ]
        ) && build["envFrom"].as_array().is_none_or(Vec::is_empty)
            && build["env"].as_array().is_some_and(|env| {
                let mut expected = vec![
                    ("LIBMOUNT_FORCE_MOUNT2", "always"),
                    ("OBSR_POD_ENGINE", "native-rpm"),
                ];
                if mode == "kata" {
                    expected.push(("OBSR_POD_ISOLATION", "kata"));
                }
                env.len() == expected.len()
                    && expected.iter().all(|(name, value)| {
                        env.iter().any(|entry| {
                            entry["name"] == *name
                                && entry["value"] == *value
                                && entry["valueFrom"].is_null()
                        })
                    })
            })
            && init.iter().chain(apps).all(|container| {
                let security = &container["securityContext"];
                security["privileged"].as_bool() != Some(true)
                    && security["allowPrivilegeEscalation"] == false
                    && security["readOnlyRootFilesystem"] == true
            }),
        "untrusted build phase must not have credentials or run privileged"
    );
    let volumes = spec["volumes"]
        .as_array()
        .context("build Pod volumes missing")?;
    ensure!(
        volumes.len() == 5
            && volumes[3]["name"] == "job"
            && volumes[3]["configMap"].is_object()
            && volumes[4]["name"] == "ticket"
            && volumes[4]["secret"].is_object(),
        "unexpected projected data in the build Pod"
    );
    reservation(pod)?;
    if mode == "userns" {
        ensure!(
            spec["hostUsers"] == false
                && spec["runtimeClassName"] == "obsr-scratch-userns"
                && build["securityContext"]["procMount"] == "Unmasked"
                && build["securityContext"]["appArmorProfile"]
                    == json!({
                        "type": "Localhost", "localhostProfile": "obsr-pod-build"
                    }),
            "userns Pod is not using the approved AppArmor profile and user namespace"
        );
    } else {
        ensure!(
            mode == "kata"
                && spec["runtimeClassName"] == "obsr-scratch-kata"
                && spec["hostUsers"].as_bool() != Some(false)
                && build["securityContext"]["appArmorProfile"].is_null(),
            "Kata Pod is not using the dedicated native VM RuntimeClass"
        );
    }
    Ok(())
}

pub(super) fn reservation(pod: &Value) -> Result<&str> {
    let volumes = &pod["spec"]["volumes"];
    let id = volumes[0]["csi"]["volumeAttributes"]["reservationID"]
        .as_str()
        .filter(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .context("missing native scratch reservation ID")?;
    for (i, (name, role)) in [("work", "D"), ("input", "I"), ("output", "A")]
        .into_iter()
        .enumerate()
    {
        let v = &volumes[i];
        ensure!(
            v["name"] == name
                && v.as_object().is_some_and(|fields| fields.len() == 2)
                && v["csi"]
                    == json!({
                        "driver": "scratch.obsr.build",
                        "fsType": "ext4",
                        "readOnly": false,
                        "volumeAttributes": {"reservationID": id, "role": role}
                    }),
            "native scratch must use one reservation across separate D, I and A inline CSI volumes"
        );
    }
    Ok(id)
}

pub(super) fn validate_network(network: &Value) -> Result<()> {
    let items = network["items"]
        .as_array()
        .context("missing sandbox NetworkPolicies")?;
    let [policy] = items.as_slice() else {
        anyhow::bail!("expected exactly one native sandbox NetworkPolicy");
    };
    ensure!(
        policy["metadata"]["name"] == "obsr-scratch-builds",
        "native sandbox NetworkPolicy is missing"
    );
    let spec = &policy["spec"];
    let types = spec["policyTypes"]
        .as_array()
        .context("missing default deny policy types")?;
    ensure!(
        types.len() == 2
            && types.iter().any(|v| v == "Ingress")
            && types.iter().any(|v| v == "Egress")
            && spec["podSelector"] == json!({})
            && spec["ingress"].as_array().is_none_or(Vec::is_empty),
        "native sandbox policy must deny ingress and constrain egress for every Pod"
    );
    let ip = spec["egress"][0]["to"][0]["ipBlock"]["cidr"]
        .as_str()
        .and_then(|cidr| cidr.strip_suffix("/32"))
        .context("storage policy is not limited to an IPv4 host")?;
    let _: Ipv4Addr = ip.parse()?;
    ensure!(
        spec["egress"]
            == json!([{
                "to": [{"ipBlock": {"cidr": format!("{ip}/32")}}],
                "ports": [{"protocol": "TCP", "port": 443}]
            }]),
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
            node_uid: "node1".into(),
            profile_digest: "profile1".into(),
            runtime: format!("obsr-scratch-{mode}"),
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
