"""Check that the controller's credentials and the build boundary stay separate."""

import sys

import yaml


def load(path):
    with open(path, encoding="utf-8") as rendered:
        return {
            (doc["kind"], doc["metadata"]["name"]): doc
            for doc in yaml.safe_load_all(rendered)
            if doc
        }


def check(rendered, runtime_class=None):
    name, sandbox = "check-pod-worker", "ci-build-jobs"
    deployment = rendered["Deployment", name]
    pod = deployment["spec"]["template"]["spec"]
    container, = pod["containers"]
    config = yaml.safe_load(rendered["ConfigMap", f"{name}-config"]["data"]["pod-worker.yaml"])
    kube = config["kubernetes"]

    assert deployment["metadata"].get("namespace", "obsr") == "obsr"
    assert deployment["spec"]["replicas"] == 1 and deployment["spec"]["strategy"] == {"type": "Recreate"}
    assert pod["serviceAccountName"] == name and not pod["automountServiceAccountToken"]
    assert container["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    assert container["securityContext"]["readOnlyRootFilesystem"]
    assert container["image"] == kube["image"] and "@sha256:" in kube["image"]
    assert config["build"]["vm_type"] == "kube" and config["worker"]["id"] == kube["owner"]
    assert kube["namespace"] == sandbox and kube.get("runtime_class") == runtime_class
    assert kube.get("apparmor_profile") == (None if runtime_class else "obsr-pod-build")

    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    assert volumes["workspace"]["persistentVolumeClaim"]["claimName"] == name
    assert rendered["PersistentVolumeClaim", name]["spec"]["accessModes"] == ["ReadWriteOnce"]
    projection = next(source["serviceAccountToken"] for source in volumes["kube-api"]["projected"]["sources"]
                      if "serviceAccountToken" in source)
    assert projection["path"] == "token" and projection["expirationSeconds"] == 3600
    assert volumes["oidc"]["secret"]["defaultMode"] == 0o600

    role = rendered["Role", name]
    binding = rendered["RoleBinding", name]
    assert role["metadata"]["namespace"] == binding["metadata"]["namespace"] == sandbox
    assert binding["subjects"] == [{"kind": "ServiceAccount", "name": name, "namespace": "obsr"}]
    permissions = {resource: set() for rule in role["rules"] for resource in rule["resources"]}
    for rule in role["rules"]:
        for resource in rule["resources"]:
            permissions[resource].update(rule["verbs"])
    assert permissions == {
        "jobs": {"create", "get", "list", "delete"},
        "pods": {"get", "list"},
        "pods/log": {"get"},
        "configmaps": {"create", "get", "list", "delete"},
        "secrets": {"create", "get", "list", "delete", "patch"},
        "networkpolicies": {"get"},
    }
    assert next(rule["resourceNames"] for rule in role["rules"] if rule["resources"] == ["networkpolicies"]) == [
        "obsr-build-default-deny", "obsr-build-storage",
    ]
    expected_cluster_rules = [{
        "apiGroups": ["admissionregistration.k8s.io"],
        "resources": ["validatingadmissionpolicies", "validatingadmissionpolicybindings"],
        "resourceNames": [f"obsr-build-{sandbox}-{kind}" for kind in ("job", "pod", "input", "ticket", "access")],
        "verbs": ["get"],
    }]
    if runtime_class:
        expected_cluster_rules.append({
            "apiGroups": ["node.k8s.io"], "resources": ["runtimeclasses"],
            "resourceNames": [runtime_class], "verbs": ["get"],
        })
    assert rendered["ClusterRole", f"obsr-build-{sandbox}"]["rules"] == expected_cluster_rules

    ns = rendered["Namespace", sandbox]
    assert ns["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    assert ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "privileged"
    deny = rendered["NetworkPolicy", "obsr-build-default-deny"]
    assert deny["metadata"]["namespace"] == sandbox
    assert deny["spec"] == {"podSelector": {}, "policyTypes": ["Ingress", "Egress"], "ingress": [], "egress": []}
    storage = rendered["NetworkPolicy", "obsr-build-storage"]
    assert storage["metadata"]["namespace"] == sandbox
    assert storage["spec"] == {
        "podSelector": {"matchLabels": {"app.kubernetes.io/name": "obsr-build", "obsr.build/owner": kube["owner"]}},
        "policyTypes": ["Egress"],
        "egress": [{"to": [{"ipBlock": {"cidr": f'{kube["storage_ip"]}/32'}}],
                    "ports": [{"protocol": "TCP", "port": 443}]}],
    }
    for subject, expected in {
        "job": ["jobs"], "pod": ["pods", "pods/ephemeralcontainers", "pods/resize"],
        "input": ["configmaps"], "ticket": ["secrets"],
        "access": ["pods/exec", "pods/attach", "pods/portforward"],
    }.items():
        policy_name = f"obsr-build-{sandbox}-{subject}"
        policy = rendered["ValidatingAdmissionPolicy", policy_name]
        policy_binding = rendered["ValidatingAdmissionPolicyBinding", policy_name]
        assert policy["spec"]["failurePolicy"] == "Fail"
        rule, = policy["spec"]["matchConstraints"]["resourceRules"]
        assert rule["resources"] == expected
        if subject == "access":
            assert rule["operations"] == ["CONNECT"] and rule["apiGroups"] == [""] and rule["scope"] == "Namespaced"
            validation, = policy["spec"]["validations"]
            assert validation["expression"] == "false"
        assert policy_binding["spec"] == {
            "policyName": policy_name, "validationActions": ["Deny"],
            "matchResources": {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": sandbox}}},
        }


if __name__ == "__main__":
    default, userns, kata = sys.argv[1:]
    assert all("pod-worker" not in name and not name.startswith("obsr-build-") for _, name in load(default))
    check(load(userns))
    check(load(kata), "kata-build")
