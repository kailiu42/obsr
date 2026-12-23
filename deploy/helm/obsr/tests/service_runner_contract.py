"""Check rendered source service and Layer sync isolation."""

import json
import re
import sys
from urllib.parse import urlparse

import yaml


def load(path):
    with open(path, encoding="utf-8") as manifests:
        return {key(doc): doc for doc in yaml.safe_load_all(manifests) if doc}


def key(doc):
    meta = doc["metadata"]
    return doc["kind"], meta.get("namespace"), meta["name"]


def service_policy(manifests, namespace, name):
    return manifests["NetworkPolicy", namespace, name]["spec"]


def sandbox_peer(namespace, labels):
    return {
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": namespace}},
        "podSelector": {"matchLabels": labels},
    }


def tcp(port):
    return {"protocol": "TCP", "port": port}


def check_transfer_limits(policy, kube, policy_name):
    # The offline check exercises the rendered regex and ceiling, not the full CEL policy.
    for container, byte_limit, count_limit in (
        ("receive", kube["file_bytes"], kube["file_count"]),
        ("send", 896 * 1024**2, 4096),
    ):
        for index, name, limit in (
            (2, "OBSR_FILE_BYTES", byte_limit),
            (3, "OBSR_FILE_COUNT", count_limit),
        ):
            env = re.escape(f"variables.{container}.env[{index}]")
            predicate = re.compile(
                rf"{env}\.name == '{name}'\s*&&\s*{env}\.value\.matches\('([^']+)'\)"
                rf"\s*&&\s*int\({env}\.value\) <= ([0-9]+)"
            )
            checks = [
                match
                for rule in policy["validations"]
                for match in predicate.findall(rule["expression"])
            ]
            context = f"{policy_name}: {container} {name}"
            assert len(checks) == 1, f"{context}: missing or duplicate limit predicate"
            pattern, ceiling = checks[0]
            # CEL's RE2 $ only matches the end of the text.
            digits = re.compile(pattern.replace("$", r"\Z"), re.ASCII)
            ceiling = int(ceiling)
            cases = {"0": container == "send", "1": True, str(limit): True, str(limit + 1): False}
            cases.update(dict.fromkeys(("", "00", "01", "+1", "-1", "1.0", " 1", "1\n"), False))
            for value, expected in cases.items():
                admitted = digits.search(value) is not None and int(value) <= ceiling
                assert admitted == expected, f"{context}: {value!r} expected admitted={expected}"


def check_runner(manifests, with_proxy, layer=False, legacy_download=True):
    controller = "check-service-runner"
    proxy = "check-service-runner-proxy"
    release_ns, sandbox = "obsr", "ci-source-services"
    deployment = manifests["Deployment", release_ns, controller]["spec"]
    assert deployment["replicas"] == 1 and deployment["strategy"] == {"type": "Recreate"}
    pod = deployment["template"]["spec"]
    account = f"system:serviceaccount:{release_ns}:{pod['serviceAccountName']}"
    config_map = manifests["ConfigMap", release_ns, f"{controller}-config"]
    config = json.loads(config_map["data"]["config.json"])
    assert config["owner"] == account
    transfer_service = manifests["Service", release_ns, controller]["spec"]
    transfer_container, = pod["containers"]
    assert transfer_container["image"] == config["kubernetes"]["runner_image"]
    repo, digest = transfer_container["image"].split("@sha256:")
    assert ":" not in repo.rsplit("/", 1)[-1] and len(digest) == 64
    assert config["kubernetes"]["transfer_ip"] == transfer_service["clusterIP"]
    assert transfer_service["ports"] == [{"name": "https", "port": 8443, "targetPort": 8443, "protocol": "TCP"}]
    admin_port = next(port["containerPort"] for port in transfer_container["ports"] if port["name"] == "admin")
    assert admin_port == int(config["admin_bind"].rsplit(":", 1)[1]) == 8081
    assert urlparse(config["kubernetes"]["transfer_url"]).hostname == f"{controller}.{release_ns}.svc"
    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    scm_scratch = f"{2048 + config['layer_sync']['concurrency'] * 640}Mi" if layer else "2Gi"
    assert volumes["scratch"]["emptyDir"]["sizeLimit"] == scm_scratch
    assert ("layer_sync" in config) == layer
    assert ("proxy-control" in volumes) == layer
    if not layer:
        assert config["kubernetes"]["layer_image"] is None
        assert ("Service", release_ns, f"{proxy}-control") not in manifests
    api_volume = volumes["kube-api"]["projected"]["sources"]
    assert "audience" not in api_volume[0]["serviceAccountToken"]
    storage_token_sources = volumes["storage-client-token"]["projected"]["sources"]
    assert storage_token_sources[0]["serviceAccountToken"]["audience"] == "obsr.source.service.v1"
    assert pod["automountServiceAccountToken"] is False

    # Access is granted only on the source shards, with one policy shared by
    # admission and execution. The ordinary storage audience does not change.
    for name in ("srcstore-primary", "srcstore-archive", "repostore-main"):
        data = manifests["ConfigMap", None, f"check-{name}-config"]["data"]
        store = yaml.safe_load(next(iter(data.values())))
        auth = store["storage"]["service_auth"]
        assert auth["audience"] == "ci-storage"
        assert (account in auth["allowed_service_accounts"]) == name.startswith("srcstore")
        if name.startswith("srcstore"):
            assert store["source_service"] == config["source_service"]

    namespace = manifests["Namespace", None, sandbox]
    assert namespace["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"
    allowed_kinds = {"ServiceAccount", "ConfigMap", "NetworkPolicy", "Role", "RoleBinding"}
    assert all(kind in allowed_kinds for kind, ns, _ in manifests if ns == sandbox)
    assert not manifests["ServiceAccount", sandbox, "runner"]["automountServiceAccountToken"]
    deny = service_policy(manifests, sandbox, "default-deny")
    assert set(deny["policyTypes"]) == {"Ingress", "Egress"}
    assert deny["podSelector"] == {} and not deny.get("egress") and not deny.get("ingress")
    sandbox_policies = {
        name for kind, ns, name in manifests if kind == "NetworkPolicy" and ns == sandbox
    }
    expected_policies = {"default-deny", "transfer"}
    if with_proxy:
        expected_policies.add("download-proxy")
    if layer:
        expected_policies.add("scm-proxy")
    assert sandbox_policies == expected_policies

    transfer = service_policy(manifests, sandbox, "transfer")
    assert transfer["policyTypes"] == ["Egress"]
    assert transfer["egress"] == [
        {"to": [sandbox_peer(release_ns, transfer_service["selector"])], "ports": [tcp(8443)]}
    ]
    role_rules = manifests["Role", sandbox, f"source-service-{sandbox}"]["rules"]
    assert not any(
        "*" in rule["verbs"] or "*" in rule["resources"] or
        ("pods" in rule["resources"] and "create" in rule["verbs"])
        for rule in role_rules
    )
    for kind, resources in [("job", ["jobs"]), ("pod", ["pods", "pods/ephemeralcontainers"])]:
        name = f"source-service-{sandbox}-{kind}"
        policy = manifests["ValidatingAdmissionPolicy", None, name]["spec"]
        binding = manifests["ValidatingAdmissionPolicyBinding", None, name]["spec"]
        assert policy["failurePolicy"] == "Fail"
        assert policy["matchConstraints"]["resourceRules"][0]["resources"] == resources
        assert binding["policyName"] == name and binding["validationActions"] == ["Deny"]
        assert binding["matchResources"]["namespaceSelector"] == {
            "matchLabels": {"kubernetes.io/metadata.name": sandbox}
        }
        check_transfer_limits(policy, config["kubernetes"], name)
        # The controller's startup dry-run probes exercise full admission;
        # check chart wiring and the presence of both sides of the feature gate.
        rules = "\n".join(rule["expression"] for rule in policy["validations"])
        assert ('variables.workload in ["source-service","layer-sync"]' in rules) == layer
        assert ("'/usr/bin/obsr-layer-fetch'" in rules) == layer
        assert ("variables.meta.labels['obsr.io/network'] == "
                "(variables.layer ? 'scm' : (variables.download ? 'download' : 'offline'))") in rules
        assert ("variables.service.env[0].value == variables.send.env[2].value" in rules) == layer
        assert ("variables.service.image == \"registry.example.test/source-services-download@" in rules) == (
            with_proxy and legacy_download
        )
        if layer:
            assert json.dumps(config["kubernetes"]["layer_image"]) in rules

    if with_proxy:
        egress_config = json.loads(manifests["ConfigMap", release_ns, f"{proxy}-config"]["data"]["egress.json"])
        legacy = {name: egress_config[name] for name in ("allowed_origins", "proxy_url")}
        if legacy_download:
            assert legacy == config["source_service"]["download_egress"]
        else:
            assert not legacy["allowed_origins"]
            assert config["kubernetes"]["download_image"] == ""
            assert "download_egress" not in config["source_service"]
        proxy_service = manifests["Service", release_ns, proxy]["spec"]
        assert config["kubernetes"]["proxy"] == {
            "url": f"https://{proxy}.{release_ns}.svc:8444",
            "namespace": release_ns,
            "service": proxy,
            "pod_selector": proxy_service["selector"],
            "port": 8444,
            "ip": proxy_service["clusterIP"],
        }
        service_ports = [{"name": "https", **tcp(8444), "targetPort": 8444}]
        container_ports = {"proxy": 8444}
        if layer:
            service_ports.append({"name": "scm", **tcp(8446), "targetPort": 8446})
            container_ports.update(control=8445, scm=8446)
        assert proxy_service["ports"] == service_ports
        proxy_container, = manifests["Deployment", release_ns, proxy]["spec"]["template"]["spec"]["containers"]
        assert {port["name"]: port["containerPort"] for port in proxy_container["ports"]
                if port["name"] != "status"} == container_ports
        downloader = service_policy(manifests, sandbox, "download-proxy")
        job_labels = transfer["podSelector"]["matchLabels"]
        assert downloader["podSelector"]["matchLabels"] == {**job_labels, "obsr.io/network": "download"}
        assert downloader["egress"] == [
            {"to": [sandbox_peer(release_ns, proxy_service["selector"])], "ports": [tcp(8444)]}
        ]
        proxy_rules = service_policy(manifests, release_ns, proxy)
        ingress = [
            {"from": [sandbox_peer(sandbox, downloader["podSelector"]["matchLabels"])], "ports": [tcp(8444)]}
        ]
        if layer:
            scm = service_policy(manifests, sandbox, "scm-proxy")
            assert scm["podSelector"]["matchLabels"] == {**job_labels, "obsr.io/network": "scm"}
            assert scm["policyTypes"] == ["Egress"]
            assert scm["egress"] == [
                {"to": [sandbox_peer(release_ns, proxy_service["selector"])], "ports": [tcp(8446)]}
            ]
            ingress.append({"from": [sandbox_peer(sandbox, scm["podSelector"]["matchLabels"])],
                            "ports": [tcp(8446)]})
            ingress.append({"from": [sandbox_peer(release_ns, transfer_service["selector"])], "ports": [tcp(8445)]})
            controller_policy = service_policy(manifests, release_ns, controller)
            assert {"to": [sandbox_peer(release_ns, proxy_service["selector"])], "ports": [tcp(8445)]} in (
                controller_policy["egress"]
            )
        assert proxy_rules["ingress"] == ingress
        dns, public, *private = proxy_rules["egress"]
        assert dns["to"] == [sandbox_peer("kube-system", {"k8s-app": "kube-dns"})]
        assert dns["ports"] == [{"protocol": "UDP", "port": 53}, tcp(53)]
        assert public["ports"] == ([{**tcp(1), "endPort": 65535}] if layer else [tcp(443), tcp(8443)])
        assert len(public["to"]) == 1 and {
            "10.0.0.0/8", "169.254.0.0/16", "198.51.0.0/16"
        } <= set(public["to"][0]["ipBlock"]["except"])
        assert public["to"][0]["ipBlock"]["cidr"] == "0.0.0.0/0"
        if layer:
            check_layer(manifests, release_ns, controller, proxy, config["layer_sync"], egress_config,
                        private, public["to"][0]["ipBlock"]["except"])
        else:
            assert not private and "control" not in egress_config
            assert egress_config == legacy
    else:
        assert ("Deployment", release_ns, proxy) not in manifests
        assert "download_egress" not in config["source_service"]


def check_layer(manifests, ns, controller, proxy, layer, egress, private, public_exclusions):
    token_path = "/var/run/obsr/proxy-control/token"
    ca_path = "/var/run/obsr/proxy-control/ca.crt"
    control_secret = "ci-service-proxy-control"
    repo_secret = "ci-git-robot"
    control = egress["control"]
    assert layer["control_token"] == control["token"] == token_path
    assert layer["control_ca"] == ca_path
    assert control["bind"] == "0.0.0.0:8445"
    assert egress["session_bind"] == "0.0.0.0:8446"
    assert layer["allowed_origins"] == ["https://git.example.test"]
    assert not set(layer["allowed_origins"]) & set(egress["allowed_origins"])
    assert layer["limits"] == {"max_files": 100000, "max_total_bytes": 536870912, "max_file_bytes": 134217728}
    assert (layer["poll_interval"], layer["retry_delay"], layer["max_attempts"]) == ("15m", "1m", 3)
    assert control["credentials"] == [
        {"name": repo_secret, "origin": "https://git.private.example.test:9443", "path_prefix": "/team"}
    ]
    private_origin, = control["private_origins"]
    assert private_origin["origin"] == "https://git.private.example.test:9443"
    assert private_origin["cidrs"] == ["10.40.0.0/24", "10.40.1.12/32"]
    assert private == [{"to": [{"ipBlock": {"cidr": cidr}} for cidr in private_origin["cidrs"]],
                        "ports": [tcp(9443)]}]
    assert {"168.63.129.16/32", *private_origin["cidrs"]} <= set(public_exclusions)
    control_svc = manifests["Service", ns, f"{proxy}-control"]["spec"]
    assert control_svc["type"] == "ClusterIP"
    assert control_svc["selector"] == manifests["Service", ns, proxy]["spec"]["selector"]
    assert control_svc["ports"] == [{"name": "https", **tcp(8445), "targetPort": 8445}]
    assert urlparse(layer["control_url"]).hostname == f"{proxy}-control.{ns}.svc"
    assert urlparse(layer["control_url"]).port == 8445

    deployment = manifests["Deployment", ns, proxy]["spec"]
    assert deployment["strategy"] == {"type": "Recreate"}
    proxy_pod = deployment["template"]["spec"]
    assert proxy_pod["automountServiceAccountToken"] is False
    controller_pod = manifests["Deployment", ns, controller]["spec"]["template"]["spec"]
    controller_volumes = {volume["name"]: volume for volume in controller_pod["volumes"]}
    ctrl_projection = controller_volumes["proxy-control"]["projected"]
    token_items = [{"key": "token", "path": "token"}]
    assert ctrl_projection == {
        "defaultMode": 0o440,
        "sources": [{"secret": {"name": control_secret, "items": token_items}},
                    {"configMap": {"name": f"{controller}-config",
                                   "items": [{"key": "proxy-ca.crt", "path": "ca.crt"}]}}],
    }
    assert manifests["ConfigMap", ns, f"{controller}-config"]["data"]["proxy-ca.crt"].startswith(
        "-----BEGIN CERTIFICATE-----"
    )
    proxy_volumes = {volume["name"]: volume for volume in proxy_pod["volumes"]}
    assert proxy_volumes["proxy-control"]["secret"] == {
        "secretName": control_secret, "defaultMode": 0o440, "items": token_items
    }
    assert proxy_volumes["repo-credential-0"]["secret"] == {
        "secretName": repo_secret, "defaultMode": 0o440,
        "items": [{"key": name, "path": name} for name in ("username", "password")],
    }
    for pod in (proxy_pod, controller_pod):
        container, = pod["containers"]
        assert {"name": "proxy-control", "mountPath": "/var/run/obsr/proxy-control", "readOnly": True} in (
            container["volumeMounts"]
        )
        assert repo_secret not in json.dumps((container["args"], container.get("env")))
    assert {"name": "repo-credential-0", "mountPath": f"/var/run/obsr/proxy-credentials/{repo_secret}",
            "readOnly": True} in proxy_pod["containers"][0]["volumeMounts"]
    credential_refs = {resource for resource, doc in manifests.items() if repo_secret in json.dumps(doc)}
    assert credential_refs == {("Deployment", ns, proxy), ("ConfigMap", ns, f"{proxy}-config")}
    control_refs = {resource for resource, doc in manifests.items() if control_secret in json.dumps(doc)}
    assert control_refs == {("Deployment", ns, proxy), ("Deployment", ns, controller)}


def main(args):
    disabled, offline, proxy, layer, layer_only = map(load, args)
    assert not any(
        kind in {"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"} or
        ns == "ci-source-services" or name.startswith("check-service-runner")
        for kind, ns, name in disabled
    )
    check_runner(offline, with_proxy=False)
    check_runner(proxy, with_proxy=True)
    check_runner(layer, with_proxy=True, layer=True)
    check_runner(layer_only, with_proxy=True, layer=True, legacy_download=False)
    rbac_kinds = {"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"}
    assert {resource: doc for resource, doc in layer.items() if resource[0] in rbac_kinds} == {
        resource: doc for resource, doc in proxy.items() if resource[0] in rbac_kinds
    }


if __name__ == "__main__":
    main(sys.argv[1:])
