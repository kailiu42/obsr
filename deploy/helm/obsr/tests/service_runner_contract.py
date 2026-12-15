"""Check enabled and disabled source runner isolation in rendered manifests."""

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


def check_runner(manifests, with_proxy):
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
    assert sandbox_policies == ({"default-deny", "transfer", "download-proxy"} if with_proxy else
                                {"default-deny", "transfer"})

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

    if with_proxy:
        egress_config = json.loads(manifests["ConfigMap", release_ns, f"{proxy}-config"]["data"]["egress.json"])
        assert egress_config == config["source_service"]["download_egress"]
        proxy_service = manifests["Service", release_ns, proxy]["spec"]
        downloader = service_policy(manifests, sandbox, "download-proxy")
        job_labels = transfer["podSelector"]["matchLabels"]
        assert downloader["podSelector"]["matchLabels"] == {**job_labels, "obsr.io/network": "download"}
        assert downloader["egress"] == [
            {"to": [sandbox_peer(release_ns, proxy_service["selector"])], "ports": [tcp(8444)]}
        ]
        proxy_rules = service_policy(manifests, release_ns, proxy)
        assert proxy_rules["ingress"] == [
            {"from": [sandbox_peer(sandbox, downloader["podSelector"]["matchLabels"])], "ports": [tcp(8444)]}
        ]
        dns, public = proxy_rules["egress"]
        assert dns["to"] == [sandbox_peer("kube-system", {"k8s-app": "kube-dns"})]
        assert dns["ports"] == [{"protocol": "UDP", "port": 53}, tcp(53)]
        assert public["ports"] == [tcp(443), tcp(8443)]
        assert len(public["to"]) == 1 and {
            "10.0.0.0/8", "169.254.0.0/16", "198.51.0.0/16"
        } <= set(public["to"][0]["ipBlock"]["except"])
    else:
        assert ("Deployment", release_ns, proxy) not in manifests
        assert "download_egress" not in config["source_service"]


def main(args):
    disabled, offline, proxy = map(load, args)
    assert not any(
        kind in {"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"} or
        ns == "ci-source-services" or name.startswith("check-service-runner")
        for kind, ns, name in disabled
    )
    check_runner(offline, with_proxy=False)
    check_runner(proxy, with_proxy=True)


if __name__ == "__main__":
    main(sys.argv[1:])
