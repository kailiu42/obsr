"""Check status discovery and isolation in rendered Helm manifests."""

import sys

import yaml


def load(path):
    with open(path, encoding="utf-8") as stream:
        return {
            (doc["kind"], doc["metadata"]["name"]): doc
            for doc in yaml.safe_load_all(stream)
            if doc
        }


def labels(component):
    return {
        "app.kubernetes.io/instance": "check",
        "app.kubernetes.io/part-of": "obsr",
        "app.kubernetes.io/component": component,
    }


def peer(component):
    return {"podSelector": {"matchLabels": labels(component)}}


def tcp(port):
    return {"protocol": "TCP", "port": port}


def check_enabled(manifests):
    endpoints = {
        "srcstore-primary": ("srcstore", "srcstore", "storage-shard", "primary"),
        "srcstore-archive": ("srcstore", "srcstore", "storage-shard", "archive"),
        "repostore-main": ("repostore", "repostore", "storage-shard", "main"),
        "publisher-main": ("publisher", "repostore", "storage-shard", "main"),
        "scheduler-x86-64-7520b5a1": ("scheduler", "scheduler", "scheduler-arch", "x86_64"),
        "scheduler-aarch64": ("scheduler", "scheduler", "scheduler-arch", "aarch64"),
        "dispatcher": ("dispatcher", "dispatcher", None, None),
        "signer": ("signer", "signer", None, None),
        "service-runner": ("service-runner", "service-runner", None, None),
        "service-runner-proxy": ("service-runner-proxy", "service-runner-proxy", None, None),
    }
    status_services = {
        name for kind, name in manifests if kind == "Service" and name.startswith("check-status-")
    }
    assert status_services == {f"check-status-{suffix}" for suffix in endpoints}
    status_peers = {9490: set(), 9491: set()}

    for suffix, (role, pod_role, dimension, name) in endpoints.items():
        service = manifests["Service", f"check-status-{suffix}"]
        role_labels = labels(role)
        selector = labels(pod_role)
        if dimension:
            role_labels[f"obsr.io/{dimension}"] = name
            selector[f"obsr.io/{dimension}"] = name
        assert role_labels.items() <= service["metadata"]["labels"].items(), suffix
        port, port_name = (9491, "pub-status") if role == "publisher" else (9490, "status")
        assert service["spec"] == {
            "type": "ClusterIP",
            "publishNotReadyAddresses": True,
            "selector": selector,
            "ports": [{**tcp(port), "name": port_name, "targetPort": port_name}],
        }, suffix
        deployments = [
            doc["spec"]["template"]["spec"]["containers"]
            for (kind, _), doc in manifests.items()
            if kind in {"Deployment", "StatefulSet"}
            and selector.items() <= doc["spec"]["template"]["metadata"]["labels"].items()
        ]
        (containers,) = deployments
        container_name = {"service-runner": "controller", "service-runner-proxy": "proxy"}.get(role, role)
        (container,) = [container for container in containers if container["name"] == container_name]
        assert {"containerPort": port, "name": port_name, "protocol": "TCP"} in container["ports"], suffix
        bind = f"0.0.0.0:{port}"
        if role == "service-runner-proxy":
            args = container["args"]
            assert args[args.index("--admin-bind") + 1] == bind
        else:
            assert {"name": "OBSR_COMPONENT_STATUS_BIND", "value": bind} in container["env"], suffix

        policy = manifests["NetworkPolicy", f"check-allow-status-{role}"]
        assert policy["spec"] == {
            **peer(pod_role),
            "policyTypes": ["Ingress"],
            "ingress": [{"from": [peer("api")], "ports": [tcp(port)]}],
        }, suffix
        status_peers[port].add(pod_role)

    api_policy = manifests["NetworkPolicy", "check-allow-status-api-egress"]["spec"]
    assert api_policy["podSelector"] == peer("api")["podSelector"]
    assert api_policy["policyTypes"] == ["Egress"]
    assert len(api_policy["egress"]) == len(status_peers)
    for port, roles in status_peers.items():
        (rule,) = [rule for rule in api_policy["egress"] if rule["ports"] == [tcp(port)]]
        assert len(rule["to"]) == len(roles) and all(peer(role) in rule["to"] for role in roles)

    for (kind, name), doc in manifests.items():
        if kind == "Service" and name not in status_services:
            assert all(port["port"] not in status_peers for port in doc["spec"]["ports"]), name
        if kind in {"HTTPRoute", "GRPCRoute"}:
            for rule in doc["spec"]["rules"]:
                assert all(ref["name"] not in status_services for ref in rule["backendRefs"]), name
        if kind == "NetworkPolicy" and not name.startswith("check-allow-status-"):
            for rule in doc["spec"].get("ingress", []):
                assert all(port.get("port") not in status_peers for port in rule["ports"]), name


def check_policy_opt_out(manifests):
    assert not any(name.startswith(("check-status-", "check-allow-status-")) for _, name in manifests)
    dispatcher = manifests["Deployment", "check-dispatcher"]["spec"]["template"]["spec"]["containers"][0]
    assert all(env["name"] != "OBSR_COMPONENT_STATUS_BIND" for env in dispatcher.get("env", []))
    assert all(port["containerPort"] not in {9490, 9491} for port in dispatcher["ports"])


if __name__ == "__main__":
    enabled, policy_opt_out = map(load, sys.argv[1:])
    check_enabled(enabled)
    check_policy_opt_out(policy_opt_out)
