"""Verify the complete Staging bundle without Kubernetes admission or a cluster."""

import argparse
import re
from collections import Counter
from decimal import Decimal

import yaml


NAMESPACE = "obsr-staging"
RELEASE = "obsr"
DOMAIN = "obsr-stag.jcsmt.com"
STORAGE_CLASS = "longhorn-1r-del"
COMPONENT = "app.kubernetes.io/component"
GIB = 1024**3
COMPUTE_QUOTA = {
    ("requests", "cpu"): 8,
    ("limits", "cpu"): 12,
    ("requests", "memory"): 16 * GIB,
    ("limits", "memory"): 24 * GIB,
}
WORKLOADS = {
    ("Job", "migrate", None),
    ("Job", "signer-key", None),
    ("Deployment", "api", None),
    ("Deployment", "webui", None),
    ("Deployment", "scheduler", "x86_64"),
    ("Deployment", "scheduler", "aarch64"),
    ("Deployment", "dispatcher", None),
    ("Deployment", "signer", None),
    ("StatefulSet", "srcstore", "main"),
    ("StatefulSet", "repostore", "main"),
}
ROUTES = {
    ("HTTPRoute", DOMAIN, "/"): ("webui", 8080),
    ("HTTPRoute", DOMAIN, "/ui-api/"): ("api", 8080),
    ("HTTPRoute", f"api.{DOMAIN}", "/"): ("api", 8080),
    ("HTTPRoute", f"download.{DOMAIN}", "/repositories/"): ("repostore", 8080),
    ("HTTPRoute", f"srcstore.{DOMAIN}", "/srcstore/main/"): ("srcstore", 8080),
    ("HTTPRoute", f"repostore.{DOMAIN}", "/repostore/main/"): ("repostore", 8080),
    ("GRPCRoute", f"grpc.{DOMAIN}", None): ("dispatcher", 9090),
}
RESTRICTED_VOLUMES = {
    "configMap", "csi", "downwardAPI", "emptyDir", "ephemeral",
    "persistentVolumeClaim", "projected", "secret",
}
SAFE_SYSCTLS = {
    "kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range",
    "net.ipv4.ip_unprivileged_port_start", "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range", "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem",
}
QUANTITY = re.compile(r"([+]?(?:\d+(?:\.\d*)?|\.\d+))([eE][+-]?\d+|[numkKMGTPE]|[KMGTPE]i)?")
DECIMAL_EXPONENTS = dict(zip("numkKMGTPE", (-9, -6, -3, 3, 3, 6, 9, 12, 15, 18)))


class ContractError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise ContractError(message)


def load(path):
    with open(path, encoding="utf-8") as manifests:
        return [doc for doc in yaml.safe_load_all(manifests) if doc is not None]


def name(doc):
    return doc["metadata"]["name"]


def quantity(value, field):
    match = QUANTITY.fullmatch(str(value))
    require(match, f"{field}: invalid resource quantity {value!r}")
    number, suffix = match.groups()
    number = Decimal(number)
    if not suffix:
        return number
    if suffix.endswith("i"):
        return number * 1024 ** ("KMGTPE".index(suffix[0]) + 1)
    if suffix.startswith(("e", "E")) and len(suffix) > 1:
        return number.scaleb(int(suffix[1:]))
    return number.scaleb(DECIMAL_EXPONENTS[suffix])


def pod_template(doc):
    kind = doc["kind"]
    if kind == "Pod":
        return doc
    if kind == "PodTemplate":
        return doc["template"]
    if kind == "CronJob":
        return doc["spec"]["jobTemplate"]["spec"]["template"]
    return doc.get("spec", {}).get("template")


def check_security(template, workload):
    pod = template["spec"]
    context = pod.get("securityContext", {})
    metadata = template.get("metadata", {})
    for field in ("hostNetwork", "hostPID", "hostIPC"):
        require(not pod.get(field), f"{workload}: {field} is forbidden")
    require(pod.get("os", {}).get("name", "linux") == "linux", f"{workload}: expected Linux")
    for volume in pod.get("volumes", []):
        require(volume.keys() - {"name"} <= RESTRICTED_VOLUMES,
                f"{workload}: forbidden volume type in {volume['name']}")
    for sysctl in context.get("sysctls", []):
        require(sysctl["name"].replace("/", ".") in SAFE_SYSCTLS,
                f"{workload}: unsafe sysctl {sysctl['name']}")
    for key, value in metadata.get("annotations", {}).items():
        if key.startswith("container.apparmor.security.beta.kubernetes.io/"):
            require(value == "runtime/default" or value.startswith("localhost/"),
                    f"{workload}: forbidden AppArmor profile {value}")

    def check_context(security, where):
        require(security.get("runAsNonRoot") is not False, f"{where}: runAsNonRoot must not be false")
        require(security.get("runAsUser") != 0, f"{where}: runAsUser must not be 0")
        require(not security.get("windowsOptions", {}).get("hostProcess"),
                f"{where}: Windows hostProcess is forbidden")
        require(security.get("seccompProfile", {}).get("type", "RuntimeDefault") == "RuntimeDefault",
                f"{where}: seccompProfile must be RuntimeDefault")
        require(security.get("appArmorProfile", {}).get("type") in (None, "RuntimeDefault", "Localhost"),
                f"{where}: forbidden AppArmor profile")
        selinux = security.get("seLinuxOptions", {})
        require(not selinux.get("user") and not selinux.get("role") and
                selinux.get("type") in (None, "", "container_t", "container_init_t",
                                        "container_kvm_t", "container_engine_t"),
                f"{where}: forbidden SELinux options")

    check_context(context, workload)
    for field in ("containers", "initContainers", "ephemeralContainers"):
        for container in pod.get(field, []):
            where = f"{workload}/{field}/{container['name']}"
            security = container.get("securityContext", {})
            check_context(security, where)
            require(security.get("runAsNonRoot", context.get("runAsNonRoot")) is True,
                    f"{where}: runAsNonRoot must be true")
            require(security.get("seccompProfile", context.get("seccompProfile", {})).get("type")
                    == "RuntimeDefault", f"{where}: effective seccompProfile must be RuntimeDefault")
            require(security.get("allowPrivilegeEscalation") is False,
                    f"{where}: allowPrivilegeEscalation must be false")
            require(not security.get("privileged"), f"{where}: privileged is forbidden")
            require(security.get("procMount", "Default") == "Default", f"{where}: forbidden procMount")
            capabilities = security.get("capabilities", {})
            require("ALL" in capabilities.get("drop", []) and
                    set(capabilities.get("add", [])) <= {"NET_BIND_SERVICE"},
                    f"{where}: must drop ALL and may only add NET_BIND_SERVICE")
            require(not any(port.get("hostPort") for port in container.get("ports", [])),
                    f"{where}: hostPort is forbidden")
            handlers = [container.get(probe, {})
                        for probe in ("livenessProbe", "readinessProbe", "startupProbe")]
            handlers.extend(container.get("lifecycle", {}).values())
            require(not any(handler.get(action, {}).get("host")
                            for handler in handlers for action in ("httpGet", "tcpSocket")),
                    f"{where}: explicit probe and lifecycle hosts are forbidden")


def pod_count(doc):
    kind, spec = doc["kind"], doc["spec"]
    if kind == "Pod":
        return 1
    if kind == "Job":
        return spec.get("parallelism", 1)
    require(kind in ("StatefulSet", "Deployment", "ReplicaSet", "ReplicationController"),
            f"{kind}/{name(doc)}: no bounded Pod count for this workload")
    replicas = spec.get("replicas", 1)
    strategy = spec.get("strategy", {})
    if kind == "Deployment" and replicas and strategy.get("type", "RollingUpdate") == "RollingUpdate":
        surge = strategy.get("rollingUpdate", {}).get("maxSurge", "25%")
        if isinstance(surge, str) and surge.endswith("%"):
            surge = (replicas * int(surge[:-1]) + 99) // 100
        replicas += int(surge)
    return replicas


def pod_compute(pod, workload, scope, resource):
    def amount(container):
        values = container.get("resources", {}).get(scope, {})
        field = f"{workload}/{container['name']}: {scope}.{resource}"
        require(resource in values, f"{field} must be explicit")
        value = quantity(values[resource], field)
        require(value > 0, f"{field} must be positive")
        return value

    # Earlier restartable init sidecars keep running through each later init
    # phase, then run alongside the app containers for the life of the Pod.
    sidecars = init_peak = 0
    for container in pod.get("initContainers", []):
        current = sidecars + amount(container)
        init_peak = max(init_peak, current)
        if container.get("restartPolicy") == "Always":
            sidecars = current
    running = sidecars + sum(amount(container) for container in pod["containers"])
    overhead = quantity(pod.get("overhead", {}).get(resource, 0), f"{workload}: overhead.{resource}")
    return max(running, init_peak) + overhead


def claim_storage(spec, claim):
    require(spec.get("storageClassName") == STORAGE_CLASS, f"{claim}: expected {STORAGE_CLASS}")
    require(spec.get("accessModes") == ["ReadWriteOnce"], f"{claim}: expected ReadWriteOnce")
    amount = spec["resources"]["requests"]["storage"]
    return quantity(amount, f"{claim}: requests.storage")


def check_workloads(chart, databases):
    workloads = {}
    for doc in chart:
        template = pod_template(doc)
        if template is None:
            continue
        labels = template["metadata"]["labels"]
        component = labels.get(COMPONENT)
        variant = labels.get("obsr.io/storage-shard") or labels.get("obsr.io/scheduler-arch")
        key = doc["kind"], component, variant
        require(key not in workloads, f"duplicate workload: {key}")
        require(doc["spec"].get("replicas", doc["spec"].get("parallelism", 1)) > 0,
                f"{name(doc)}: required workload is scaled to zero")
        workloads[key] = template
        if component in ("srcstore", "repostore"):
            require(doc["spec"].get("volumeClaimTemplates"), f"{name(doc)}: missing shard PVC")
        containers = {item["name"] for item in template["spec"]["containers"]}
        require(("publisher" in containers) == (component == "repostore"),
                f"{name(doc)}: publisher must be colocated with repostore only")
    require(workloads.keys() == WORKLOADS,
            f"workloads: missing {WORKLOADS - workloads.keys()}, unexpected {workloads.keys() - WORKLOADS}")

    for (component, port), documents in zip((("postgresql", 5432), ("valkey", 6379)), databases, strict=True):
        service_name = f"{RELEASE}-{component}"
        db_sets = [doc for doc in documents if doc["kind"] == "StatefulSet"]
        require(len(db_sets) == 1 and
                all(doc["kind"] in ("StatefulSet", "Service", "ConfigMap") for doc in documents),
                f"{component}: expected a standalone StatefulSet and Services")
        db = db_sets[0]
        require(db["apiVersion"] == "apps/v1" and db["spec"].get("replicas", 1) == 1 and
                db["spec"].get("volumeClaimTemplates"),
                f"{component}: expected a native single-replica StatefulSet with a PVC")
        governing = f"{service_name}-headless"
        require(db["spec"]["serviceName"] == governing,
                f"{component}: StatefulSet must be governed by {governing}")
        services = {name(doc): doc["spec"] for doc in documents if doc["kind"] == "Service"}
        for service, headless in ((governing, True), (service_name, False)):
            require(service in services, f"{component}: missing Service {service}")
            spec = services[service]
            require((spec.get("clusterIP") == "None") == headless
                    and service_selects(spec, db["spec"]["template"]["metadata"]["labels"])
                    and any(item["port"] == port for item in spec["ports"]),
                    f"{component}: Service {service} must select its StatefulSet pods with headless={headless}")
    return workloads


def service_selects(spec, labels):
    selector = spec.get("selector")
    return bool(selector) and selector.items() <= labels.items()


def check_routes(documents, services, workloads):
    seen = set()
    for doc in documents:
        if doc["kind"] not in ("HTTPRoute", "GRPCRoute"):
            continue
        route, spec = name(doc), doc["spec"]
        require(doc["apiVersion"] == "gateway.networking.k8s.io/v1", f"{route}: expected Gateway API v1")
        parents = spec["parentRefs"]
        require(len(parents) == 1, f"{route}: expected one Gateway parent")
        parent = {"group": "gateway.networking.k8s.io", "kind": "Gateway", **parents[0]}
        require(parent == {
            "group": "gateway.networking.k8s.io", "kind": "Gateway",
            "name": "infra-obsr-staging-gateway", "namespace": "infra-services",
        }, f"{route}: unexpected Gateway parent {parent}")
        require(len(spec["hostnames"]) == len(spec["rules"]) == 1,
                f"{route}: expected one hostname and rule")
        rule = spec["rules"][0]
        matches = rule.get("matches", [])
        if doc["kind"] == "HTTPRoute":
            require(len(matches) == 1 and matches[0].keys() == {"path"} and
                    matches[0]["path"].get("type") == "PathPrefix",
                    f"{route}: expected one PathPrefix match")
            path = matches[0]["path"]["value"]
        else:
            require(not matches, f"{route}: expected an unrestricted gRPC method match")
            path = None
        key = doc["kind"], spec["hostnames"][0], path
        require(key in ROUTES and key not in seen, f"{route}: unexpected or duplicate route {key}")
        seen.add(key)

        component, port = ROUTES[key]
        refs = rule.get("backendRefs", [])
        require(not rule.get("filters") and len(refs) == 1, f"{route}: expected one unfiltered backend")
        ref = refs[0]
        require(ref.get("kind", "Service") == "Service" and ref.get("group", "") == "" and
                ref.get("namespace", NAMESPACE) == NAMESPACE and ref["port"] == port and
                ref.get("weight", 1) > 0 and not ref.get("filters") and ref["name"] in services,
                f"{route}: expected a local Service backend on port {port}")
        service = services[ref["name"]]["spec"]
        require(service.get("clusterIP") != "None", f"{route}: require a non-headless backend")
        targets = [key[1] for key, template in workloads.items()
                   if service_selects(service, template["metadata"]["labels"])]
        require(targets == [component], f"{route}: Service selects {targets}, expected {component}")
        require(any(item["port"] == port and (doc["kind"] != "GRPCRoute" or
                                             item.get("appProtocol") == "kubernetes.io/h2c")
                    for item in service["ports"]), f"{route}: Service lacks the required backend port/protocol")
    require(seen == ROUTES.keys(), f"missing routes: {ROUTES.keys() - seen}")


def check_bundle(chart, databases):
    services = {}
    compute = Counter()
    storage = 0
    documents = [*chart, *databases[0], *databases[1]]
    for index, doc in enumerate(documents):
        kind, meta = doc["kind"], doc["metadata"]
        workload = f"{kind}/{name(doc)}"
        require(kind not in {"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "NetworkPolicy",
                             "Ingress", "Gateway", "Namespace", "HorizontalPodAutoscaler"} and
                not doc["apiVersion"].startswith("rbac.authorization.k8s.io/"),
                f"{workload}: forbidden resource")
        if index < len(chart):
            require(meta.get("namespace", NAMESPACE) == NAMESPACE and
                    meta.get("labels", {}).get("app.kubernetes.io/instance") == RELEASE,
                    f"{workload}: expected Helm release {RELEASE} in {NAMESPACE}")
        else:
            require(meta.get("namespace") == NAMESPACE, f"{workload}: expected namespace {NAMESPACE}")

        if kind == "Service":
            spec = doc["spec"]
            require(spec.get("type", "ClusterIP") == "ClusterIP" and not spec.get("externalIPs") and
                    not any(port.get("nodePort") for port in spec["ports"]),
                    f"{workload}: expected a cluster-internal Service")
            require(name(doc) not in services, f"{workload}: duplicate Service")
            services[name(doc)] = doc
        if kind == "PersistentVolumeClaim":
            storage += claim_storage(doc["spec"], workload)

        template = pod_template(doc)
        if template is None:
            continue
        check_security(template, workload)
        pod = template["spec"]
        require(not any(pod.get(field) for field in ("resources", "runtimeClassName", "ephemeralContainers")),
                f"{workload}: Staging quota must be computable from declared resources and Pod overhead")
        count = pod_count(doc)
        for scope, resource in COMPUTE_QUOTA:
            compute[scope, resource] += count * pod_compute(pod, workload, scope, resource)
        for volume in pod.get("volumes", []):
            if "ephemeral" in volume:
                claim = volume["ephemeral"]["volumeClaimTemplate"]["spec"]
                storage += count * claim_storage(claim, f"{workload}/{volume['name']}")
        if kind == "StatefulSet":
            # Retained claims from previous releases are outside the rendered bundle.
            for claim in doc["spec"].get("volumeClaimTemplates", []):
                storage += count * claim_storage(claim["spec"], f"{workload}/{name(claim)}")

    workloads = check_workloads(chart, databases)
    check_routes(documents, services, workloads)
    for (scope, resource), ceiling in COMPUTE_QUOTA.items():
        used = compute[scope, resource]
        require(used <= ceiling, f"quota exceeded: {scope}.{resource} = {used} > {ceiling}")
    require(storage <= 150 * GIB, f"quota exceeded: requests.storage = {storage / GIB:g}Gi > 150Gi")
    return compute, storage


def expect_rejection(chart, databases, expected):
    try:
        check_bundle(chart, databases)
    except ContractError as exc:
        require(expected in str(exc), f"expected rejection for {expected!r}, got: {exc}")
        print(f"Rejected Staging negative case: {exc}")
        return
    raise ContractError(f"expected rejection for {expected!r}, but Staging passed")


def check_negative_cases(chart, databases):
    api = next(doc for doc in chart if doc["kind"] == "Deployment"
               and doc["metadata"]["labels"][COMPONENT] == "api")
    pod = api["spec"]["template"]["spec"]
    init = {
        "name": "contract-init",
        "image": pod["containers"][0]["image"],
        "securityContext": {"allowPrivilegeEscalation": True, "capabilities": {"drop": ["ALL"]}},
        "resources": {"requests": {"cpu": "8", "memory": "1Mi"}, "limits": {"cpu": "12", "memory": "1Mi"}},
    }
    init_containers = pod.setdefault("initContainers", [])
    init_containers.append(init)
    try:
        expect_rejection(chart, databases, "/initContainers/contract-init: allowPrivilegeEscalation")
        init["securityContext"]["allowPrivilegeEscalation"] = False
        expect_rejection(chart, databases, "quota exceeded: requests.cpu")
    finally:
        init_containers.pop()
    incomplete = [doc for doc in chart if not (
        doc["kind"] == "HTTPRoute" and doc["spec"]["hostnames"] == [DOMAIN]
        and doc["spec"]["rules"][0]["matches"][0]["path"]["value"] == "/ui-api/"
    )]
    expect_rejection(incomplete, databases, "missing routes:")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("chart")
    parser.add_argument("postgresql")
    parser.add_argument("valkey")
    parser.add_argument("--negative", action="store_true", help="exercise security, quota, and route regressions")
    args = parser.parse_args()
    chart = load(args.chart)
    databases = (load(args.postgresql), load(args.valkey))
    try:
        compute, storage = check_bundle(chart, databases)
        summary = ", ".join(
            f"{scope}.{resource}={value / GIB if resource == 'memory' else value:g}"
            f"{'Gi' if resource == 'memory' else ' cores'}"
            for (scope, resource), value in compute.items()
        )
        print(f"Staging peak: {summary}, requests.storage={storage / GIB:g}Gi")
        if args.negative:
            check_negative_cases(chart, databases)
    except ContractError as exc:
        raise SystemExit(f"Staging contract: {exc}") from None


if __name__ == "__main__":
    main()
