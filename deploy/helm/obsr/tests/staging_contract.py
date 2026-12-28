"""Verify the complete Staging bundle without Kubernetes admission or a cluster."""

import argparse
import json
import re
from collections import Counter
from copy import deepcopy
from decimal import Decimal

import yaml


NAMESPACE = "obsr-staging"
RELEASE = "obsr"
API_SERVICE_ACCOUNT = f"system:serviceaccount:{NAMESPACE}:{RELEASE}-api"
DOMAIN = "obsr-stag.jcsmt.com"
STORAGE_CLASS = "longhorn-1r-del"
COMPONENT = "app.kubernetes.io/component"
APP_NAME = "app.kubernetes.io/name"
KEYCLOAK = "keycloak-obsr-staging"
SSO = f"sso.{DOMAIN}"
DEPLOYER = "obsr-staging-deployer"
CLEAN_DEPLOYER = "obsr-staging-clean-deploy"
PROXY_CONFIG_MAP = "obsr-staging-proxy"
PESIGN_POLICY_ANNOTATION = "obsr.io/pesign-allowed-packages"
WEB_CLIENT = "obsr-staging-webui"
REALM_SESSION_TIMEOUTS = {
    "ssoSessionIdleTimeout": 604800,
    "ssoSessionMaxLifespan": 2592000,
    "offlineSessionIdleTimeout": 2592000,
}
WEB_SESSION_LIMITS = {"idle_timeout": "7d", "max_lifetime": "30d"}
OSC_CLIENT = "obsr-osc"
DEVICE_GRANT = "oauth2.device.authorization.grant.enabled"
CIBA_GRANT = "oidc.ciba.grant.enabled"
INTROSPECTION_CLIENT = "obsr-staging-introspection"
WORKER_CLIENT = "obsr-worker-staging-primary"
SEED_CLIENT = "obsr-staging-seed"
SEED_SECRET = "obsr-staging-seed-oidc"
SEED_ACCOUNT = f"service-account-{SEED_CLIENT}"
CLIENT_SECRET_ENVS = {
    WEB_CLIENT: "OBSR_WEBUI_SECRET",
    INTROSPECTION_CLIENT: "OBSR_INTROSPECTION_SECRET",
    WORKER_CLIENT: "OBSR_WORKER_SECRET",
    SEED_CLIENT: "OBSR_SEED_SECRET",
}
WORKER_ACCOUNT = f"service-account-{WORKER_CLIENT}"
TEST_USERS = {
    "admin": ("5b0f2f0e-6f0b-4c0e-9d61-0a4f5b7c1e01", "/obsr-admins", "OBSR_STAGING_ADMIN_PASSWORD"),
    "alice": ("5b0f2f0e-6f0b-4c0e-9d61-0a4f5b7c1e02", "/obsr-users", "OBSR_STAGING_ALICE_PASSWORD"),
}
KEYCLOAK_SECRET_REFS = {
    "KC_BOOTSTRAP_ADMIN_USERNAME": ("obsr-keycloak-admin", "username"),
    "KC_BOOTSTRAP_ADMIN_PASSWORD": ("obsr-keycloak-admin", "password"),
    "KC_DB_PASSWORD": ("obsr-keycloak-database", "password"),
    CLIENT_SECRET_ENVS[WEB_CLIENT]: ("obsr-oidc", "client-secret"),
    CLIENT_SECRET_ENVS[INTROSPECTION_CLIENT]: ("obsr-oidc-introspection", "client-secret"),
    CLIENT_SECRET_ENVS[WORKER_CLIENT]: ("obsr-staging-worker-oidc", "client-secret"),
    CLIENT_SECRET_ENVS[SEED_CLIENT]: (SEED_SECRET, "client-secret"),
    **{env: ("obsr-keycloak-test-users", f"{user}-password") for user, (_, _, env) in TEST_USERS.items()},
}
GIB = 1024**3
# Minimum quota for the rendered Staging bundle, including Deployment surge
# and one deployer Job. The namespace may need more for other workloads.
COMPUTE_QUOTA = {
    ("requests", "cpu"): 12,
    ("limits", "cpu"): 26,
    ("requests", "memory"): 20 * GIB,
    ("limits", "memory"): 32 * GIB,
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
STATUS_TARGETS = {
    "srcstore-1": ("srcstore", ("StatefulSet", "srcstore", "main")),
    "repostore-1": ("repostore", ("StatefulSet", "repostore", "main")),
    "publisher-1": ("publisher", ("StatefulSet", "repostore", "main")),
    "scheduler-1": ("scheduler", ("Deployment", "scheduler", "x86_64")),
    "scheduler-2": ("scheduler", ("Deployment", "scheduler", "aarch64")),
    "dispatcher-1": ("dispatcher", ("Deployment", "dispatcher", None)),
    "signer-1": ("signer", ("Deployment", "signer", None)),
}
STATUS_TARGET_ENV = "OBSR_COMPONENT_TARGETS"
STATUS_BIND_ENV = "OBSR_COMPONENT_STATUS_BIND"
# PostgreSQL sessions each process opens outside its main pool, by config file.
# Update these with the code that opens LISTEN, leader or advisory lock sessions.
DIRECT_CONNECTIONS = {
    "admin": 1,  # migration session
    "api": 2,  # source service listeners
    "dispatcher": 2,  # listener, reaper election
    "scheduler": 2,  # listener, leader election
    "srcstore": 1,  # search listener
    "repostore": 2 + 4,  # import and signing listeners, one fence per concurrent import
    "publisher": 2,  # publish and search listeners, plus one lock per publication
    "signer": 0,
}
API_META_LOCK_CONNECTIONS = 4
REPOSTORE_IMPORT_CONCURRENCY = 4
POSTGRES_DEFAULT_MAX_CONNECTIONS = 100
POSTGRES_OVERHEAD_CONNECTIONS = 1 + 3  # readiness probe, superuser_reserved_connections
ROUTES = {
    ("HTTPRoute", DOMAIN, "/"): ("webui", 8080),
    ("HTTPRoute", DOMAIN, "/ui-api/"): ("api", 8080),
    ("HTTPRoute", f"api.{DOMAIN}", "/"): ("api", 8080),
    ("HTTPRoute", f"download.{DOMAIN}", "/repositories/"): ("repostore", 8080),
    ("HTTPRoute", f"srcstore.{DOMAIN}", "/srcstore/main/"): ("srcstore", 8080),
    ("HTTPRoute", f"repostore.{DOMAIN}", "/repostore/main/"): ("repostore", 8080),
    ("GRPCRoute", f"grpc.{DOMAIN}", None): ("dispatcher", 9090),
    ("HTTPRoute", SSO, f"/realms/{NAMESPACE}"): (KEYCLOAK, 8080),
    ("HTTPRoute", SSO, "/resources"): (KEYCLOAK, 8080),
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
    if kind == "CronJob":
        require(spec.get("concurrencyPolicy") == "Forbid",
                f"{name(doc)}: concurrencyPolicy must be Forbid for a bounded Pod count")
        return spec["jobTemplate"]["spec"].get("parallelism", 1)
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


def find_object(documents, kind, expected_name=None):
    objects = [doc for doc in documents if doc["kind"] == kind
               and (expected_name is None or name(doc) == expected_name)]
    require(len(objects) == 1, f"expected one {kind} {expected_name or ''}".rstrip())
    return objects[0]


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
        require(len(spec["hostnames"]) == 1, f"{route}: expected one hostname")
        host, = spec["hostnames"]
        max_rules = 2 if host == SSO else 1
        require(1 <= len(spec["rules"]) <= max_rules, f"{route}: unexpected number of rules")
        for rule in spec["rules"]:
            matches = rule.get("matches", [])
            if doc["kind"] == "HTTPRoute":
                require(1 <= len(matches) <= max_rules and all(
                    match.keys() == {"path"} and match["path"].get("type") == "PathPrefix"
                    for match in matches), f"{route}: expected explicit PathPrefix matches")
                paths = [match["path"]["value"] for match in matches]
            else:
                require(not matches, f"{route}: expected an unrestricted gRPC method match")
                paths = [None]
            for path in paths:
                key = doc["kind"], host, path
                require(key in ROUTES and key not in seen, f"{route}: unexpected or duplicate route {key}")
                seen.add(key)

                component, port = ROUTES[key]
                refs = rule.get("backendRefs", [])
                require(not rule.get("filters") and len(refs) == 1,
                        f"{route}: expected one unfiltered backend")
                ref = refs[0]
                require(ref.get("kind", "Service") == "Service" and ref.get("group", "") == "" and
                        ref.get("namespace", NAMESPACE) == NAMESPACE and ref["port"] == port and
                        ref.get("weight", 1) > 0 and not ref.get("filters") and ref["name"] in services,
                        f"{route}: expected a local Service backend on port {port}")
                if host == SSO:
                    require(ref["name"] == KEYCLOAK, f"{route}: expected Service {KEYCLOAK}")
                service = services[ref["name"]]["spec"]
                require(service.get("clusterIP") != "None", f"{route}: require a non-headless backend")
                targets = [key[1] for key, template in workloads.items()
                           if service_selects(service, template["metadata"]["labels"])]
                require(targets == [component], f"{route}: Service selects {targets}, expected {component}")
                require(any(item["port"] == port and (doc["kind"] != "GRPCRoute" or
                                                     item.get("appProtocol") == "kubernetes.io/h2c")
                            for item in service["ports"]), f"{route}: Service lacks required backend port/protocol")
    require(seen == ROUTES.keys(), f"missing routes: {ROUTES.keys() - seen}")


def check_component_status(documents, services, workloads):
    api = workloads["Deployment", "api", None]
    containers = [container for container in api["spec"]["containers"] if container["name"] == "api"]
    require(len(containers) == 1, "API: expected one api container")
    bindings = [item for item in containers[0].get("env", []) if item["name"] == STATUS_TARGET_ENV]
    require(len(bindings) == 1 and isinstance(bindings[0].get("value"), str) and
            "valueFrom" not in bindings[0], f"API: expected one literal {STATUS_TARGET_ENV}")
    try:
        targets = json.loads(bindings[0]["value"])
    except ValueError as exc:
        raise ContractError(f"API: {STATUS_TARGET_ENV} must contain valid JSON") from exc
    require(isinstance(targets, list) and len(targets) == len(STATUS_TARGETS),
            f"API: expected {len(STATUS_TARGETS)} component status targets")

    status_services = {key: doc for key, doc in services.items() if key.startswith(f"{RELEASE}-status-")}
    pods = [(doc, template) for doc in documents if (template := pod_template(doc)) is not None]
    seen = set()
    for target in targets:
        require(isinstance(target, dict) and target.keys() == {"id", "role", "origin"} and
                isinstance(target["id"], str), "API: expected component status target with id, role and origin")
        target_id = target["id"]
        require(target_id in STATUS_TARGETS and target_id not in seen,
                f"API: unexpected or duplicate component status target {target_id}")
        seen.add(target_id)
        role, workload = STATUS_TARGETS[target_id]
        require(target["role"] == role, f"{target_id}: expected role {role}")
        port, port_name = (9491, "pub-status") if role == "publisher" else (9490, "status")
        origin = target["origin"]
        match = isinstance(origin, str) and re.fullmatch(
            rf"http://({RELEASE}-status-[a-z0-9-]+)\.{NAMESPACE}\.svc:{port}", origin
        )
        require(match, f"{target_id}: expected a Staging status Service origin on port {port}")
        service_name = match[1]
        service = status_services.pop(service_name, None)
        require(service is not None, f"{target_id}: missing or reused status Service {service_name}")
        spec = service["spec"]
        require(spec.get("clusterIP") != "None", f"{service_name}: expected a non-headless ClusterIP Service")
        require(spec["ports"] == [{"name": port_name, "port": port, "targetPort": port_name, "protocol": "TCP"}],
                f"{service_name}: expected TCP port {port} targeting {port_name}")
        selected = [(doc, template) for doc, template in pods
                    if service_selects(spec, template["metadata"].get("labels", {}))]
        template = workloads[workload]
        require(len(selected) == 1 and selected[0][1] is template and
                spec["selector"] == selected[0][0]["spec"]["selector"]["matchLabels"],
                f"{service_name}: selector must match only {workload}")
        containers = template["spec"]["containers"]
        named_ports = [(container["name"], item["containerPort"], item.get("protocol", "TCP"))
                       for container in containers for item in container.get("ports", [])
                       if item.get("name") == port_name]
        require(named_ports == [(role, port, "TCP")],
                f"{service_name}: only {role} must expose TCP port {port} as {port_name}")
        bindings = [item for container in containers if container["name"] == role
                    for item in container.get("env", []) if item["name"] == STATUS_BIND_ENV]
        require(bindings == [{"name": STATUS_BIND_ENV, "value": f"0.0.0.0:{port}"}],
                f"{service_name}: {role} must bind status on 0.0.0.0:{port} via {STATUS_BIND_ENV}")
    require(not status_services, f"unexpected status Services: {sorted(status_services)}")


def check_realm(realm):
    require(realm.get("realm") == NAMESPACE and realm.get("enabled") is True,
            f"Keycloak: expected enabled {NAMESPACE} realm")
    for field, seconds in REALM_SESSION_TIMEOUTS.items():
        value = realm.get(field)
        require(type(value) is int and value == seconds,
                f"Keycloak realm: {field} must be {seconds} seconds")
    require(realm.get("offlineSessionMaxLifespanEnabled") is False,
            "Keycloak realm: offlineSessionMaxLifespanEnabled must be false")
    entries = realm.get("clients", [])
    clients = {client["clientId"]: client for client in entries}
    require(len(entries) == len(clients) and clients.keys() == {OSC_CLIENT, *CLIENT_SECRET_ENVS},
            "Keycloak realm: expected the four confidential clients and exactly one obsr-osc")
    for client_id, secret_env in CLIENT_SECRET_ENVS.items():
        client = clients[client_id]
        placeholder = "${" + secret_env + "}"
        require(client.get("secret") == placeholder,
                f"Keycloak realm: {client_id} secret must use {placeholder}, not plaintext")
        require(client.get("protocol") == "openid-connect" and client.get("enabled") is True and
                client.get("publicClient") is False and not client.get("bearerOnly") and
                client.get("clientAuthenticatorType", "client-secret") == "client-secret",
                f"Keycloak realm: {client_id} must be an enabled confidential OIDC client")
        require(client.get("standardFlowEnabled") is (client_id == WEB_CLIENT) and
                client.get("serviceAccountsEnabled", False) is (client_id in {WORKER_CLIENT, SEED_CLIENT}) and
                not client.get("directAccessGrantsEnabled") and not client.get("implicitFlowEnabled") and
                all(client.get("attributes", {}).get(grant, "false") == "false"
                    for grant in (DEVICE_GRANT, CIBA_GRANT)),
                f"Keycloak realm: {client_id} enables the wrong login flows")

    require(clients[WEB_CLIENT].get("optionalClientScopes") == ["offline_access"],
            f"Keycloak realm: {WEB_CLIENT} must offer offline_access as its only optional scope")

    osc = clients[OSC_CLIENT]
    attributes = osc.get("attributes", {})
    require(osc.get("protocol") == "openid-connect" and osc.get("enabled") is True and
            osc.get("publicClient") is True and not osc.get("bearerOnly"),
            f"Keycloak realm: {OSC_CLIENT} must be an enabled public OIDC client")
    require(attributes.get(DEVICE_GRANT) == "true" and attributes.get(CIBA_GRANT, "false") == "false" and
            all(osc.get(flow) is False for flow in (
                "standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled", "serviceAccountsEnabled")),
            f"Keycloak realm: {OSC_CLIENT} must enable only Device Grant")
    require(osc.get("defaultClientScopes") == ["basic", "profile", "email", "obsr-token"] and
            osc.get("optionalClientScopes") == ["offline_access"],
            f"Keycloak realm: {OSC_CLIENT} has unexpected client scopes")

    entries = realm.get("users", [])
    users = {user["username"]: user for user in entries}
    require(len(entries) == len(users) and users.keys() == {WORKER_ACCOUNT, SEED_ACCOUNT, *TEST_USERS},
            "Keycloak realm: expected only the Worker and seed service accounts, admin and alice")
    for username, (user_id, group, env) in TEST_USERS.items():
        user = users[username]
        require(user.get("id") == user_id and user.get("enabled") is True and user.get("emailVerified") is True and
                all(isinstance(user.get(key), str) and user[key].strip() for key in ("firstName", "lastName", "email")),
                f"Keycloak realm: {username} must have a stable ID and a complete verified profile")
        require(user.get("groups") == [group], f"Keycloak realm: {username} must belong only to {group}")
        require(user.get("realmRoles") == ["offline_access"],
                f"Keycloak realm: {username} must hold only the offline_access realm role")
        require(not {"clientRoles", "requiredActions", "serviceAccountClientId"}.intersection(user),
                f"Keycloak realm: {username} must have no client roles, required actions or service account link")
        placeholder = "${" + env + "}"
        require(user.get("credentials") == [{"type": "password", "value": placeholder, "temporary": False}] and
                user["credentials"][0]["temporary"] is False,
                f"Keycloak realm: {username} password must use {placeholder} and not be temporary")

    # Only the client secrets and test user credentials validated above are allowed.
    def no_credentials(element):
        if isinstance(element, dict):
            for field, value in element.items():
                if field == "secret" and any(element is clients[client_id] for client_id in CLIENT_SECRET_ENVS):
                    continue
                if field == "credentials" and any(element is users[user] for user in TEST_USERS):
                    continue
                require(field.lower() not in {"secret", "clientsecret", "password", "credentials"},
                        "Keycloak realm: unexpected credential in realm import")
                no_credentials(value)
        elif isinstance(element, list):
            for value in element:
                no_credentials(value)

    no_credentials(realm)
    web = clients[WEB_CLIENT]
    attributes = web.get("attributes", {})
    require(attributes.get("pkce.code.challenge.method") == "S256", "Keycloak realm: webui needs S256 PKCE")
    require(web.get("redirectUris") == [f"https://{DOMAIN}/ui-api/v1/auth/callback"] and
            attributes.get("post.logout.redirect.uris") == f"https://{DOMAIN}/",
            "Keycloak realm: unexpected webui callback or logout URI")

    seed = clients[SEED_CLIENT]
    require(seed.get("defaultClientScopes") == ["basic", "profile", "obsr-token"] and
            seed.get("optionalClientScopes") == [], "Keycloak realm: unexpected seed client scopes")
    require(not seed.get("redirectUris") and not seed.get("webOrigins"),
            "Keycloak realm: seed client must not have web origins or callback URLs")
    account = users[SEED_ACCOUNT]
    require(account.get("enabled") is True and account.get("serviceAccountClientId") == SEED_CLIENT and
            account.get("groups") == ["/obsr-admins"] and
            not {"realmRoles", "clientRoles", "requiredActions"}.intersection(account),
            "Keycloak realm: seed service account must belong only to /obsr-admins with no explicit roles")

    scopes = {scope["name"]: scope for scope in realm.get("clientScopes", [])}

    def access_mappers(client_id, mapper_type):
        client = clients[client_id]
        for source in (client, *(scopes.get(scope, {}) for scope in client.get("defaultClientScopes", []))):
            for mapper in source.get("protocolMappers", []):
                config = mapper.get("config", {})
                if (mapper.get("protocol") == "openid-connect" and mapper.get("protocolMapper") == mapper_type
                        and config.get("access.token.claim") == "true"):
                    yield config

    for client_id, expected in ((WEB_CLIENT, {"obsr-api", INTROSPECTION_CLIENT}),
                                (OSC_CLIENT, {"obsr-api", INTROSPECTION_CLIENT}),
                                (SEED_CLIENT, {"obsr-api", INTROSPECTION_CLIENT}),
                                (WORKER_CLIENT, {"obsr-dispatcher"})):
        audiences = {mapper[field] for mapper in access_mappers(client_id, "oidc-audience-mapper")
                     for field in ("included.custom.audience", "included.client.audience") if mapper.get(field)}
        require(audiences == expected,
                f"Keycloak realm: {client_id} access-token audiences must be {sorted(expected)}")

    require(any(config.get("claim.name") == "groups" and config.get("full.path") == "false" and
                config.get("introspection.token.claim") == "true"
                for config in access_mappers(SEED_CLIENT, "oidc-group-membership-mapper")),
            "Keycloak realm: seed must expose group names in access tokens and introspection")
    require(any(config.get("claim.name") == "roles" and config.get("multivalued") == "true"
                for config in access_mappers(WORKER_CLIENT, "oidc-usermodel-realm-role-mapper")),
            "Keycloak realm: worker access token must map realm roles into the roles claim")
    worker_role = "obsr-worker"
    worker = users[WORKER_ACCOUNT]
    require(worker_role in {role["name"] for role in realm.get("roles", {}).get("realm", [])} and
            worker.get("serviceAccountClientId") == WORKER_CLIENT and worker.get("enabled", True) is True and
            worker.get("realmRoles") == [worker_role],
            "Keycloak realm: worker service account must hold the obsr-worker realm role")


def mounted_volume(pod, container, path, *, read_only):
    mounts = [mount for mount in container.get("volumeMounts", []) if mount["mountPath"] == path]
    require(len(mounts) == 1 and mounts[0].get("readOnly", False) is read_only and
            not (mounts[0].get("subPath") or mounts[0].get("subPathExpr")),
            f"{container['name']}: expected a {'read-only' if read_only else 'writable'} directory mount at {path}")
    volumes = {volume["name"]: volume for volume in pod.get("volumes", [])}
    return volumes.get(mounts[0]["name"], {})


def config_map_mount(pod, container, path):
    return mounted_volume(pod, container, path, read_only=True).get("configMap", {})


def check_config_map_source(source, expected_name, key):
    require(source.get("name") == expected_name and not source.get("optional") and
            ("items" not in source or any(item["key"] == key and item["path"] == key for item in source["items"])),
            f"expected required ConfigMap {expected_name} to mount {key}")


def check_no_literal_credentials(env, component):
    require(not any("value" in item and re.search(r"password|secret|token", item["name"], re.IGNORECASE)
                    for item in env), f"{component}: plaintext credential environment variable")


def check_keycloak(documents, deployment):
    require(Counter(doc["kind"] for doc in documents) ==
            {"Deployment": 1, "Service": 1, "ConfigMap": 1, "HTTPRoute": 1},
            "Keycloak: expected one Deployment, Service, realm ConfigMap and HTTPRoute")
    require(find_object(documents, "HTTPRoute")["spec"]["hostnames"] == [SSO],
            f"Keycloak: HTTPRoute must serve only {SSO}")
    spec = deployment["spec"]
    require(spec.get("replicas", 1) == 1 and spec.get("strategy", {}).get("type") == "Recreate",
            "Keycloak: expected a single replica with Recreate")
    template = pod_template(deployment)
    labels = template["metadata"]["labels"]
    pod = template["spec"]
    require(labels.get(APP_NAME) == KEYCLOAK and spec["selector"] == {"matchLabels": {APP_NAME: KEYCLOAK}},
            f"Keycloak: selector and Pod label {APP_NAME} must be {KEYCLOAK}")
    require(pod.get("automountServiceAccountToken") is False and
            not any("serviceAccountToken" in source
                    for volume in pod.get("volumes", [])
                    for source in volume.get("projected", {}).get("sources", [])),
            "Keycloak: must not mount a ServiceAccount token")
    require(len(pod["containers"]) == 1 and not pod.get("initContainers"),
            "Keycloak: expected just the Keycloak container")
    container, = pod["containers"]
    require(container.get("args") == ["start", "--import-realm"],
            "Keycloak: expected production startup with realm import")
    require(container.get("securityContext", {}).get("runAsUser", pod.get("securityContext", {}).get("runAsUser"))
            == 1000, "Keycloak: expected UID 1000")

    ports = container.get("ports", [])
    require(len(ports) == 2 and {port["containerPort"] for port in ports} == {8080, 9000} and
            all(port.get("protocol", "TCP") == "TCP" for port in ports),
            "Keycloak: expected only TCP 8080 and TCP 9000")
    targets = {port["name"]: port["containerPort"] for port in ports if "name" in port}
    service = find_object(documents, "Service", KEYCLOAK)["spec"]
    require(service["selector"].get(APP_NAME) == KEYCLOAK and len(service["ports"]) == 1,
            "Keycloak: Service must select Keycloak and have one public-facing port")
    port, = service["ports"]
    target = port.get("targetPort", port["port"])
    require(port.get("protocol", "TCP") == "TCP" and port["port"] == 8080 and
            targets.get(target, target) == 8080,
            "Keycloak: Service must expose only TCP 8080 to container TCP 8080")
    for probe in ("startupProbe", "readinessProbe", "livenessProbe"):
        target = container.get(probe, {}).get("httpGet", {}).get("port")
        require(targets.get(target, target) == 9000, f"Keycloak: {probe} must use management port 9000")
    startup = container["startupProbe"]
    require(startup.get("periodSeconds", 10) * startup.get("failureThreshold", 3) >= 600,
            "Keycloak: startup probe must allow at least ten minutes")

    require(not container.get("envFrom"), "Keycloak: credentials must use explicit Secret key references")
    entries = container.get("env", [])
    env = {item["name"]: item for item in entries}
    require(len(env) == len(entries), "Keycloak: duplicate environment variable")
    for variable, (secret, key) in KEYCLOAK_SECRET_REFS.items():
        item = env.get(variable, {})
        source = item.get("valueFrom", {})
        ref = source.get("secretKeyRef", {})
        require("value" not in item and source.keys() == {"secretKeyRef"} and not ref.get("optional") and
                (ref.get("name"), ref.get("key")) == (secret, key),
                f"Keycloak: {variable} must reference Secret {secret}/{key}, not plaintext")
    settings = {
        "KC_DB": "postgres",
        "KC_DB_URL": f"jdbc:postgresql://obsr-postgresql.{NAMESPACE}.svc:5432/keycloak",
        "KC_DB_USERNAME": "keycloak",
        "KC_DB_POOL_MAX_SIZE": "10",
        "KC_HOSTNAME": f"https://{SSO}",
        "KC_HTTP_ENABLED": "true",
        "KC_PROXY_HEADERS": "xforwarded",
        "KC_CACHE": "local",
        "KC_HEALTH_ENABLED": "true",
    }
    for variable, value in settings.items():
        require(env.get(variable, {}).get("value") == value, f"Keycloak: unexpected {variable} setting")
    check_no_literal_credentials(entries, "Keycloak")

    realm_config = find_object(documents, "ConfigMap")
    realm_key = f"{NAMESPACE}-realm.json"
    check_config_map_source(config_map_mount(pod, container, "/opt/keycloak/data/import"),
                            name(realm_config), realm_key)
    require(realm_key in realm_config.get("data", {}), f"Keycloak: ConfigMap must contain {realm_key}")
    try:
        realm = json.loads(realm_config["data"][realm_key])
    except ValueError:
        raise ContractError("Keycloak: invalid realm JSON") from None
    check_realm(realm)


def check_migration_accounts(chart):
    job = find_object(chart, "Job", f"{RELEASE}-migrate")
    pod = pod_template(job)["spec"]
    init = pod.get("initContainers", [])
    require(len(init) == 1 and len(pod["containers"]) == 1,
            "migrate: expected one migration init container before account provisioning")
    migrate, = init
    provision, = pod["containers"]
    require(migrate.get("name") == "migrate" and migrate.get("command") == ["obsr-admin"] and
            migrate.get("args") == ["migrate", "--config", "/etc/obsr/admin.yaml"],
            "migrate: init container must apply database migrations")
    require(provision.get("name") == "ensure-accounts" and provision.get("command") == ["/bin/sh", "-ec"] and
            provision.get("args", [])[1:] ==
            ["ensure-accounts", "admin", f"https://{SSO}/realms/{NAMESPACE}", TEST_USERS["admin"][0]],
            "migrate: must provision admin with the Staging Keycloak issuer and fixed subject")
    for field in ("image", "resources", "volumeMounts"):
        require(provision.get(field) == migrate.get(field),
                f"migrate: provisioning must share the migration {field}")


def script_items(source, *keys):
    items = source.get("items", [])
    return (source.get("optional", False) is False and len(items) == len(keys) and
            {(item.get("key"), item.get("path")) for item in items} == {(key, key) for key in keys})


def check_deployer(documents, cronjob_name, component, entrypoint, *, clean):
    require(Counter(doc["kind"] for doc in documents) == {"CronJob": 1, "ConfigMap": 1},
            f"{component}: expected only the CronJob and script ConfigMap")
    cronjob = find_object(documents, "CronJob", cronjob_name)
    script = find_object(documents, "ConfigMap", cronjob_name)
    data = script.get("data", {})
    keys = (entrypoint,) if clean else (entrypoint, "common.sh")
    require(data.keys() == set(keys) and all(data[key].strip() for key in keys),
            f"{component}: expected nonempty ConfigMap scripts {', '.join(keys)}")
    spec = cronjob["spec"]
    require(spec.get("schedule") == "0 4 * * *" and spec.get("timeZone") == "Asia/Shanghai",
            f"{component}: expected the approved daily schedule")
    if clean:
        require(spec.get("suspend") is True, f"{component}: must set suspend: true")
    else:
        require(spec.get("suspend", False) is False, f"{component}: must remain unsuspended")
    job_template = spec["jobTemplate"]
    job = job_template["spec"]
    require(job.get("parallelism", 1) == 1 and job.get("completions", 1) == 1 and
            job.get("backoffLimit") == 0 and job.get("activeDeadlineSeconds") == 3600,
            f"{component}: expected a single run with no retry and a one-hour deadline")
    template = pod_template(cronjob)
    pod = template["spec"]
    job_labels = job_template.get("metadata", {}).get("labels", {})
    pod_labels = template.get("metadata", {}).get("labels", {})
    require(all(labels.get(APP_NAME) == DEPLOYER and labels.get(COMPONENT) == component
                for labels in (job_labels, pod_labels)),
            f"{component}: expected {APP_NAME}={DEPLOYER} and {COMPONENT}={component} on Jobs and Pods")
    require(pod.get("serviceAccountName") == DEPLOYER, f"{component}: expected service account {DEPLOYER}")
    require(pod.get("automountServiceAccountToken") is True,
            f"{component}: must automount its ServiceAccount token")
    require(pod.get("restartPolicy") == "Never" and len(pod["containers"]) == 1 and
            not pod.get("initContainers"), f"{component}: expected one container with restartPolicy Never")
    container, = pod["containers"]
    mounts = container.get("volumeMounts", [])
    token_path = "/var/run/secrets/kubernetes.io/serviceaccount"
    require(not any(mount["mountPath"].rstrip("/") == token_path or
                    token_path.startswith(mount["mountPath"].rstrip("/") + "/") or
                    mount["mountPath"].startswith(token_path + "/")
                    for mount in mounts),
            f"{component}: a volume mount shadows the ServiceAccount token")
    script_dir = "/etc/obsr-deployer"
    require(container.get("command", []) + container.get("args", []) ==
            ["/bin/bash", f"{script_dir}/{entrypoint}"],
            f"{component}: expected to run the mounted {entrypoint}")
    script_volume = mounted_volume(pod, container, script_dir, read_only=True)
    if clean:
        sources = script_volume.get("projected", {}).get("sources", [])
        config_maps = {source["configMap"]["name"]: source["configMap"]
                       for source in sources if source.keys() == {"configMap"}}
        require(len(sources) == 2 and config_maps.keys() == {DEPLOYER, CLEAN_DEPLOYER} and
                script_items(config_maps[DEPLOYER], "common.sh") and
                script_items(config_maps[CLEAN_DEPLOYER], entrypoint),
                f"{component}: expected to project common.sh and {entrypoint} from their ConfigMaps")
    else:
        source = script_volume.get("configMap", {})
        require(source.get("name") == DEPLOYER and script_items(source, *keys),
                f"{component}: expected {', '.join(keys)} from ConfigMap {DEPLOYER}")
    check_config_map_source(config_map_mount(pod, container, "/etc/obsr-site"), "obsr-staging-site", "values.yaml")

    entries = container.get("env", [])
    check_no_literal_credentials(entries, component)
    env = {item["name"]: item for item in entries}
    require(len(env) == len(entries), f"{component}: duplicate environment variables")
    for variable, field in (("DEPLOY_JOB_NAME", "metadata.labels['batch.kubernetes.io/job-name']"),
                            ("DEPLOY_POD_UID", "metadata.uid")):
        entry = env.get(variable, {})
        field_ref = entry.get("valueFrom", {}).get("fieldRef", {})
        require("value" not in entry and field_ref.get("fieldPath") == field and
                field_ref.get("apiVersion", "v1") == "v1",
                f"{component}: {variable} must reference {field} via the Downward API")

    home = env.get("HOME", {}).get("value", "")
    work_dir = container.get("workingDir")
    require(home.startswith("/") and work_dir and work_dir.startswith("/") and
            env.get("TMPDIR", {}).get("value") == work_dir,
            f"{component}: set HOME and a working directory used for temporary files")
    for directory in (home, work_dir):
        require("emptyDir" in mounted_volume(pod, container, directory, read_only=False),
                f"{component}: HOME and working directory must use emptyDir")
    work = mounted_volume(pod, container, work_dir, read_only=False)["emptyDir"]
    require(quantity(work.get("sizeLimit", ""), f"{component} work sizeLimit") == 2 * GIB,
            f"{component}: work volume must be limited to 2Gi")
    if clean:
        require(work.get("medium", "") == "",
                f"{component}: work volume must be disk-backed for the seed RPM archive")

    seed_path = "/etc/obsr-seed-oidc"
    seed_volumes = [volume for volume in pod.get("volumes", [])
                    if volume.get("secret", {}).get("secretName") == SEED_SECRET or
                    any(source.get("secret", {}).get("name") == SEED_SECRET
                        for source in volume.get("projected", {}).get("sources", []))]
    require(not any(entry.get("valueFrom", {}).get("secretKeyRef", {}).get("name") == SEED_SECRET
                    for entry in entries) and
            not any(source.get("secretRef", {}).get("name") == SEED_SECRET
                    for source in container.get("envFrom", [])),
            f"{component}: must not inject the seed credential into the environment")
    require(container.get("envFrom") == [{"configMapRef": {"name": PROXY_CONFIG_MAP, "optional": True}}]
            and not {"http_proxy", "https_proxy", "no_proxy"} & {variable.lower() for variable in env},
            f"{component}: must source proxy settings only from optional ConfigMap {PROXY_CONFIG_MAP}")
    if clean:
        seed_volume = mounted_volume(pod, container, seed_path, read_only=True)
        seed_secret = seed_volume.get("secret", {})
        require(seed_volumes == [seed_volume] and
                sum(mount["name"] == seed_volume.get("name") for mount in mounts) == 1 and
                seed_secret.get("optional", False) is False and
                seed_secret.get("defaultMode") == 0o440 and
                seed_secret.get("items") == [{"key": "client-secret", "path": "client-secret"}],
                f"{component}: must project only the required {SEED_SECRET}/client-secret as a read-only file")
    else:
        require(not seed_volumes and not any(mount["mountPath"].rstrip("/") == seed_path for mount in mounts),
                f"{component}: must not mount the seed credential")


def database_config(chart, pod, container, workload):
    mounts = [(mount, match[1]) for mount in container.get("volumeMounts", [])
              if (match := re.fullmatch(r"/etc/obsr/([a-z]+)\.yaml", mount["mountPath"]))]
    require(len(mounts) == 1, f"{workload}: expected one /etc/obsr/<component>.yaml mount")
    (mount, component), = mounts
    require(component in DIRECT_CONNECTIONS, f"{workload}: no connection budget for component {component}")
    source, = (volume for volume in pod.get("volumes", []) if volume["name"] == mount["name"])
    config_map = find_object(chart, "ConfigMap", source["configMap"]["name"])
    config = yaml.safe_load(config_map["data"][mount["subPath"]])
    require("database" in config, f"{workload}: missing database configuration")
    return component, config


def postgres_max_connections(documents):
    container, = pod_template(find_object(documents, "StatefulSet"))["spec"]["containers"]
    args = container.get("args", [])
    limit = POSTGRES_DEFAULT_MAX_CONNECTIONS
    for flag, setting in zip(args, args[1:]):
        if flag == "-c" and setting.startswith("max_connections="):
            limit = int(setting.partition("=")[2])
    return limit


def check_database_connections(chart, postgresql, keycloak):
    keycloak_container, = pod_template(keycloak)["spec"]["containers"]
    keycloak_pool, = (int(item["value"]) for item in keycloak_container["env"]
                      if item["name"] == "KC_DB_POOL_MAX_SIZE")
    used = POSTGRES_OVERHEAD_CONNECTIONS + pod_count(keycloak) * keycloak_pool
    for doc in chart:
        template = pod_template(doc)
        if template is None:
            continue
        pod = template["spec"]
        for container in (*pod.get("initContainers", []), *pod["containers"]):
            if container["name"] == "webui":
                continue
            workload = f"{doc['kind']}/{name(doc)}/{container['name']}"
            component, config = database_config(chart, pod, container, workload)
            database = config["database"]
            require(database.get("ssl_mode") == "disable",
                    f"{workload}: database.ssl_mode must be disable for the plaintext Staging PostgreSQL")
            pool = database.get("max_connections")
            require(isinstance(pool, int), f"{workload}: database.max_connections must be explicit")
            connections = pool + DIRECT_CONNECTIONS[component]
            if component == "api":
                connections += min(pool, API_META_LOCK_CONNECTIONS)
            elif component == "publisher":
                connections += config["publisher"]["max_concurrency"]
            elif component == "repostore":
                require(pool > REPOSTORE_IMPORT_CONCURRENCY,
                        f"{workload}: database.max_connections must exceed {REPOSTORE_IMPORT_CONCURRENCY}")
            used += pod_count(doc) * connections
    limit = postgres_max_connections(postgresql)
    require(used <= limit, f"PostgreSQL connection budget exceeded: {used} > {limit}")
    return used, limit


def check_bundle(chart, databases, keycloak, deployer, clean_deployer, *, pesign_disabled=False):
    allowed_packages = [] if pesign_disabled else [
        {"project": "openSUSE:Leap:16.0", "package": "kernel"},
        {"project": "openSUSE:Leap:16.0:Verify", "package": "systemd"},
        {"project": "openSUSE:Leap:16.0:Verify", "package": "kernel-source"},
        {"project": "openSUSE:Leap:16.0:Verify", "package": "kernel-source:kernel-default"},
        {"project": "openSUSE:Leap:16.0:Verify", "package": "kernel-source:kernel-azure"},
        {"project": "openSUSE:Leap:16.0:Verify", "package": "kernel-source:kernel-kvmsmall"},
        {"project": "openSUSE:Leap:16.0:Verify", "package": "kernel-source:kernel-rt"},
    ]
    dispatcher = find_object(chart, "ConfigMap", f"{RELEASE}-dispatcher-config")
    annotation = dispatcher["metadata"].get("annotations", {}).get(PESIGN_POLICY_ANNOTATION, "null")
    require(json.loads(annotation) == allowed_packages, "Staging pesign policy annotation disagrees with the expected allowlist")
    for component, shard in (("dispatcher", ""), ("repostore", "-main"), ("signer", "")):
        config_map = find_object(chart, "ConfigMap", f"{RELEASE}-{component}{shard}-config")
        config = yaml.safe_load(config_map["data"][f"{component}.yaml"])
        runtime = config.get(component, {}) if component in ("dispatcher", "signer") else config
        require(runtime.get("pesign", {}).get("allowed_packages", []) == allowed_packages,
                f"{component}: Staging pesign policy disagrees with the expected allowlist")
        if component == "signer":
            account = runtime.get("service_auth", {}).get("pesign_service_account")
            expected = None if pesign_disabled else f"system:serviceaccount:{NAMESPACE}:{RELEASE}-repostore"
            require(account == expected, "signer: incorrect Staging pesign ServiceAccount")

    api_config = find_object(chart, "ConfigMap", f"{RELEASE}-api-config")
    config = yaml.safe_load(api_config["data"]["api.yaml"])
    web_client = config.get("oidc", {}).get("web_client", {})
    context = f"ConfigMap/{name(api_config)}: oidc.web_client"
    require(web_client.get("scopes") == ["openid", "profile", "email", "offline_access"],
            f"{context}.scopes must be openid, profile, email, offline_access")
    session = web_client.get("session") or {}
    for field, duration in WEB_SESSION_LIMITS.items():
        require(session.get(field) == duration, f"{context}.session.{field} must be {duration}")

    for component in ("srcstore", "repostore"):
        config_map = find_object(chart, "ConfigMap", f"{RELEASE}-{component}-main-config")
        config = yaml.safe_load(config_map["data"][f"{component}.yaml"])
        accounts = config.get("storage", {}).get("service_auth", {}).get("allowed_service_accounts")
        require(isinstance(accounts, list) and API_SERVICE_ACCOUNT in accounts,
                f"ConfigMap/{name(config_map)}: storage.service_auth.allowed_service_accounts "
                f"must include {API_SERVICE_ACCOUNT}")

    services = {}
    compute = Counter()
    storage = 0
    deploy_compute = {DEPLOYER: Counter(), CLEAN_DEPLOYER: Counter()}
    deploy_storage = Counter()
    documents = [*chart, *databases[0], *databases[1], *keycloak, *deployer, *clean_deployer]
    for index, doc in enumerate(documents):
        kind, meta = doc["kind"], doc["metadata"]
        workload = f"{kind}/{name(doc)}"
        require(kind not in {"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "NetworkPolicy",
                             "Ingress", "Gateway", "Namespace", "HorizontalPodAutoscaler", "Secret"} and
                not (kind == "ServiceAccount" and name(doc) == DEPLOYER) and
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
        scenario = name(doc) if kind == "CronJob" and name(doc) in deploy_compute else None
        workload_compute = deploy_compute[scenario] if scenario else compute
        for scope, resource in COMPUTE_QUOTA:
            workload_compute[scope, resource] += count * pod_compute(pod, workload, scope, resource)
        for volume in pod.get("volumes", []):
            if "ephemeral" in volume:
                claim = volume["ephemeral"]["volumeClaimTemplate"]["spec"]
                amount = count * claim_storage(claim, f"{workload}/{volume['name']}")
                if scenario:
                    deploy_storage[scenario] += amount
                else:
                    storage += amount
        if kind == "StatefulSet":
            # Retained claims from previous releases are outside the rendered bundle.
            for claim in doc["spec"].get("volumeClaimTemplates", []):
                storage += count * claim_storage(claim["spec"], f"{workload}/{name(claim)}")

    workloads = check_workloads(chart, databases)
    keycloak_deployment = find_object(keycloak, "Deployment", KEYCLOAK)
    workloads["Deployment", KEYCLOAK, None] = pod_template(keycloak_deployment)
    check_routes(documents, services, workloads)
    check_component_status(documents, services, workloads)
    # Check the automatically scheduled nightly Job and a manually started clean
    # Job separately; suspension must not hide the clean Job's resource demand.
    peak_compute = Counter()
    peak_storage = storage
    for scenario, additional in deploy_compute.items():
        for (scope, resource), ceiling in COMPUTE_QUOTA.items():
            used = compute[scope, resource] + additional[scope, resource]
            require(used <= ceiling, f"quota exceeded: {scope}.{resource} = {used} > {ceiling} ({scenario})")
            peak_compute[scope, resource] = max(peak_compute[scope, resource], used)
        used_storage = storage + deploy_storage[scenario]
        require(used_storage <= 150 * GIB,
                f"quota exceeded: requests.storage = {used_storage / GIB:g}Gi > 150Gi ({scenario})")
        peak_storage = max(peak_storage, used_storage)
    check_keycloak(keycloak, keycloak_deployment)
    check_migration_accounts(chart)
    check_deployer(deployer, DEPLOYER, "nightly", "deploy.sh", clean=False)
    check_deployer(clean_deployer, CLEAN_DEPLOYER, "clean-deploy", "clean-deploy.sh", clean=True)
    connections = check_database_connections(chart, databases[0], keycloak_deployment)
    return peak_compute, peak_storage, connections


def expect_rejection(bundle, expected):
    try:
        check_bundle(*bundle)
    except ContractError as exc:
        require(expected in str(exc), f"expected rejection for {expected!r}, got: {exc}")
        print(f"Rejected Staging negative case: {exc}")
        return
    raise ContractError(f"expected rejection for {expected!r}, but Staging passed")


def check_negative_cases(chart, databases, keycloak, deployer, clean_deployer, peak_compute):
    bundle = (chart, databases, keycloak, deployer, clean_deployer)

    changed = deepcopy(chart)
    signer = find_object(changed, "ConfigMap", f"{RELEASE}-signer-config")
    config = yaml.safe_load(signer["data"]["signer.yaml"])
    config["signer"]["pesign"]["allowed_packages"][0]["package"] = "kernel:other"
    signer["data"]["signer.yaml"] = yaml.safe_dump(config)
    expect_rejection((changed, *bundle[1:]), "signer: Staging pesign policy disagrees")

    def web_client_case(mutate, expected):
        changed = deepcopy(chart)
        data = find_object(changed, "ConfigMap", f"{RELEASE}-api-config")["data"]
        config = yaml.safe_load(data["api.yaml"])
        mutate(config["oidc"]["web_client"])
        data["api.yaml"] = yaml.safe_dump(config)
        expect_rejection((changed, *bundle[1:]), f"oidc.web_client.{expected}")

    web_client_case(lambda client: client["scopes"].remove("offline_access"), "scopes must be")
    web_client_case(lambda client: client.pop("session"), "session.idle_timeout must be 7d")
    for field, duration in WEB_SESSION_LIMITS.items():
        web_client_case(lambda client: client["session"].pop(field), f"session.{field} must be {duration}")
        web_client_case(lambda client: client["session"].update({field: "1d"}),
                        f"session.{field} must be {duration}")

    for component in ("srcstore", "repostore"):
        changed = deepcopy(chart)
        config_map = find_object(changed, "ConfigMap", f"{RELEASE}-{component}-main-config")
        data = config_map["data"]
        key = f"{component}.yaml"
        config = yaml.safe_load(data[key])
        config["storage"]["service_auth"]["allowed_service_accounts"].remove(API_SERVICE_ACCOUNT)
        data[key] = yaml.safe_dump(config)
        expect_rejection((changed, *bundle[1:]),
                         f"ConfigMap/{name(config_map)}: storage.service_auth.allowed_service_accounts "
                         f"must include {API_SERVICE_ACCOUNT}")

    api = next(doc for doc in chart if doc["kind"] == "Deployment"
               and doc["metadata"]["labels"][COMPONENT] == "api")
    pod = api["spec"]["template"]["spec"]
    init = {
        "name": "contract-init",
        "image": pod["containers"][0]["image"],
        "securityContext": {"allowPrivilegeEscalation": True, "capabilities": {"drop": ["ALL"]}},
        "resources": {
            scope: {"cpu": str(COMPUTE_QUOTA[scope, "cpu"]), "memory": "1Mi"}
            for scope in ("requests", "limits")
        },
    }
    init_containers = pod.setdefault("initContainers", [])
    init_containers.append(init)
    try:
        expect_rejection(bundle, "/initContainers/contract-init: allowPrivilegeEscalation")
        init["securityContext"]["allowPrivilegeEscalation"] = False
        expect_rejection(bundle, "quota exceeded: requests.cpu")
    finally:
        init_containers.pop()
    incomplete = [doc for doc in chart if not (
        doc["kind"] == "HTTPRoute" and doc["spec"]["hostnames"] == [DOMAIN]
        and doc["spec"]["rules"][0]["matches"][0]["path"]["value"] == "/ui-api/"
    )]
    expect_rejection((incomplete, *bundle[1:]), "missing routes:")

    status_service = find_object(chart, "Service", f"{RELEASE}-status-srcstore-main")
    incomplete = [doc for doc in chart if doc is not status_service]
    expect_rejection((incomplete, *bundle[1:]),
                     f"missing or reused status Service {name(status_service)}")

    changed = deepcopy(chart)
    container = next(container for container in pod_template(find_object(changed, "Deployment", name(api)))
                     ["spec"]["containers"] if container["name"] == "api")
    binding = next(item for item in container["env"] if item["name"] == STATUS_TARGET_ENV)
    targets = json.loads(binding["value"])
    target = next(item for item in targets if item["id"] == "srcstore-1")
    target["origin"] = f"{target['origin'].rsplit(':', 1)[0]}:9491"
    binding["value"] = json.dumps(targets)
    expect_rejection((changed, *bundle[1:]),
                     "srcstore-1: expected a Staging status Service origin on port 9490")

    def database_case(config_map, mutate, expected):
        changed = deepcopy(chart)
        data = find_object(changed, "ConfigMap", f"{RELEASE}-{config_map}-config")["data"]
        (key, content), = data.items()
        config = yaml.safe_load(content)
        mutate(config["database"])
        data[key] = yaml.safe_dump(config)
        expect_rejection((changed, *bundle[1:]), expected)

    database_case("migrate", lambda database: database.pop("ssl_mode"), "database.ssl_mode must be disable")
    database_case("repostore-main", lambda database: database.update(max_connections=4),
                  "database.max_connections must exceed 4")
    database_case("api", lambda database: database.update(max_connections=20),
                  "PostgreSQL connection budget exceeded")
    default_postgresql = deepcopy(databases[0])
    postgres, = pod_template(find_object(default_postgresql, "StatefulSet"))["spec"]["containers"]
    del postgres["args"]
    expect_rejection((chart, (default_postgresql, databases[1]), *bundle[2:]),
                     f"> {POSTGRES_DEFAULT_MAX_CONNECTIONS}")

    def keycloak_case(kind, mutate, expected):
        changed = deepcopy(keycloak)
        mutate(find_object(changed, kind))
        expect_rejection((chart, databases, changed, deployer, clean_deployer), expected)

    surge_keycloak = deepcopy(keycloak)
    deployment = find_object(surge_keycloak, "Deployment")
    container, = pod_template(deployment)["spec"]["containers"]
    cpu_limits = container["resources"]["limits"]
    # Fill the available quota with one replica, so only the surge exceeds it.
    spare_cpu = COMPUTE_QUOTA["limits", "cpu"] - peak_compute["limits", "cpu"]
    cpu = quantity(cpu_limits["cpu"], "Keycloak limits.cpu") + spare_cpu
    cpu_limits["cpu"] = f"{int(cpu * 1000)}m"
    check_bundle(chart, databases, surge_keycloak, deployer, clean_deployer)
    deployment["spec"]["strategy"] = {"type": "RollingUpdate"}
    expect_rejection((chart, databases, surge_keycloak, deployer, clean_deployer),
                     "quota exceeded: limits.cpu")
    keycloak_case("HTTPRoute", lambda doc: doc["spec"]["parentRefs"][0].update(sectionName="https"),
                  "unexpected Gateway parent")
    keycloak_case("HTTPRoute", lambda doc: doc["spec"]["rules"][0]["matches"][0]["path"].update(value="/"),
                  "unexpected or duplicate route")

    def inline_password(doc, variable):
        container, = pod_template(doc)["spec"]["containers"]
        index = next(i for i, env in enumerate(container["env"]) if env["name"] == variable)
        container["env"][index] = {"name": variable, "value": "example-plaintext"}

    for variable in ("KC_BOOTSTRAP_ADMIN_PASSWORD", "OBSR_STAGING_ALICE_PASSWORD", CLIENT_SECRET_ENVS[SEED_CLIENT]):
        secret, key = KEYCLOAK_SECRET_REFS[variable]
        keycloak_case("Deployment", lambda doc: inline_password(doc, variable),
                      f"{variable} must reference Secret {secret}/{key}")

    def mutate_realm(doc, mutate):
        key = f"{NAMESPACE}-realm.json"
        realm = json.loads(doc["data"][key])
        mutate(realm)
        doc["data"][key] = json.dumps(realm)

    def inline_client_secret(realm, client_id):
        client = next(client for client in realm["clients"] if client["clientId"] == client_id)
        client["secret"] = "example-plaintext"

    def remove_introspection_audience(realm):
        for source in (*realm["clientScopes"], *realm["clients"]):
            for mapper in source.get("protocolMappers", []):
                config = mapper.get("config", {})
                for field in ("included.custom.audience", "included.client.audience"):
                    if config.get(field) == INTROSPECTION_CLIENT:
                        del config[field]

    for client_id in (WEB_CLIENT, SEED_CLIENT):
        keycloak_case("ConfigMap", lambda doc: mutate_realm(doc, lambda realm: inline_client_secret(realm, client_id)),
                      "not plaintext")
    keycloak_case("ConfigMap", lambda doc: mutate_realm(doc, remove_introspection_audience),
                  f"{WEB_CLIENT} access-token audiences")

    def realm_case(mutate, expected):
        keycloak_case("ConfigMap", lambda doc: mutate_realm(doc, mutate), expected)

    for field, seconds in REALM_SESSION_TIMEOUTS.items():
        realm_case(lambda realm: realm.update({field: seconds - 1}), f"{field} must be {seconds} seconds")
    for invalid in (True, None):
        field = "offlineSessionMaxLifespanEnabled"
        realm_case(lambda realm: realm.pop(field) if invalid is None else realm.update({field: invalid}),
                   f"{field} must be false")
    realm_case(lambda realm: next(client for client in realm["clients"] if client["clientId"] == WEB_CLIENT)
               .update(optionalClientScopes=[]), f"{WEB_CLIENT} must offer offline_access")

    def osc_client(realm):
        return next(client for client in realm["clients"] if client["clientId"] == OSC_CLIENT)

    client_set_error = "expected the four confidential clients and exactly one obsr-osc"
    realm_case(lambda realm: realm["clients"].remove(osc_client(realm)), client_set_error)
    realm_case(lambda realm: realm["clients"].append(deepcopy(osc_client(realm))), client_set_error)
    realm_case(lambda realm: inline_client_secret(realm, OSC_CLIENT), "unexpected credential in realm import")
    flow_error = f"{OSC_CLIENT} must enable only Device Grant"
    for flow in ("standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled",
                 "serviceAccountsEnabled"):
        realm_case(lambda realm: osc_client(realm).update({flow: True}), flow_error)
    realm_case(lambda realm: osc_client(realm)["attributes"].update({CIBA_GRANT: "true"}), flow_error)
    realm_case(lambda realm: osc_client(realm)["attributes"].pop(DEVICE_GRANT), flow_error)
    realm_case(lambda realm: osc_client(realm).update(optionalClientScopes=[]),
               f"{OSC_CLIENT} has unexpected client scopes")

    def realm_user(realm, username):
        return next(user for user in realm["users"] if user["username"] == username)

    for invalid_password in ("example-plaintext", "${OBSR_STAGING_ALICE_PASSWORD:example-plaintext}"):
        realm_case(lambda realm: realm_user(realm, "alice")["credentials"][0].update(value=invalid_password),
                   "alice password must use ${OBSR_STAGING_ALICE_PASSWORD}")
    realm_case(lambda realm: realm_user(realm, "alice").update(groups=["/obsr-admins"]),
               "alice must belong only to /obsr-users")
    for username in TEST_USERS:
        role_error = f"{username} must hold only the offline_access realm role"
        realm_case(lambda realm: realm_user(realm, username).pop("realmRoles"), role_error)
        realm_case(lambda realm: realm_user(realm, username)["realmRoles"].append("obsr-worker"), role_error)
    realm_case(lambda realm: next(user for user in realm["users"] if user["username"] == SEED_ACCOUNT)
               .update(groups=["/obsr-users"]), "seed service account must belong only to /obsr-admins")
    realm_case(lambda realm: realm["users"].append({"username": "unexpected"}),
               "expected only the Worker and seed service accounts, admin and alice")

    wrong_subject = deepcopy(chart)
    job = find_object(wrong_subject, "Job", f"{RELEASE}-migrate")
    pod_template(job)["spec"]["containers"][0]["args"][-1] = "wrong-subject"
    expect_rejection((wrong_subject, *bundle[1:]), "fixed subject")

    changed = deepcopy(deployer)
    cronjob = find_object(changed, "CronJob", DEPLOYER)
    cronjob["spec"]["concurrencyPolicy"] = "Allow"
    expect_rejection((chart, databases, keycloak, changed, clean_deployer), "concurrencyPolicy must be Forbid")
    cronjob["spec"]["concurrencyPolicy"] = "Forbid"
    pod = pod_template(cronjob)["spec"]
    pod["volumes"].append({"name": "contract-wrong-token", "emptyDir": {}})
    pod["containers"][0]["volumeMounts"].append({
        "name": "contract-wrong-token", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount",
    })
    expect_rejection((chart, databases, keycloak, changed, clean_deployer),
                     "volume mount shadows the ServiceAccount token")

    changed = deepcopy(clean_deployer)
    cronjob = find_object(changed, "CronJob", CLEAN_DEPLOYER)
    for unsuspended in (None, False):
        if unsuspended is None:
            del cronjob["spec"]["suspend"]
        else:
            cronjob["spec"]["suspend"] = unsuspended
        expect_rejection((*bundle[:-1], changed), "clean-deploy: must set suspend: true")
    cronjob["spec"]["suspend"] = True
    pod = pod_template(cronjob)["spec"]
    seed_secret = next(volume["secret"] for volume in pod["volumes"]
                       if volume.get("secret", {}).get("secretName") == SEED_SECRET)
    seed_secret["optional"] = True
    expect_rejection((*bundle[:-1], changed), "must project only the required")
    seed_secret["optional"] = False
    container, = pod["containers"]
    work = mounted_volume(pod, container, container["workingDir"], read_only=False)["emptyDir"]
    work["sizeLimit"] = "1Gi"
    expect_rejection((*bundle[:-1], changed), "work volume must be limited to 2Gi")
    work["sizeLimit"] = "2Gi"
    work["medium"] = "Memory"
    expect_rejection((*bundle[:-1], changed), "work volume must be disk-backed")
    del work["medium"]
    pod["containers"][0]["resources"]["limits"]["cpu"] = str(COMPUTE_QUOTA["limits", "cpu"])
    expect_rejection((*bundle[:-1], changed), "quota exceeded: limits.cpu")

    for index, workload in ((3, DEPLOYER), (4, CLEAN_DEPLOYER)):
        changed = deepcopy(bundle[index])
        container, = pod_template(find_object(changed, "CronJob", workload))["spec"]["containers"]
        for source in ([], [{"configMapRef": {"name": "wrong", "optional": True}}],
                       [{"configMapRef": {"name": PROXY_CONFIG_MAP, "optional": False}}]):
            container["envFrom"] = source
            expect_rejection((*bundle[:index], changed, *bundle[index + 1:]),
                             f"optional ConfigMap {PROXY_CONFIG_MAP}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("chart")
    parser.add_argument("postgresql")
    parser.add_argument("valkey")
    parser.add_argument("keycloak")
    parser.add_argument("deployer")
    parser.add_argument("clean_deployer")
    parser.add_argument("--negative", action="store_true",
                        help="exercise deployment, security, quota, route, status, and database regressions")
    parser.add_argument("--pesign-disabled", action="store_true", help="expect an explicit empty site allowlist")
    args = parser.parse_args()
    bundle = (load(args.chart), (load(args.postgresql), load(args.valkey)),
              load(args.keycloak), load(args.deployer), load(args.clean_deployer))
    try:
        compute, storage, (connections, max_connections) = check_bundle(
            *bundle, pesign_disabled=args.pesign_disabled)
        summary = ", ".join(
            f"{scope}.{resource}={value / GIB if resource == 'memory' else value:g}"
            f"{'Gi' if resource == 'memory' else ' cores'}"
            for (scope, resource), value in compute.items()
        )
        print(f"Staging peak: {summary}, requests.storage={storage / GIB:g}Gi, "
              f"PostgreSQL connections={connections}/{max_connections}")
        if args.negative:
            check_negative_cases(*bundle, compute)
    except ContractError as exc:
        raise SystemExit(f"Staging contract: {exc}") from None


if __name__ == "__main__":
    main()
