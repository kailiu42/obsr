"""Render a certification candidate or run the real, authenticated Kata preflight."""

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request


RUNTIME = "obsr-scratch-kata"
NS = "obsr-scratch-builds"
DRIVER = "scratch.obsr.build"
POOL_LABEL = "scratch.obsr.build.node-restriction.kubernetes.io/pool"
POOL_TAINT = "scratch.obsr.build/pool"
ROLES = (("D", "work", "/work"), ("I", "input", "/input"), ("A", "staging", "/output"))
ROUTE = "/v1/reservations"
GIB = 1 << 30
CLEANUP_WINDOW = 120


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def read_json(path):
    return json.loads(Path(path).read_text())


def candidate(image):
    require(matches(r"[^@\s]+@sha256:[0-9a-f]{64}", image), "pin the probe image by digest")
    resources = {"cpu": "1", "memory": "1Gi", "ephemeral-storage": "128Mi"}
    return {
        "os": {"name": "linux"},
        "runtimeClassName": RUNTIME,
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "restartPolicy": "Never",
        "schedulerName": "default-scheduler",
        "terminationGracePeriodSeconds": 5,
        "dnsPolicy": "None",
        "dnsConfig": {"nameservers": ["127.0.0.1"]},
        "securityContext": {
            "runAsUser": 0, "runAsGroup": 0, "seccompProfile": {"type": "RuntimeDefault"},
        },
        "volumes": [
            {"name": name, "csi": {"driver": DRIVER, "fsType": "ext4", "readOnly": False,
                                  "volumeAttributes": {"role": role}}}
            for role, name, _ in ROLES
        ],
        "containers": [{
            "name": "preflight",
            "image": image,
            "command": ["/usr/local/bin/python3"],
            "args": ["-I", "-B", "-u", "/opt/obsr-preflight/probe-guest.py"],
            "imagePullPolicy": "IfNotPresent",
            "securityContext": {
                "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                "privileged": False, "procMount": "Default",
                "appArmorProfile": {"type": "RuntimeDefault"},
                "capabilities": {"drop": ["ALL"], "add": ["CHOWN", "SETFCAP"]},
            },
            "volumeMounts": [
                {"name": name, "mountPath": dest, **({"readOnly": True} if role == "I" else {})}
                for role, name, dest in ROLES
            ],
            "terminationMessagePath": "/dev/termination-log",
            "terminationMessagePolicy": "File",
            "resources": {"requests": resources, "limits": resources},
        }],
    }


def make_job(pin, owner, name, node, reservation):
    spec = deepcopy(pin)
    if reservation is not None:
        for volume in spec["volumes"]:
            volume["csi"]["volumeAttributes"]["reservationID"] = reservation
    spec["affinity"] = {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
        "nodeSelectorTerms": [{
            "matchFields": [{"key": "metadata.name", "operator": "In", "values": [node]}],
        }],
    }}}
    labels = {"app.kubernetes.io/name": "obsr-build", "obsr.build/owner": owner}
    return {"apiVersion": "batch/v1", "kind": "Job",
            "metadata": {"namespace": NS, "name": name, "labels": labels},
            "spec": {"parallelism": 1, "completions": 1, "backoffLimit": 0,
                     "podReplacementPolicy": "Failed", "activeDeadlineSeconds": 120,
                     "ttlSecondsAfterFinished": 900,
                     "template": {"metadata": {"labels": labels}, "spec": spec}}}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class NodeAPI:
    def __init__(self, origin, args):
        url = urlsplit(origin)
        require(url.scheme == "https" and url.hostname and url.port == 9443 and
                url.username is None and url.password is None and url.path in ("", "/") and
                not url.query and not url.fragment, "expected the inventoried private HTTPS origin")
        self.origin = origin.rstrip("/")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.load_verify_locations(cafile=args.ca)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(args.cert, args.key)
        self.opener = build_opener(HTTPSHandler(context=tls), ProxyHandler({}), NoRedirect())

    def call(self, method, path, expected, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        request = Request(self.origin + path, data=data, method=method,
                          headers={"Content-Type": "application/json"})
        try:
            response = self.opener.open(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            require(response.code == expected,
                    f"{method} {path}: expected HTTP {expected}, got {response.code}")
            return json.load(response) if expected != 204 else None


class Probe:
    def __init__(self, args):
        self.args = args
        self.kube = ["kubectl", "--kubeconfig", args.kubeconfig, "--context", args.context,
                     "--namespace", NS, "--request-timeout=5s"]
        admission = read_json(args.admission)
        profile = admission["profiles"][RUNTIME]
        self.digest = profile["digest"]
        require(matches(r"sha256:[0-9a-f]{64}", self.digest), "invalid profile pin")
        require(self.kubectl("auth", "whoami", "-o", "json")["status"]["userInfo"]["username"]
                == admission["workerUsernames"][args.owner], "not the approved worker identity")
        self.pin = profile["preflight"]["jobPodSpec"]
        expected = candidate(args.image)
        # The operator's API-defaulted Job pin is authoritative; never learn it from submission.
        require(all(self.pin.get(key) == value for key, value in expected.items())
                and not any(key in self.pin for key in ("nodeName", "affinity", "initContainers"))
                and self.pin.get("hostUsers") in (None, True), "not the exact hardened probe pin")
        node = self.kubectl("get", "node", args.confirm_disposable_node, "-o", "json")
        info = node["status"]["nodeInfo"]
        spec = node["spec"]
        labels = node["metadata"]["labels"]
        require(labels.get(POOL_LABEL) == "kata-v1" and
                labels.get("kubernetes.io/os") == "linux" and
                labels.get("kubernetes.io/arch") == "amd64" and
                not spec.get("unschedulable") and
                any(taint.get("key") == POOL_TAINT and taint.get("value") == "kata-v1" and
                    taint.get("effect") == "NoSchedule" for taint in spec.get("taints", [])),
                "selected node is not an uncordoned dedicated Kata certification node")
        inventory = read_json(args.nodes)[args.confirm_disposable_node]
        self.uid = node["metadata"]["uid"]
        self.boot = info["bootID"]
        require(self.uid == inventory["uid"] and self.boot, "live Node UID or boot differs")
        self.api = NodeAPI(inventory["url"], args)
        self.geometry = read_json(args.geometry)
        for grant in (GIB, 2 * GIB):
            g = self.geometry[str(grant)]
            require(g["advertisedBlocks"] * 4096 == grant and g["length"] > grant and
                    g["length"] % 4096 == 0, "invalid or uncalibrated geometry")
        self.output = Path(tempfile.mkdtemp(prefix="obsr-kata-", dir=args.output_parent))
        print(f"Audit directory: {self.output}", flush=True)

    def kubectl(self, *args, body=None, logs=False):
        result = subprocess.run(self.kube + list(args), input=body, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)
        if logs and result.returncode != 0:
            # The container has not started yet, or logs are unavailable. Never count this as a pass.
            return ""
        require(result.returncode == 0, f"kubectl {args[0]} failed: {result.stderr.strip()}")
        return result.stdout if logs else json.loads(result.stdout)

    def save(self, name, value):
        (self.output / name).write_text(json.dumps(value, indent=2) + "\n")

    def reserve(self, grant, expected):
        nonce = secrets.token_hex(16)
        name = "kata-preflight-" + nonce[:16]
        wall_now = time.time()
        monotonic_now = time.monotonic()
        expiry = int(wall_now) + 150
        request = {"namespace": NS, "owner": self.args.owner, "jobName": name,
                   "attemptNonce": nonce, "nodeUID": self.uid, "runtime": RUNTIME,
                   "profileDigest": self.digest, "expiry": str(expiry),
                   "D": str(grant), "I": str(GIB if grant == GIB + 1 else grant),
                   "A": str(GIB if grant == GIB + 1 else grant)}
        self.save(name + "-request.json", request)
        reply = self.api.call("POST", ROUTE, expected, request)
        self.save(name + "-reserve.json", reply)
        if expected == 422:
            require(reply == {"code": "geometry"}, "unaligned grant did not fail geometry")
            return None
        rid = reply["reservationID"]
        require(matches(r"[0-9a-f]{32}", rid), "invalid reservation ID")
        print(f"{name}: {rid} ({grant} bytes per role)", flush=True)
        return {"request": request, "name": name, "path": ROUTE + "/" + rid, "id": rid,
                "expires_at": monotonic_now + (expiry - wall_now)}

    def submit(self, attempt):
        name = attempt["name"]
        job = make_job(self.pin, self.args.owner, name, self.args.confirm_disposable_node,
                       attempt["id"])
        actual = self.kubectl("create", "-f", "-", "-o", "json", body=json.dumps(job))
        self.save(name + "-job.json", actual)
        attempt["jobUID"] = actual["metadata"]["uid"]
        self.api.call("PUT", attempt["path"] + "/job", 204, {"jobUID": attempt["jobUID"]})

    def pod(self, attempt):
        pods = self.kubectl("get", "pods", "--selector",
                            "batch.kubernetes.io/controller-uid=" + attempt["jobUID"],
                            "-o", "json")["items"]
        require(len(pods) == 1, "reservation must have exactly one Pod")
        pod = pods[0]
        require(pod["metadata"]["uid"] == attempt["podUID"] and
                pod["spec"].get("nodeName") == self.args.confirm_disposable_node and
                any(ref["uid"] == attempt["jobUID"] and ref["kind"] == "Job" and ref["controller"]
                    for ref in pod["metadata"]["ownerReferences"]), "Pod identity differs")
        return pod

    def release(self, attempt, status, identities):
        revision = status["evidenceRevision"]
        require(matches(r"[0-9a-f]{32}", revision) and status["consumed"] is False and
                status["jobUID"] == attempt["jobUID"] and status["podUID"],
                "invalid gate state")
        attempt["podUID"] = status["podUID"]
        require(self.pod(attempt)["status"]["phase"] == "Pending", "Pod started before release")
        evidence = status["evidence"]
        require(len(evidence) == len(ROLES), "expected one evidence entry per role")
        sandboxes = set()
        for entry, (role, _, dest) in zip(evidence, ROLES):
            request = attempt["request"]
            geometry = self.geometry[request[role]]
            lv = entry["lvUUID"]
            serial = hashlib.sha256(lv.encode()).hexdigest()[:20]
            sandbox = entry["kata"]["sandboxID"]
            expected = {
                "reservationID": attempt["id"], "role": role, "bootID": self.boot,
                "jobUID": attempt["jobUID"], "podUID": status["podUID"],
                "attemptNonce": request["attemptNonce"], "nodeUID": self.uid,
                "profileDigest": self.digest, "expiry": request["expiry"], "bytes": request[role],
                "blockSize": "4096", "length": str(geometry["length"]),
                "freeBlocks": str(geometry["freeBlocks"]), "inodes": str(geometry["inodes"]),
                "journalBlocks": str(geometry["journalBlocks"]), "mountMode": "kata_virtio_blk",
                "kata": {"sandboxID": sandbox, "serial": serial, "guestPath": dest,
                         "guestDeviceBytes": str(geometry["length"])},
            }
            require(all(entry[key] == value for key, value in expected.items()) and
                    entry["readOnly"] is (role == "I") and matches(r"[0-9a-f]{64}", sandbox) and
                    matches(r"[1-9][0-9]*", entry["mountID"]) and
                    matches(r"[1-9][0-9]*", entry["major"]) and matches(r"0|[1-9][0-9]*", entry["minor"])
                    and matches(r"[A-Za-z0-9-]+", lv) and matches(r"[0-9a-f-]{36}", entry["fsUUID"]),
                    f"invalid Kata startup evidence for role {role}")
            distinct = {("lv", lv), ("fs", entry["fsUUID"]), ("serial", serial),
                        ("dev", entry["major"], entry["minor"]),
                        ("mount", sandbox, entry["mountID"])}
            require(identities.isdisjoint(distinct), "scratch disk or mount identity was reused")
            identities.update(distinct)
            sandboxes.add(sandbox)
        require(len(sandboxes) == 1 and ("sandbox", sandbox) not in identities,
                "roles do not share one distinct Kata sandbox")
        identities.add(("sandbox", sandbox))
        self.save(attempt["name"] + "-published.json", status)
        self.api.call("POST", attempt["path"] + "/release", 204,
                      {"attemptNonce": request["attemptNonce"], "jobUID": attempt["jobUID"],
                       "podUID": attempt["podUID"], "evidenceRevision": revision})
        print(f"{attempt['name']}: released sandbox {sandbox}, Pod {attempt['podUID']}", flush=True)

    def run(self):
        self.reserve(GIB + 1, 422)
        attempts = [self.reserve(grant, 200) for grant in (GIB, 2 * GIB)]
        deadline = time.monotonic() + 120
        for attempt in attempts:
            self.submit(attempt)
        pending = attempts[:]
        identities = set()
        while pending and time.monotonic() < deadline:
            for attempt in pending[:]:
                status = self.api.call("GET", attempt["path"], 200)
                require(status["status"] in ("Reserved", "Bound", "Published"),
                        f"unexpected phase before release: {status['status']}")
                if status["status"] == "Published":
                    self.release(attempt, status, identities)
                    pending.remove(attempt)
            if pending:
                time.sleep(0.2)
        require(not pending, "timed out waiting for real Kata mount evidence")
        self.observe(attempts, deadline)

    def observe(self, attempts, deadline):
        overlap = None
        observed = False
        completed = set()
        while len(completed) < len(attempts) and time.monotonic() < deadline:
            running = set()
            tokens = set()
            progress = {}
            for attempt in attempts:
                name = attempt["name"]
                if name in completed:
                    continue
                pod = self.pod(attempt)
                phase = pod["status"]["phase"]
                pod_name = pod["metadata"]["name"]
                logs = self.kubectl("logs", pod_name, "-c", "preflight", logs=True)
                (self.output / (name + ".log")).write_text(logs)
                require(phase != "Failed", f"{name}: probe failed; see saved logs")
                grant = attempt["request"]["D"]
                ready = re.search(rf"^OBSR_KATA_READY grant={grant} token=([0-9a-f]{{32}})$",
                                  logs, re.MULTILINE)
                if not ready:
                    continue
                calibration = self.geometry[grant]
                for role, _, _ in ROLES:
                    require(
                        f"OBSR_KATA_GEOMETRY role={role} blocks={calibration['advertisedBlocks']} "
                        f"free={calibration['freeBlocks']} inodes={calibration['inodes']}\n" in logs,
                        f"{name}: guest geometry differs from calibration for {role}",
                    )
                for round_number in (1, 2):
                    require(re.search(rf"^OBSR_KATA_FULL grant={grant} round={round_number} bytes=[1-9][0-9]+$",
                                      logs, re.MULTILINE), f"{name}: missing ENOSPC observation")
                if phase == "Succeeded":
                    require(f"OBSR_KATA_DONE grant={grant}\n" in logs, f"{name}: missing exit marker")
                    self.save(name + "-succeeded.json", pod)
                    completed.add(name)
                elif phase == "Running":
                    status = self.api.call("GET", attempt["path"], 200)
                    containers = pod["status"]["containerStatuses"]
                    require(status["status"] == "ReleasedForRun" and status["consumed"] is True and
                            len(containers) == 1 and containers[0]["name"] == "preflight" and
                            containers[0]["restartCount"] == 0 and "running" in containers[0]["state"],
                            f"{name}: expected consumed release and a live unrestarted probe")
                    self.save(name + "-running.json", pod)
                    self.save(name + "-consumed.json", status)
                    running.add(name)
                    tokens.add(ready[1])
                    samples = re.findall(r"^OBSR_KATA_NEIGHBOR sample=([0-9]+)$",
                                         logs, re.MULTILINE)
                    if samples and f"OBSR_KATA_DONE grant={grant}\n" not in logs:
                        progress[name] = int(samples[-1])
            if len(running) == len(attempts) and len(tokens) == len(attempts):
                if len(progress) == len(attempts):
                    if overlap is None:
                        overlap = progress
                    elif all(progress[name] > overlap[name] for name in overlap):
                        observed = True
            else:
                overlap = None
            time.sleep(0.5)
        require(observed and len(completed) == len(attempts),
                "did not observe both Pods allocating on A while both D volumes remained full")
        print("Both probes remained Running after two ENOSPC rounds and then completed", flush=True)
        self.collect_erased(attempts)

    def collect_erased(self, attempts):
        latest_expiry = max(attempt["expires_at"] for attempt in attempts)
        deadline = latest_expiry + CLEANUP_WINDOW
        pending = attempts[:]
        while pending and time.monotonic() < deadline:
            for attempt in pending[:]:
                if time.monotonic() >= deadline:
                    break
                status = self.api.call("GET", attempt["path"], 200)
                if status["status"] == "Erased":
                    require(status["evidence"] == [] and status["evidenceRevision"] is None,
                            "Erased returned usable evidence")
                    self.save(attempt["name"] + "-erased.json", status)
                    pending.remove(attempt)
            if pending:
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    time.sleep(min(2, remaining))
        require(not pending, "node did not report Erased; inspect host cleanup without modifying it")
        print("Both reservations report Erased; compare passive host diagnostics", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("render-spec", help="print the raw certification candidate").add_argument("image")
    render = commands.add_parser("render-job", help="print a candidate for isolated dry-run only")
    for name in ("image", "owner", "name", "node"):
        render.add_argument("--" + name, required=True)
    run = commands.add_parser("run", help="submit real, bounded Jobs to a disposable Kata node")
    for name in ("context", "kubeconfig", "confirm-disposable-node", "admission", "geometry",
                 "nodes", "owner", "image", "ca", "cert", "key", "output-parent"):
        run.add_argument("--" + name, required=True)
    args = parser.parse_args()
    if args.command == "render-spec":
        print(json.dumps(candidate(args.image), indent=2))
    elif args.command == "render-job":
        print(json.dumps(make_job(candidate(args.image), args.owner, args.name, args.node, None),
                         indent=2))
    else:
        Probe(args).run()


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        sys.exit(f"Kata certification probe: {error}")
