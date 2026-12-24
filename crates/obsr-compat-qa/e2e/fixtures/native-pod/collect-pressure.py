"""Collect raw v1 hard-limit observations on an explicitly approved disposable Node."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

from bundle import read_lock

# Use the platform's mTLS client and bounded Job constructor, not another v1 client.
sys.path.insert(0, str(Path(__file__).resolve().parents[5] / "deploy/obsr-scratch/kata"))
from probe import (CLEANUP_WINDOW, DRIVER, GIB, NS, POOL_LABEL, POOL_TAINT,
                   ROLES, ROUTE, NodeAPI, make_job, require)


GRANTS = (GIB, 2 * GIB)
POLL_SECONDS = 0.35
LOG_LIMIT = 131072
UID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
DIGEST = r"sha256:[0-9a-f]{64}"
HEX_ID = r"[0-9a-f]{32}"
NAME = r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?"
PHASES = ("Reserved", "Bound", "Published", "ReleasedForRun", "Revoking", "Erased")


def now_ms():
    return time.time_ns() // 1_000_000


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def read_json(path):
    return json.loads(Path(path).read_text())


def pick(obj, *keys):
    return {key: obj[key] for key in keys if key in obj}


def write_json(path, value):
    with path.open("x") as stream:
        stream.write(json.dumps(value, indent=2) + "\n")


def append_sample(path, value):
    # Flush each poll to disk as a separate JSONL record so interrupted runs
    # retain observations. The final poll is not an implicit verdict.
    with path.open("a") as stream:
        stream.write(json.dumps(value, separators=(",", ":")) + "\n")


def validate_pin(pin, runtime, image, kata):
    require("affinity" not in pin and "nodeName" not in pin and
            pin.get("runtimeClassName") == runtime and pin.get("restartPolicy") == "Never" and
            pin.get("os") == {"name": "linux"} and pin.get("automountServiceAccountToken") is False and
            pin.get("enableServiceLinks") is False and pin.get("dnsPolicy") == "None" and
            pin.get("dnsConfig") == {"nameservers": ["127.0.0.1"]} and
            pin.get("schedulerName") == "default-scheduler" and
            pin.get("serviceAccountName") in (None, "default") and
            pin.get("serviceAccount") in (None, "default") and
            not any(pin.get(key) for key in (
                "hostNetwork", "hostIPC", "hostPID", "shareProcessNamespace", "imagePullSecrets",
                "initContainers", "ephemeralContainers", "resourceClaims", "hostAliases")) and
            (pin.get("hostUsers") in (None, True) if kata else pin.get("hostUsers") is False) and
            pin["securityContext"].get("seccompProfile") == {"type": "RuntimeDefault"},
            "not a certified no-ticket runtime pin")
    volumes = [{"name": name, "csi": {"driver": DRIVER, "fsType": "ext4", "readOnly": False,
                                     "volumeAttributes": {"role": role}}}
               for role, name, _ in ROLES]
    require(pin.get("volumes") == volumes and len(pin.get("containers", [])) == 1,
            "expected only the three scratch volumes and one preflight container")
    container = pin["containers"][0]
    security = container["securityContext"]
    mounts = {
        name: {"name": name, "mountPath": dest, "readOnly": kata and role == "I"}
        for role, name, dest in ROLES
    }
    actual_mounts = container.get("volumeMounts", [])
    require(len(actual_mounts) == len(mounts) and all(
        {"readOnly": False, **mount} == mounts.get(mount.get("name")) for mount in actual_mounts
    ) and len({mount["name"] for mount in actual_mounts}) == len(mounts),
        "unsafe preflight mount shape")
    require(container.get("name") == "preflight" and container.get("image") == image and
            container.get("command") == ["/usr/local/bin/python3"] and
            container.get("args") == ["-I", "-B", "-u", "/opt/obsr-native-pod/pressure.py",
                                      "--disposable"] and
            not any(container.get(key) for key in (
                "env", "envFrom", "volumeDevices", "lifecycle", "livenessProbe", "startupProbe",
                "readinessProbe", "stdin", "tty", "ports")) and
            container.get("terminationMessagePath") == "/dev/termination-log" and
            container.get("terminationMessagePolicy") == "File" and
            security.get("capabilities", {}).get("drop") == ["ALL"] and
            not security.get("capabilities", {}).get("add") and
            security.get("allowPrivilegeEscalation") is False and
            security.get("readOnlyRootFilesystem") is True and not security.get("privileged") and
            (security.get("procMount") in (None, "Default") and
             security.get("appArmorProfile") == {"type": "RuntimeDefault"} if kata else
             security.get("procMount") == "Unmasked" and security.get("appArmorProfile") ==
             {"type": "Localhost", "localhostProfile": "obsr-pod-build"}),
            "not the approved bounded pressure entry point and security context")


def workload_record(obj):
    """Keep observations, not managed fields, annotation text or error messages."""
    meta = pick(obj["metadata"], "name", "namespace", "uid", "resourceVersion", "creationTimestamp",
                "deletionTimestamp", "labels", "ownerReferences")
    spec = obj["spec"]
    row = {"kind": obj["kind"], "metadata": meta}
    status = obj.get("status", {})
    conditions = [pick(c, "type", "status", "reason", "lastProbeTime", "lastTransitionTime")
                  for c in status.get("conditions", [])]
    if obj["kind"] == "Job":
        row["spec"] = pick(spec, "parallelism", "completions", "backoffLimit",
                           "activeDeadlineSeconds", "ttlSecondsAfterFinished", "podReplacementPolicy")
        spec = spec["template"]["spec"]
        row["status"] = pick(status, "startTime", "completionTime", "active", "succeeded", "failed")
    else:
        row["status"] = pick(status, "phase", "startTime", "reason")
        row["status"]["containerStatuses"] = []
        for container in status.get("containerStatuses", []):
            state = container.get("state", {})
            row["status"]["containerStatuses"].append({
                **pick(container, "name", "image", "imageID", "containerID", "ready",
                       "restartCount", "started"),
                "state": {key: pick(value, "exitCode", "signal", "reason", "startedAt",
                                    "finishedAt", "containerID") for key, value in state.items()},
            })
    row["status"]["conditions"] = conditions
    shape = pick(spec, "nodeName", "runtimeClassName", "affinity", "hostUsers", "restartPolicy",
                 "automountServiceAccountToken", "volumes")
    shape["containers"] = [pick(container, "name", "image", "command", "args", "volumeMounts")
                           for container in spec["containers"]]
    if obj["kind"] == "Job":
        row["spec"]["template"] = {"spec": shape}
    else:
        row["spec"] = shape
    return row


class Collector:
    def __init__(self, args):
        self.args = args
        self.work = Path(args.work).resolve()
        require(self.work.is_dir() and self.work.stat().st_mode & 0o077 == 0,
                "WORK must be an existing private directory (mode 0700)")
        expected, self.lock_digest = read_lock(self.work)
        self.runtime = "obsr-scratch-" + args.runtime
        self.kata = args.runtime == "kata"
        self.name = args.confirm_disposable_node
        self.uid, self.boot, self.digest, self.image = (
            expected[key] for key in ("node_uid", "boot_id", "profile", "image"))
        require(expected["schema"] == 1 and expected["runtime"] == args.runtime and
                self.work.name == args.runtime and matches(NAME, self.name) and
                matches(NAME, args.owner) and matches(UID, self.uid) and matches(UID, self.boot) and
                matches(DIGEST, self.digest) and matches(r"[^@\s]+@" + DIGEST, self.image),
                "invalid approved runtime, identity or digest pin in expected.json / arguments")
        self.geometry = {}
        for grant in GRANTS:
            row = expected["geometry"][str(grant)]
            geom = {key: int(row[key]) for key in ("length", "free_blocks", "inodes", "journal_blocks")}
            require(geom["length"] > grant and geom["length"] % 4096 == 0 and
                    0 < geom["free_blocks"] <= grant // 4096 and geom["inodes"] > 0 and
                    geom["journal_blocks"] > 0, "uncalibrated expected geometry")
            self.geometry[grant] = geom
        self.kube = ["kubectl", "--kubeconfig", args.kubeconfig, "--context", args.context,
                     "--namespace", NS, "--request-timeout=5s"]
        require(all((args.context, args.kubeconfig, args.admission, args.nodes, args.ca, args.cert,
                     args.key)), "empty explicit control plane argument")
        admission = read_json(args.admission)
        profile = admission["profiles"][self.runtime]
        require(profile["digest"] == self.digest, "admission digest differs from the approved pin")
        self.job_pin, self.pod_pin = (profile["preflight"][key] for key in ("jobPodSpec", "podSpec"))
        for pin in (self.job_pin, self.pod_pin):
            validate_pin(pin, self.runtime, self.image, self.kata)
        worker = self.kubectl("auth", "whoami", "-o", "json")["status"]["userInfo"]["username"]
        require(worker == admission["workerUsernames"][args.owner], "not the approved worker identity")
        node = read_json(args.nodes)[self.name]
        require(node["uid"] == self.uid, "node inventory UID differs from expected.json")
        self.verify_node()
        self.api = NodeAPI(node["url"], args)
        self.attempts = []
        self.identities = set()

    def kubectl(self, *args, body=None, logs=False):
        result = subprocess.run(self.kube + list(args), input=body, text=True, capture_output=True,
                                timeout=8)
        # Never store or echo arbitrary stderr from credential helpers or the API.
        require(result.returncode == 0, f"kubectl {args[0]} exited {result.returncode}")
        return result.stdout if logs else json.loads(result.stdout)

    def verify_node(self):
        node = self.kubectl("get", "node", self.name, "-o", "json")
        meta, spec, status = (node[key] for key in ("metadata", "spec", "status"))
        pool = "kata-v1" if self.kata else "native-v1"
        labels = meta["labels"]
        require(meta["name"] == self.name and meta["uid"] == self.uid and
                status["nodeInfo"]["bootID"] == self.boot and labels.get(POOL_LABEL) == pool and
                labels.get("kubernetes.io/os") == "linux" and
                (not self.kata or labels.get("kubernetes.io/arch") == "amd64") and
                not spec.get("unschedulable") and not meta.get("deletionTimestamp") and
                any(t.get("key") == POOL_TAINT and t.get("value") == pool and
                    t.get("effect") == "NoSchedule" for t in spec.get("taints", [])) and
                any(c.get("type") == "Ready" and c.get("status") == "True"
                    for c in status["conditions"]), "not the approved ready disposable node and boot")
        return {"received_at_ms": now_ms(), "node_uid": self.uid, "boot_id": self.boot,
                "node": self.name, "runtime_class": self.runtime, "pool": pool,
                "node_info": pick(status["nodeInfo"], "kernelVersion", "containerRuntimeVersion",
                                  "kubeletVersion", "operatingSystem", "architecture")}

    def begin(self, case):
        raw = self.work / "cases" / case / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        require(raw.resolve() == raw and raw.stat().st_mode & 0o077 == 0,
                "raw evidence directory must be private and not symlinked")
        write_json(raw / "collector.json", {"started_at_ms": now_ms(), "runtime": self.args.runtime,
                                          "node_uid": self.uid, "boot_id": self.boot,
                                          "profile": self.digest, "image": self.image,
                                          "lock_sha256": self.lock_digest,
                                          "poll_seconds": POLL_SECONDS})
        write_json(raw / "node-before.json", self.verify_node())
        return raw

    def exchange(self, file, method, route, expected, request):
        sent = now_ms()
        response = self.api.call(method, route, expected, request)
        write_json(file, {"sent_at_ms": sent, "received_at_ms": now_ms(), "http_status": expected,
                          "request": request, "response": response})
        return response

    def reserve(self, raw, grant):
        nonce = secrets.token_hex(16)
        name = "pressure-" + self.args.runtime + "-" + nonce[:16]
        wall, mono = time.time(), time.monotonic()
        expiry = int(wall) + 150
        request = {"namespace": NS, "owner": self.args.owner, "jobName": name,
                   "attemptNonce": nonce, "nodeUID": self.uid, "runtime": self.runtime,
                   "profileDigest": self.digest, "expiry": str(expiry),
                   "D": str(grant), "I": str(grant if grant in GRANTS else GIB),
                   "A": str(grant if grant in GRANTS else GIB)}
        if grant not in GRANTS:
            write_json(raw / "request.json", request)
            reply = self.exchange(raw / "response.json", "POST", ROUTE, 422, request)
            require(reply == {"code": "geometry"}, "unaligned grant did not return geometry")
            return
        base = raw / str(grant)
        write_json(base.with_name(base.name + "-request.json"), request)
        reply = self.exchange(base.with_name(base.name + "-reserve.json"), "POST", ROUTE, 200, request)
        reservation = reply["reservationID"]
        require(matches(HEX_ID, reservation) and
                all(attempt["id"] != reservation for attempt in self.attempts),
                "invalid or duplicate reservation ID")
        attempt = {"base": base, "request": request, "id": reservation,
                   "route": ROUTE + "/" + reservation, "expires": mono + expiry - wall}
        self.attempts.append(attempt)
        print(f"{grant}: {name} reservation={reservation} expires={expiry}", flush=True)

    @staticmethod
    def file(attempt, suffix):
        base = attempt["base"]
        return base.with_name(base.name + suffix)

    def shape(self, attempt, pin, scheduled=False):
        template = make_job(pin, self.args.owner, attempt["request"]["jobName"], self.name,
                            attempt["id"])["spec"]["template"]["spec"]
        if scheduled:
            template["nodeName"] = self.name
        return template

    def submit(self, attempt):
        job = make_job(self.job_pin, self.args.owner, attempt["request"]["jobName"], self.name,
                       attempt["id"])
        actual = self.kubectl("create", "-f", "-", "-o", "json", body=json.dumps(job))
        meta, spec = actual["metadata"], actual["spec"]
        require(actual["kind"] == "Job" and meta["name"] == job["metadata"]["name"] and
                meta["namespace"] == NS and meta["labels"] == job["metadata"]["labels"] and
                matches(UID, meta["uid"]) and
                spec["template"]["spec"] == job["spec"]["template"]["spec"] and
                all(spec[k] == job["spec"][k] for k in (
                    "parallelism", "completions", "backoffLimit", "activeDeadlineSeconds",
                    "ttlSecondsAfterFinished", "podReplacementPolicy")), "unexpected admitted Job")
        attempt["job_uid"] = meta["uid"]
        write_json(self.file(attempt, "-job.json"), workload_record(actual))
        self.exchange(self.file(attempt, "-register.json"), "PUT", attempt["route"] + "/job", 204,
                      {"jobUID": attempt["job_uid"]})

    def pod(self, attempt):
        pod_list = self.kubectl("get", "pods", "--selector",
                                "batch.kubernetes.io/controller-uid=" + attempt["job_uid"],
                                "-o", "json")
        items = pod_list["items"]
        require(len(items) <= 1, "more than one Pod for a one-shot pressure Job")
        if items:
            pod = items[0]
            meta, spec = pod["metadata"], pod["spec"]
            uid = meta["uid"]
            require(pod["kind"] == "Pod" and meta["namespace"] == NS and matches(UID, uid) and
                    matches(NAME, meta["name"]) and attempt.get("pod_uid", uid) == uid and
                    any(ref.get("uid") == attempt["job_uid"] and ref.get("kind") == "Job" and
                        ref.get("name") == attempt["request"]["jobName"] and ref.get("controller")
                        for ref in meta["ownerReferences"]) and
                    spec == self.shape(attempt, self.pod_pin, bool(spec.get("nodeName"))),
                    "unexpected Pod identity, scheduling or admitted spec")
            attempt["pod_uid"] = uid
            attempt["pod_name"] = meta["name"]
        record = {"received_at_ms": now_ms(), "resourceVersion": pod_list["metadata"]["resourceVersion"],
                  "items": [workload_record(item) for item in items]}
        append_sample(self.file(attempt, "-pod-timeline.jsonl"), record)
        return items[0] if items else None

    def events(self, attempt):
        for kind in ("job", "pod"):
            uid = attempt.get(kind + "_uid")
            if uid is None:
                continue
            events = self.kubectl("get", "events", "--field-selector", "involvedObject.uid=" + uid,
                                  "-o", "json")
            items = []
            for event in events["items"]:
                obj = event["involvedObject"]
                require(obj["uid"] == uid, "event for another object")
                items.append({
                    **pick(event, "type", "reason", "action", "eventTime", "firstTimestamp",
                           "lastTimestamp", "count", "reportingComponent", "series"),
                    "metadata": pick(event["metadata"], "uid", "resourceVersion",
                                     "creationTimestamp"),
                    "involvedObject": pick(obj, "kind", "name", "uid", "fieldPath"),
                })
            append_sample(self.file(attempt, "-event-timeline.jsonl"), {
                "received_at_ms": now_ms(), "kind": kind, "uid": uid, "items": items})

    def status(self, attempt):
        response = self.api.call("GET", attempt["route"], 200)
        require(set(response) == {"status", "jobUID", "podUID", "evidenceRevision", "consumed",
                                  "evidence"} and response["status"] in PHASES,
                "unexpected v1 status response")
        row = {"received_at_ms": now_ms(), "response": response}
        append_sample(self.file(attempt, "-status-timeline.jsonl"), row)
        return row

    def release_payload(self, attempt, pod, status):
        request = attempt["request"]
        revision = status["evidenceRevision"]
        require(pod is not None and pod["status"]["phase"] == "Pending" and
                pod["spec"]["nodeName"] == self.name and matches(HEX_ID, revision) and
                status["consumed"] is False and status["jobUID"] == attempt["job_uid"] and
                status["podUID"] == attempt["pod_uid"], "publication not tied to a Pending Pod")
        require(len(status["evidence"]) == len(ROLES), "incomplete D/I/A publication")
        sandboxes = set()
        for entry, (role, _, dest) in zip(status["evidence"], ROLES):
            g = self.geometry[int(request[role])]
            lv = entry["lvUUID"]
            serial = hashlib.sha256(lv.encode()).hexdigest()[:20]
            expected = {
                "reservationID": attempt["id"], "role": role, "bootID": self.boot,
                "jobUID": attempt["job_uid"], "podUID": attempt["pod_uid"],
                "attemptNonce": request["attemptNonce"], "nodeUID": self.uid,
                "profileDigest": self.digest, "expiry": request["expiry"], "bytes": request[role],
                "blockSize": "4096", "length": str(g["length"]), "freeBlocks": str(g["free_blocks"]),
                "inodes": str(g["inodes"]), "journalBlocks": str(g["journal_blocks"]),
                "mountMode": "kata_virtio_blk" if self.kata else "userns-idmapped-ext4",
            }
            require(all(entry[key] == value for key, value in expected.items()) and
                    entry["readOnly"] is (self.kata and role == "I") and
                    matches(r"[1-9][0-9]*", entry["mountID"]) and
                    matches(r"[1-9][0-9]*", entry["major"]) and
                    matches(r"0|[1-9][0-9]*", entry["minor"]) and
                    matches(r"[A-Za-z0-9-]+", lv) and matches(UID, entry["fsUUID"]),
                    f"unverified gate evidence for role {role}")
            identities = {("lv", lv), ("fs", entry["fsUUID"]),
                          ("device", entry["major"], entry["minor"])}
            mount_ns = attempt["pod_uid"]
            if self.kata:
                sandbox = entry["kata"]["sandboxID"]
                require(matches(r"[0-9a-f]{64}", sandbox) and
                        entry["kata"] == {"sandboxID": sandbox, "serial": serial, "guestPath": dest,
                                          "guestDeviceBytes": str(g["length"])},
                        f"unverified Kata attachment for role {role}")
                sandboxes.add(sandbox)
                mount_ns = sandbox
                identities.add(("serial", serial))
            else:
                require("kata" not in entry, "unexpected Kata evidence for userns")
            identities.add(("mount", mount_ns, entry["mountID"]))
            require(self.identities.isdisjoint(identities), "reused scratch device/mount identity")
            self.identities.update(identities)
        if self.kata:
            require(len(sandboxes) == 1, "roles were not in the same Kata sandbox")
            sandbox = sandboxes.pop()
            require(("sandbox", sandbox) not in self.identities, "reused Kata sandbox")
            self.identities.add(("sandbox", sandbox))
        return {"attemptNonce": request["attemptNonce"], "jobUID": attempt["job_uid"],
                "podUID": attempt["pod_uid"], "evidenceRevision": revision}

    def release(self, attempt, payload):
        self.exchange(self.file(attempt, "-release.json"), "POST", attempt["route"] + "/release",
                      204, payload)

    def logs(self, attempt):
        path = self.file(attempt, ".log")
        if path.exists():
            return
        output = self.kubectl("logs", attempt["pod_name"], "-c", "preflight", "--timestamps",
                              "--limit-bytes", str(LOG_LIMIT), logs=True)
        with path.open("x") as stream:
            stream.write(output)
        require(output and len(output.encode()) < LOG_LIMIT, "empty or truncated preflight log")

    def observe(self):
        # Finish both creates/registrations before permitting either guest.
        deadline = time.monotonic() + 120
        for attempt in self.attempts:
            self.submit(attempt)
        released = False
        while time.monotonic() < deadline:
            published = []
            for attempt in self.attempts:
                if "terminal" in attempt:
                    continue
                pod = self.pod(attempt)
                row = self.status(attempt)
                status = row["response"]
                phase = pod.get("status", {}).get("phase") if pod else None
                if not released and status["status"] == "Published" and phase == "Pending" and (
                    pod["spec"].get("nodeName") == self.name
                ):
                    published.append((attempt, pod, status))
                    if not attempt.get("announced"):
                        sandbox = status["evidence"][0].get("kata", {}).get("sandboxID")
                        print(f"{attempt['request']['D']}: published pod={attempt['pod_name']} "
                              f"uid={attempt['pod_uid']}" +
                              (f" sandbox={sandbox}" if sandbox else ""), flush=True)
                        attempt["announced"] = True
                if phase in ("Succeeded", "Failed"):
                    attempt["terminal"] = phase
                    self.logs(attempt)
                    self.events(attempt)
                elif not released:
                    require(phase in (None, "Pending"), "Pod ran without the v1 release")
            if len(published) == len(self.attempts):
                payloads = [self.release_payload(*observation) for observation in published]
                for (attempt, _, _), payload in zip(published, payloads):
                    self.release(attempt, payload)
                released = True
            if all("terminal" in attempt for attempt in self.attempts):
                return
            time.sleep(POLL_SECONDS)
        raise RuntimeError("did not observe both terminal Pods within the collection window")

    def erased(self):
        pending = self.attempts[:]
        deadline = max(attempt["expires"] for attempt in pending) + CLEANUP_WINDOW
        while pending and time.monotonic() < deadline:
            for attempt in pending[:]:
                row = self.status(attempt)
                status = row["response"]
                if status["status"] != "Erased":
                    continue
                require(status["evidence"] == [] and status["evidenceRevision"] is None,
                        "Erased still returns usable evidence")
                if "erased" not in attempt:
                    write_json(self.file(attempt, "-erased.json"), row)
                    attempt["erased"] = True
                if row["received_at_ms"] < (int(attempt["request"]["expiry"]) + 1) * 1000:
                    continue
                write_json(self.file(attempt, "-expired-status.json"), row)
                pending.remove(attempt)
            if pending:
                time.sleep(min(2, max(0, deadline - time.monotonic())))
        require(not pending, "did not observe Erased by expiry plus the cleanup window")

    def run(self):
        if self.args.stage in ("unaligned", "all"):
            raw = self.begin("unaligned")
            self.reserve(raw, GIB + 1)
            write_json(raw / "node-after.json", self.verify_node())
        if self.args.stage in ("hard_limit", "all"):
            raw = self.begin("hard_limit")
            try:
                for grant in GRANTS:
                    self.reserve(raw, grant)
                self.observe()
            except (RuntimeError, OSError, ValueError, KeyError, subprocess.TimeoutExpired):
                # Preserve partial Pod/log/event observations after a failed collection.
                for attempt in self.attempts:
                    if "job_uid" not in attempt:
                        continue
                    try:
                        pod = self.pod(attempt)
                        if pod is not None and pod.get("status", {}).get("phase") in (
                            "Running", "Succeeded", "Failed"
                        ):
                            self.logs(attempt)
                        self.events(attempt)
                    except (RuntimeError, OSError, ValueError, KeyError, subprocess.TimeoutExpired):
                        print(f"{attempt['id']}: partial Kubernetes evidence", file=sys.stderr)
                raise
            finally:
                if self.attempts:
                    self.erased()
                write_json(raw / "node-after.json", self.verify_node())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", choices=("userns", "kata"), required=True)
    parser.add_argument("--stage", choices=("unaligned", "hard_limit", "all"), required=True)
    for name in ("work", "context", "kubeconfig", "confirm-disposable-node", "admission", "nodes",
                 "owner", "ca", "cert", "key"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        Collector(args).run()
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        # TimeoutExpired includes argv (including local credential paths) in its default message.
        detail = str(error) if isinstance(error, RuntimeError) else type(error).__name__
        sys.exit(f"pressure collection incomplete: {detail}; retain partial observations")
    print("Raw observations recorded. Independent host evidence and review are still required.")


if __name__ == "__main__":
    main()
