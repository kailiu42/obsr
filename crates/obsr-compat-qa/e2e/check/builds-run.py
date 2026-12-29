#!/usr/bin/env python3
"""Run the RFC-0009 fixture matrix using the disposable lab's primitives."""

import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import uuid
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("builds_capture", HERE / "builds-capture.py")
CAPTURE = importlib.util.module_from_spec(SPEC)
sys.dont_write_bytecode = True
SPEC.loader.exec_module(CAPTURE)

PROBE = "obsr-check-probe"
RECIPE = {
    "rpm": f"{PROBE}.spec",
    "debian": f"{PROBE}_1.0.dsc",
    "arch": "PKGBUILD",
    "alpine": "APKBUILD",
}
PACKAGE = {"rpm": (".rpm",), "debian": (".deb",),
           "arch": (".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz"), "alpine": (".apk",)}
ORDINARY = (
    ("enabled-fail", "fail", True),
    ("disabled", "fail", False),
    ("enabled-pass", "pass", True),
    ("no-test", "no-test", True),
    ("bad-digest", "bad-digest", False),
)
EXTRA = {
    "rpm": (("bad-postcheck", "fail", False),),
    "debian": (("ignore-nocheck", "ignore-nocheck", False),),
    "alpine": (
        ("checkroot-fail", "checkroot-fail", True),
        ("checkroot-disabled", "checkroot-fail", False),
        ("checkroot-pass", "checkroot-pass", True),
    ),
}
A, B, ROOT = "obsr-check-a", "obsr-check-b", "obsr-check-root"
REPORT = f"{ROOT}:obsr_report"
YOCTO = (
    ("a-disabled", "qa-a-fail.inc", (A,), REPORT, "OBSR_PROBE_NATIVE_SKIP_A"),
    ("manual-fail", "qa-a-fail.inc", (), REPORT, None),
    ("b-disabled", "qa-b-fail.inc", (B,), REPORT, "OBSR_PROBE_NATIVE_SKIP_B"),
    ("enabled-pass", "qa-base.inc", (), REPORT, ""),
    ("bad-qa", "qa-bad-qa.inc", (A,), REPORT, None),
    ("explicit-conflict", "qa-base.inc", (A,), "virtual/obsr-policy-a:check", None),
    ("output-conflict", "qa-base.inc", ("obsr-check-artifact",), "obsr-check-artifact:deploy", None),
)


def write_json(path, value):
    with path.open("x", encoding="utf-8") as file:
        json.dump(value, file, sort_keys=True, indent=2)
        file.write("\n")
    return CAPTURE.describe(path)


def copy_file(scope, source, name=None):
    path = Path(source)
    if not path.is_absolute() or not path.is_file() or path.is_symlink():
        raise ValueError(f"expected absolute path to a regular capture file: {source}")
    if name is None:
        name = path.name
    if Path(name).name != name or name.startswith(".") or "\\" in name:
        raise ValueError(f"unsafe capture basename: {name}")
    result = scope / name
    with path.open("rb") as src, result.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    return result


def copied_descriptor(scope, source, name=None):
    return CAPTURE.describe(copy_file(scope, source, name))


def offline_buildinfo(scope, observed, target):
    raw = copy_file(scope, observed["offline_lock"], "native-input-lock.bin")
    magic = b"OSCNATIVE\0\x02"
    with raw.open("rb") as stream:
        if stream.read(len(magic)) != magic:
            raise ValueError("unrecognized native input lock format")
        expected = stream.read(32)
        data = stream.read(32 * 1024 * 1024 + 1)
    if len(data) > 32 * 1024 * 1024 or hashlib.sha256(data).digest() != expected:
        raise ValueError("native input lock checksum mismatch or excessive length")
    lock = json.loads(data)
    if not isinstance(lock.get("check"), bool):
        raise ValueError("native input lock omitted the check policy")
    info = ET.Element("buildinfo", project=target["project"], repository=target["repository"],
                      package=PROBE, arch=observed["arch"], input_lock_sha256=expected.hex())
    ET.SubElement(info, "check").text = str(int(lock["check"]))
    for dependency in lock["packages"]:
        ET.SubElement(info, "bdep", name=dependency["name"])
    xml = scope / "offline-buildinfo.xml"
    with xml.open("xb") as out:
        ET.ElementTree(info).write(out, encoding="utf-8")
    return CAPTURE.describe(xml)


def copy_log(scope, raw, id, name, task=False):
    path = copy_file(scope, raw["path"], name)
    boundary = "process_eof" if task else "terminal_log_eof"
    if raw["id"] != id or raw["first_byte"] != 0:
        raise ValueError(f"misattributed or partial log: {raw['path']}")
    return CAPTURE.capture(path, id, boundary, raw["end_byte"])


def copy_inputs(scope, paths, format):
    files = [copy_file(scope, path) for path in paths]
    if format == "debian" and files:
        archive = next(path for path in files if path.name == f"{PROBE}_1.0.tar.xz")
        members = {PROBE, "run-check"}
        # Stream only the archived fixture members. The bad-digest input
        # intentionally keeps the original archive followed by trailing bytes.
        with tarfile.open(archive, mode="r|xz") as tar:
            for member in tar:
                name = member.name.removeprefix("./").removeprefix(f"{PROBE}-1.0/")
                if name in members and member.isfile():
                    with tar.extractfile(member) as src, (scope / name).open("xb") as dst:
                        shutil.copyfileobj(src, dst)
                    files.append(scope / name)
                    members.remove(name)
                    if not members:
                        break
        if members:
            raise ValueError(f"missing Debian archive members: {sorted(members)}")
    return [CAPTURE.describe(path) for path in files]


def copy_artifacts(scope, paths, format):
    artifacts = []
    for path in paths:
        file = copy_file(scope, path)
        name = file.name
        if format == "yocto":
            probe = name.startswith("obsr-check-a-ptest_") and name.endswith(".deb")
        else:
            probe = (name.startswith(PROBE + "-") or name.startswith(PROBE + "_")) and (
                name.endswith(PACKAGE[format]) and not name.endswith(".src.rpm")
            )
        if probe:
            artifacts.append(CAPTURE.extract_package(format, file, scope / (name + ".payload")))
        else:
            artifacts.append({"file": CAPTURE.describe(file), "payload": None})
    return artifacts


def assemble_attempt(scope, name, id, cell, observation, outcome, log, command=None):
    if observation["id"] != id:
        raise ValueError(f"capture belongs to the wrong job or process: {id}")
    if outcome not in ("succeeded", "failed", "rejected"):
        raise ValueError(f"attempt did not terminate: {id}")
    return {
        "case": name,
        "id": id,
        "arch": observation["arch"],
        "backend": observation["backend"],
        "outcome": outcome,
        "log": log,
        "inputs": copy_inputs(scope, observation["inputs"], cell["format"]),
        "artifacts": copy_artifacts(scope, observation["artifacts"], cell["format"]),
        "buildinfo": copied_descriptor(scope, observation["buildinfo"], "buildinfo.xml")
        if observation.get("buildinfo") else None,
        "command": command,
    }


class Lab:
    def __init__(self, root):
        self.command = root / "builds-lab"

    def call(self, action, **fields):
        result = subprocess.run(
            [self.command, action], input=json.dumps(fields),
            stdout=subprocess.PIPE, text=True, check=True,
        )
        response = json.loads(result.stdout)
        if not isinstance(response, dict):
            raise ValueError(f"{action} did not return a JSON object")
        return response


class CellRun:
    def __init__(self, lab, fixtures, scratch, scope, cell, id):
        self.lab = lab
        self.fixtures = fixtures
        self.scratch = scratch
        self.scope = scope
        self.cell = cell
        self.id = id
        self.target = self.call("provision")

    def call(self, action, **fields):
        return self.lab.call(action, cell=self.cell, cell_id=self.id, scratch=str(self.scratch),
                             **fields)

    def target_call(self, action, **fields):
        return self.call(action, target=self.target, **fields)

    def materialize(self, variant):
        path = self.scratch / variant
        if not path.exists():
            subprocess.run(
                ["sh", self.fixtures / "recipes/materialize.sh", self.cell["format"], variant, path],
                check=True,
            )
        return path

    def run_local(self, scope, name, flags):
        id = f"local-{uuid.uuid4()}"
        prepare = self.target_call("prepare-local", id=id)
        command = [
            prepare["osc"], *prepare.get("global_args", []), "build",
            "--backend", self.cell["backend"], "--clean", *flags,
            self.target["repository"], self.cell["arch"], RECIPE[self.cell["format"]],
        ]
        result = run_command(scope, id, command, prepare)
        observed = self.target_call("collect-local", id=id)
        if result["exit_code"] == 0:
            outcome = "succeeded"
        elif observed.get("buildinfo") or observed.get("offline_lock"):
            outcome = "failed"
        else:
            outcome = "rejected"
        attempt = assemble_attempt(
            scope, name, id, self.cell, observed, outcome, result["log"], command
        )
        if "--offline" in flags and observed.get("offline_lock"):
            attempt["buildinfo"] = offline_buildinfo(scope, observed, self.target)
        return attempt

    def run_server(self, scope, name, **request):
        submitted = self.target_call("submit", **request)
        id = submitted["id"]
        observed = self.target_call("collect-job", id=id)
        log = copy_log(scope, observed["log"], id, "job.log")
        attempt = assemble_attempt(scope, name, id, self.cell, observed, observed["outcome"], log)
        return attempt, observed

    def stage_ordinary(self, variant):
        path = self.materialize(variant)
        self.target_call(
            "stage-source", source=str(path),
            corrupt_source_digest=self.cell["format"] == "rpm" and variant == "bad-digest",
        )

    def ordinary_attempt(self, name, flags=()):
        scope = self.scope / name
        scope.mkdir()
        if self.cell["mode"] == "local":
            return self.run_local(scope, name, flags)
        return self.run_server(scope, name)[0]

    def run_override(self, attempts, value):
        name = "override-on" if value else "override-off"
        scope = self.scope / name
        scope.mkdir()
        self.target_call("set-check", enabled=not value)
        captures = {}
        for when in ("before", "after"):
            raw = self.target_call("local-settings")
            for key in ("meta", "local_settings"):
                captures.setdefault(key, {})[when] = copied_descriptor(
                    scope, raw[key], f"{key}-{when}.capture"
                )
            if when == "before":
                flag = "--check" if value else "--nocheck"
                attempts.append(self.run_local(scope, name, (flag,)))
        attempts.append(self.ordinary_attempt(f"follow-after-{name}"))
        return captures

    def ordinary(self):
        format = self.cell["format"]
        if format == "rpm":
            self.target_call("install-dependency", source=str(self.materialize("testdep")))
        attempts = []
        report = {
            "cell": self.id,
            "project": self.target["project"],
            "repository": self.target["repository"],
            "tool_version": self.target["tool_version"],
            "attempts": attempts,
        }
        staged = None
        for name, variant, enabled in (*ORDINARY, *EXTRA.get(format, ())):
            if variant != staged:
                self.stage_ordinary(variant)
                staged = variant
            self.target_call("set-check", enabled=enabled)
            if name == "bad-postcheck":
                self.target_call(
                    "install-dependency", source=str(self.materialize("bad-postcheck-package"))
                )
                self.target_call("set-postcheck", fatal=True)
            try:
                attempts.append(self.ordinary_attempt(name))
            finally:
                if name == "bad-postcheck":
                    self.target_call("set-postcheck", fatal=False)
        if self.cell["mode"] == "local":
            if staged != "fail":
                self.stage_ordinary("fail")
            report["override_off"] = self.run_override(attempts, False)
            report["override_on"] = self.run_override(attempts, True)
            with self.api_unavailable():
                attempts.append(self.ordinary_attempt("offline", ("--offline",)))
                attempts.append(self.ordinary_attempt("online-unavailable"))
            attempts.append(self.ordinary_attempt("conflicting-flags", ("--check", "--nocheck")))
            attempts.append(self.ordinary_attempt("legacy-disabled", ("--engine", "legacy", "--nocheck")))
        if format == "debian":
            source = self.materialize("pass")
            seed = self.target_call(
                "prepare-buildspec", id=next(item["id"] for item in attempts
                                            if item["case"] == "enabled-pass"),
                source=str(source),
            )
            subprocess.run([
                sys.executable, self.fixtures / "debian-configured.py", "--seed", seed["seed"],
                "--source", source, "--output", self.scope / "debian-configured",
                "--arch", self.cell["arch"],
            ], check=True)
        return report

    @contextlib.contextmanager
    def api_unavailable(self):
        self.target_call("set-local-api", available=False)
        try:
            yield
        finally:
            self.target_call("set-local-api", available=True)

    def yocto_workspace(self, name, layer, fragment, runtime, config=None):
        workspace = self.target_call(
            "fresh-yocto-workspace", runtime=runtime, layer=str(layer), fragment=fragment,
            # Precise mode may need a scheduler baseline, but its execution
            # cache must not be shared with the measured workspace.
            baseline=self.cell["wave"] == "precise" and runtime == "worker"
            and name != "manual-fail",
        )
        if self.cell["cache"] == "cold":
            self.target_call("clear-sstate", workspace=workspace)
        else:
            self.target_call(
                "restore-sstate-seed", workspace=workspace, runtime=runtime, layer=str(layer),
                fragment=fragment, scenario=name, config=config,
            )
        return workspace

    def native_bitbake(self, scope, name, layer, fragment, skip):
        scope.mkdir()
        config = self.scratch / f"native-{name}.inc"
        with config.open("x", encoding="utf-8") as file:
            file.write(f'require conf/{fragment}\n')
            if skip:
                file.write(f'{skip} = "1"\n')
        workspace = self.yocto_workspace(name, layer, fragment, "native", str(config))
        id = f"bitbake-{uuid.uuid4()}"
        prepare = self.target_call("prepare-bitbake", workspace=workspace, id=id)
        version = CAPTURE.run_process(
            id, scope / "version.log", [prepare["bitbake"], "--version"],
            cwd=prepare["cwd"], env={**os.environ, **prepare.get("env", {})},
        )
        version_text = (scope / "version.log").read_text(encoding="utf-8")
        release = re.search(r"^BitBake Build Tool Core version (\S+)$", version_text, re.MULTILINE)
        if version["exit_code"] != 0 or not release or release[1] != self.target["bitbake_version"]:
            raise ValueError(f"native BitBake does not match the worker release: {scope / 'version.log'}")
        command = [prepare["bitbake"], "-R", str(config), REPORT]
        result = run_command(scope, id, command, prepare)
        if result["exit_code"] != 0:
            raise ValueError(f"native BitBake exited {result['exit_code']}: {scope / 'process.log'}")
        raw = self.target_call("collect-runqueue", id=id, workspace=workspace)
        return {"id": id, "command": command, "log": result["log"],
                "queue": assemble_queue(scope, id, raw)}

    def yocto(self):
        layer = self.scratch / "yocto"
        shutil.copytree(self.fixtures / "recipes/yocto", layer)
        attempts = []
        toggle_scope = self.scope / "toggle"
        toggle_scope.mkdir()
        toggle = {}
        for name, fragment, disabled, target, native_skip in YOCTO:
            scope = self.scope / name
            scope.mkdir()
            manual = name == "manual-fail"
            if not manual:
                self.target_call("stage-yocto", layer=str(layer), fragment=fragment)
                self.target_call("set-check", disabled=list(disabled))
            workspace = self.yocto_workspace(name, layer, fragment, "worker")
            attempt, observed = self.run_server(
                scope, name, workspace=workspace, targets=[target],
                ignore_sstate=[ROOT] if manual else [],
            )
            id = attempt["id"]
            unit_logs = {
                unit: copy_log(scope, raw, id, f"unit-{index}.log")
                for index, (unit, raw) in enumerate(sorted(observed.get("unit_logs", {}).items()))
            }
            queue = observed.get("queue")
            attempts.append({
                "attempt": attempt,
                "frozen": copied_descriptor(scope, observed["frozen"], "frozen.json"),
                "queue": assemble_queue(scope, id, queue) if queue is not None else None,
                "receipt": copied_descriptor(scope, observed["receipt"], "receipt.json")
                if observed.get("receipt") else None,
                "unit_logs": unit_logs,
                "native": self.native_bitbake(scope / "native", name, layer, fragment, native_skip)
                if native_skip is not None else None,
            })
            if name == "a-disabled":
                toggle["source_job"] = id
                toggle["before"] = write_json(toggle_scope / "before.json",
                                              self.target_call("snapshot"))
                change = self.target_call("set-check", disabled=[])["event"]
                barriers = self.target_call("wait-evaluation", event=change)
                toggle.update(change_event=change, **{
                    key: barriers[key] for key in ("consumed_event", "quick_event", "full_event")
                })
                toggle["after"] = write_json(toggle_scope / "after.json",
                                             self.target_call("snapshot"))
            if manual:
                toggle["rebuild_job"] = id
        return {"cell": self.id, "bitbake_version": self.target["bitbake_version"],
                "attempts": attempts, "toggle": toggle}


def run_command(scope, id, command, prepared):
    return CAPTURE.run_process(id, scope / "process.log", command, cwd=prepared["cwd"],
                               env={**os.environ, **prepared.get("env", {}),
                                    "OBSR_QA_CHECK_ATTEMPT_ID": id})


def assemble_queue(scope, id, raw):
    if raw["id"] != id:
        raise ValueError(f"misattributed BitBake runqueue: {id}")
    tasks = []
    cache = []
    # Join successful archive responses with the actual setscene completions,
    # excluding .siginfo, failed reads and positive responses without restore.
    responses = {}
    for response in raw["sstate_responses"]:
        if response["archive"] and response["response"] in (200, 206):
            responses[(response["unit"], response["task"], response["unihash"])] = response
    for index, raw_task in enumerate(raw["tasks"]):
        task = {k: raw_task[k] for k in ("key", "logical", "deps", "taskhash", "unihash", "result")}
        task["output"] = copy_log(scope, raw_task["log"], id, f"task-{index}.log", task=True) \
            if raw_task.get("log") is not None else None
        tasks.append(task)
        if task["result"] == "setscene":
            key = task["key"]
            response = responses.get((key["unit"], key["task"], task["unihash"]))
            if response:
                cache.append({"key": key, **{
                    k: response[k] for k in ("unihash", "request", "response")
                }})
    return write_json(scope / "queue.json", {"id": id, "tasks": tasks, "cache": cache})


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} RUN_DIRECTORY")
    run = Path(sys.argv[1]).resolve(strict=True)
    fixtures = Path(os.environ["OBSR_QA_CHECK_FIXTURES"])
    lab_root = Path(os.environ["OBSR_QA_CHECK_LAB"])
    matrix = json.loads(Path(os.environ["OBSR_QA_CHECK_MATRIX"]).read_text(encoding="utf-8"))
    builds = run / "builds"
    builds.mkdir()
    # Keep the raw lab files in the run directory for diagnosis; only the
    # independently copied case files are referenced in evidence.json.
    scratch = run / "builds-work"
    scratch.mkdir()
    lab = Lab(lab_root)
    for cell in matrix["builds"]:
        id = "--".join(cell[key] for key in
                       ("format", "version", "arch", "backend", "mode", "wave", "cache"))
        scope = builds / id
        scope.mkdir()
        work = scratch / id
        work.mkdir()
        workflow = CellRun(lab, fixtures, work, scope, cell, id)
        try:
            result = workflow.yocto() if cell["format"] == "yocto" else workflow.ordinary()
            write_json(scope / "evidence.json", result)
        finally:
            workflow.target_call("release")


if __name__ == "__main__":
    main()
